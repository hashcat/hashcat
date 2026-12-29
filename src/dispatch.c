/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "event.h"
#include "memory.h"
#include "backend.h"
#include "wordlist.h"
#include "shared.h"
#include "thread.h"
#include "timer.h"
#include "pwpipe.h"
#include "filehandling.h"
#include "rp.h"
#include "rp_cpu.h"
#include "slow_candidates.h"
#include "debugfile.h"
#include "dispatch.h"
#include "feed_ctx.h"
#include "convert.h"
#include "user_options.h"
#include "hcwl_format.h"
#include "bridges.h"

#ifdef WITH_BRAIN
#include "brain.h"

// A pipeline slot holds a brain connection of its own, see brain_link_t, so closing the run's links
// walks the slots rather than the device.

static void brain_links_disconnect (hc_device_param_t *device_param)
{
  for (int slot_pos = 0; slot_pos < PW_PIPE_SLOTS; slot_pos++)
  {
    brain_client_disconnect (&device_param->brain_link[slot_pos]);
  }
}

// Open a slot's link, which the producers do the first time they need it and again whenever one has
// dropped. Only the first link of the run is opened ahead of that, by calc (), because its reply is
// where the keyspace this session has already covered comes from.
//
// A link carries one batch at a time, so each declares the server a short-term buffer for one batch.
// That is what makes a batch's commit promote that batch and nothing else.

static void brain_link_open (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, brain_link_t *link)
{
  const user_options_t *user_options = hashcat_ctx->user_options;
  const status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;

  const i64 passwords_max = device_param->hardware_power * device_param->kernel_accel;

  // What the server answers with is the keyspace the session has reached, and calc () has already
  // acted on it. A reply read here is thrown away rather than acted on twice.

  u64 highest = 0;

  if (brain_client_connect (hashcat_ctx, device_param, link, status_ctx, user_options->brain_host, user_options->brain_port, user_options->brain_password, user_options->brain_session, user_options->brain_attack, passwords_max, &highest) == false)
  {
    brain_client_disconnect (link);
  }
}
#endif


// Widest cell first inside a batch, which is a scheduling order and not an enumeration order.
//
// A launch cannot finish before its longest work item does, and the work items of one launch differ by
// whatever the rectangles do: a mean of a few thousand candidates against a widest cell of a few
// million is ordinary.
//
// Starting the long ones first is the oldest fix for that, and it does not work here: throughput falls
// and so does utilisation. A scheduling problem would show utilisation rise and throughput fall. Both
// falling means the host got slower, and the host is the scarce thing. Sorting a batch and then moving
// a hundred and forty byte cell for each of hundreds of thousands of base words costs more than the
// tail it saves.
//
// It stays behind PCFG_LPT because the sort is on the consumer's critical path and need not be. A
// version that ordered the batch on the producer thread, where the feed already runs for free, would
// be measuring the idea rather than the memcpy. Nothing here is that version.
//
// **This reorders nothing the feed enumerated.** The batch covers exactly the units it covered before,
// the cell for a base word travels beside it at the same index, and the position the run reports is a
// count of base words rather than a place in this array.

static int pcfg_cmp_rect (const void *p1, const void *p2, void *arg)
{
  const pcfg_cell_t *cells = (const pcfg_cell_t *) arg;

  const u32 a = ((const u32 *) p1)[0];
  const u32 b = ((const u32 *) p2)[0];

  if (cells[a].rect < cells[b].rect) return  1;
  if (cells[a].rect > cells[b].rect) return -1;

  if (a > b) return  1;
  if (a < b) return -1;

  return 0;
}

static void pcfg_order_batch (pw_idx_t *pws_idx, pcfg_cell_t *cells, const u64 cnt)
{
  if (cnt < 2) return;

  static int cache = -1;

  if (hc_env_flag ("PCFG_LPT", &cache) == false) return;

  u32 *ord = (u32 *) hcmalloc (cnt * sizeof (u32));

  for (u64 i = 0; i < cnt; i++) ord[i] = (u32) i;

  hc_qsort_r (ord, cnt, sizeof (u32), pcfg_cmp_rect, cells);

  // Apply the permutation by following its cycles, so the cells are moved rather than copied: a batch
  // is hundreds of thousands of them and a cell is a hundred and forty bytes.

  u8 *seen = (u8 *) hccalloc (cnt, sizeof (u8));

  for (u64 i = 0; i < cnt; i++)
  {
    if (seen[i]) continue;

    u64 at = i;

    pw_idx_t    hold_idx  = pws_idx[i];
    pcfg_cell_t hold_cell = cells[i];

    for (;;)
    {
      seen[at] = 1;

      const u64 from = ord[at];

      if (from == i) break;

      pws_idx[at] = pws_idx[from];
      cells[at]   = cells[from];

      at = from;
    }

    pws_idx[at] = hold_idx;
    cells[at]   = hold_cell;
  }

  hcfree (seen);
  hcfree (ord);
}

// Both run with mux_dispatcher held. So does every update of words_done and words_cur while the
// device threads run. A u128 is two stores, and a torn read would move the restore point by 2^64.
// The setup of a round in inner2_loop () writes them without the lock.

static u128 get_highest_words_done (const hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  u128 words_cur = 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    const u128 words_done = device_param->words_done;

    if (words_done > words_cur) words_cur = words_done;
  }

  return words_cur;
}

static u128 get_lowest_words_done (const hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  u128 words_cur = U128_MAX;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    const u128 words_done = device_param->words_done;

    if (words_done < words_cur) words_cur = words_done;
  }

  // It's possible that a device's workload isn't finished right after a restore-case.
  // In that case, this function would return 0 and overwrite the real restore point

  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  if (words_cur < status_ctx->words_cur) words_cur = status_ctx->words_cur;

  return words_cur;
}

static int set_kernel_power_final (hashcat_ctx_t *hashcat_ctx, const u64 kernel_power_final)
{
  EVENT (EVENT_SET_KERNEL_POWER_FINAL);

  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  backend_ctx->kernel_power_final = kernel_power_final;

  return 0;
}

static u64 get_power (backend_ctx_t *backend_ctx, hc_device_param_t *device_param)
{
  const u64 kernel_power_final = backend_ctx->kernel_power_final;

  if (kernel_power_final)
  {
    const double device_factor = (double) device_param->hardware_power / backend_ctx->hardware_power_all;

    const u64 words_left_device = (u64) CEIL (kernel_power_final * device_factor);

    // No floor of one hardware_power per device. With fewer words left than a wave on every device the
    // floor gave the first devices a wave each and the last ones nothing, and under an amplifier each
    // of those words carries the whole of it, so a device that got nothing stayed idle for the run.

    // we need to make sure the value is not larger than the regular kernel_power

    const u64 work_final = MIN (words_left_device, device_param->kernel_power);

    return work_final;
  }

  return device_param->kernel_power;
}

static u64 get_work (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 max)
{
  backend_ctx_t  *backend_ctx  = hashcat_ctx->backend_ctx;
  status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;

  hc_thread_mutex_lock (status_ctx->mux_dispatcher);

  // words_limit is this round's share of --limit and not --limit itself. --increment and a mask file
  // are a queue of rounds and the queue is one keyspace, so a round that starts part way into the
  // window stops part way into it as well.

  const u128 words_off  = status_ctx->words_off;
  const u128 words_base = (status_ctx->words_limit == 0) ? status_ctx->words_base : MIN (status_ctx->words_limit, status_ctx->words_base);

  device_param->words_off = words_off;

  const u64 kernel_power_all = backend_ctx->kernel_power_all;

  // words_off can start beyond the keyspace. The brain sets it to the highest position the session
  // has already reached, and a later run of the same attack can have a smaller keyspace: fewer rules,
  // a tighter --limit, a wordlist that shrank. Unsigned subtraction then wraps, work never runs out
  // and the attack never finishes.

  const u128 words_left = (words_off < words_base) ? words_base - words_off : 0;

  if (words_left < kernel_power_all)
  {
    if (backend_ctx->kernel_power_final == 0)
    {
      set_kernel_power_final (hashcat_ctx, u128_lo (words_left));
    }
  }

  const u64 kernel_power = get_power (backend_ctx, device_param);

  // What is left of the keyspace can pass 2^64. A launch cannot, so the capped work is a u64.

  u64 work = u128_lo (MIN (words_left, (u128) kernel_power));

  work = MIN (work, max);

  // -a 9 pairs word N with salt N, and a feed that covers several rounds writes them round major, so
  // the pairing is word N with salt N modulo the salt count. What the kernel is told is the batch's
  // own offset, one number for the whole batch, so a batch that ran past the end of a round would
  // carry on into the next one against salts counted from where the batch began. Every word after the
  // boundary would then be hashed against the wrong account, and nothing anywhere would say so: the
  // run would simply crack less.
  //
  // Cutting the batch at the boundary is what keeps one offset true for all of it. With more accounts
  // than a launch holds it costs one short batch per round, which is nothing. With fewer, every launch
  // carries exactly the salt count, which is the ceiling this attack has always had: the kernel reads
  // the salt index off the work item id, so a launch cannot cover more accounts than there are.

  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
  {
    const u32 salts_cnt = hashcat_ctx->hashes->salts_cnt;

    if (salts_cnt > 0)
    {
      const u64 round_left = salts_cnt - u128_lo (words_off % salts_cnt);

      work = MIN (work, round_left);
    }
  }

  status_ctx->words_off += work;

  hc_thread_mutex_unlock (status_ctx->mux_dispatcher);

  return work;
}

// Everything the slow-candidate producer carries between batches. The three slow-candidate modes
// build their candidates from different sources but drive them through the same loop, so they share
// one producer and hand it pointers into whichever extra_info struct they own.

typedef struct slow_fill_state
{
  void *extra_info;

  u128      *pos;
  const u8  *out_buf;
  const u32 *out_len;

  const u8  *base_buf;         // NULL when the mode has no base word
  const u32 *base_len;
  const u64 *rule_pos;         // NULL when the mode applies no rule

  bool seek;                   // a generated candidate is addressed by index and needs no seek
  bool reject_len;             // a mask produces one fixed length, checked once by the caller
  bool keep_base;              // only the modes --debug-mode can report have to keep the base word

  const bool *reject;          // NULL when the mode can never refuse a candidate it was asked for

  u128 words_cur;

} slow_fill_state_t;

// The candidates from here on come from words_off onwards. Under the brain they reach the batch only
// in the drain of fill_slow (), so the place is noted against the staging buffer, and the drain hands
// it on to the batch.

static void fill_slow_from (pw_batch_t *batch, pw_runs_t *runs_pre, const bool stage, const u64 pws_pre_cnt, const u128 words_off)
{
  if (stage == true)
  {
    pw_runs_from (runs_pre, pws_pre_cnt, words_off);
  }
  else
  {
    pw_batch_from (batch, words_off);
  }
}

static int fill_slow (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, pw_batch_t *batch, void *state)
{
  backend_ctx_t  *backend_ctx  = hashcat_ctx->backend_ctx;
  hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  hashes_t       *hashes       = hashcat_ctx->hashes;
  status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;

  // every use of this is inside a WITH_BRAIN block, so a build without the brain has none

  MAYBE_UNUSED user_options_t *user_options = hashcat_ctx->user_options;

  slow_fill_state_t *sc = (slow_fill_state_t *) state;

  // pws_pre holds a batch's candidates so the brain can reject some of them once the whole batch has
  // been hashed, which it cannot know while the batch is still being built. Without the brain nothing
  // rejects anything after the fact, so the candidate goes straight into the batch and the staging
  // buffer is neither allocated nor written. backend_session_begin () sizes it on the same question.

  #ifdef WITH_BRAIN
  const bool stage = (user_options->brain_client == true);
  #else
  const bool stage = false;
  #endif

  hc_timer_t timer_feed;

  pipe_mark (&timer_feed);

  u64 pre_rejects = -1;

  // this greatly reduces spam on hashcat console

  const u64 pre_rejects_ignore = get_power (backend_ctx, device_param) / 2;

  // Where the last chunk this batch walked ended. A chunk that goes on from there continues the run
  // the batch is in, and one that does not starts a run of its own.

  u128 walked_fin = 0;

  // where runs start in the staging buffer, see fill_slow_from (). Only the brain stages, so a build
  // without it never writes this.

  pw_runs_t runs_pre;

  runs_pre.buf = NULL;
  runs_pre.cnt = 0;
  runs_pre.max = 0;

  while (pre_rejects > pre_rejects_ignore)
  {
    u64 words_extra_total = 0;

    u64 words_extra = pre_rejects;

    pre_rejects = 0;

    #ifdef WITH_BRAIN
    u64 brain_rejects_attacks = 0;
    u64 brain_rejects_hashes  = 0;
    #endif

    // Nothing is cleared here. pw_pre_add () writes every field a reader of an entry consumes, and
    // every reader stops at pws_pre_cnt, so an entry left over from the round before is below the
    // bound of all of them. Clearing it was size_pws_pre of memset for each round of a batch, which
    // is hundreds of megabytes on a large launch, for the reason pw_batch_reset () already gives.

    device_param->pws_pre_cnt = 0;

    runs_pre.cnt = 0;

    // where the first candidate this round stages comes from, unless a run says otherwise

    MAYBE_UNUSED const u128 pre_from = walked_fin;

    while (words_extra)
    {
      u64 work = get_work (hashcat_ctx, device_param, words_extra);

      if (work == 0) break;

      // cleared here rather than after the brain block, so a reserve that skips part of the range can
      // set it and have this loop fetch that much again. Otherwise every skipped word is a word the
      // batch never gets back and the device runs a short batch.

      words_extra = 0;

      u128 words_off = device_param->words_off;

      #ifdef WITH_BRAIN
      if (user_options->brain_client == true)
      {
        if (batch->brain_link->client_fd == -1) brain_link_open (hashcat_ctx, device_param, batch->brain_link);

        if (user_options->brain_client_features & BRAIN_CLIENT_FEATURE_ATTACKS)
        {
          u64 overlap = 0;

          if (brain_client_reserve (device_param, batch->brain_link, status_ctx, u128_lo (words_off), work, &overlap) == false)
          {
            brain_client_disconnect (batch->brain_link);
          }

          words_extra        = overlap;
          words_extra_total += overlap;
          words_off         += overlap;
          work              -= overlap;

          brain_rejects_attacks += overlap;
        }
      }
      #endif

      const u128 words_fin = words_off + work;

      // Where this batch starts in the keyspace. fill_generic () sets the same field and this did not,
      // so under --slow-candidates words_off_launch stayed 0 for every launch and everything that
      // turns a work item back into a position had only the index inside the launch. The chunk that
      // contributes the first candidate sets it, because a batch built from several chunks still
      // begins where its first candidate did.
      //
      // A chunk that does not go on from where the last one ended is a run of its own, see pw_run_t.
      // Under the brain the batch is still empty for every chunk of the first round, because nothing
      // reaches it before the drain, so a test on the batch alone let the last chunk of the round
      // set the start of all of it. What is already staged counts as well.

      if (work > 0)
      {
        const bool first = (batch->pws_cnt == 0) && (device_param->pws_pre_cnt == 0);

        if ((first == true) || (words_off != walked_fin)) fill_slow_from (batch, &runs_pre, stage, device_param->pws_pre_cnt, words_off);

        walked_fin = words_fin;
      }

      batch->words_fin = words_fin;

      if (sc->seek == true) slow_candidates_seek (hashcat_ctx, sc->extra_info, sc->words_cur, words_off);

      sc->words_cur = words_off;

      for (u128 i = sc->words_cur; i < words_fin; i++)
      {
        sc->pos[0] = i;

        slow_candidates_next (hashcat_ctx, sc->extra_info);

        // The source refused this one. It still occupies its offset, so the loop moves on rather
        // than fetching a replacement, and the caller counts it the way it counts a length reject.
        // The next candidate then comes from the offset after it, see pw_run_t.

        if ((sc->reject != NULL) && (*sc->reject == true))
        {
          pre_rejects++;

          fill_slow_from (batch, &runs_pre, stage, device_param->pws_pre_cnt, i + 1);

          continue;
        }

        if (sc->reject_len == true)
        {
          if ((sc->out_len[0] < hashconfig->pw_min) || (sc->out_len[0] > hashconfig->pw_max))
          {
            pre_rejects++;

            fill_slow_from (batch, &runs_pre, stage, device_param->pws_pre_cnt, i + 1);

            continue;
          }
        }

        #ifdef WITH_BRAIN
        if (user_options->brain_client == true)
        {
          u32 hash[2];

          brain_client_generate_hash ((u64 *) hash, (const char *) sc->out_buf, sc->out_len[0]);

          u32 *ptr = device_param->brain_link_out_buf;

          ptr[(device_param->pws_pre_cnt * 2) + 0] = hash[0];
          ptr[(device_param->pws_pre_cnt * 2) + 1] = hash[1];
        }
        #endif

        // A producer with no base word of its own leaves both of these NULL, so neither is read for it.

        const int rule_idx = (sc->rule_pos) ? (int) sc->rule_pos[0] : 0;
        const int base_len = (sc->base_len) ? (int) sc->base_len[0] : 0;

        if (stage == true)
        {
          pw_pre_add (device_param, sc->out_buf, sc->out_len[0], sc->base_buf, base_len, rule_idx);
        }
        else
        {
          if (sc->keep_base == true) pw_base_add (batch, device_param->kernel_power, sc->base_buf, base_len, rule_idx);

          pw_add (batch, device_param->kernel_power, sc->out_buf, sc->out_len[0]);
        }

        if (status_ctx->run_thread_level1 == false) break;
      }

      sc->words_cur = words_fin;

      if (status_ctx->run_thread_level1 == false) break;
    }

    #ifdef WITH_BRAIN
    if (stage == true)
    {
      if (user_options->brain_client_features & BRAIN_CLIENT_FEATURE_HASHES)
      {
        if (brain_client_lookup (device_param, batch->brain_link, status_ctx) == false)
        {
          brain_client_disconnect (batch->brain_link);

          // Nothing was looked up for this round, or not all of it, so the verdicts below are what an
          // earlier round left there. This round runs without dedup instead of dropping candidates
          // that were never checked.

          memset (device_param->brain_link_in_buf, 0, device_param->pws_pre_cnt);
        }
      }

      const u64 pws_pre_cnt = device_param->pws_pre_cnt;

      u32 runs_pre_idx = 0;

      // where the next staged candidate comes from

      u128 pre_pos = pre_from;

      for (u64 pws_pre_idx = 0; pws_pre_idx < pws_pre_cnt; pws_pre_idx++)
      {
        // a run goes to the batch before the first candidate of it does

        while ((runs_pre_idx < runs_pre.cnt) && (runs_pre.buf[runs_pre_idx].pws_idx <= pws_pre_idx))
        {
          pre_pos = runs_pre.buf[runs_pre_idx].words_off;

          pw_batch_from (batch, pre_pos);

          runs_pre_idx++;
        }

        pre_pos++;

        // A candidate the brain has already seen keeps its offset as a rejected word does, so the
        // next one comes from the offset after it.

        if (device_param->brain_link_in_buf[pws_pre_idx] == 1)
        {
          pre_rejects++;

          brain_rejects_hashes++;

          pw_batch_from (batch, pre_pos);

          continue;
        }

        pw_pre_t *pw_pre = device_param->pws_pre_buf + pws_pre_idx;

        if (sc->keep_base == true) pw_base_add (batch, device_param->kernel_power, (const u8 *) pw_pre->base_buf, (const int) pw_pre->base_len, (const int) pw_pre->rule_idx);

        pw_add (batch, device_param->kernel_power, (const u8 *) pw_pre->pw_buf, (const int) pw_pre->pw_len);
      }

      // and of a chunk at the end that staged nothing, so the next round is measured from it as it is
      // without the brain

      while (runs_pre_idx < runs_pre.cnt)
      {
        pw_batch_from (batch, runs_pre.buf[runs_pre_idx].words_off);

        runs_pre_idx++;
      }
    }
    #endif

    words_extra_total += pre_rejects;

    if (status_ctx->run_thread_level1 == false) break;

    if (words_extra_total > 0)
    {
      hc_thread_mutex_lock (status_ctx->mux_counter);

      for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
      {
        status_ctx->words_progress_rejected[salt_pos] += words_extra_total;
      }

      #ifdef WITH_BRAIN
      status_ctx->brain_rejects_attacks += brain_rejects_attacks;
      status_ctx->brain_rejects_hashes  += brain_rejects_hashes;
      #endif

      hc_thread_mutex_unlock (status_ctx->mux_counter);
    }
  }

  hcfree (runs_pre.buf);

  pipe_acc (device_param, PIPE_FEED, &timer_feed);

  return 0;
}


// Book one base word that produced no candidate. It stays booked against its own offset rather than
// being replaced, so --skip, --restore and the brain all keep counting the same positions. Both
// producers share this, because both count their base words the same way: a source holds as many base
// words as it holds lines, and one that cannot be turned into a candidate is a rejected word rather
// than a word that was never there.
//
// -a 9 cannot do even that. Word N is the guess for salt N, so a missing candidate would move every
// later word onto the previous hash, and there is nothing to put in its place. The run stops instead
// and says which word it was.

static int fill_reject (hashcat_ctx_t *hashcat_ctx, const bool reject_fatal, pw_batch_t *batch, u64 *words_extra, const u128 word_pos, const u32 rect)
{
  if (reject_fatal == true)
  {
    char word_buf[U128_DEC_SIZE];

    event_log_error (hashcat_ctx, "Word %s of the wordlist cannot be used as a candidate", u128_to_dec (word_buf, word_pos + 1));
    event_log_error (hashcat_ctx, "Attack mode 9 pairs word N with salt N, so it has nothing to put in its place");

    return -1;
  }

  batch->words_extra++;

  // A refused word of a feed that amplifies stood for a whole cell rather than one candidate.
  // reject_amplifier is set for ATTACK_KERN_STRAIGHT and ATTACK_KERN_COMBI only, so for the device
  // engine it stays zero and the cell was booked nowhere: neither hashed nor rejected, it went
  // missing out of both counters at once. The rectangle is passed in because the caller has it while
  // the cell is still this word's.

  if (batch->pcfg_cells != NULL) batch->words_extra_amp += (rect > 0) ? rect : 1;

  words_extra[0]++;

  // and the next candidate comes from the offset after it, see pw_run_t

  pw_batch_from (batch, word_pos + 1);

  return 0;
}

// Lay one cell's share of the launch out, as the cell is added.
//
// A cell takes as many waves as its rectangle needs at PCFG_DEV_BLOCK candidates to a work item, not a
// fixed number, so where a cell's work items start is a prefix sum over the batch and a work item
// finds its cell through the wave map rather than by dividing its own id.
//
// Both are built here rather than at launch time, because this runs on the producer thread and the
// cell was written a moment ago. Built on the launch thread instead, over a batch of a million cells
// that are 144 bytes apart, it cost 411 ms of every launch on an RTX 4090 against 26 ms for the copy
// it sat in.

// PCFG_BLOCK=0 asks for the layout this replaced, where every cell got PCFG_DEV_LANES work items and
// a work item's run was the rectangle divided by that. It is kept because which of the two wins is a
// property of the grammar rather than of the code.

static u32 pcfg_block (void)
{
  static int block = -1;

  if (block < 0)
  {
    const char *env = getenv ("PCFG_BLOCK");

    block = (env != NULL) ? atoi (env) : PCFG_DEV_BLOCK;

    if (block < 0) block = PCFG_DEV_BLOCK;
  }

  return (u32) block;
}

static void pcfg_plan_cell (pw_batch_t *batch, const u64 pws_max)
{
  const u64 i = batch->pws_cnt - 1;

  pcfg_cell_t *cell = &batch->pcfg_cells[i];

  const u64 rect = (cell->rect > 0) ? cell->rect : 1;

  const u32 block = pcfg_block ();

  // the old layout, which the launch reaches by leaving the batch with no wave count at all

  if (block == 0)
  {
    cell->wave_base = 0;
    cell->blk       = (u32) ((rect + PCFG_DEV_LANES - 1) / PCFG_DEV_LANES);

    if (cell->blk == 0) cell->blk = 1;

    return;
  }

  const u64 span = (u64) block * PCFG_DEV_WARP;

  u64 nwave = (rect + span - 1) / span;

  // never fewer than PCFG_DEV_FLOOR waves, whatever the rectangle

  static int floor_waves = -1;

  if (floor_waves < 0)
  {
    const char *env = getenv ("PCFG_FLOOR");

    floor_waves = (env != NULL) ? atoi (env) : PCFG_DEV_FLOOR;

    if (floor_waves < 1) floor_waves = 1;
  }

  if (nwave < (u64) floor_waves) nwave = (u64) floor_waves;

  // The wave map holds PCFG_DEV_WMAP waves for every base word the batch can hold. A cell wide enough
  // to want more than is left takes what is left and its work items run longer, which is where the
  // whole thing started; one wave is held back for every cell still to come so that everyone gets one.

  const u64 cap  = pws_max * PCFG_DEV_WMAP;
  const u64 keep = pws_max - batch->pws_cnt;
  const u64 room = (cap > (batch->pcfg_waves + keep)) ? (cap - batch->pcfg_waves - keep) : 1;

  if (nwave > room) nwave = room;

  const u64 nlane = nwave * PCFG_DEV_WARP;

  cell->wave_base = (u32) batch->pcfg_waves;
  cell->blk       = (u32) ((rect + nlane - 1) / nlane);

  if (cell->blk == 0) cell->blk = 1;

  for (u64 w = 0; w < nwave; w++) batch->pcfg_wmap[batch->pcfg_waves + w] = (u32) i;

  batch->pcfg_waves += nwave;
}

// Everything the generic-feed producer carries between batches. The feed plugin keeps its own
// per-device cursor, so only one thread may drive it.

typedef struct generic_fill_state
{
  // Everything that happens to a base word between the feed handing it over and the device receiving
  // it, in the order every other producer uses it in. See pw_transform_t.

  pw_transform_t transform;

  // Which of the hash mode's length bounds apply to a base word, which is the one thing the attack
  // modes genuinely disagree about here.

  u32 length_policy;

  // Whether a base word that cannot be turned into a candidate ends the run. -a 9 is the mode that
  // cannot absorb one: word N belongs to salt N, so dropping one moves every later word onto the
  // previous hash.

  bool reject_fatal;

  // Whether the feed runs on the device on the device. It then answers with a base word and a cell instead of
  // one finished candidate, and each answer stands for the whole inner loop.

  bool amp;

  // The feed writes the candidate straight into the buffer that gets uploaded, which holds exactly
  // PW_MAX per candidate. That is what makes the feed zero copy and it is the whole reader advantage
  // over -a 0, so it has to stay the normal path.
  //
  // A hex wordlist, a $HEX[] wrapper and an encoding change all shorten a candidate, so one can
  // arrive too long for that buffer and still finish inside it: a 256 byte password written as hex
  // is a 512 byte line. When that happens the word is read a second time into scratch, which is
  // large enough, and only the finished candidate is copied over. It costs a seek and a re-read, and
  // it only happens for a candidate that would otherwise have been thrown away.

  bool  can_shrink;
  int   scratch_size;
  u8   *scratch;

  // Where the feed's own cursor is, so that a seek that would not move it can be skipped. A feed
  // that cannot seek has to implement seek by generating from the start again, which is the shape a
  // probabilistic generator has, and seeking it once per batch to the place it already sits turns a
  // linear attack into a quadratic one.

  bool seek_known;
  u128 seek_pos;

  // What a flush left unread of the range get_work () gave this device. The next batch carries on in
  // it rather than taking a new range, because get_work () cannot hand the rest out again, and the
  // positions skipped over would count as words read for --limit and for the restore point.

  u128 flush_off;
  u64  flush_cnt;

} generic_fill_state_t;

static int fill_generic (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, pw_batch_t *batch, void *state)
{
  hashconfig_t *hashconfig = hashcat_ctx->hashconfig;
  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  // only read inside a WITH_BRAIN block, so a build without the brain has no use for them

  MAYBE_UNUSED user_options_t *user_options = hashcat_ctx->user_options;
  MAYBE_UNUSED hashes_t       *hashes       = hashcat_ctx->hashes;

  generic_fill_state_t *gf = (generic_fill_state_t *) state;

  hc_timer_t timer_feed;

  pipe_mark (&timer_feed);

  u64 words_extra = -1U;

  bool feed_dry = false;

  bool feed_flush = false;

  while (words_extra)
  {
    u64 work_cnt = 0;

    if (gf->flush_cnt > 0)
    {
      device_param->words_off = gf->flush_off;

      work_cnt = gf->flush_cnt;

      gf->flush_cnt = 0;
    }
    else
    {
      work_cnt = get_work (hashcat_ctx, device_param, words_extra);
    }

    if (work_cnt == 0) break;

    // cleared here rather than after the brain block, so a reserve that skips part of the range can
    // set it and have this loop fetch that much again. Otherwise every skipped word is a word the
    // batch never gets back and the device runs a short batch.

    words_extra = 0;

    u128 words_off = device_param->words_off;

    #ifdef WITH_BRAIN
    if ((user_options->brain_client == true) && (user_options->brain_client_features & BRAIN_CLIENT_FEATURE_ATTACKS))
    {
      // The second slot's link is opened here, the first time this producer reaches it, and a link
      // that has dropped is retried the same way. Opening both up front would hold a connection and
      // a batch worth of server buffers for a slot that an attack with no pipeline never uses.

      if (batch->brain_link->client_fd == -1) brain_link_open (hashcat_ctx, device_param, batch->brain_link);

      u64 overlap = 0;

      // The brain reserves u64 positions, and inner2_brain_check () stops a run that passes them.

      if (brain_client_reserve (device_param, batch->brain_link, status_ctx, u128_lo (words_off), work_cnt, &overlap) == false)
      {
        brain_client_disconnect (batch->brain_link);
      }

      // The overlap is always a leading prefix of what was asked for, so the chunk starts past it and
      // the feed is seeked to the new position by the block below.

      words_off += overlap;
      work_cnt  -= overlap;

      words_extra = overlap;

      if (overlap > 0)
      {
        // Booked here rather than through batch->words_extra, because pipe_run () scales that by a
        // reject_amplifier that is zero for the kernels which amplify on the device, and a skipped
        // word would then be counted nowhere at all.

        const u64 amplifier = user_options_extra_amplifier (hashcat_ctx);

        u128 overlap_cands = overlap * amplifier;

        // A feed that counts its own cells books the overlap at what those base words hold, the same
        // way a restore point is booked. words_off is already past the overlap here.

        if (user_options_extra_base_cands_exact (hashcat_ctx) == true)
        {
          bool overflow = false;

          const u128 cands_end   = user_options_extra_base_cands (hashcat_ctx, words_off,           &overflow);
          const u128 cands_start = user_options_extra_base_cands (hashcat_ctx, words_off - overlap, &overflow);

          overlap_cands = cands_end - cands_start;
        }

        hc_thread_mutex_lock (status_ctx->mux_counter);

        for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
        {
          status_ctx->words_progress_rejected[salt_pos] += overlap_cands;
        }

        status_ctx->brain_rejects_attacks += overlap;

        hc_thread_mutex_unlock (status_ctx->mux_counter);
      }

      // Nothing of this chunk is left. The keyspace is not finished, so the loop goes back for more
      // rather than falling through to a seek and a zero-length read.

      if (work_cnt == 0) continue;
    }
    #endif

    // Where this batch starts, which is where the first candidate in it came from. A batch is usually
    // one chunk and the two agree, so setting this on every chunk was harmless until a feed began
    // refusing positions: several chunks are then needed to fill one batch, and the launch was left
    // reporting the last of them. A crack was named at a position millions of words past the candidate
    // that produced it. fill_slow () answers the same question the same way.
    //
    // A refill that does not go on from where the last chunk ended is a run of its own, because the
    // offset of the batch does not reach it. The brain skipping a covered part does that, and so does
    // another device taking the positions in between. See pw_run_t.

    if ((batch->pws_cnt == 0) || (words_off != batch->words_fin)) pw_batch_from (batch, words_off);

    if ((gf->seek_known == false) || (gf->seek_pos != words_off))
    {
      if (generic_thread_seek (hashcat_ctx, GENERIC_ROLE_BASE, device_param->device_id, words_off) != 0) return -1;

      gf->seek_known = true;
      gf->seek_pos   = words_off;
    }

    u64 work_cur = 0;

    for (work_cur = 0; work_cur < work_cnt; work_cur++)
    {
      // A feed can be slow to answer, a word read twice from a compressed wordlist for one, and q and
      // --runtime are only seen between chunks otherwise. Leaving now is safe: the launch loop stops
      // too and never launches this batch, so its words do not reach the restore point.

      if (status_ctx->run_thread_level1 == false) break;

      pw_idx_t *pw_idx = batch->pws_idx + batch->pws_cnt;

      u8 *pw_buf = (u8 *) (batch->pws_comp + pw_idx->off);

      // the candidate lands in the upload buffer directly, which is what makes the feed zero copy

      u8 *work_buf = pw_buf;

      // An amplifying feed answers with a base word and the cell that extends it, and one answer
      // stands for il_cnt candidates rather than one. The cell lands beside the candidate, at the
      // same index, so a rejected candidate takes neither slot.

      int pw_len;

      // The cell is read straight after the feed writes it, because a rejected word does not advance
      // pws_cnt and the next word then overwrites it at the same index.

      u32 cell_rect = 0;

      if (gf->amp == true)
      {
        batch->pcfg_cells[batch->pws_cnt].rect = 0;

        pw_len = generic_thread_next_dev (hashcat_ctx, GENERIC_ROLE_BASE, device_param->device_id, pw_buf, PW_MAX, &batch->pcfg_cells[batch->pws_cnt]);

        cell_rect = batch->pcfg_cells[batch->pws_cnt].rect;
      }
      else
      {
        pw_len = generic_thread_next (hashcat_ctx, GENERIC_ROLE_BASE, device_param->device_id, pw_buf, PW_MAX);

        // A batch that holds nothing yet would be taken for the end of the feed if it were launched,
        // so it waits on for the next word instead. The feed waits before it returns a flush, so this
        // does not spin.

        while ((pw_len == GENERIC_RC_FLUSH) && (batch->pws_cnt == 0) && (work_cur == 0))
        {
          pw_len = generic_thread_next (hashcat_ctx, GENERIC_ROLE_BASE, device_param->device_id, pw_buf, PW_MAX);
        }
      }

      // Nothing new arrived in time. What the batch holds is cracked now, and the next batch carries
      // on reading where this one stopped.

      if (pw_len == GENERIC_RC_FLUSH)
      {
        feed_flush = true;

        break;
      }

      // the feed is dry. Whatever it produced before this call still has to be launched, so the
      // batch is finished rather than thrown away, and the pipeline is told on the next one

      if (pw_len == GENERIC_RC_EOF)
      {
        feed_dry = true;

        break;
      }

      // the feed failed. That is not the end of the attack, it is the end of the session, and it has
      // to reach the caller as an error or the run reports Exhausted and an exit status that says
      // everything went fine

      if (pw_len == GENERIC_RC_ERROR) return -1;

      gf->seek_pos++;

      // The feed held this position but had no candidate for it. It is booked the same way a word
      // rejected on its length is, so the position still counts towards the keyspace and the status
      // screen reports it under Rejected.

      if (pw_len == GENERIC_RC_SKIP)
      {
        if (fill_reject (hashcat_ctx, gf->reject_fatal, batch, &words_extra, words_off + work_cur, cell_rect) == -1) return -1;

        continue;
      }

      // A feed reports the true length even when the candidate did not fit and it only wrote the
      // first PW_MAX bytes. If nothing in this run can shorten it then it is simply too long, and
      // -a 0 would have dropped it too.

      if (pw_len > PW_MAX)
      {
        if (gf->can_shrink == false)
        {
          if (fill_reject (hashcat_ctx, gf->reject_fatal, batch, &words_extra, words_off + work_cur, cell_rect) == -1) return -1;

          continue;
        }

        // It might still finish short enough, so read it again somewhere it fits. The feed is one
        // candidate past it now, so it has to be sent back.

        if (generic_thread_seek (hashcat_ctx, GENERIC_ROLE_BASE, device_param->device_id, words_off + work_cur) != 0) return -1;

        pw_len = generic_thread_next (hashcat_ctx, GENERIC_ROLE_BASE, device_param->device_id, gf->scratch, gf->scratch_size);

        if (pw_len == GENERIC_RC_EOF)
        {
          feed_dry = true;

          break;
        }

        if (pw_len == GENERIC_RC_ERROR) return -1;

        if (pw_len > gf->scratch_size)
        {
          if (fill_reject (hashcat_ctx, gf->reject_fatal, batch, &words_extra, words_off + work_cur, cell_rect) == -1) return -1;

          continue;
        }

        work_buf = gf->scratch;
      }

      // Everything that happens to a base word, in the one order every producer uses.

      pw_len = pw_transform_apply (&gf->transform, work_buf, pw_len, (work_buf == pw_buf) ? PW_MAX : gf->scratch_size);

      if (pw_len < 0)
      {
        if (fill_reject (hashcat_ctx, gf->reject_fatal, batch, &words_extra, words_off + work_cur, cell_rect) == -1) return -1;

        continue;
      }

      // Only now is the length final, so only now can it be judged. Rejecting before the transforms
      // would throw away a hex line that decodes to a candidate of a perfectly legal length: a 256
      // byte password written as hex arrives as 512 bytes.

      if (pw_len > PW_MAX)
      {
        if (fill_reject (hashcat_ctx, gf->reject_fatal, batch, &words_extra, words_off + work_cur, cell_rect) == -1) return -1;

        continue;
      }

      if (work_buf != pw_buf) memcpy (pw_buf, work_buf, pw_len);

      if (gf->length_policy != BASE_LENGTH_NONE)
      {
        const bool too_short = (gf->length_policy == BASE_LENGTH_BOTH) && (pw_len < (int) hashconfig->pw_min);
        const bool too_long  = (pw_len > (int) hashconfig->pw_max);

        if ((too_short == true) || (too_long == true))
        {
          if (fill_reject (hashcat_ctx, gf->reject_fatal, batch, &words_extra, words_off + work_cur, cell_rect) == -1) return -1;

          continue;
        }
      }

      const u64 pws_was = batch->pws_cnt;

      pw_add_zerocopy (batch, device_param->kernel_power, pw_buf, pw_len);

      // and lay out the cell that came with it, while it is still in cache. A full batch does not take
      // the candidate, so there is nothing to lay out either.

      if ((gf->amp == true) && (batch->pws_cnt > pws_was)) pcfg_plan_cell (batch, device_param->kernel_power);
    }

    // How far into the keyspace this batch reached. It is the restore point, so it has to be a
    // position and not a count of the words this one device happened to see.
    //
    // It is also what tells the pipeline whether the source is finished: a batch with no candidates
    // and no words_fin is the end. Leaving it at zero whenever nothing was accepted made a batch in
    // which every candidate was rejected on length look like the end of the feed, which ended the
    // attack and lost the rejects with it. Only a batch the feed refused to fill at all is the end.

    if (work_cur > 0) batch->words_fin = words_off + work_cur;

    if (feed_dry == true) break;

    if (feed_flush == true)
    {
      gf->flush_off = words_off + work_cur;
      gf->flush_cnt = work_cnt  - work_cur;

      break;
    }

    if (status_ctx->run_thread_level1 == false) break;
  }

  pipe_acc (device_param, PIPE_FEED, &timer_feed);

  return 0;
}

// hcwl bulk delivery: the device-side counterpart to the host feed. For the device's assigned word
// range it stages the covering front-coded blocks into the batch's compressed buffer plus the block
// directory, and sets the emit window so gpu_decompress_fc writes only the assigned words. One batch
// per call; an empty batch (keyspace exhausted) ends the pipeline. The layout pointers come from the
// feed's own mapping via generic_global_ctx (feed_hcwl.c global_init).

typedef struct hcwl_fill_state
{
  const u8  *stream;
  const u64 *dir;
  const u8  *blk_maxlen;   // v2 trailer: per-block longest word; a block over pw_max routes to the host-dense path
  u64        block_size;
  u64        num_blocks;
  u64        num_words;
  u32        pw_max;       // mode pw_max: a word longer than this is rejected, matching the host feed
  bool       fused;        // a fused device decodes and hashes inline and skips an over-long word, so every block is eligible

  // A get_work () reservation can span blocks of mixed eligibility. One batch carries a single
  // same-eligibility run, so the unconsumed tail of the reservation is carried to the next call the way
  // the generic feed carries flush_off/flush_cnt.

  u64        flush_off;
  u64        flush_cnt;

} hcwl_fill_state_t;

// A block is eligible for the device decode path when every word in it fits the mode's pw_max. The
// per-block max length comes from the (untrusted) v2 trailer; a block over pw_max is fed on the host
// instead, where each word is rejected individually, because an optimized hash kernel reads pw_len into
// fixed pw_max-sized buffers and the decode path cannot drop a word from its position-indexed output. A
// fused device decodes and hashes inline and skips an over-long word itself, so there every block is
// eligible.

static inline bool hcwl_block_eligible (const hcwl_fill_state_t *hf, const u64 b)
{
  if (hf->fused == true) return true;

  return hf->blk_maxlen[b] <= hf->pw_max;
}

static int fill_hcwl (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, pw_batch_t *batch, void *state)
{
  hcwl_fill_state_t *hf = (hcwl_fill_state_t *) state;

  hc_timer_t timer_feed;

  pipe_mark (&timer_feed);

  const u64 K = hf->block_size;

  // Take the next word range. A reservation that spanned an eligibility boundary left its tail here;
  // consume that before reserving a fresh chunk. get_work () reserving zero is the end of the keyspace,
  // which an empty batch signals to the pipeline.

  if (hf->flush_cnt == 0)
  {
    const u64 w = get_work (hashcat_ctx, device_param, (u64) -1);

    if (w == 0)
    {
      pipe_acc (device_param, PIPE_FEED, &timer_feed);

      return 0;   // empty batch (pw_batch_reset left pws_cnt and words_fin at 0) ends the pipeline
    }

    hf->flush_off = u128_lo (device_param->words_off);
    hf->flush_cnt = w;
  }

  const u64 range_off = hf->flush_off;
  const u64 range_end = range_off + hf->flush_cnt;

  // One batch is a maximal run of same-eligibility blocks. Walk from range_off until the eligibility
  // flips or the reservation ends, then carry the tail (if any) to the next call.

  const u64  b_start = range_off / K;
  const bool elig    = hcwl_block_eligible (hf, b_start);

  u64 stop = range_off;

  while (stop < range_end)
  {
    if (hcwl_block_eligible (hf, stop / K) != elig) break;

    const u64 block_end = (stop / K + 1) * K;

    stop = (block_end < range_end) ? block_end : range_end;
  }

  const u64 take = stop - range_off;

  hf->flush_off = stop;
  hf->flush_cnt = range_end - stop;

  const u64 last_block_words = hf->num_words - ((hf->num_blocks - 1) * K);

  if (elig == true)
  {
    // Eligible run: every word fits pw_max, so the device decodes the covering blocks and emits this
    // batch's window [emit_lo, emit_lo + take) of them.

    const u64 b_end   = (stop - 1) / K;
    const u64 nblocks = (b_end - b_start) + 1;

    const u64 comp_base  = hf->dir[b_start];
    const u64 comp_bytes = hf->dir[b_end + 1] - comp_base;

    // The covering blocks must fit the pws_comp upload buffer, which backend.c sizes for pw_comp_stride
    // bytes per word. The directory is untrusted input, so bound the copy: a block stream that overruns
    // the buffer stops the run rather than smashing the heap.

    if (comp_bytes > device_param->size_pws_comp)
    {
      event_log_error (hashcat_ctx, "hcwl: compressed block batch (%" PRIu64 " bytes) exceeds device buffer (%" PRIu64 " bytes)", comp_bytes, device_param->size_pws_comp);

      return -1;
    }

    memcpy (batch->pws_comp, hf->stream + comp_base, comp_bytes);

    for (u64 i = 0; i < nblocks; i++)
    {
      const u64 b = b_start + i;

      batch->pws_idx[i].off = (u32) (hf->dir[b] - comp_base);
      batch->pws_idx[i].cnt = (u32) ((b == (hf->num_blocks - 1)) ? last_block_words : K);
      batch->pws_idx[i].len = (u32) (i * K);
    }

    batch->pws_cnt   = take;
    batch->words_off = (u128) range_off;
    batch->words_fin = (u128) stop;

    batch->hcwl_active     = true;
    batch->hcwl_nblocks    = nblocks;
    batch->hcwl_comp_bytes = comp_bytes;
    batch->hcwl_emit_lo    = range_off - (b_start * K);
  }
  else
  {
    // Ineligible run: at least one word is longer than pw_max. Decode the blocks on the host into a
    // normal dense batch, rejecting an over-long word per word exactly as the host feed does. A rejected
    // word in -a 9 has no salt to pair with and is fatal there, so reject_fatal follows the attack mode.

    const u64  stream_bytes = hf->dir[hf->num_blocks];
    const u64  b_end        = (stop - 1) / K;
    const bool reject_fatal = (hashcat_ctx->user_options->attack_mode == ATTACK_MODE_ASSOCIATION);

    u64 words_extra = 0;

    pw_batch_from (batch, (u128) range_off);

    for (u64 b = b_start; b <= b_end; b++)
    {
      const u64 blk_first = b * K;
      const u64 blk_words = (b == (hf->num_blocks - 1)) ? last_block_words : K;
      const u64 win_lo    = (range_off > blk_first) ? (range_off - blk_first) : 0;
      const u64 win_hi    = (stop < (blk_first + blk_words)) ? (stop - blk_first) : blk_words;

      u64 off     = hf->dir[b];
      u32 prevlen = 0;
      u8  prev[HCWL_MAXW + 1];

      for (u64 w = 0; w < blk_words; w++)
      {
        u8  cur[HCWL_MAXW + 1];
        u32 len;

        off = hcwl_decode_word (hf->stream, off, stream_bytes, 1, prev, &prevlen, cur, &len);   // bulk path is packed only

        if (w <  win_lo) continue;
        if (w >= win_hi) break;

        if (len > hf->pw_max)
        {
          if (fill_reject (hashcat_ctx, reject_fatal, batch, &words_extra, (u128) (blk_first + w), 0) == -1) return -1;
        }
        else
        {
          pw_add (batch, device_param->kernel_power, cur, (int) len);
        }
      }
    }

    batch->words_fin = (u128) stop;
  }

  pipe_acc (device_param, PIPE_FEED, &timer_feed);

  return 0;
}

// Take batches off the pipeline and launch them until the producer runs dry. Every attack mode does
// this the same way, which is what pwpipe.h means by the producer being a callback: the mode chooses
// what fills a batch, not what happens to it afterwards.
//
// Two things genuinely differ, and both are constant for a whole attack rather than per batch.
//
// slow_candidates rejects candidates the host has already built, so a device's words_done is not a
// prefix of the keyspace and the restore point has to come from the device that got furthest. It also
// passes no position to run_cracker, because the candidate was built on the host and the kernel is
// not deriving it from an offset. The fast path is the other way round on both counts.
//
// reject_amplifier is how many candidates one rejected base word stood for, so the rejects can be
// booked against the salts. A producer that books its own passes 0: fill_slow does, because only it
// knows how many words it had to skip to fill the batch.

static int pipe_run (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, pw_pipe_t *pipe, const bool slow, const u64 reject_amplifier)
{
  hashes_t     *hashes     = hashcat_ctx->hashes;
  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  // only read inside a WITH_BRAIN block, so a build without the brain has no use for it

  MAYBE_UNUSED user_options_t *user_options = hashcat_ctx->user_options;

  int rc_final = 0;

  while (status_ctx->run_thread_level1 == true)
  {
    // In the total, because a launch thread with no batch to launch is not launching. See pipe_slot_t.

    hc_timer_t timer_take;

    pipe_mark (&timer_take);

    pw_batch_t *batch = pw_pipe_take (pipe);

    pipe_acc (device_param, PIPE_TAKE, &timer_take);

    if (batch == NULL) break;

    // A feed that amplifies counted its own rejects as they happened, cell by cell, because a
    // rejected cell is gone by the time the batch gets here. Everyone else multiplies by the one
    // amplifier the whole run shares.

    // The two multiply where both are there: the engine books a rejected word as the cell it stood for,
    // and with the rules inside the engine each of those candidates would have been tried once per rule.

    const u64 rejected = (batch->words_extra_amp > 0)
                       ? (batch->words_extra_amp * ((reject_amplifier > 0) ? reject_amplifier : 1))
                       : ((reject_amplifier > 0) ? (batch->words_extra * reject_amplifier) : 0);

    if (rejected > 0)
    {
      hc_thread_mutex_lock (status_ctx->mux_counter);

      for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
      {
        status_ctx->words_progress_rejected[salt_pos] += rejected;
      }

      hc_thread_mutex_unlock (status_ctx->mux_counter);
    }

    // widest cell first, so the launch does not end waiting on one wave

    if (hashcat_ctx->user_options_extra->attack_kern == ATTACK_KERN_PCFG)
    {
      pcfg_order_batch (batch->pws_idx, batch->pcfg_cells, batch->pws_cnt);
    }

    //
    // flush
    //

    const u64  pws_cnt   = batch->pws_cnt;
    const u128 words_off = batch->words_off;
    const u128 words_fin = batch->words_fin;

    device_param->pws_idx  = batch->pws_idx;
    device_param->pws_comp = batch->pws_comp;
    device_param->pws_cnt  = pws_cnt;

    device_param->hcwl_active     = batch->hcwl_active;
    device_param->hcwl_nblocks    = batch->hcwl_nblocks;
    device_param->hcwl_comp_bytes = batch->hcwl_comp_bytes;
    device_param->hcwl_emit_lo    = batch->hcwl_emit_lo;
    device_param->hcwl_emit_cnt   = pws_cnt;
    // gidd_to_pw_t_hcwl reports the clamped length the active decode kernel emitted. The strided and
    // fused paths cap at pw_max; the coalesced kernel also caps at its FCWL_MAXW (30, the same literal the
    // gate in calc_run uses) shared-memory slot. Report the same bound, so a crafted container that routed
    // an over-long word onto the coalesced kernel can still only report the prefix that was hashed.
    device_param->hcwl_pw_max     = hashcat_ctx->hashconfig->pw_max;
    if ((device_param->hcwl_coalesced == true) && (device_param->hcwl_fused == false) && (device_param->hcwl_pw_max > 30)) device_param->hcwl_pw_max = 30;

    device_param->pcfg_cells_buf  = batch->pcfg_cells;
    device_param->pcfg_wmap_buf   = batch->pcfg_wmap;
    // A batch with no waves was laid out the old way, and pcfg_launch_stride () reads a cell count of
    // zero as exactly that.

    device_param->pcfg_lane_cnt   = (batch->pcfg_waves > 0) ? batch->pws_cnt : 0;
    device_param->pcfg_lane_total = batch->pcfg_waves;

    // Where this batch starts, for whatever the launch reports about it. The producer has already
    // moved device_param->words_off on to the batch it is filling next, so that field cannot answer
    // for the one being launched here.

    device_param->words_off_launch = words_off;
    device_param->runs_launch_buf  = batch->runs.buf;
    device_param->runs_launch_cnt  = batch->runs.cnt;

    if (slow == true) device_param->pws_base_buf = batch->pws_base;

    if (pws_cnt)
    {
      // Measured on the slow candidate path as well, because the stages inside run_copy () are measured
      // on both and a share of a stage that no one timed is not a share.

      hc_timer_t timer_copy;

      pipe_mark (&timer_copy);

      if (run_copy (hashcat_ctx, device_param, pws_cnt) == -1)
      {
        rc_final = -1;

        break;
      }

      pipe_acc (device_param, PIPE_COPY, &timer_copy);

      const u128 pws_pos = (slow == true) ? U128_MAX : words_off;

      if (run_cracker (hashcat_ctx, device_param, pws_pos, pws_cnt) == -1)
      {
        rc_final = -1;

        break;
      }

      // Not gated on the producer any more. Keyspace reservation runs on the device-side feed path
      // too, and a reservation that is never committed is released when this client disconnects.
      //
      // This has to stay ahead of the pw_pipe_release () below. The slot's link is the one thing the
      // producer and this thread both touch, and the release is what lets the producer have the slot
      // back: moving the commit after it would put a reserve and this commit on one socket at once.

      #ifdef WITH_BRAIN
      if (user_options->brain_client == true)
      {
        if ((status_ctx->devices_status != STATUS_ABORTED)
         && (status_ctx->devices_status != STATUS_ABORTED_RUNTIME)
         && (status_ctx->devices_status != STATUS_QUIT)
         && (status_ctx->devices_status != STATUS_BYPASS)
         && (status_ctx->devices_status != STATUS_ERROR))
        {
          if (brain_client_commit (device_param, batch->brain_link, status_ctx) == false)
          {
            brain_client_disconnect (batch->brain_link);
          }
        }
      }
      #endif

      device_param->pws_cnt      = 0;
      device_param->pws_sort_cnt = 0;
    }

    // the launch is complete, so the slot may go back to the producer

    pw_pipe_release (pipe, batch);

    if (device_param->speed_only_finish == true) break;

    if (status_ctx->run_thread_level2 == true)
    {
      hc_thread_mutex_lock (status_ctx->mux_dispatcher);

      device_param->words_done = MAX (device_param->words_done, words_fin);

      status_ctx->words_cur = (slow == true) ? get_highest_words_done (hashcat_ctx) : get_lowest_words_done (hashcat_ctx);

      hc_thread_mutex_unlock (status_ctx->mux_dispatcher);
    }

    if (status_ctx->run_thread_level1 == false) break;
  }

  // Every way out of the loop above lands here. Leaving it while a checkpoint is being taken is the
  // point of no return for this device: a later cancel can set the flags back but cannot restart a
  // thread that has already gone.

  if ((status_ctx->run_thread_level1 == false) && (status_ctx->checkpoint_shutdown == true))
  {
    status_ctx->checkpoint_taken = true;
  }

  pw_pipe_stop (pipe);

  if (pw_pipe_failed (pipe) == true) rc_final = -1;

  return rc_final;
}

static int calc_run (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  user_options_t       *user_options       = hashcat_ctx->user_options;
  user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;
  mask_ctx_t           *mask_ctx           = hashcat_ctx->mask_ctx;
  straight_ctx_t       *straight_ctx       = hashcat_ctx->straight_ctx;
  combinator_ctx_t     *combinator_ctx     = hashcat_ctx->combinator_ctx;
  status_ctx_t         *status_ctx         = hashcat_ctx->status_ctx;

  const u32 attack_mode = user_options->attack_mode;
  const u32 attack_kern = user_options_extra->attack_kern;
  const u32 base_source = user_options_extra->base_source;

  // pw_base_add () copies a whole pw_pre_t per candidate to keep the base word a candidate came from,
  // and --debug-mode is the only thing that reads one back.

  const bool keep_base = debugfile_wants_base (hashcat_ctx);

  // only read inside a WITH_BRAIN block, so a build without the brain has no use for it

  MAYBE_UNUSED hashes_t *hashes = hashcat_ctx->hashes;

  // The link belongs to the run rather than to one of the two producers. Only the candidate feature
  // ever needed a host-side candidate, so a client asking for keyspace coordination alone reaches
  // the device-side producers below and has to be connected by the time it does.

  #ifdef WITH_BRAIN
  const u32 brain_session = user_options->brain_session;
  const u32 brain_attack  = user_options->brain_attack;

  u64 highest = 0;

  brain_links_disconnect (device_param);

  if (user_options->brain_client == true)
  {
    // this is the first connect of the run. A brain that is not there now means the whole attack
    // runs with no dedup at all, which is what the user asked for by passing -z, so it is an error
    // rather than a degradation. A link that drops later is different: the work already deduped
    // stays deduped, so that one only warns and keeps going.

    const i64 passwords_max = device_param->hardware_power * device_param->kernel_accel;

    if (brain_client_connect (hashcat_ctx, device_param, &device_param->brain_link[0], status_ctx, user_options->brain_host, user_options->brain_port, user_options->brain_password, brain_session, brain_attack, passwords_max, &highest) == false)
    {
      brain_links_disconnect (device_param);

      return -1;
    }

    if (user_options->brain_client_features & BRAIN_CLIENT_FEATURE_ATTACKS)
    {
      hc_thread_mutex_lock (status_ctx->mux_dispatcher);

      if (status_ctx->words_off == 0)
      {
        status_ctx->words_off = highest;

        // The brain counts base words and progress counts candidates, and on the device-side path one
        // base word stands for a whole amplifier of them. Booking the prefix as words would leave the
        // rejected total short by that factor and the run would never reach 100%. Under -S the
        // amplifier is 1 and this is the plain word count it always was.

        const u64 amplifier = user_options_extra_amplifier (hashcat_ctx);

        u128 prefix_cands = status_ctx->words_off * amplifier;

        // and a feed that counts its own cells books the prefix at what it holds, as a restore does

        if (user_options_extra_base_cands_exact (hashcat_ctx) == true)
        {
          bool overflow = false;

          prefix_cands = user_options_extra_base_cands (hashcat_ctx, status_ctx->words_off, &overflow);
        }

        for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
        {
          status_ctx->words_progress_rejected[salt_pos] = prefix_cands;
        }

        // the brain reported a contiguous prefix of the keyspace as already done, so the run starts
        // past it. Those words are rejected by the same mechanism as an overlap and belong in the
        // same counter, or the attacks total is short by the whole prefix on any resumed session.

        status_ctx->brain_rejects_attacks = status_ctx->words_off;
      }

      hc_thread_mutex_unlock (status_ctx->mux_dispatcher);
    }
  }
  #endif

  if (user_options->slow_candidates == true)
  {
    // attack modes from here. -a 12 is asked about before the feed, because its base words come from
    // one and it would answer to that test as well.

    if (attack_mode == ATTACK_MODE_HYBRID)
    {
      extra_info_combi_t extra_info_combi;

      memset (&extra_info_combi, 0, sizeof (extra_info_combi));

      extra_info_combi.scratch_buf = device_param->scratch_buf;

      extra_info_combi.device_id = device_param->device_id;

      if (pw_transform_init (&extra_info_combi.transform_base, hashcat_ctx, GENERIC_ROLE_BASE, (int) user_options_extra->rule_len_base, user_options_extra->rule_buf_base) == -1) return -1;

      if (pw_transform_init (&extra_info_combi.transform_amp, hashcat_ctx, GENERIC_ROLE_AMP, (int) user_options_extra->rule_len_amp, user_options_extra->rule_buf_amp) == -1) return -1;

      slow_fill_state_t sc;

      sc.extra_info = &extra_info_combi;
      sc.pos        = &extra_info_combi.pos;
      sc.out_buf    = extra_info_combi.out_buf;
      sc.out_len    = &extra_info_combi.out_len;
      sc.base_buf   = NULL;
      sc.base_len   = NULL;
      sc.rule_pos   = NULL;
      sc.reject     = &extra_info_combi.reject;
      sc.seek       = true;
      sc.reject_len = true;
      sc.keep_base  = keep_base;
      sc.words_cur  = 0;

      pw_pipe_t pipe;

      pw_pipe_start (&pipe, hashcat_ctx, device_param, fill_slow, &sc);

      const int rc_final = pipe_run (hashcat_ctx, device_param, &pipe, true, 0);

      pw_transform_term (&extra_info_combi.transform_base);
      pw_transform_term (&extra_info_combi.transform_amp);

      if (rc_final == -1) return -1;
    }
    else if (base_source == BASE_SOURCE_FEED)
    {
      extra_info_generic_t extra_info_generic;

      memset (&extra_info_generic, 0, sizeof (extra_info_generic));

      // The feed keeps one generator per device and hashcat addresses it by device id, so unlike the
      // wordlist reader there is no private copy of hashcat_ctx to make here.

      extra_info_generic.device_id = device_param->device_id;

      if (pw_transform_init (&extra_info_generic.transform, hashcat_ctx, GENERIC_ROLE_BASE, (int) user_options_extra->rule_len_base, user_options_extra->rule_buf_base) == -1) return -1;

      slow_fill_state_t sc;

      sc.extra_info = &extra_info_generic;
      sc.pos        = &extra_info_generic.pos;
      sc.out_buf    = extra_info_generic.out_buf;
      sc.out_len    = &extra_info_generic.out_len;
      sc.base_buf   = extra_info_generic.base_buf;
      sc.base_len   = &extra_info_generic.base_len;
      sc.rule_pos   = &extra_info_generic.rule_pos_prev;
      sc.reject     = &extra_info_generic.reject;
      sc.seek       = true;
      sc.reject_len = true;
      sc.keep_base  = keep_base;
      sc.words_cur  = 0;

      pw_pipe_t pipe;

      pw_pipe_start (&pipe, hashcat_ctx, device_param, fill_slow, &sc);

      const int rc_final = pipe_run (hashcat_ctx, device_param, &pipe, true, 0);

      pw_transform_term (&extra_info_generic.transform);

      if (rc_final == -1) return -1;
    }
    else if (attack_mode == ATTACK_MODE_BF)
    {
      extra_info_mask_t extra_info_mask;

      memset (&extra_info_mask, 0, sizeof (extra_info_mask));

      extra_info_mask.out_len = mask_ctx->css_cnt;

      slow_fill_state_t sc;

      sc.extra_info = &extra_info_mask;
      sc.pos        = &extra_info_mask.pos;
      sc.out_buf    = extra_info_mask.out_buf;
      sc.out_len    = &extra_info_mask.out_len;
      sc.base_buf   = NULL;
      sc.base_len   = NULL;
      sc.rule_pos   = NULL;
      sc.reject     = NULL;
      sc.seek       = false;
      sc.reject_len = false;
      sc.keep_base  = false;
      sc.words_cur  = 0;

      pw_pipe_t pipe;

      pw_pipe_start (&pipe, hashcat_ctx, device_param, fill_slow, &sc);

      const int rc_final = pipe_run (hashcat_ctx, device_param, &pipe, true, 0);

      if (rc_final == -1) return -1;
    }

    #ifdef WITH_BRAIN
    if (user_options->brain_client == true)
    {
      brain_links_disconnect (device_param);
    }
    #endif
  }
  else
  {
    // The two producers left. A base word is either generated from a mask, which the device does for
    // itself, or read from a feed. -a 3, -a 7 under the pure kernel, and -a 12 under the pure kernel
    // when its mask ends in ?w are the mask, and they are the whole of what BASE_SOURCE_MASK means, so
    // one test on the source replaces spelling that out by attack mode and kernel type.

    if (base_source == BASE_SOURCE_MASK)
    {
      // How many candidates one base word stands for, which is what a skipped word has to be booked
      // as. Only the brain block below reads it, so a build without the brain has no use for it.

      MAYBE_UNUSED const u64 amplifier = user_options_extra_amplifier (hashcat_ctx);

      // when the link was last opened again, see the reserve below

      #ifdef WITH_BRAIN
      hc_timer_t brain_retry;

      bool brain_retried = false;
      #endif

      while (status_ctx->run_thread_level1 == true)
      {
        const u64 work = get_work (hashcat_ctx, device_param, -1);

        if (work == 0) break;

        u128 words_off = device_param->words_off;

        // Where this chunk ends, which is what the keyspace has been advanced past once the launch
        // returns. It is the whole chunk rather than the part that survived the brain, because ground
        // the brain already covered is still ground this run does not have to come back to.

        const u128 words_fin = words_off + work;

        u64 work_cur = work;

        #ifdef WITH_BRAIN
        if ((user_options->brain_client == true) && (user_options->brain_client_features & BRAIN_CLIENT_FEATURE_ATTACKS))
        {
          // A link that dropped is opened again for a later chunk, so one outage does not end
          // dedup for the rest of the attack. This loop is the launch, with nothing to overlap a
          // connect that has to time out, so after a failed attempt the next one waits for
          // BRAIN_CLIENT_RECONNECT_INTERVAL seconds. An unreachable server then costs the device
          // one connect timeout per interval rather than one per chunk.

          if (device_param->brain_link[0].client_fd == -1)
          {
            if ((brain_retried == false) || (hc_timer_get (brain_retry) >= (BRAIN_CLIENT_RECONNECT_INTERVAL * 1000.0)))
            {
              hc_timer_set (&brain_retry);

              brain_retried = true;

              brain_link_open (hashcat_ctx, device_param, &device_param->brain_link[0]);
            }
          }

          u64 overlap = 0;

          if (brain_client_reserve (device_param, &device_param->brain_link[0], status_ctx, u128_lo (words_off), work_cur, &overlap) == false)
          {
            brain_client_disconnect (&device_param->brain_link[0]);
          }

          // The overlap the server answers with is always a leading prefix of what was asked for, and
          // the remainder is what it reserved for this client, so the chunk moves forward by it.

          words_off += overlap;
          work_cur  -= overlap;

          if (overlap > 0)
          {
            hc_thread_mutex_lock (status_ctx->mux_counter);

            for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
            {
              status_ctx->words_progress_rejected[salt_pos] += overlap * amplifier;
            }

            // The brain's own counter stays in base words, because that is the unit the server
            // reserves in and the unit the prefix seeded at connect was counted in.

            status_ctx->brain_rejects_attacks += overlap;

            hc_thread_mutex_unlock (status_ctx->mux_counter);
          }

          // A chunk the brain has covered in full is not the end of the keyspace. Breaking out here
          // would end the attack at the first such chunk, so the loop goes back for more work, after
          // booking the progress this one stood for.

          if (work_cur == 0)
          {
            if (status_ctx->run_thread_level2 == true)
            {
              hc_thread_mutex_lock (status_ctx->mux_dispatcher);

              device_param->words_done = MAX (device_param->words_done, words_fin);

              status_ctx->words_cur = get_lowest_words_done (hashcat_ctx);

              hc_thread_mutex_unlock (status_ctx->mux_dispatcher);
            }

            continue;
          }
        }
        #endif

        // run_copy () hands this to the mask processor as the offset it generates from, so the field
        // has to move with the chunk and not only the local.

        device_param->words_off = words_off;

        device_param->pws_cnt = work_cur;

        // The mask producer is not pipelined, so the two are the same batch here. It is still set
        // rather than left behind, because what reads it cannot tell the two paths apart.

        device_param->words_off_launch = words_off;
        device_param->runs_launch_cnt  = 0;

        // The mask producer has a loop of its own, and the copy is timed in it for the same reason as
        // in pipe_run ().

        hc_timer_t timer_copy;

        pipe_mark (&timer_copy);

        if (run_copy (hashcat_ctx, device_param, device_param->pws_cnt) == -1) return -1;

        pipe_acc (device_param, PIPE_COPY, &timer_copy);

        if (run_cracker (hashcat_ctx, device_param, -1, device_param->pws_cnt) == -1) return -1;

        // The range has been tested, so the reservation becomes permanent. An aborted run is the one
        // case where it must not: the commit promotes this client's reservations for good, and a
        // range that was still in flight would be remembered as covered without ever being tried.

        #ifdef WITH_BRAIN
        if (user_options->brain_client == true)
        {
          if ((status_ctx->devices_status != STATUS_ABORTED)
           && (status_ctx->devices_status != STATUS_ABORTED_RUNTIME)
           && (status_ctx->devices_status != STATUS_QUIT)
           && (status_ctx->devices_status != STATUS_BYPASS)
           && (status_ctx->devices_status != STATUS_ERROR))
          {
            if (brain_client_commit (device_param, &device_param->brain_link[0], status_ctx) == false)
            {
              brain_client_disconnect (&device_param->brain_link[0]);
            }
          }
        }
        #endif

        device_param->pws_cnt = 0;

        if (device_param->speed_only_finish == true) break;

        if (status_ctx->run_thread_level2 == true)
        {
          hc_thread_mutex_lock (status_ctx->mux_dispatcher);

          device_param->words_done = MAX (device_param->words_done, words_fin);

          status_ctx->words_cur = get_lowest_words_done (hashcat_ctx);

          hc_thread_mutex_unlock (status_ctx->mux_dispatcher);
        }
      }
    }
    else if (base_source == BASE_SOURCE_FEED)
    {
      generic_fill_state_t gf;

      if (pw_transform_init (&gf.transform, hashcat_ctx, GENERIC_ROLE_BASE, (int) user_options_extra->rule_len_base, user_options_extra->rule_buf_base) == -1) return -1;

      gf.length_policy = user_options_extra_base_length (hashcat_ctx);
      gf.reject_fatal  = (user_options->attack_mode == ATTACK_MODE_ASSOCIATION);
      gf.amp           = hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_enable;

      gf.can_shrink   = pw_transform_shrinks (&gf.transform);
      gf.scratch_size = HCBUFSIZ_TINY;
      gf.scratch      = (gf.can_shrink == true) ? (u8 *) hcmalloc (gf.scratch_size) : NULL;

      gf.seek_known = false;
      gf.seek_pos   = 0;

      gf.flush_off = 0;
      gf.flush_cnt = 0;

      // GPU bulk decode: a packed .hcwl container the feed flagged decodable, straight dict with no
      // base transform (-j/-k) and no rules yet. Everything else uses the host feed (fill_generic).

      generic_ctx_t *base_ctx = &hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE];

      hcwl_fill_state_t hfs;

      bool hcwl_bulk = false;

      // The base rule (-j) is applied host-side; the device decode skips it, so bulk is only safe when
      // there is no base rule or it is the identity ":". -r rules are a device amplifier the hash kernel
      // applies after the decode produces the base words, so they compose with bulk unchanged.

      const bool base_rule_noop = (user_options_extra->rule_len_base == 0)
        || ((user_options_extra->rule_len_base == 1) && (user_options_extra->rule_buf_base != NULL) && (user_options_extra->rule_buf_base[0] == ':'));

      // The brain dedups by staging and hashing candidates host-side; the bulk device decode never
      // materializes candidates on the host, so when the brain is active fall back to the host feed
      // (feed_hcwl's thread_next decodes each word host-side), which the normal pipeline already feeds to
      // the brain. The container is still decoded, just on the host, so correctness is kept and only the
      // device-decode acceleration is given up for the brain session.

      bool brain_bulk_block = false;

      #ifdef WITH_BRAIN
      brain_bulk_block = (hashcat_ctx->user_options->brain_client == true);
      #endif

      // --stdout prints candidates instead of hashing and reads them from the host-staged pw_t, which the
      // bulk device decode never fills, so it would print empty buffers. Fall back to the host feed
      // (thread_next decodes each word) so --stdout emits the real words.
      //
      // An over-long word is no longer a whole-container veto: fill_hcwl () routes each block by its
      // recorded max length, sending a block whose longest word exceeds pw_max to a host-decoded dense
      // batch (which rejects it per word) and device-decoding the rest. So the only reasons left to give
      // up the device path are a base rule, the brain, or --stdout.

      if ((attack_kern == ATTACK_KERN_STRAIGHT)
       && (base_ctx->global_ctx.bulk_ready == true)
       && (base_rule_noop == true)
       && (brain_bulk_block == false)
       && (hashcat_ctx->user_options->stdout_flag == false))
      {
        hfs.stream     = base_ctx->global_ctx.bulk_stream;
        hfs.dir        = base_ctx->global_ctx.bulk_dir;
        hfs.blk_maxlen = base_ctx->global_ctx.bulk_blk_maxlen;
        hfs.block_size = base_ctx->global_ctx.bulk_block_size;
        hfs.num_blocks = base_ctx->global_ctx.bulk_num_blocks;
        hfs.num_words  = base_ctx->global_ctx.bulk_num_words;
        hfs.pw_max     = hashcat_ctx->hashconfig->pw_max;
        hfs.fused      = device_param->hcwl_fused;
        hfs.flush_off  = 0;
        hfs.flush_cnt  = 0;

        // A batch stages its covering blocks into pws_comp, which backend.c sizes for pw_comp_stride bytes
        // per word. A container dense enough that a batch's blocks exceed that buffer cannot use the device
        // bulk path; it stays on the host feed (fill_generic), which decodes word by word. A batch spans at
        // most CEILDIV (kernel_power, K) + 1 blocks, each at most bulk_max_block_bytes; the divide keeps the
        // product from overflowing u64.

        const u64 max_batch_blocks = CEILDIV (device_param->kernel_power, hfs.block_size) + 1;

        if (base_ctx->global_ctx.bulk_max_block_bytes <= (device_param->size_pws_comp / max_batch_blocks))
        {
          hcwl_bulk = true;

          // The coalesced decode kernel stages a warp of blocks in local memory, so it accepts blocks of up
          // to FCWL_K = 32 words with words within FCWL_MAXW = 30 bytes (both in OpenCL/shared.cl, sized so
          // its local memory stays under the 32768 B floor hashcat guarantees every device); any larger
          // container uses the strided kernel.

          device_param->hcwl_coalesced = (base_ctx->global_ctx.bulk_block_size <= 32) && (base_ctx->global_ctx.bulk_max_word_len <= 30);
        }
      }

      pw_pipe_t pipe;

      if (hcwl_bulk == true)
      {
        pw_pipe_start (&pipe, hashcat_ctx, device_param, fill_hcwl, &hfs);
      }
      else
      {
        pw_pipe_start (&pipe, hashcat_ctx, device_param, fill_generic, &gf);
      }

      // One rejected base word stood for a whole amplifier's worth of candidates, and which amplifier
      // depends on the kernel exactly as it does for the wordlist reader.

      u64 reject_amplifier = 0;

      if (attack_kern == ATTACK_KERN_STRAIGHT) reject_amplifier = straight_ctx->kernel_rules_cnt;
      if (attack_kern == ATTACK_KERN_COMBI)    reject_amplifier = combinator_ctx->combs_cnt;

      // The device engine's own rejects are already in candidates, one cell each, so what it needs here
      // is only the rule count, and pipe_run () multiplies the two.

      if ((attack_kern == ATTACK_KERN_PCFG) && (hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].global_ctx.dev_rules == true)) reject_amplifier = straight_ctx->kernel_rules_cnt;

      const int rc_final = pipe_run (hashcat_ctx, device_param, &pipe, false, reject_amplifier);

      hcfree (gf.scratch);

      pw_transform_term (&gf.transform);

      if (rc_final == -1) return -1;
    }
  }

  device_param->kernel_accel_prev   = device_param->kernel_accel;
  device_param->kernel_loops_prev   = device_param->kernel_loops;
  device_param->kernel_threads_prev = device_param->kernel_threads;

  // Saved with the answer, because what makes the answer reusable is that the next round asks the same
  // question. backend_ctx_devices_kernel_loops () rewrites these per round.

  device_param->kernel_loops_min_prev = device_param->kernel_loops_min;
  device_param->kernel_loops_max_prev = device_param->kernel_loops_max;

  device_param->kernel_accel   = 0;
  device_param->kernel_loops   = 0;
  device_param->kernel_threads = 0;

  return 0;
}

// A run closes the links it opened on every way out of it, an error included. Every producer that
// used them has finished by then, and a link left open would hold this client's uncommitted
// reservations on the server until the next run or the end of the process.

static int calc (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  const int rc = calc_run (hashcat_ctx, device_param);

  #ifdef WITH_BRAIN
  brain_links_disconnect (device_param);
  #endif

  return rc;
}

HC_THREAD_FUNC thread_calc (void *p)
{
  thread_param_t *thread_param = (thread_param_t *) p;

  hashcat_ctx_t *hashcat_ctx = thread_param->hashcat_ctx;
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;
  bridge_ctx_t  *bridge_ctx  = hashcat_ctx->bridge_ctx;
  hashconfig_t  *hashconfig  = hashcat_ctx->hashconfig;
  hashes_t      *hashes      = hashcat_ctx->hashes;

  if (backend_ctx->enabled == false) return 0;

  hc_device_param_t *device_param = backend_ctx->devices_param + thread_param->tid;

  if (device_param->skipped) return 0;
  if (device_param->skipped_warning == true) return 0;

  if (bridge_ctx->enabled == true)
  {
    if (bridge_ctx->thread_init != BRIDGE_DEFAULT)
    {
      if (bridge_ctx->thread_init (hashcat_ctx, bridge_ctx->platform_context, device_param, hashconfig, hashes) == false)
      {
        // as in the self-test, the unit drops out, so a run with no unit left ends as an error rather
        // than as Exhausted with nothing tried

        bridges_failed (hashcat_ctx);

        device_param->skipped_warning = true;

        device_param->calc_done = true;

        return 0;
      }
    }
  }

  if (device_param->is_cuda == true)
  {
    if (hc_cuCtxPushCurrent (hashcat_ctx, device_param->cuda_context) == -1)
    {
      device_param->calc_done = true;

      return 0;
    }
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipSetDevice (hashcat_ctx, device_param->hip_device) == -1)
    {
      device_param->calc_done = true;

      return 0;
    }
  }

  if (calc (hashcat_ctx, device_param) == -1)
  {
    myerror (hashcat_ctx);
  }

  // Out of work for this round. The status display reads this to distinguish an idle device from a
  // busy one.

  device_param->calc_done = true;

  if (device_param->is_cuda == true)
  {
    CUcontext cuda_context_popped;

    if (hc_cuCtxPopCurrent (hashcat_ctx, &cuda_context_popped) == -1) return 0;
  }

  if (bridge_ctx->enabled == true)
  {
    if (bridge_ctx->thread_term != BRIDGE_DEFAULT)
    {
      bridge_ctx->thread_term (hashcat_ctx, bridge_ctx->platform_context, device_param, hashconfig, hashes);
    }
  }

  return 0;
}
