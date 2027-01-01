/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "memory.h"
#include "event.h"
#include "convert.h"
#include "debugfile.h"
#include "mpsp.h"
#include "rp.h"
#include "emu_inc_rp.h"
#include "emu_inc_rp_optimized.h"
#include "backend.h"
#include "shared.h"
#include "filehandling.h"
#include "path.h"
#include "locking.h"
#include "thread.h"
#include "outfile.h"
#include "json.h"
#include "feed_ctx.h"

#include <stdarg.h>

u32 outfile_format_parse (const char *format_string)
{
  if (format_string == NULL) return 0;

  char *format = hcstrdup (format_string);

  if (format == NULL) return 0;

  char *saveptr = NULL;

  char *next = strtok_r (format, ",", &saveptr);

  if (next == NULL)
  {
    hcfree (format);

    return 0;
  }

  u32 outfile_format = 0;

  do
  {
    const int tok_len = strlen (next);

    // reject non-numbers:

    if (is_valid_digit_string ((const u8 *) next, tok_len) == false)
    {
      outfile_format = 0;
      break;
    }

    // string to number conversion:

    const u32 num = hc_strtoul (next, NULL, 10);

    if (num == 0)
    {
      outfile_format = 0;
      break;
    }

    if (num > 31)
    {
      outfile_format = 0;
      break;
    }

    // to bitmask:

    const u32 bit = 1 << (num - 1);

    bool accepted = false;

    switch (bit)
    {
      // allowed formats:
      case OUTFILE_FMT_HASH:
      case OUTFILE_FMT_PLAIN:
      case OUTFILE_FMT_HEXPLAIN:
      case OUTFILE_FMT_CRACKPOS:
      case OUTFILE_FMT_TIME_ABS:
      case OUTFILE_FMT_TIME_REL:
        accepted = true;
        break;
      // NOT acceptable formats:
      default:
        accepted = false;
        break;
    }

    if (accepted == false)
    {
      outfile_format = 0;
      break;
    }

    // the user should specify any format at most once:

    if (outfile_format & bit)
    {
      outfile_format = 0;
      break;
    }

    outfile_format |= bit;

  } while ((next = strtok_r ((char *) NULL, ",", &saveptr)) != NULL);

  hcfree (format);

  return outfile_format;
}

// The host copy of the batch is what was uploaded, and it stays in place until the launch and its
// cracks are done. Reading it costs nothing, where a read of the device copy costs 2 copies and 2
// waits, and every cracked hash and every status update asks for one. Under a pure kernel with the
// mask as base words the mask processor writes them on the device, so only the device has them.

static int plain_pw (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 gidvid, pw_t *pw)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  bool host = true;

  if ((user_options->slow_candidates == false) && (user_options_extra->attack_kern == ATTACK_KERN_COMBI) && ((hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL) == 0) && (user_options_extra->base_source == BASE_SOURCE_MASK)) host = false;

  if (host == true)
  {
    const int rc = gidd_to_pw_t_host (device_param, gidvid, pw);

    return rc;
  }

  const int rc = gidd_to_pw_t (hashcat_ctx, device_param, gidvid, pw);

  return rc;
}

// The longest plain build_plain () reports in this run. --encrypt-with-pubkey checks its key against
// it, so the two cannot drift apart.
//
// A combinator candidate is a base word plus an amplifier, and pw_max bounds the base word alone. The
// amplifier is held to PW_MAX, so an optimized kernel's candidate is at most the sum, and a cap at
// pw_max itself, 55 there, reported a truncated password that does not hash to the digest beside it.
// A pure kernel's plain stops at twice pw_max. PW_MAX * 2 is what the callers are sized for. With
// --slow-candidates the host joins the two words into a pw_t, which holds PW_MAX.

u32 build_plain_max (const hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  const u32 pw_max = hashconfig->pw_max;

  if (user_options_extra->attack_kern != ATTACK_KERN_COMBI) return pw_max;

  const u32 combi_max = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL) ? (pw_max + PW_MAX) : (pw_max * 2);

  const u32 room_max = (user_options->slow_candidates == true) ? PW_MAX : PW_MAX * 2;

  const u32 plain_max = MIN (combi_max, room_max);

  return plain_max;
}

int build_plain (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, plain_t *plain, u32 *plain_buf, int *out_len)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const hashes_t             *hashes             = hashcat_ctx->hashes;
  const mask_ctx_t           *mask_ctx           = hashcat_ctx->mask_ctx;
  const straight_ctx_t       *straight_ctx       = hashcat_ctx->straight_ctx;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  const u64 gidvid = plain->gidvid;
  const u32 il_pos = plain->il_pos;

  // The device engine names its candidate with two numbers once the rules run inside it: il_pos is the
  // rule, as it is for the straight kernel, and the step inside the cell rides in the spare word of the
  // crack record. Without them the cell is all there is and il_pos is still the step.

  const u32 cell_pos = (hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].global_ctx.dev_rules == true) ? plain->extra1 : il_pos;

  int plain_len = 0;

  u8 *plain_ptr = (u8 *) plain_buf;

  if (user_options->slow_candidates == true)
  {
    pw_t pw;

    const int rc = plain_pw (hashcat_ctx, device_param, gidvid, &pw);

    if (rc == -1) return -1;

    memcpy (plain_buf, pw.i, pw.pw_len);

    plain_len = pw.pw_len;
  }
  else
  {
    if ((user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT) || (user_options_extra->attack_kern == ATTACK_KERN_PCFG))
    {
      pw_t pw;

      const int rc = plain_pw (hashcat_ctx, device_param, gidvid, &pw);

      if (rc == -1) return -1;

      const u64 off = device_param->innerloop_pos + il_pos;

      if (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL)
      {
        // The device engine reaches the optimized kernels too, and the candidate is still the base word
        // with the cell stepped to il_pos rather than the base word itself. Reporting the base word
        // names a password that does not hash to the digest that was cracked, whichever kernel found
        // it, so this has to happen on both sides of the optimized test rather than only the pure one.

        if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
        {
          const generic_ctx_t *generic_ctx = &hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE];

          for (int i = 0; i < 14; i++)
          {
            plain_buf[i] = pw.i[i];
          }

          plain_len = pw.pw_len;

          // The candidate's own length, which is not the base word's on a ruleset whose buckets hold
          // entries of more than one byte length. Reporting the base word's names a password that does
          // not hash to the digest that was cracked, exactly as reporting the base word itself would.

          const int amp_len = pcfg_expand (&device_param->pcfg_cells_buf[gidvid], generic_ctx->dev_pool, pw.i, cell_pos, plain_buf, (int) pw.pw_len);

          if (amp_len >= 0) plain_len = amp_len;

          // And then the rule that made it, because on the device the cell is only half of the candidate.
          //
          // apply_rules () and not the optimized form, on this side as on the other: the device engine has
          // one kernel for both, inc_pcfg_kernel.cl, and that kernel calls apply_rules (). The optimized
          // form works on two halves of four words and would read a candidate pcfg_expand () wrote as one.

          if (generic_ctx->global_ctx.dev_rules == true)
          {
            // Zeroed above the candidate first, because apply_rules () appends with an OR:
            // append_block () reads the destination word and writes it back with the source ORed into
            // it, so a rule that duplicates or reflects needs the bytes it lands on to be zero. The
            // kernel hands it an array that is, and this buffer still holds the base word that
            // pcfg_expand () wrote over the front of. Without this the potfile takes a password that
            // does not produce the digest that was cracked: "abcd" under d came out "abcdgoot".

            if (plain_len < RP_PASSWORD_SIZE)
            {
              memset ((u8 *) plain_buf + plain_len, 0, (size_t) (RP_PASSWORD_SIZE - plain_len));
            }

            plain_len = apply_rules (straight_ctx->kernel_rules_buf[off].cmds, plain_buf, plain_len);
          }
        }
        else if ((user_options->rp_files_cnt == 0) && (user_options->rp_gen == 0))
        {
          for (int i = 0; i < 14; i++)
          {
            plain_buf[i] = pw.i[i];
          }

          plain_len = pw.pw_len;
        }
        else if (hashconfig->attack_exec == ATTACK_EXEC_OUTSIDE_KERNEL)
        {
          // A slow hash applies the rule in amp_a0.cl, which is apply_rules () whichever kernel hashes the
          // candidate, and its module may admit a word longer than the 31 bytes apply_rules_optimized ()
          // is written for (-m 400 -O takes 39). Rebuild it with the engine that built it on the device.

          for (int i = 0; i < 64; i++)
          {
            plain_buf[i] = pw.i[i];
          }

          plain_len = apply_rules (straight_ctx->kernel_rules_buf[off].cmds, plain_buf, pw.pw_len);
        }
        else
        {
          for (int i = 0; i < 8; i++)
          {
            plain_buf[i] = pw.i[i];
          }

          plain_len = apply_rules_optimized (straight_ctx->kernel_rules_buf[off].cmds, &plain_buf[0], &plain_buf[4], pw.pw_len);
        }
      }
      else
      {
        for (int i = 0; i < 64; i++)
        {
          plain_buf[i] = pw.i[i];
        }

        // The device engine's candidate is the base word with the cell's trailing slots stepped to il_pos,
        // and no rule was ever applied to it. Reporting the base word instead names a password that
        // does not hash to the digest that was cracked.

        if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
        {
          const generic_ctx_t *generic_ctx = &hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE];

          plain_len = pw.pw_len;

          // The candidate's own length, which is not the base word's on a ruleset whose buckets hold
          // entries of more than one byte length. Reporting the base word's names a password that does
          // not hash to the digest that was cracked, exactly as reporting the base word itself would.

          const int amp_len = pcfg_expand (&device_param->pcfg_cells_buf[gidvid], generic_ctx->dev_pool, pw.i, cell_pos, plain_buf, (int) pw.pw_len);

          if (amp_len >= 0) plain_len = amp_len;

          // And then the rule that made it, because on the device the cell is only half of the candidate.

          if (generic_ctx->global_ctx.dev_rules == true)
          {
            // Zeroed above the candidate for the reason given at the optimized branch above: a rule
            // appends with an OR and needs the bytes it lands on to be zero.

            if (plain_len < RP_PASSWORD_SIZE)
            {
              memset ((u8 *) plain_buf + plain_len, 0, (size_t) (RP_PASSWORD_SIZE - plain_len));
            }

            plain_len = apply_rules (straight_ctx->kernel_rules_buf[off].cmds, plain_buf, plain_len);
          }
        }
        else
        {
          plain_len = apply_rules (straight_ctx->kernel_rules_buf[off].cmds, plain_buf, pw.pw_len);
        }
      }
    }
    else if (user_options_extra->attack_kern == ATTACK_KERN_BF)
    {
      const u128 l_off = u128_join (device_param->kernel_params_mp_l_buf64[10], device_param->kernel_params_mp_l_buf64[3]) + gidvid;
      const u64  r_off = device_param->kernel_params_mp_r_buf64[3] + il_pos;

      u32 l_start = device_param->kernel_params_mp_l_buf32[5];
      u32 r_start = device_param->kernel_params_mp_r_buf32[5];

      u32 l_stop = device_param->kernel_params_mp_l_buf32[4];
      u32 r_stop = device_param->kernel_params_mp_r_buf32[4];

      sp_exec_u128 (l_off, (char *) plain_ptr + l_start, mask_ctx->root_css_buf, mask_ctx->markov_css_buf, l_start, l_start + l_stop);
      sp_exec_r (r_off, (char *) plain_ptr + r_start, mask_ctx->root_css_buf, mask_ctx->markov_css_buf, r_start, r_start + r_stop);

      plain_len = (int) mask_ctx->css_cnt;
    }
    else if ((user_options_extra->attack_kern == ATTACK_KERN_COMBI) && (user_options_extra->base_source == BASE_SOURCE_MASK))
    {
      // The mask is the base word and the wordlist amplifies it, so the candidate is put back together
      // the way -a 7 puts it together under a pure kernel: the mask from the outer loop position, then
      // the amplifier word behind it.

      const u128 off = u128_join (device_param->kernel_params_mp_buf64[9], device_param->kernel_params_mp_buf64[3]) + gidvid;

      const u32 start = 0;
      const u32 stop  = device_param->kernel_params_mp_buf32[4];

      sp_exec_u128 (off, (char *) plain_ptr, mask_ctx->root_css_buf, mask_ctx->markov_css_buf, start, start + stop);

      plain_len = (int) stop;

      const char *comb_buf = (const char *) device_param->combs_buf[il_pos].i;
      const u32   comb_len =                device_param->combs_buf[il_pos].pw_len;

      memcpy (plain_ptr + plain_len, comb_buf, comb_len);

      plain_len += (int) comb_len;
    }
    else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)
    {
      pw_t pw;

      const int rc = plain_pw (hashcat_ctx, device_param, gidvid, &pw);

      if (rc == -1) return -1;

      // Taken back out of the amplifier the host built, which is the record of what the kernel was
      // actually given. The one shape whose mask the mask processor produces on the device has no host
      // copy to read, and it is also the one shape whose item is always at its own position, so there
      // the mask is produced again from that position instead.

      if (device_param->combs_on_host == true)
      {
        plain_len = (int) hybrid_amp_rebuild (hashcat_ctx, device_param, il_pos, plain_ptr, PW_MAX * 2, (const u8 *) pw.i, pw.pw_len);
      }
      else
      {
        const u64 off = device_param->kernel_params_mp_buf64[3] + il_pos;

        char mask_buf[256];

        hybrid_amp_mask (hashcat_ctx, off, mask_buf);

        plain_len = (int) hybrid_assemble_max (hashcat_ctx, plain_ptr, PW_MAX * 2, mask_buf, (const u8 *) pw.i, pw.pw_len, NULL, 0);
      }
    }
    if (user_options->attack_mode == ATTACK_MODE_BF)
    {
      if (hashconfig->opti_type & OPTI_TYPE_BRUTE_FORCE) // lots of optimizations can happen here
      {
        if (hashconfig->opti_type & OPTI_TYPE_SINGLE_HASH)
        {
          if (hashconfig->opti_type & OPTI_TYPE_APPENDED_SALT)
          {
            plain_len = plain_len - hashes->salts_buf[0].salt_len;
          }
        }

        if (hashconfig->opts_type & OPTS_TYPE_PT_UTF16LE)
        {
          for (int i = 0, j = 0; i < plain_len; i += 2, j += 1)
          {
            plain_ptr[j] = plain_ptr[i];
          }

          plain_len = plain_len / 2;
        }
        else if (hashconfig->opts_type & OPTS_TYPE_PT_UTF16BE)
        {
          for (int i = 1, j = 0; i < plain_len; i += 2, j += 1)
          {
            plain_ptr[j] = plain_ptr[i];
          }

          plain_len = plain_len / 2;
        }
      }
    }
  }

  const int plain_max = (int) build_plain_max (hashcat_ctx);

  plain_len = MIN (plain_len, plain_max);

  plain_ptr[plain_len] = 0;

  *out_len = plain_len;

  return 0;
}

int build_crackpos (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, plain_t *plain, u128 *out_pos)
{
  const combinator_ctx_t      *combinator_ctx     = hashcat_ctx->combinator_ctx;
  const mask_ctx_t            *mask_ctx           = hashcat_ctx->mask_ctx;
  const straight_ctx_t        *straight_ctx       = hashcat_ctx->straight_ctx;
  const user_options_t        *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t  *user_options_extra = hashcat_ctx->user_options_extra;

  // A length sort renumbers the work items of a launch, and a crack position counts words in the feed,
  // so this is the position the work item's word came in at, in the batch being launched and not the
  // one the producer has moved on to filling.

  const u128 word_pos = gidvid_to_word_pos (device_param, plain->gidvid);
  const u32  il_pos   = plain->il_pos;

  u128 crackpos = 0;

  if (user_options->slow_candidates == true)
  {
    // The host already applied the amplifier, so nothing multiplies the candidate.

    crackpos += word_pos;
  }
  else
  {
    if (user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT)
    {
      crackpos += word_pos;
      crackpos *= straight_ctx->kernel_rules_cnt;
      crackpos += device_param->innerloop_pos + il_pos;
    }
    else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)
    {
      crackpos += word_pos;
      crackpos *= combinator_ctx->combs_cnt;
      crackpos += device_param->innerloop_pos + il_pos;
    }
    else if (user_options_extra->attack_kern == ATTACK_KERN_BF)
    {
      crackpos += word_pos;
      crackpos *= mask_ctx->bfs_cnt;
      crackpos += device_param->innerloop_pos + il_pos;
    }
    else
    {
      // The three above amplify inside the launch, so a position there is the base word's times the
      // width of that amplifier. A feed on its device engine has no width to multiply by, and counts
      // its keyspace in base words, so the work item's own position is the position. The feed's host
      // engine does not arrive here: it keeps ATTACK_KERN_STRAIGHT and the straight branch above
      // already gives it the right position, with the rule count as the width.
      //
      // This is the last branch rather than a fourth test so that a kern with no amplifier reports
      // its position rather than 0.

      crackpos += word_pos;
    }
  }

  *out_pos = crackpos;

  return 0;
}

// What the feed did, rather than what a rule did. The feed is handed the same four things
// pcfg_expand () rebuilds the candidate from, so it can name the choices it made. A feed that
// cannot answer leaves the field empty rather than making one up.
//
// A feed that does not amplify has no cell and no pool, so it is handed its own position instead and
// answers from that. -a 9 is that case: it decides what to make from where it is in its keyspace, so
// the position is the whole of what it needs to say which word and which rule made this candidate.

static int debug_rule_from_feed (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 gidvid, const u32 il_pos, const u8 *base, const int base_len, u8 *debug_rule_buf)
{
  const generic_ctx_t        *generic_ctx        = &hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE];
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (generic_ctx->explain_enable == false) return 0;

  const bool amp = (user_options_extra->attack_kern == ATTACK_KERN_PCFG);

  // The cell belongs to the work item, so it is read at the raw gidvid, while the position below is
  // the feed's. The two can only be handed to the same call because a length sort and an amplifying
  // feed never happen together. See length_sort_enabled ().

  const pcfg_cell_t *cell = (amp == true) ? &device_param->pcfg_cells_buf[gidvid] : NULL;

  const u32 *pool = (amp == true) ? generic_ctx->dev_pool : NULL;

  // Where this candidate's base word sat in the feed's own keyspace, which is the same position
  // build_crackpos () starts from before it multiplies by whatever amplifies. Only a feed reaches
  // here.

  const u128 pos = gidvid_to_word_pos (device_param, gidvid);

  const int len = generic_global_explain (hashcat_ctx, GENERIC_ROLE_BASE, cell, pool, base, base_len, (amp == true) ? il_pos : 0, pos, (char *) debug_rule_buf, RP_PASSWORD_SIZE - 1);

  if (len <= 0) return 0;

  debug_rule_buf[len] = 0;

  return len;
}

// A rule line of only spaces, or an AN"STR" with an empty string, compiles to no command, and
// kernel_rule_to_cpu_rule () returns -1 for it. The word is left as it is, which is what ':' says.

static int debug_rule_to_cpu_rule (u8 *debug_rule_buf, kernel_rule_t *kernel_rule)
{
  int len = kernel_rule_to_cpu_rule ((char *) debug_rule_buf, kernel_rule);

  if (len < 0)
  {
    debug_rule_buf[0] = RULE_OP_MANGLE_NOOP;

    len = 1;
  }

  debug_rule_buf[len] = 0;

  return len;
}

int build_debugdata (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, plain_t *plain, u8 *debug_rule_buf, int *debug_rule_len, u8 *debug_plain_ptr, int *debug_plain_len)
{
  const debugfile_ctx_t      *debugfile_ctx      = hashcat_ctx->debugfile_ctx;
  const straight_ctx_t       *straight_ctx       = hashcat_ctx->straight_ctx;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  const u64 gidvid = plain->gidvid;
  const u32 il_pos = plain->il_pos;

  // Same two numbers as build_plain (): with the rules inside the engine il_pos is the rule and the step
  // inside the cell is the spare word, and the feed's own explanation is about the step.

  const u32 cell_pos = (hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].global_ctx.dev_rules == true) ? plain->extra1 : il_pos;

  if (debugfile_wants_base (hashcat_ctx) == false) return 0;

  const u32 debug_mode = debugfile_ctx->mode;

  if (user_options->slow_candidates == true)
  {
    pw_pre_t *pw_base = device_param->pws_base_buf + gidvid_to_feed_pos (device_param, gidvid);

    // save rule
    if ((debug_mode == 1) || (debug_mode == 3) || (debug_mode == 4) || (debug_mode == 5))
    {
      *debug_rule_len = debug_rule_to_cpu_rule (debug_rule_buf, &straight_ctx->kernel_rules_buf[pw_base->rule_idx]);
    }

    // save plain
    if ((debug_mode == 2) || (debug_mode == 3) || (debug_mode == 4) || (debug_mode == 5))
    {
      memcpy (debug_plain_ptr, pw_base->base_buf, pw_base->base_len);

      debug_plain_ptr[pw_base->base_len] = 0;

      *debug_plain_len = pw_base->base_len;
    }
  }
  else
  {
    pw_t pw;

    const int rc = plain_pw (hashcat_ctx, device_param, gidvid, &pw);

    if (rc == -1) return -1;

    int plain_len = (int) pw.pw_len;

    const u64 off = device_param->innerloop_pos + il_pos;

    if (debug_mode == DEBUG_MODE_FEED)
    {
      *debug_rule_len = debug_rule_from_feed (hashcat_ctx, device_param, gidvid, cell_pos, (const u8 *) pw.i, plain_len, debug_rule_buf);

      memcpy (debug_plain_ptr, (char *) pw.i, (size_t) plain_len);

      debug_plain_ptr[plain_len] = 0;

      *debug_plain_len = plain_len;

      return 0;
    }

    // save rule
    if ((debug_mode == 1) || (debug_mode == 3) || (debug_mode == 4) || (debug_mode == 5))
    {
      // An attack with a feed and no rules has no rule to name, so the feed says what it did instead.
      // With rules the rule is what was asked for, and mode 6 is there to ask the feed anyway.

      if ((user_options->rp_files_cnt == 0) && (user_options->rp_gen == 0))
      {
        *debug_rule_len = debug_rule_from_feed (hashcat_ctx, device_param, gidvid, cell_pos, (const u8 *) pw.i, plain_len, debug_rule_buf);
      }
      else
      {
        *debug_rule_len = debug_rule_to_cpu_rule (debug_rule_buf, &straight_ctx->kernel_rules_buf[off]);
      }
    }

    // save plain
    if ((debug_mode == 2) || (debug_mode == 3) || (debug_mode == 4) || (debug_mode == 5))
    {
      // What the rule was applied to, which for every other attack is the base word and inside the
      // device engine is the candidate the cell made out of it. The rule consumed the entry the cell
      // stepped to, not the word the feed handed over, and naming the second one leaves a debug line
      // that does not reconstruct: "srbie6:d:vbnmqwvbnmqw", where the plain is the password that was
      // cracked and the word beside it is a different entry of the same cell. It shows only where the
      // two differ, so a base word the grammar emits whole reads correctly and hides it.

      const generic_ctx_t *generic_ctx = &hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE];

      if ((user_options_extra->attack_kern == ATTACK_KERN_PCFG) && (generic_ctx->global_ctx.dev_rules == true))
      {
        u32 cand_buf[64] = { 0 };

        for (int i = 0; i < 64; i++)
        {
          cand_buf[i] = pw.i[i];
        }

        const int amp_len = pcfg_expand (&device_param->pcfg_cells_buf[gidvid], generic_ctx->dev_pool, pw.i, cell_pos, cand_buf, (int) pw.pw_len);

        if (amp_len >= 0) plain_len = amp_len;

        memcpy (debug_plain_ptr, (char *) cand_buf, (size_t) plain_len);
      }
      else
      {
        memcpy (debug_plain_ptr, (char *) pw.i, (size_t) plain_len);
      }

      debug_plain_ptr[plain_len] = 0;

      *debug_plain_len = plain_len;
    }
  }

  return 0;
}

int outfile_init (hashcat_ctx_t *hashcat_ctx)
{
  outfile_ctx_t  *outfile_ctx  = hashcat_ctx->outfile_ctx;
  user_options_t *user_options = hashcat_ctx->user_options;

  outfile_ctx->fp.pfp          = NULL;
  outfile_ctx->filename        = user_options->outfile;
  outfile_ctx->outfile_format  = user_options->outfile_format;
  outfile_ctx->outfile_autohex = user_options->outfile_autohex;
  outfile_ctx->outfile_json    = user_options->outfile_json;
  outfile_ctx->is_fifo         = false;
  outfile_ctx->write_failed    = false;

  // without -o the results go to stdout and there is no path to look at

  if (outfile_ctx->filename != NULL) outfile_ctx->is_fifo = hc_path_is_fifo (outfile_ctx->filename);

  hc_thread_mutex_init (outfile_ctx->mux_outfile);

  return 0;
}

void outfile_destroy (hashcat_ctx_t *hashcat_ctx)
{
  outfile_ctx_t *outfile_ctx = hashcat_ctx->outfile_ctx;

  hc_thread_mutex_delete (outfile_ctx->mux_outfile);

  if (outfile_ctx->is_fifo == true && outfile_ctx->fp.pfp != NULL)
  {
    hc_unlockfile_warn (hashcat_ctx, &outfile_ctx->fp, outfile_ctx->filename, &outfile_ctx->lock_warned);

    hc_fclose (&outfile_ctx->fp);
  }

  memset (outfile_ctx, 0, sizeof (outfile_ctx_t));
}

// The file is opened and closed around every cracked hash so that a user can move the outfile while
// hashcat runs. That costs an open, a lock, a close and an unlock per result, and a launch against a
// large list can return tens of thousands of them, all inside the display mutex. A batch holds the
// file open across one launch's worth of results and closes it when the launch is done, so the
// outfile is still a live stream and can still be moved between launches rather than between hashes.

void outfile_batch_begin (hashcat_ctx_t *hashcat_ctx)
{
  outfile_ctx_t *outfile_ctx = hashcat_ctx->outfile_ctx;

  if (outfile_ctx->batch_depth == 0)
  {
    if (outfile_write_open (hashcat_ctx) == -1) return;
  }

  outfile_ctx->batch_depth++;
}

int outfile_batch_end (hashcat_ctx_t *hashcat_ctx)
{
  outfile_ctx_t *outfile_ctx = hashcat_ctx->outfile_ctx;

  if (outfile_ctx->batch_depth == 0) return 0;

  outfile_ctx->batch_depth--;

  if (outfile_ctx->batch_depth > 0) return 0;

  const int rc = outfile_write_close (hashcat_ctx);

  return rc;
}

int outfile_write_open (hashcat_ctx_t *hashcat_ctx)
{
  outfile_ctx_t *outfile_ctx = hashcat_ctx->outfile_ctx;

  if (outfile_ctx->filename == NULL) return 0;

  // already held open by a batch

  if ((outfile_ctx->batch_depth > 0) && (outfile_ctx->fp.pfp != NULL)) return 0;

  if (outfile_ctx->is_fifo == false || outfile_ctx->fp.pfp == NULL)
  {
    if (hc_fopen (&outfile_ctx->fp, outfile_ctx->filename, "ab") == false)
    {
      event_log_error (hashcat_ctx, "%s: %s", outfile_ctx->filename, hc_fopen_strerror ());

      return -1;
    }

    if (hc_lockfile (&outfile_ctx->fp) == -1)
    {
      hc_fclose (&outfile_ctx->fp);

      event_log_error (hashcat_ctx, "%s: %s", outfile_ctx->filename, strerror (errno));

      return -1;
    }
  }

  return 0;
}

// A line that cannot be written is lost, because a cracked hash goes to the terminal only when there
// is no outfile, so a failed write ends the run with an error rather than letting it report success.
// The file is named once, however many writes fail after the first.

static int outfile_write_failed (hashcat_ctx_t *hashcat_ctx, const int err)
{
  outfile_ctx_t *outfile_ctx = hashcat_ctx->outfile_ctx;

  if (outfile_ctx->write_failed == false)
  {
    const char *reason = (err == 0) ? "Write error" : strerror (err);

    event_log_error (hashcat_ctx, "%s: %s", outfile_ctx->filename, reason);
  }

  outfile_ctx->write_failed = true;

  return -1;
}

int outfile_write_close (hashcat_ctx_t *hashcat_ctx)
{
  outfile_ctx_t *outfile_ctx = hashcat_ctx->outfile_ctx;

  if (outfile_ctx->fp.pfp == NULL) return 0;

  // a batch closes it, not the write inside one

  if (outfile_ctx->batch_depth > 0) return 0;

  // the lines since the last flush were only buffered, so a full disk shows here, and the error stays
  // set on the handle when an earlier write failed

  errno = 0;

  hc_fflush (&outfile_ctx->fp);

  const int err = errno;

  int rc = 0;

  if (hc_ferror (&outfile_ctx->fp) != 0) rc = outfile_write_failed (hashcat_ctx, err);

  if (outfile_ctx->is_fifo == true) return rc;

  hc_unlockfile_warn (hashcat_ctx, &outfile_ctx->fp, outfile_ctx->filename, &outfile_ctx->lock_warned);

  errno = 0;

  if (hc_fclose (&outfile_ctx->fp) == -1) rc = outfile_write_failed (hashcat_ctx, errno);

  return rc;
}

// The bounded appenders these used to define now live in src/shared.c, because potfile.c builds the
// same kind of line into the same size of buffer and needs the same clamping. outfile_append_fmt ()
// stays here: it is this file's JSON formatter, it carries a printf format attribute, and vsnprintf
// bounds it already.

static int outfile_append_fmt (char *buf, const int len, const char *fmt, ...)
{
  const int room = (int) HCBUFSIZ_LARGE - len;

  va_list ap;

  va_start (ap, fmt);

  const int n = vsnprintf (buf + len, (size_t) room, fmt, ap);

  va_end (ap);

  if (n >= room) return len + room - 1;

  return len + n;
}

int outfile_write (hashcat_ctx_t *hashcat_ctx, const char *out_buf, const int out_len, const unsigned char *plain_ptr, const u32 plain_len, const u128 crackpos, const unsigned char *username, const u32 user_len, const bool print_eol, char *tmp_buf)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const hashes_t       *hashes       = hashcat_ctx->hashes;
  const user_options_t *user_options = hashcat_ctx->user_options;
  outfile_ctx_t        *outfile_ctx  = hashcat_ctx->outfile_ctx;
  status_ctx_t         *status_ctx   = hashcat_ctx->status_ctx;

  // With --show the password comes as the potfile has it, which can be in $HEX[] format. The plain
  // field prints that as it is, but a hex field has to hold the bytes of the password itself.

  const u8 *hexplain_ptr = plain_ptr;

  u32 hexplain_len = plain_len;

  u8 unhex_buf[HCBUFSIZ_TINY];

  if ((user_options->show == true) && (is_hexify (plain_ptr, plain_len) == true))
  {
    hexplain_ptr = unhex_buf;
    hexplain_len = (u32) exec_unhexify (plain_ptr, plain_len, unhex_buf, sizeof (unhex_buf));
  }

  int tmp_len = 0;

  if (outfile_ctx->outfile_json == true)
  {
    // Built through the JSON emitter in its fixed-buffer mode: it writes into tmp_buf with no
    // allocation, so this per-crack path stays off the heap, and it owns the braces, the commas and
    // the quoting. The values are byte buffers, emitted as hex, which needs no escaping.
    json_ctx_t js;

    json_init_buffer (&js, tmp_buf, HCBUFSIZ_LARGE);

    json_object_begin (&js);

    if ((user_len > 0) && (username != NULL))
    {
      json_kv_hex (&js, "username_hex", username, (size_t) user_len);
    }

    if (hashes->hashlist_mode == HL_MODE_FILE_BINARY)
    {
      json_kv_hex (&js, "filename_hex", (const unsigned char *) hashes->hashfile, strlen (hashes->hashfile));
    }
    else
    {
      json_kv_hex (&js, "hash_hex", (const unsigned char *) out_buf, (size_t) out_len);
    }

    json_kv_hex (&js, "password_hex", hexplain_ptr, (size_t) hexplain_len);

    json_object_end (&js);

    tmp_len = (int) js.buf_len;
  }
  else
  {
    u32 outfile_format = outfile_ctx->outfile_format;

    // A mode that always hexifies prints the password in hex in place of the plain field.
    // Every other field stays as requested, so --left still prints the hash alone.

    if ((hashconfig->opts_type & OPTS_TYPE_PT_ALWAYS_HEXIFY) && (outfile_format & OUTFILE_FMT_PLAIN))
    {
      outfile_format = (outfile_format & ~OUTFILE_FMT_PLAIN) | OUTFILE_FMT_HEXPLAIN;
    }

    if (user_len > 0)
    {
      if (username != NULL)
      {
        tmp_len = hc_append_raw (tmp_buf, tmp_len, HCBUFSIZ_LARGE, (const u8 *) username, (int) user_len);

        if (outfile_format & (OUTFILE_FMT_TIME_ABS | OUTFILE_FMT_TIME_REL | OUTFILE_FMT_HASH | OUTFILE_FMT_PLAIN | OUTFILE_FMT_HEXPLAIN | OUTFILE_FMT_CRACKPOS))
        {
          tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, hashconfig->separator);
        }
      }
    }

    if (outfile_format & OUTFILE_FMT_TIME_ABS)
    {
      time_t now;

      time (&now);

      tmp_len = outfile_append_fmt (tmp_buf, tmp_len, "%" PRIu64, (u64) now);

      if (outfile_format & (OUTFILE_FMT_TIME_REL | OUTFILE_FMT_HASH | OUTFILE_FMT_PLAIN | OUTFILE_FMT_HEXPLAIN | OUTFILE_FMT_CRACKPOS))
      {
        tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, hashconfig->separator);
      }
    }

    if (outfile_format & OUTFILE_FMT_TIME_REL)
    {
      time_t time_now;

      time (&time_now);

      time_t time_started = status_ctx->runtime_start;

      u64 diff = 0;

      if (time_now > time_started) // should always be true, but you never know
      {
        diff = (u64) time_now - (u64) time_started;
      }

      tmp_len = outfile_append_fmt (tmp_buf, tmp_len, "%" PRIu64, diff);

      if (outfile_format & (OUTFILE_FMT_HASH | OUTFILE_FMT_PLAIN | OUTFILE_FMT_HEXPLAIN | OUTFILE_FMT_CRACKPOS))
      {
        tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, hashconfig->separator);
      }
    }

    if (outfile_format & OUTFILE_FMT_HASH)
    {
      tmp_len = hc_append_raw (tmp_buf, tmp_len, HCBUFSIZ_LARGE, (const u8 *) out_buf, (int) out_len);

      if (outfile_format & (OUTFILE_FMT_PLAIN | OUTFILE_FMT_HEXPLAIN | OUTFILE_FMT_CRACKPOS))
      {
        tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, hashconfig->separator);
      }
    }

    if (outfile_format & OUTFILE_FMT_PLAIN)
    {
      bool convert_to_hex = false;

      if (user_options->show == false)
      {
        if (user_options->outfile_autohex == true)
        {
          const bool always_ascii = (hashconfig->opts_type & OPTS_TYPE_PT_ALWAYS_ASCII) ? true : false;

          convert_to_hex = need_hexify (plain_ptr, plain_len, hashconfig->separator, always_ascii);
        }
      }

      if (convert_to_hex)
      {
        tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, '$');
        tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, 'H');
        tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, 'E');
        tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, 'X');
        tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, '[');

        tmp_len = hc_append_hexify (tmp_buf, tmp_len, HCBUFSIZ_LARGE, plain_ptr, (int) plain_len);

        tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, ']');
      }
      else
      {
        tmp_len = hc_append_raw (tmp_buf, tmp_len, HCBUFSIZ_LARGE, (const u8 *) plain_ptr, (int) plain_len);
      }

      if (outfile_format & (OUTFILE_FMT_HEXPLAIN | OUTFILE_FMT_CRACKPOS))
      {
        tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, hashconfig->separator);
      }
    }

    if (outfile_format & OUTFILE_FMT_HEXPLAIN)
    {
      tmp_len = hc_append_hexify (tmp_buf, tmp_len, HCBUFSIZ_LARGE, hexplain_ptr, (int) hexplain_len);

      if (outfile_format & (OUTFILE_FMT_CRACKPOS))
      {
        tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, hashconfig->separator);
      }
    }

    if (outfile_format & OUTFILE_FMT_CRACKPOS)
    {
      char crackpos_buf[U128_DEC_SIZE];

      tmp_len = outfile_append_fmt (tmp_buf, tmp_len, "%s", u128_to_dec (crackpos_buf, crackpos));
    }
  }

  tmp_buf[tmp_len] = 0;

  if (outfile_ctx->fp.pfp != NULL)
  {
    hc_fwrite (tmp_buf, tmp_len, 1, &outfile_ctx->fp);

    if (print_eol == true)
    {
      hc_fwrite (EOL, strlen (EOL), 1, &outfile_ctx->fp);
    }
  }

  return tmp_len;
}
