/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "memory.h"
#include "convert.h"
#include "thread.h"
#include "timer.h"
#include "hashes.h"
#include "hwmon.h"
#include "backend.h"
#include "outfile.h"
#include "monitor.h"
#include "mpsp.h"
#include "terminal.h"
#include "shared.h"
#include "user_options.h"
#include "status.h"
#include "status_rc.h"

static const char *const  ST_0000 = "Initializing";
static const char *const  ST_0001 = "Autotuning";
static const char *const  ST_0002 = "Selftest";
static const char *const  ST_0003 = "Running";
static const char *const  ST_0004 = "Paused";
static const char *const  ST_0005 = "Exhausted";
static const char *const  ST_0006 = "Cracked";
static const char *const  ST_0007 = "Aborted";
static const char *const  ST_0008 = "Quit";
static const char *const  ST_0009 = "Bypass";
static const char *const  ST_0010 = "Aborted (Checkpoint)";
static const char *const  ST_0011 = "Aborted (Runtime)";
static const char *const  ST_0012 = "Running (Checkpoint Quit requested)";
static const char *const  ST_0013 = "Error";
static const char *const  ST_0014 = "Aborted (Finish)";
static const char *const  ST_0015 = "Running (Quit after attack requested)";
static const char *const  ST_0016 = "Autodetect";
static const char *const  ST_0017 = "Paused (Checkpoint Quit requested)";
static const char *const  ST_0018 = "Paused (Quit after attack requested)";
static const char *const  ST_9999 = "Unknown! Bug!";

static const char UNITS[7] = { ' ', 'k', 'M', 'G', 'T', 'P', 'E' };

static const char *const  ETA_ABSOLUTE_MAX_EXCEEDED = "Next Big Bang"; // in honor of ighashgpu
static const char *const  ETA_RELATIVE_MAX_EXCEEDED = "> 13.7 billion years";

static const char *const  ETA_ABSOLUTE_CENTURY = "Next Century";
static const char *const  ETA_RELATIVE_CENTURY = "> 100 years";

// An estimate of a century or more is shown as a marker instead of a time, because no date that far
// off tells anybody anything. Next Big Bang marks an estimate of the age of the universe or more. A
// year here is 365.25 days. Both thresholds are doubles, because a 32-bit time_t holds neither.

static const double ETA_SEC_CENTURY  = 3155760000.0;
static const double ETA_SEC_BIG_BANG = 432339120000000000.0;

// What a run reports for a keyspace too large to state, and for a time left at or past the age of
// the universe. It is that threshold, so both formatters show the Next Big Bang markers. It is also
// small enough that adding it to the current time cannot leave a 64-bit time_t.
//
// A 32-bit time_t ends at 68 years and holds neither threshold. There this is the largest value one
// holds instead, every estimate of 68 years or more is held at it, and both formatters show it as the
// century markers.

static const time_t ETA_SEC_UNMEASURABLE = (sizeof (time_t) >= 8) ? (time_t) 432339120000000000 : (time_t) INT32_MAX;

static char *status_get_rules_file (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->rp_files_cnt > 0)
  {
    char *tmp_buf = (char *) hcmalloc (HCBUFSIZ_TINY);

    int tmp_len = 0;

    u32 i;

    // snprintf returns the length it would have written and not the length it wrote, so once the
    // list fills the buffer tmp_len runs past it. HCBUFSIZ_TINY - tmp_len is then negative, and
    // snprintf takes its size as a size_t, so the next name would be written out of bounds with no
    // limit at all. Enough -r arguments, or long enough paths, is all that takes. The list is
    // truncated instead, and the terminator below always lands inside the buffer.

    for (i = 0; i < user_options->rp_files_cnt - 1; i++)
    {
      tmp_len += snprintf (tmp_buf + tmp_len, HCBUFSIZ_TINY - tmp_len, "%s, ", user_options->rp_files[i]);

      if (tmp_len >= HCBUFSIZ_TINY) break;
    }

    if (tmp_len < HCBUFSIZ_TINY)
    {
      tmp_len += snprintf (tmp_buf + tmp_len, HCBUFSIZ_TINY - tmp_len, "%s", user_options->rp_files[i]);
    }

    if (tmp_len >= HCBUFSIZ_TINY) tmp_len = HCBUFSIZ_TINY - 1;

    tmp_buf[tmp_len] = 0;

    return tmp_buf; // yes, user need to free()
  }

  return NULL;
}

void format_timer_display (struct tm *tm, char *buf, size_t len)
{
  const char *const time_entities_s[] = { "year",  "day",  "hour",  "min",  "sec"  };
  const char *const time_entities_m[] = { "years", "days", "hours", "mins", "secs" };

  if (tm->tm_year - 70)
  {
    const char *time_entity1 = ((tm->tm_year - 70) == 1) ? time_entities_s[0] : time_entities_m[0];
    const char *time_entity2 = ( tm->tm_yday       == 1) ? time_entities_s[1] : time_entities_m[1];

    snprintf (buf, len, "%u %s, %u %s", tm->tm_year - 70, time_entity1, tm->tm_yday, time_entity2);
  }
  else if (tm->tm_yday)
  {
    const char *time_entity1 = (tm->tm_yday == 1) ? time_entities_s[1] : time_entities_m[1];
    const char *time_entity2 = (tm->tm_hour == 1) ? time_entities_s[2] : time_entities_m[2];

    snprintf (buf, len, "%u %s, %u %s", tm->tm_yday, time_entity1, tm->tm_hour, time_entity2);
  }
  else if (tm->tm_hour)
  {
    const char *time_entity1 = (tm->tm_hour == 1) ? time_entities_s[2] : time_entities_m[2];
    const char *time_entity2 = (tm->tm_min  == 1) ? time_entities_s[3] : time_entities_m[3];

    snprintf (buf, len, "%u %s, %u %s", tm->tm_hour, time_entity1, tm->tm_min, time_entity2);
  }
  else if (tm->tm_min)
  {
    const char *time_entity1 = (tm->tm_min == 1) ? time_entities_s[3] : time_entities_m[3];
    const char *time_entity2 = (tm->tm_sec == 1) ? time_entities_s[4] : time_entities_m[4];

    snprintf (buf, len, "%u %s, %u %s", tm->tm_min, time_entity1, tm->tm_sec, time_entity2);
  }
  else
  {
    const char *time_entity1 = (tm->tm_sec == 1) ? time_entities_s[4] : time_entities_m[4];

    snprintf (buf, len, "%u %s", tm->tm_sec, time_entity1);
  }
}

void format_speed_display (double val, char *buf, size_t len)
{
  if (val <= 0)
  {
    buf[0] = '0';
    buf[1] = ' ';
    buf[2] = 0;

    return;
  }

  u32 level = 0;

  while (val > 99999)
  {
    val /= 1000;

    level++;
  }

  /* generate output */

  if (level == 0)
  {
    snprintf (buf, len, "%.0f ", val);
  }
  else
  {
    snprintf (buf, len, "%.1f %c", val, UNITS[level]);
  }
}

void format_speed_display_1k (double val, char *buf, size_t len)
{
  if (val <= 0)
  {
    buf[0] = '0';
    buf[1] = ' ';
    buf[2] = 0;

    return;
  }

  u32 level = 0;

  while (val > 999)
  {
    val /= 1000;

    level++;
  }

  /* generate output */

  if (level == 0)
  {
    snprintf (buf, len, "%.0f ", val);
  }
  else
  {
    snprintf (buf, len, "%.1f %c", val, UNITS[level]);
  }
}

double get_avg_exec_time (hc_device_param_t *device_param, const int last_num_entries)
{
  int exec_pos = (int) device_param->exec_pos - last_num_entries;

  if (exec_pos < 0) exec_pos += EXEC_CACHE;

  double exec_msec_sum = 0;

  int exec_msec_cnt = 0;

  for (int i = 0; i < last_num_entries; i++)
  {
    double exec_msec = device_param->exec_msec[(exec_pos + i) % EXEC_CACHE];

    if (exec_msec > 0)
    {
      exec_msec_sum += exec_msec;

      exec_msec_cnt++;
    }
  }

  if (exec_msec_cnt == 0) return 0;

  return exec_msec_sum / exec_msec_cnt;
}

int status_get_device_info_cnt (const hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  return backend_ctx->backend_devices_cnt;
}

int status_get_device_info_active (const hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  return backend_ctx->backend_devices_active;
}

// How many presentation groups are running. One line is printed per group, so this is what says
// whether a total line underneath them would add anything.

int status_get_group_info_active (const hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  int cnt = 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    const hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    if (backend_ctx_device_is_group_leader (hashcat_ctx, backend_devices_idx) == false) continue;

    cnt++;
  }

  return cnt;
}

int status_get_group_id_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  const hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  return device_param->group_id;
}

int status_get_group_size_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const int size = backend_ctx_device_group_size (hashcat_ctx, backend_devices_idx, NULL);

  return size;
}

bool status_get_skipped_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  return device_param->skipped;
}

bool status_get_skipped_warning_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  return device_param->skipped_warning;
}

// A device is idle once its calc () has returned for the round, as long as another device is still
// working. A device that never received any work is idle for the whole round, including the status
// printed after the others finished. One whose first batch is still running on a slow hash has not
// returned from calc () yet and so is not idle, although it has no kernel run recorded either.

bool status_get_idle_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  const hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if (device_param->skipped         == true)  return false;
  if (device_param->skipped_warning == true)  return false;
  if (device_param->calc_done       == false) return false;

  const bool never_ran = (device_param->speed_pos == 0) && (device_param->speed_cnt[0] == 0);

  if (never_ran == true) return true;

  for (int i = 0; i < backend_ctx->backend_devices_cnt; i++)
  {
    const hc_device_param_t *other = &backend_ctx->devices_param[i];

    if (other->skipped         == true) continue;
    if (other->skipped_warning == true) continue;

    if (other->calc_done == false) return true;
  }

  return false;
}

char *status_get_session (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  return strdup (user_options->session);
}

#ifdef WITH_BRAIN
int status_get_brain_session (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  return user_options->brain_session;
}

int status_get_brain_attack (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  return user_options->brain_attack;
}
#endif

const char *status_get_status_string (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  const int devices_status = status_ctx->devices_status;

  if (devices_status == STATUS_RUNNING)
  {
    if (status_ctx->checkpoint_shutdown == true)
    {
      return ST_0012;
    }

    if (status_ctx->finish_shutdown == true)
    {
      return ST_0015;
    }
  }
  else if (devices_status == STATUS_PAUSED)
  {
    if (status_ctx->checkpoint_shutdown == true)
    {
      return ST_0017;
    }

    if (status_ctx->finish_shutdown == true)
    {
      return ST_0018;
    }
  }

  switch (devices_status)
  {
    case STATUS_INIT:               return ST_0000;
    case STATUS_AUTOTUNE:           return ST_0001;
    case STATUS_SELFTEST:           return ST_0002;
    case STATUS_RUNNING:            return ST_0003;
    case STATUS_PAUSED:             return ST_0004;
    case STATUS_EXHAUSTED:          return ST_0005;
    case STATUS_CRACKED:            return ST_0006;
    case STATUS_ABORTED:            return ST_0007;
    case STATUS_QUIT:               return ST_0008;
    case STATUS_BYPASS:             return ST_0009;
    case STATUS_ABORTED_CHECKPOINT: return ST_0010;
    case STATUS_ABORTED_RUNTIME:    return ST_0011;
    case STATUS_ERROR:              return ST_0013;
    case STATUS_ABORTED_FINISH:     return ST_0014;
    case STATUS_AUTODETECT:         return ST_0016;
  }

  return ST_9999;
}

int status_get_status_number (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  return status_ctx->devices_status;
}

char *status_get_hash_name (const hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  return hcstrdup (hashconfig->hash_name);
}

char *status_get_hash_target (const hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;
  const hashes_t     *hashes     = hashcat_ctx->hashes;
  const module_ctx_t *module_ctx = hashcat_ctx->module_ctx;

  if ((hashes->digests_cnt == 1) || (hashes->hashfile == NULL))
  {
    if (module_ctx->module_hash_encode_status != MODULE_DEFAULT)
    {
      char *tmp_buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

      int tmp_len = module_ctx->module_hash_encode_status (hashconfig, hashes->digests_buf, hashes->salts_buf, hashes->esalts_buf, hashes->hook_salts_buf, NULL, tmp_buf, HCBUFSIZ_LARGE);

      // A module that builds its line with snprintf returns what it would have written rather than
      // what it did. hash_encode clamps that for the callers that go through it, and this arm does
      // not, so the length is clamped to the buffer here as well.

      if (tmp_len < 0) tmp_len = 0;

      if (tmp_len >= HCBUFSIZ_LARGE) tmp_len = HCBUFSIZ_LARGE - 1;

      char *tmp_buf2 = (char *) hcmalloc (tmp_len + 1);

      memcpy (tmp_buf2, tmp_buf, tmp_len);

      tmp_buf2[tmp_len] = 0;

      hcfree (tmp_buf);

      return tmp_buf2;
    }

    if (hashconfig->opts_type & OPTS_TYPE_BINARY_HASHFILE)
    {
      if (hashconfig->opts_type & OPTS_TYPE_BINARY_HASHFILE_OPTIONAL)
      {
        if (hashes->hashfile)
        {
          return hcstrdup (hashes->hashfile);
        }
      }
      else
      {
        return hcstrdup (hashes->hashfile);
      }
    }

    char *tmp_buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

    const int tmp_len = hash_encode (hashcat_ctx->user_options, hashcat_ctx->hashconfig, hashcat_ctx->hashes, hashcat_ctx->module_ctx, tmp_buf, HCBUFSIZ_LARGE, 0, 0);

    tmp_buf[tmp_len] = 0;

    compress_terminal_line_length (tmp_buf, 19, 6); // 19 = strlen ("Hash.Target......: ")

    char *tmp_buf2 = strdup (tmp_buf);

    hcfree (tmp_buf);

    return tmp_buf2;
  }

  return hcstrdup (hashes->hashfile);
}

int status_get_guess_mode (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  bool has_rule_file  = false;
  bool has_rule_gen   = false;
  bool has_mask_cs    = false;

  if (user_options->rp_files_cnt > 0) has_rule_file = true;
  if (user_options->rp_gen       > 0) has_rule_gen  = true;

  if (user_options->custom_charset_1) has_mask_cs = true;
  if (user_options->custom_charset_2) has_mask_cs = true;
  if (user_options->custom_charset_3) has_mask_cs = true;
  if (user_options->custom_charset_4) has_mask_cs = true;
  if (user_options->custom_charset_5) has_mask_cs = true;
  if (user_options->custom_charset_6) has_mask_cs = true;
  if (user_options->custom_charset_7) has_mask_cs = true;
  if (user_options->custom_charset_8) has_mask_cs = true;

  // Only the straight kernel family displays as a feed. -a 1, -a 6 and -a 7 keep their own labels even
  // when the base words come from one, because the label describes how a candidate is put together and
  // that has not changed: the mask is still one half of it and the second wordlist is still the other.

  // The device engine is a feed too, and one that names itself: feed_pcfg.c writes "<ruleset> (scale N)"
  // into guess_base during global_init (). Testing only for the straight kernel left ATTACK_KERN_PCFG
  // falling through every branch below to GUESS_MODE_NONE, so a pcfg run printed no Guess.Base line at
  // all and the status screen did not say what was generating the candidates.

  if ((user_options_extra->base_source == BASE_SOURCE_FEED) && ((user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT) || (user_options_extra->attack_kern == ATTACK_KERN_PCFG)))
  {
    if (has_rule_file == true)
    {
      return GUESS_MODE_GENERIC_RULES_FILE;
    }
    if (has_rule_gen == true)
    {
      return GUESS_MODE_GENERIC_RULES_GEN;
    }
    return GUESS_MODE_GENERIC;
  }

  // What is left here reads its candidates from stdin. Every other straight attack answered the feed
  // test above, so GUESS_MODE_STRAIGHT_FILE and its two rule variants have nothing left to name.

  if ((user_options->attack_mode == ATTACK_MODE_STRAIGHT) || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION))
  {
    if (has_rule_file == true)
    {
      return GUESS_MODE_STRAIGHT_STDIN_RULES_FILE;
    }
    if (has_rule_gen == true)
    {
      return GUESS_MODE_STRAIGHT_STDIN_RULES_GEN;
    }
    return GUESS_MODE_STRAIGHT_STDIN;
  }

  if (user_options->attack_mode == ATTACK_MODE_BF)
  {
    if (has_mask_cs == true)
    {
      return GUESS_MODE_MASK_CS;
    }
    return GUESS_MODE_MASK;
  }

  // -a 12 reads its base words through a feed the way -a 6 and -a 7 do, so the feed test above does
  // not claim it, and it is not one of the two older hybrids either. Without a label of its own the
  // status display has nothing to print for it at all.

  if (user_options->attack_mode == ATTACK_MODE_HYBRID)
  {
    // -a 1, -a 6 and -a 7 run as -a 12 layouts but they are still what the user typed, and the labels
    // they had are part of what a script or a tutorial reading the status expects to see. So the mode
    // the user asked for names them, not the one that runs.

    if (user_options->attack_mode_typed == ATTACK_MODE_COMBI)
    {
      // Both sides are wordlists here, so the label says which of them the base word comes from. The
      // roles are swapped when the second one turned out to be the bigger, and that is the same thing
      // COMBINATOR_MODE_BASE_RIGHT used to say.

      const combinator_ctx_t *combinator_ctx = hashcat_ctx->combinator_ctx;

      if (combinator_ctx->roles_swapped == true)
      {
        return GUESS_MODE_COMBINATOR_BASE_RIGHT;
      }
      return GUESS_MODE_COMBINATOR_BASE_LEFT;
    }

    if (user_options->attack_mode_typed == ATTACK_MODE_HYBRID1)
    {
      if (has_mask_cs == true)
      {
        return GUESS_MODE_HYBRID1_CS;
      }
      return GUESS_MODE_HYBRID1;
    }

    if (user_options->attack_mode_typed == ATTACK_MODE_HYBRID2)
    {
      if (has_mask_cs == true)
      {
        return GUESS_MODE_HYBRID2_CS;
      }
      return GUESS_MODE_HYBRID2;
    }

    // A ?q names a second wordlist and the mask does not say which, so that shape has a label of its
    // own and the display names it beside the mask.

    if (user_options_extra->hybrid_q == true)
    {
      if (has_mask_cs == true)
      {
        return GUESS_MODE_HYBRID_Q_CS;
      }
      return GUESS_MODE_HYBRID_Q;
    }

    if (has_mask_cs == true)
    {
      return GUESS_MODE_HYBRID_CS;
    }
    return GUESS_MODE_HYBRID;
  }

  return GUESS_MODE_NONE;
}

// How far into the keyspace the work has got, as the furthest point any device has finished. That is
// deliberately not the restore point: the restore point is the prefix EVERY device is past, so with
// several devices working separate ranges it trails behind, and it is what makes a resume safe rather
// than what tells a user where the run is.

static u128 status_get_words_cur_furthest (const hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;
  const status_ctx_t  *status_ctx  = hashcat_ctx->status_ctx;

  u128 words_cur = status_ctx->words_cur;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    const hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    words_cur = MAX (words_cur, device_param->words_done);
  }

  return words_cur;
}

// Name the source a feed has reached. Every attack mode reading through a feed shows this, and -a 7 is
// the one that shows it as Guess.Mod rather than Guess.Base, because there the word is the right hand
// side of the candidate and the mask is the left.

static char *status_get_guess_feed (const hashcat_ctx_t *hashcat_ctx)
{
  const generic_ctx_t *generic_ctx = &hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE];

  const generic_global_ctx_t *global_ctx = &generic_ctx->global_ctx;

  // A feed made of several sources says which one the run has reached, because naming only the first
  // of eighteen wordlists tells the user nothing about where the attack is. This is the same thing
  // Guess.Queue said when several dictionaries were several attacks.
  //
  // The position is the furthest any device has reached, not the restore point. Devices work
  // separate ranges at the same time, so the restore point is the contiguous prefix all of them are
  // past, which lags a long way behind the file actually being read and can sit at zero for a whole
  // run. Asking where the work has got to answers the question the user is asking.

  if (global_ctx->segments_cnt > 1)
  {
    const u128 words_cur = status_get_base_word (hashcat_ctx, status_get_words_cur_furthest (hashcat_ctx));

    u64 segment_idx = 0;

    for (u64 i = 0; i < global_ctx->segments_cnt; i++)
    {
      if (global_ctx->segment_first[i] > words_cur) break;

      segment_idx = i;
    }

    char buf[HCBUFSIZ_TINY];

    snprintf (buf, sizeof (buf), "[%" PRIu64 "/%" PRIu64 "] %s", segment_idx + 1, global_ctx->segments_cnt, global_ctx->segment_names[segment_idx]);

    char *guess_base = strdup (buf);

    return guess_base;
  }

  // The mask feed is named by the mask its round is walking. global_init () runs before the first round
  // has picked one, and --increment or a mask file moves on to another mask every round.

  if (mask_feed_kind (hashcat_ctx->user_options) == MASK_FEED_MASK)
  {
    const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

    if (mask_ctx->mask != NULL) return strdup (mask_ctx->mask);
  }

  // a feed that named itself during global_init () gets to say what it is generating from. One
  // that did not is named by the plugin the user asked for.

  if (global_ctx->guess_base[0] != 0) return strdup (global_ctx->guess_base);

  if (generic_ctx->plugin_name) return strdup (generic_ctx->plugin_name);

  return NULL;
}

// The mask the way the user wrote it. A mask that -a 6 or -a 7 was rewritten into carries a ?w the
// user never typed, put there by mask_append_final () at the end the marker policy names, so it comes
// back off before the mask is shown.

// Whether -a 7 is running the arrangement that puts the mask in front of the base word, which is what
// the optimized kernel builds. Guess.Base names the left hand side of the candidate and for -a 7 that
// is the mask, so this is the one arrangement where the mask answers for Guess.Base and the wordlist
// moves to Guess.Mod. status_display () decides which way round to print the two the same way, so the
// answers below have to be selected on the same test and not on where the base words happen to be read.

static bool status_guess_mask_first (const hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->attack_mode_typed != ATTACK_MODE_HYBRID2) return false;

  return (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL) != 0;
}

static char *status_get_guess_mask (const hashcat_ctx_t *hashcat_ctx)
{
  const mask_ctx_t     *mask_ctx     = hashcat_ctx->mask_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (mask_ctx->mask == NULL) return NULL;

  char *mask = strdup (mask_ctx->mask);

  if (mask == NULL) return NULL;

  const size_t mask_len = strlen (mask);

  if (mask_len < 2) return mask;

  if (user_options->marker_policy == MARKER_POLICY_PREFIX_W)
  {
    memmove (mask, mask + 2, mask_len - 1);
  }
  else if (user_options->marker_policy == MARKER_POLICY_SUFFIX_W)
  {
    mask[mask_len - 2] = 0;
  }

  return mask;
}

char *status_get_guess_base (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  // -a 7 puts the mask on the left of the candidate and the word on the right, and Guess.Base names the
  // left hand side. So it keeps answering with the mask whatever the base words are read through.

  if (status_guess_mask_first (hashcat_ctx) == true)
  {
    return status_get_guess_mask (hashcat_ctx);
  }

  if (user_options_extra->base_source == BASE_SOURCE_FEED)
  {
    return status_get_guess_feed (hashcat_ctx);
  }

  if (user_options->attack_mode == ATTACK_MODE_BF)
  {
    const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

    return strdup (mask_ctx->mask);
  }

  // Only reachable when the mask is the base word source, because every other -a 12 was claimed by
  // the feed shortcut above. That is the arrangement -a 7 has under a pure kernel, so it answers the
  // same way: the wordlist here and the mask in Guess.Mod.

  if (user_options->attack_mode == ATTACK_MODE_HYBRID)
  {
    const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;

    return strdup (straight_ctx->dict);
  }

  return NULL;
}

int status_get_guess_base_offset (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  // -a 7 puts the mask on the left of the candidate and the word on the right, and Guess.Base names the
  // left hand side. So it keeps answering with the mask whatever the base words are read through.

  if (status_guess_mask_first (hashcat_ctx) == true)
  {
    const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

    return mask_ctx->masks_pos + 1;
  }

  if (user_options_extra->base_source == BASE_SOURCE_FEED)
  {
    // The mask feed runs a round per mask, the way -a 3 does, so the queue is the queue of masks.

    if (mask_feed_kind (user_options) == MASK_FEED_MASK)
    {
      const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

      return mask_ctx->masks_pos + 1;
    }

    // A feed handed every source at once is one entry in the queue, and it says where inside itself the
    // run has reached with its own segments instead. A feed scoped to one source per round is a real
    // queue of rounds, and the round is the position in it, so those fall through to the answer below.

    if (user_options_extra->base_scope == BASE_SCOPE_ALL_SOURCES) return 1;
  }

  if ((user_options->attack_mode == ATTACK_MODE_STRAIGHT) || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION))
  {
    const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;

    return straight_ctx->dicts_pos + 1;
  }

  if (user_options->attack_mode == ATTACK_MODE_BF)
  {
    const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

    return mask_ctx->masks_pos + 1;
  }

  if (user_options->attack_mode == ATTACK_MODE_HYBRID)
  {
    const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;

    return straight_ctx->dicts_pos + 1;
  }

  return 0;
}

int status_get_guess_base_count (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  // -a 7 puts the mask on the left of the candidate and the word on the right, and Guess.Base names the
  // left hand side. So it keeps answering with the mask whatever the base words are read through.

  if (status_guess_mask_first (hashcat_ctx) == true)
  {
    const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

    return mask_ctx->masks_cnt;
  }

  if (user_options_extra->base_source == BASE_SOURCE_FEED)
  {
    if (mask_feed_kind (user_options) == MASK_FEED_MASK)
    {
      const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

      return mask_ctx->masks_cnt;
    }

    // A feed handed every source at once is one entry in the queue, and it says where inside itself the
    // run has reached with its own segments instead. A feed scoped to one source per round is a real
    // queue of rounds, and the round is the position in it, so those fall through to the answer below.

    if (user_options_extra->base_scope == BASE_SCOPE_ALL_SOURCES) return 1;
  }

  if ((user_options->attack_mode == ATTACK_MODE_STRAIGHT) || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION))
  {
    const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;

    // a pipe is one source, and it is not in the dictionary list

    if (user_options_extra->wordlist_mode == WL_MODE_STDIN) return 1;

    return straight_ctx->dicts_cnt;
  }

  if (user_options->attack_mode == ATTACK_MODE_BF)
  {
    const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

    return mask_ctx->masks_cnt;
  }

  if (user_options->attack_mode == ATTACK_MODE_HYBRID)
  {
    const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;

    return straight_ctx->dicts_cnt;
  }

  return 0;
}

double status_get_guess_base_percent (const hashcat_ctx_t *hashcat_ctx)
{
  const int guess_base_offset = status_get_guess_base_offset (hashcat_ctx);
  const int guess_base_count  = status_get_guess_base_count (hashcat_ctx);

  if (guess_base_count == 0) return 0;

  return ((double) guess_base_offset / (double) guess_base_count) * 100;
}

// The wordlist a ?q names, or nothing when the mask has no ?q. Guess.Mod is the mask, and the mask
// does not say which wordlist the ?q reads, so this is the only place its name reaches the display.

char *status_get_guess_mod_q (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options_extra->hybrid_q == false) return NULL;

  const generic_ctx_t *generic_ctx = &hashcat_ctx->generic_ctx[GENERIC_ROLE_AMP];

  if (generic_ctx->workv == NULL) return NULL;

  return strdup (generic_ctx->workv[generic_ctx->workc - 1]);
}

char *status_get_guess_mod (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if ((user_options->attack_mode == ATTACK_MODE_STRAIGHT) || (user_options->attack_mode == ATTACK_MODE_GENERIC) || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION))
  {
    return status_get_rules_file (hashcat_ctx);
  }

  if (user_options->attack_mode == ATTACK_MODE_BF)
  {

  }

  if (user_options->attack_mode == ATTACK_MODE_HYBRID)
  {
    // -a 7 names the mask in Guess.Base, so what is left for Guess.Mod is where the words come from.

    if (status_guess_mask_first (hashcat_ctx) == true)
    {
      if (user_options_extra->base_source == BASE_SOURCE_FEED) return status_get_guess_feed (hashcat_ctx);

      const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;

      return strdup (straight_ctx->dict);
    }

    // -a 1 has no mask of its own. The ?w?q it runs as was written by the alias and both of its sides
    // are wordlists, so the one that is not the base word source is what Guess.Mod names.

    if (user_options->attack_mode_typed == ATTACK_MODE_COMBI)
    {
      return status_get_guess_mod_q (hashcat_ctx);
    }

    return status_get_guess_mask (hashcat_ctx);
  }

  return NULL;
}

int status_get_guess_mod_offset (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if ((user_options->attack_mode == ATTACK_MODE_STRAIGHT) || (user_options->attack_mode == ATTACK_MODE_GENERIC) || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION))
  {
    return 1;
  }

  if (user_options->attack_mode == ATTACK_MODE_BF)
  {
    return 1;
  }

  if (user_options->attack_mode == ATTACK_MODE_HYBRID)
  {
    // -a 7 with the mask in Guess.Base counts wordlists here rather than masks, and a feed is one
    // entry however many sources it was handed.

    if (status_guess_mask_first (hashcat_ctx) == true)
    {
      if (user_options_extra->base_source == BASE_SOURCE_FEED) return 1;

      const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;

      return straight_ctx->dicts_pos + 1;
    }

    const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

    return mask_ctx->masks_pos + 1;
  }

  return 0;
}

int status_get_guess_mod_count (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if ((user_options->attack_mode == ATTACK_MODE_STRAIGHT) || (user_options->attack_mode == ATTACK_MODE_GENERIC) || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION))
  {
    return 1;
  }

  if (user_options->attack_mode == ATTACK_MODE_BF)
  {
    return 1;
  }

  if (user_options->attack_mode == ATTACK_MODE_HYBRID)
  {
    // -a 7 with the mask in Guess.Base counts wordlists here rather than masks, and a feed is one
    // entry however many sources it was handed.

    if (status_guess_mask_first (hashcat_ctx) == true)
    {
      if (user_options_extra->base_source == BASE_SOURCE_FEED) return 1;

      const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;

      return straight_ctx->dicts_cnt;
    }

    const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

    return mask_ctx->masks_cnt;
  }

  return 0;
}

double status_get_guess_mod_percent (const hashcat_ctx_t *hashcat_ctx)
{
  const int guess_mod_offset = status_get_guess_mod_offset (hashcat_ctx);
  const int guess_mod_count  = status_get_guess_mod_count  (hashcat_ctx);

  if (guess_mod_count == 0) return 0;

  return ((double) guess_mod_offset / (double) guess_mod_count) * 100;
}

char *status_get_guess_charset (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  const char *custom_charset_1 = user_options->custom_charset_1;
  const char *custom_charset_2 = user_options->custom_charset_2;
  const char *custom_charset_3 = user_options->custom_charset_3;
  const char *custom_charset_4 = user_options->custom_charset_4;
  const char *custom_charset_5 = user_options->custom_charset_5;
  const char *custom_charset_6 = user_options->custom_charset_6;
  const char *custom_charset_7 = user_options->custom_charset_7;
  const char *custom_charset_8 = user_options->custom_charset_8;

  if ((custom_charset_1 != NULL) || (custom_charset_2 != NULL) || (custom_charset_3 != NULL) || (custom_charset_4 != NULL) || (custom_charset_5 != NULL) || (custom_charset_6 != NULL) || (custom_charset_7 != NULL) || (custom_charset_8 != NULL))
  {
    char *tmp_buf;

    if (custom_charset_1 == NULL) custom_charset_1 = "N/A";
    if (custom_charset_2 == NULL) custom_charset_2 = "N/A";
    if (custom_charset_3 == NULL) custom_charset_3 = "N/A";
    if (custom_charset_4 == NULL) custom_charset_4 = "N/A";
    if (custom_charset_5 == NULL) custom_charset_5 = "N/A";
    if (custom_charset_6 == NULL) custom_charset_6 = "N/A";
    if (custom_charset_7 == NULL) custom_charset_7 = "N/A";
    if (custom_charset_8 == NULL) custom_charset_8 = "N/A";

    hc_asprintf (&tmp_buf, "-1 %s, -2 %s, -3 %s, -4 %s, -5 %s, -6 %s, -7 %s, -8 %s", custom_charset_1, custom_charset_2, custom_charset_3, custom_charset_4, custom_charset_5, custom_charset_6, custom_charset_7, custom_charset_8);

    return tmp_buf;
  }

  return NULL;
}

u32 status_get_guess_rules_count (const hashcat_ctx_t *hashcat_ctx)
{
  const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (straight_ctx == NULL) return 0;

  if ((user_options->rp_files_cnt == 0) && (user_options->rp_gen == 0)) return 0;

  return straight_ctx->kernel_rules_cnt;
}

int status_get_guess_mask_length (const hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const mask_ctx_t     *mask_ctx     = hashcat_ctx->mask_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (mask_ctx == NULL) return -1;

  if (mask_ctx->mask == NULL) return -1;

  // mp_get_length counts every ?x pair as one character, but ?w and ?q are positions rather than
  // charsets and contribute nothing to the mask. css_cnt is what the mask actually produces.

  if (user_options->attack_mode == ATTACK_MODE_HYBRID) return (int) mask_ctx->css_cnt;

  return mp_get_length (mask_ctx->mask, hashconfig->opts_type);
}

char *status_get_guess_candidates_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const backend_ctx_t        *backend_ctx        = hashcat_ctx->backend_ctx;
  const status_ctx_t         *status_ctx         = hashcat_ctx->status_ctx;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;
  const pubkey_ctx_t         *pubkey_ctx         = hashcat_ctx->pubkey_ctx;

  if (status_ctx->accessible == false) return NULL;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  char *display = (char *) hcmalloc (HCBUFSIZ_TINY);

  if ((device_param->skipped == true) || (device_param->skipped_warning == true))
  {
    snprintf (display, HCBUFSIZ_TINY, "[Skipped]");

    return display;
  }

  if (status_get_idle_dev (hashcat_ctx, backend_devices_idx) == true)
  {
    snprintf (display, HCBUFSIZ_TINY, "[Idle]");

    return display;
  }

  if (user_options_extra->attack_kern == ATTACK_KERN_BF)
  {
    snprintf (display, HCBUFSIZ_TINY, "[Generating]");
  }
  else
  {
    snprintf (display, HCBUFSIZ_TINY, "[Copying]");
  }

  if ((device_param->outerloop_left == 0) || (device_param->innerloop_left == 0)) return display;

  // Under --encrypt-with-pubkey the operator must not see candidate material either: as the
  // keyspace is walked the correct candidate passes through this display like any other, so
  // showing the range would hand over what the encryption is there to withhold.

  if (pubkey_ctx->enabled == true)
  {
    snprintf (display, HCBUFSIZ_TINY, "[Protected]");

    return display;
  }

  // The ends of the batch, in the order the feed produced it. A length sort renumbers the work items,
  // so slot 0 is then the shortest candidate rather than the first one and this field stops saying
  // where in the wordlist the run has got to. The sort noted where the two ends went.

  const bool sorted = (device_param->pws_sort_cnt == device_param->outerloop_left);

  const u64 outerloop_first = (sorted == true) ? device_param->pws_sort_head : 0;
  const u64 outerloop_last  = (sorted == true) ? device_param->pws_sort_tail : device_param->outerloop_left - 1;

  const u64 innerloop_first = 0;
  const u64 innerloop_last  = device_param->innerloop_left - 1;

  plain_t plain1 = { outerloop_first, innerloop_first, 0, 0, 0, 0, 0 };
  plain_t plain2 = { outerloop_last,  innerloop_last,  0, 0, 0, 0, 0 };

  // build_plain returns up to PW_MAX * 2 bytes for a combinator candidate, and hexifying doubles it
  // again, so both buffers have to hold twice the longest candidate plus the terminator.
  //
  // exec_hexify stops reading at PW_MAX * 2, which build_plain never exceeds. The terminator goes where
  // exec_hexify says it stopped rather than where the whole candidate would have ended, because the
  // bytes in between would never have been written.

  u32 plain_buf1[((PW_MAX * 2 * 2) / 4) + 2] = { 0 };
  u32 plain_buf2[((PW_MAX * 2 * 2) / 4) + 2] = { 0 };

  u8 *plain_ptr1 = (u8 *) plain_buf1;
  u8 *plain_ptr2 = (u8 *) plain_buf2;

  int plain_len1 = 0;
  int plain_len2 = 0;

  // A batch can end while this reads it, and then a candidate cannot be built. The line keeps saying
  // what the device is doing rather than showing two empty candidates.

  const int rc1 = build_plain ((hashcat_ctx_t *) hashcat_ctx, device_param, &plain1, plain_buf1, &plain_len1);
  const int rc2 = build_plain ((hashcat_ctx_t *) hashcat_ctx, device_param, &plain2, plain_buf2, &plain_len2);

  if ((rc1 == -1) || (rc2 == -1)) return display;

  const bool always_ascii = (hashconfig->opts_type & OPTS_TYPE_PT_ALWAYS_ASCII) ? true : false;

  const bool need_hex1 = need_hexify (plain_ptr1, plain_len1, 0, always_ascii);
  const bool need_hex2 = need_hexify (plain_ptr2, plain_len2, 0, always_ascii);

  if((need_hex1 == true) || (need_hex2 == true))
  {
    // Right candidate needs to be $HEX-ed
    if(need_hex1 == false)
    {
      const size_t hex_len2 = exec_hexify (plain_ptr2, plain_len2, plain_ptr2);

      plain_ptr1[plain_len1] = 0;
      plain_ptr2[hex_len2]   = 0;

      snprintf (display, HCBUFSIZ_TINY, "%s -> $HEX[%s]", plain_ptr1, plain_ptr2);
    }
    // Left candidate needs to be $HEX-ed
    else if(need_hex2 == false)
    {
      const size_t hex_len1 = exec_hexify (plain_ptr1, plain_len1, plain_ptr1);

      plain_ptr1[hex_len1]   = 0;
      plain_ptr2[plain_len2] = 0;

      snprintf (display, HCBUFSIZ_TINY, "$HEX[%s] -> %s", plain_ptr1, plain_ptr2);
    }
    // Both candidates need to be $HEX-ed
    else {
      const size_t hex_len1 = exec_hexify (plain_ptr1, plain_len1, plain_ptr1);
      const size_t hex_len2 = exec_hexify (plain_ptr2, plain_len2, plain_ptr2);

      plain_ptr1[hex_len1] = 0;
      plain_ptr2[hex_len2] = 0;

      snprintf (display, HCBUFSIZ_TINY, "$HEX[%s] -> $HEX[%s]", plain_ptr1, plain_ptr2);
    }
  }
  // Neither candidate needs to be $HEX-ed
  else
  {
    plain_ptr1[plain_len1] = 0;
    plain_ptr2[plain_len2] = 0;

    snprintf (display, HCBUFSIZ_TINY, "%s -> %s", plain_ptr1, plain_ptr2);
  }
  return display;
}

u32 status_get_digests_done (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  return hashes->digests_done;
}

u32 status_get_digests_done_pot (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  return hashes->digests_done_pot;
}

u32 status_get_digests_done_zero (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  return hashes->digests_done_zero;
}

u32 status_get_digests_done_new (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  return hashes->digests_done_new;
}

// The cracks of the current queue item, a mask or a wordlist out of several. They are counted from
// the new cracks, so a hash removed by the outfile check directory belongs to no attack.

u32 status_get_digests_done_attack (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t     *hashes     = hashcat_ctx->hashes;
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  const u32 digests_done_attack = hashes->digests_done_new - status_ctx->attack_digests_done_new;

  return digests_done_attack;
}

u32 status_get_digests_cnt (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  return hashes->digests_cnt;
}

double status_get_digests_percent (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  if (hashes->digests_cnt == 0) return 0;

  return ((double) hashes->digests_done / (double) hashes->digests_cnt) * 100;
}

double status_get_digests_percent_new (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  if (hashes->digests_cnt == 0) return 0;

  return ((double) hashes->digests_done_new / (double) hashes->digests_cnt) * 100;
}

double status_get_digests_percent_attack (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  if (hashes->digests_cnt == 0) return 0;

  const double digests_percent_attack = ((double) status_get_digests_done_attack (hashcat_ctx) / (double) hashes->digests_cnt) * 100;

  return digests_percent_attack;
}

u32 status_get_salts_done (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  return hashes->salts_done;
}

// How many amplifiers the run applies to each base word, and how many iterations the current salt
// costs. Both are what the per device positions on the Restore.Sub line count towards, so the line
// above prints them and the rows underneath stay short.

u64 status_get_amplifier_cnt (const hashcat_ctx_t *hashcat_ctx)
{
  const combinator_ctx_t     *combinator_ctx     = hashcat_ctx->combinator_ctx;
  const mask_ctx_t           *mask_ctx           = hashcat_ctx->mask_ctx;
  const straight_ctx_t       *straight_ctx       = hashcat_ctx->straight_ctx;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT) return straight_ctx->kernel_rules_cnt;
  if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)    return combinator_ctx->combs_cnt;
  if (user_options_extra->attack_kern == ATTACK_KERN_BF)       return mask_ctx->bfs_cnt;

  return 1;
}

// A run position as a position in the feed's own keyspace, for everything that compares it with where
// the feed's sources begin. --slow-candidates expands the amplifier on the host, so there a position
// counts the candidates of every base word. The hybrid feed counts its words and not its mask, which
// each round multiplies in, so there a position counts every mask value of each word.

u128 status_get_base_word (const hashcat_ctx_t *hashcat_ctx, const u128 pos)
{
  u128 word = pos;

  if (hashcat_ctx->user_options->slow_candidates == true)
  {
    const u64 amplifier = status_get_amplifier_cnt (hashcat_ctx);

    if (amplifier > 1) word /= amplifier;
  }

  if (mask_feed_kind (hashcat_ctx->user_options) == MASK_FEED_HYBRID)
  {
    const u128 mask_cnt = hashcat_ctx->mask_ctx->feed_keyspace;

    if (mask_cnt > 1) word /= mask_cnt;
  }

  return word;
}

// and back, the run position of the first candidate at a position of the feed's own keyspace

u128 status_get_base_pos (const hashcat_ctx_t *hashcat_ctx, const u128 word)
{
  u128 pos = word;

  if (mask_feed_kind (hashcat_ctx->user_options) == MASK_FEED_HYBRID)
  {
    const u128 mask_cnt = hashcat_ctx->mask_ctx->feed_keyspace;

    if (mask_cnt > 1) pos *= mask_cnt;
  }

  if (hashcat_ctx->user_options->slow_candidates == true)
  {
    const u64 amplifier = status_get_amplifier_cnt (hashcat_ctx);

    if (amplifier > 1) pos *= amplifier;
  }

  return pos;
}

u32 status_get_iteration_cnt (const hashcat_ctx_t *hashcat_ctx, const int salt_pos)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  if (hashes->salts_buf == NULL) return 0;
  if (salt_pos < 0) return 0;
  if (salt_pos >= (int) hashes->salts_cnt) return 0;

  return hashes->salts_buf[salt_pos].salt_iter;
}

u32 status_get_salts_cnt (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  return hashes->salts_cnt;
}

double status_get_salts_percent (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  if (hashes->salts_cnt == 0) return 0;

  return ((double) hashes->salts_done / (double) hashes->salts_cnt) * 100;
}

double status_get_msec_running (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  double msec_running = hc_timer_get (status_ctx->timer_running);

  return msec_running;
}

double status_get_msec_paused (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  double msec_paused = status_ctx->msec_paused;

  if (status_ctx->devices_status == STATUS_PAUSED)
  {
    double msec_paused_tmp = hc_timer_get (status_ctx->timer_paused);

    msec_paused += msec_paused_tmp;
  }

  return msec_paused;
}

double status_get_msec_real (const hashcat_ctx_t *hashcat_ctx)
{
  const double msec_running = status_get_msec_running (hashcat_ctx);
  const double msec_paused  = status_get_msec_paused  (hashcat_ctx);

  const double msec_real = msec_running - msec_paused;

  return msec_real;
}

char *status_get_time_started_absolute (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  const time_t time_start = status_ctx->runtime_start;

  char buf[32] = { 0 };

  char *start = ctime_r (&time_start, buf);

  const size_t start_len = strlen (start);

  if (start[start_len - 1] == '\n') start[start_len - 1] = 0;
  if (start[start_len - 2] == '\r') start[start_len - 2] = 0;

  return strdup (start);
}

char *status_get_time_started_relative (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  time_t time_now;

  time (&time_now);

  const time_t time_start = status_ctx->runtime_start;

  time_t sec_run = time_now - time_start;

  struct tm *tmp;
  struct tm  tm;

  tmp = gmtime_r (&sec_run, &tm);

  char *display_run = (char *) hcmalloc (HCBUFSIZ_TINY);

  format_timer_display (tmp, display_run, HCBUFSIZ_TINY);

  return display_run;
}

// --stdin-count counts lines, and a line is a base word, so it is amplified the way every other base
// word count is. Both multiplications are checked because the count is whatever the user typed, and
// a wrapped total would read as a percentage rather than as no hint at all. They are made in 128 bits,
// as the keyspace they stand in for is, so a hint times the rules and the salts can pass 2^64.

static u128 status_get_stdin_count_words (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options_extra->wordlist_mode != WL_MODE_STDIN) return 0;

  if (user_options->stdin_count_chgd == false) return 0;

  const u64 amplifier = user_options_extra_amplifier ((hashcat_ctx_t *) hashcat_ctx);

  if (overflow_check_u128_mul (user_options->stdin_count, amplifier) == true) return 0;

  const u128 stdin_count_words = (u128) user_options->stdin_count * amplifier;

  return stdin_count_words;
}

static u128 status_get_stdin_count_end (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  const u128 stdin_count_words = status_get_stdin_count_words (hashcat_ctx);

  if (stdin_count_words == 0) return 0;

  if (overflow_check_u128_mul (stdin_count_words, hashes->salts_cnt) == true) return 0;

  const u128 stdin_count_end = stdin_count_words * hashes->salts_cnt;

  // A --skip at or past the hint leaves nothing to measure against, and the figures relative to the
  // skip would wrap.

  if (stdin_count_end <= status_get_progress_skip (hashcat_ctx)) return 0;

  return stdin_count_end;
}

bool status_get_stdin_count_exceeded (const hashcat_ctx_t *hashcat_ctx)
{
  const u128 stdin_count_end = status_get_stdin_count_end (hashcat_ctx);

  if (stdin_count_end == 0) return false;

  // Strictly greater, so that a stream of exactly --stdin-count lines can reach 100%.

  const bool exceeded = (status_get_progress_cur (hashcat_ctx) > stdin_count_end);

  return exceeded;
}

// What the first base_words base words are worth on the device, as the run addresses them.
// user_options_extra_base_cands () answers that for every caller that books a position, and this file
// once carried three hand-rolled copies of it. The PCFG arm had to be added to each of the three
// separately.

static u128 status_candidates_per_salt (const hashcat_ctx_t *hashcat_ctx, const u128 base_words, bool *overflow)
{
  const u128 candidates = user_options_extra_base_cands ((hashcat_ctx_t *) hashcat_ctx, base_words, overflow);

  return candidates;
}

// How far the salt furthest along has got, in candidates from the start of the keyspace. Salts are
// worked side by side over the same candidates and a cracked salt stops counting, so the count of the
// one in front is how much of the stream has been through the devices.

static u128 status_progress_lead_per_salt (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t     *hashes     = hashcat_ctx->hashes;
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  u128 lead = 0;

  for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
  {
    const u128 all = status_ctx->words_progress_done[salt_pos]
                   + status_ctx->words_progress_rejected[salt_pos]
                   + status_ctx->words_progress_restored[salt_pos];

    lead = MAX (lead, all);
  }

  return lead;
}

// The candidates a --limit window holds for one salt on the device engine, measured from the run.
//
// The engine books each launch at what its cells really held, but the limit counts base words, and the
// mean cell that would turn one into the other is the mean of the whole keyspace. A window is rarely
// that mean. The first million base words of the default grammar average 4829 candidates against a
// mean of 2740, so a run passed its own total a little over half way through and showed 100% from
// there on, while the time left wrapped to the Next Big Bang. The first billion average 2475, and
// that run ended Exhausted at 90%.
//
// So the window is sized by the candidates done over the base words they came from. The furthest
// point a device has finished cannot pass the end of the window, so the size never falls below what
// has been done, and it is exact once the window is. The skip comes off at the mean cell, because that
// is what the progress passed over was booked at. Zero means there is nothing to measure, and the
// caller falls back to the mean cell.

static u128 status_window_measured (const hashcat_ctx_t *hashcat_ctx, const u128 window_end)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  const u128 window_start = MIN (status_ctx->words_skip, window_end);

  const u128 furthest = MIN (status_get_words_cur_furthest (hashcat_ctx), window_end);

  if (window_start >= furthest) return 0;

  bool overflow = false;

  const u128 skipped = status_candidates_per_salt (hashcat_ctx, window_start, &overflow);

  if (overflow == true) return 0;

  const u128 lead = status_progress_lead_per_salt (hashcat_ctx);

  if (skipped >= lead) return 0;

  const u128 done_cnt   = lead - skipped;
  const u128 done_words = furthest - window_start;
  const u128 all_words  = window_end - window_start;

  if (overflow_check_u128_mul (done_cnt, all_words) == true) return 0;

  const u128 window_cnt = (done_cnt * all_words) / done_words;

  if (overflow_check_u128_add (skipped, window_cnt) == true) return 0;

  const u128 measured = skipped + window_cnt;

  return measured;
}

// The keyspace one salt is measured against, in candidates. Without --limit that is words_cnt, which
// counts candidates already, and KEYSPACE_UNSIZED there is how a producer says it cannot count itself.
// A --stdin-count hint is not a keyspace, and each caller puts that where it belongs for itself.

static u128 status_end_per_salt (const hashcat_ctx_t *hashcat_ctx, bool *overflow)
{
  const status_ctx_t         *status_ctx         = hashcat_ctx->status_ctx;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (status_ctx->words_limit)
  {
    const u128 base_words = MIN (status_ctx->words_limit, status_ctx->words_base);

    // A feed that counts its own cells sizes the window exactly, so only the others are measured.

    const bool exact = user_options_extra_base_cands_exact (hashcat_ctx);

    if ((user_options_extra->attack_kern == ATTACK_KERN_PCFG) && (exact == false))
    {
      const u128 measured = status_window_measured (hashcat_ctx, base_words);

      if (measured > 0) return measured;
    }

    const u128 candidates = status_candidates_per_salt (hashcat_ctx, base_words, overflow);

    return candidates;
  }

  if (status_ctx->words_cnt == KEYSPACE_UNSIZED) return 0;

  return status_ctx->words_cnt;
}

// What --skip leaves out, for one salt, in candidates.

static u128 status_skip_per_salt (const hashcat_ctx_t *hashcat_ctx, bool *overflow)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  if (status_ctx->words_skip == 0) return 0;

  const u128 base_words = MIN (status_ctx->words_skip, status_ctx->words_base);

  const u128 candidates = status_candidates_per_salt (hashcat_ctx, base_words, overflow);

  return candidates;
}

// Progress counts one candidate per salt, so a per salt figure becomes a whole run figure here. A per
// salt keyspace fits the keyspace type, because a mask that does not fit is refused in mpsp.c and a
// product that does not fit is unsized. The salt count can still take the whole run past 2^128.
//
// -a 9 is the exception. Word N is the guess for salt N and nothing else, so its figure is whole
// already.

static u128 status_salts_mul (const hashcat_ctx_t *hashcat_ctx, const u128 per_salt, bool *overflow)
{
  const hashes_t       *hashes       = hashcat_ctx->hashes;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION) return per_salt;

  if (overflow_check_u128_mul (per_salt, hashes->salts_cnt) == true) *overflow = true;

  const u128 whole = per_salt * hashes->salts_cnt;

  return whole;
}

// The total a run is measured against, less what --skip takes off each salt before the salt count
// goes on. A skip of zero gives the whole total, which is what status_get_progress_end () reports,
// and the real skip gives the figure the status view shows.
//
// Taking it off per salt is the point. A whole run total can overflow where what is left after a skip
// does not. Subtracting two figures that have each already wrapped is right only while their
// difference fits, and nothing downstream can tell when it stopped being right.

static u128 status_progress_end_less (const hashcat_ctx_t *hashcat_ctx, const u128 skip_per_salt, bool *overflow)
{
  const status_ctx_t         *status_ctx         = hashcat_ctx->status_ctx;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  u128 per_salt = 0;

  // -a 9 splitting its own hash file runs its phases as one attack, so the progress it counts is the
  // whole run and the total it is measured against has to be the whole run too.
  //
  // It used to multiply this phase by the number of phases, which was right while a phase was one word
  // position and every one of them was the same size. Phases are not: running a rule list over every
  // hash is a thousand times the work of trying the words alone, and the grammar phase has no end at
  // all. Multiplying therefore made a finished phase read as a fraction of itself.
  //
  // The total is everything sized so far instead, which is what words_walk_cnt already holds. It is not
  // known in full at the start, because sizing a phase means opening it and the grammar phase takes
  // seconds to load, so it grows when a phase opens. What that buys is a progress that never resets and
  // never goes backwards, and a percentage that is honest about the work hashcat has actually measured.
  //
  // --limit is left alone. It is refused for more than one phase, so where it applies there is only one
  // phase and the two answers are the same anyway.
  //
  // A queue holding a phase that cannot be sized leaves the sum unsized, and then there is no
  // denominator to give. Zero is how the rest of this file says that, and the progress line prints the
  // count on its own, which is what every attack hashcat cannot size already does.

  if ((user_options_extra->association_autosplit == true) && (status_ctx->words_limit == 0))
  {
    per_salt = (status_ctx->words_walk_cnt == KEYSPACE_UNSIZED) ? 0 : status_ctx->words_walk_cnt;
  }

  // A pipe cannot say how long it is, so --stdin-count says it instead. The hint is only shown, never
  // handed to dispatch, which reads the pipe to its end whatever it says. Once the pipe has given more
  // than that, the hint was wrong and the progress is the count on its own, as it is without one.

  else if (status_get_stdin_count_end (hashcat_ctx) > 0)
  {
    per_salt = (status_get_stdin_count_exceeded (hashcat_ctx) == true) ? 0 : status_get_stdin_count_words (hashcat_ctx);
  }

  // Only the keyspace answer can overflow when the salt count goes on, so only this arm reports it.
  // The two above are figures of their own and each has been checked where it was made.

  else
  {
    per_salt = status_end_per_salt (hashcat_ctx, overflow);
  }

  const u128 left_per_salt = (per_salt >= skip_per_salt) ? (per_salt - skip_per_salt) : 0;

  const u128 progress_end = status_salts_mul (hashcat_ctx, left_per_salt, overflow);

  return progress_end;
}

// The figure the status view shows, and whether it fit. The total and the estimate want the same
// answer, and the estimate also wants to know which kind of missing it is.

static u128 status_end_relative_skip (const hashcat_ctx_t *hashcat_ctx, bool *overflow)
{
  const u128 skip_per_salt = status_skip_per_salt (hashcat_ctx, overflow);

  const u128 relative = status_progress_end_less (hashcat_ctx, skip_per_salt, overflow);

  return relative;
}

// An estimate at or past the age of the universe is shown as the Next Big Bang and needs no figure of
// its own. Every value below that fits a u64, and a 64-bit time_t through it. A 32-bit time_t holds 68
// years, and a longer estimate there is held at ETA_SEC_UNMEASURABLE rather than wrapped. The seconds
// are worked out as a double, because a u64 of milliseconds runs out at about 585 million years.

static time_t status_msec_to_sec (const double msec)
{
  const double sec_f = msec / 1000;

  if (sec_f >= ETA_SEC_BIG_BANG) return ETA_SEC_UNMEASURABLE;

  if ((sizeof (time_t) < 8) && (sec_f >= (double) INT32_MAX)) return ETA_SEC_UNMEASURABLE;

  const u64 sec_u64 = (u64) sec_f;

  const time_t sec = (time_t) sec_u64;

  return sec;
}

time_t status_get_sec_etc (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t         *status_ctx         = hashcat_ctx->status_ctx;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  time_t sec_etc = 0;

  // A pipe is estimated only against --stdin-count. --limit gives it a denominator as well, but never
  // gave it an estimate, and that stays as it was. A pipe that ran dry short of the hint is finished,
  // and a finished run has no time left.

  const bool stdin_count = ((user_options_extra->wordlist_mode == WL_MODE_STDIN) && (user_options->stdin_count_chgd == true) && (status_ctx->devices_status != STATUS_EXHAUSTED));

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC) || (stdin_count == true))
  {
    if (status_ctx->devices_status != STATUS_CRACKED)
    {
      const u128 progress_cur_relative_skip = status_get_progress_cur_relative_skip (hashcat_ctx);

      bool overflow = false;

      const u128 progress_end_relative_skip = status_end_relative_skip (hashcat_ctx, &overflow);

      const u128 progress_ignore = status_get_progress_ignore (hashcat_ctx);

      const double hashes_msec_all = status_get_hashes_msec_all (hashcat_ctx);

      // The two reasons a total can be missing want opposite estimates. A pipe cannot say how long it
      // is, so there is nothing to estimate and zero is the answer. A total that overflowed is the
      // other way round: the figure is missing because more candidates are left than the type holds,
      // and zero there would read as a run about to finish. --bypass-eta compares this, so zero also
      // stopped it dropping the one queue item it was set for.

      if ((overflow == true) && (hashes_msec_all > 0)) return ETA_SEC_UNMEASURABLE;

      if ((progress_end_relative_skip) > 0 && (hashes_msec_all > 0))
      {
        // A total behind the work done is an estimate that came up short. The device engine still makes
        // one after --skip or a restore without --limit when its feed cannot count its own cells,
        // because the part passed over is then booked at the mean cell. No time left can be told from
        // it, and the subtraction would wrap to a figure past the age of the universe.

        if (progress_cur_relative_skip >= progress_end_relative_skip) return 0;

        const u128 progress_left_relative_skip = progress_end_relative_skip - progress_cur_relative_skip;

        // The work ignored can be more than the work left, and there is then no estimate to give.

        if (progress_ignore > progress_left_relative_skip) return 0;

        const double msec_left_f = (double) (progress_left_relative_skip - progress_ignore) / hashes_msec_all;

        sec_etc = status_msec_to_sec (msec_left_f);
      }
    }
  }

  return sec_etc;
}

u128 status_get_queue_keyspace (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t     *hashes     = hashcat_ctx->hashes;
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  // Zero and KEYSPACE_UNSIZED are how mask_ctx_queue_keyspace () says there is no answer: no queue
  // of masks, or a sum that did not fit.

  if (status_ctx->words_queue_cnt == 0) return 0;
  if (status_ctx->words_queue_cnt == KEYSPACE_UNSIZED) return 0;

  // Progress counts one candidate per salt, so the total the queue is measured against counts them
  // too.

  if (overflow_check_u128_mul (status_ctx->words_queue_cnt, hashes->salts_cnt) == true) return 0;

  const u128 queue_keyspace = status_ctx->words_queue_cnt * hashes->salts_cnt;

  return queue_keyspace;
}

u128 status_get_queue_progress_done (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t     *hashes     = hashcat_ctx->hashes;
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  if (status_get_queue_keyspace (hashcat_ctx) == 0) return 0;

  // words_walk_cnt is every round sized so far, the one in progress included. Taking that round
  // back out and adding what of it has actually run gives the queue-wide counterpart of
  // status_get_progress_cur ().

  u128 words_prev = 0;

  if ((status_ctx->words_walk_cnt != KEYSPACE_UNSIZED) && (status_ctx->words_cnt != KEYSPACE_UNSIZED))
  {
    if (status_ctx->words_walk_cnt >= status_ctx->words_cnt)
    {
      words_prev = status_ctx->words_walk_cnt - status_ctx->words_cnt;
    }
  }

  u128 queue_done = status_get_progress_cur (hashcat_ctx);

  if (overflow_check_u128_mul (words_prev, hashes->salts_cnt) == false)
  {
    const u128 prev_cnt = words_prev * hashes->salts_cnt;

    if (overflow_check_u128_add (queue_done, prev_cnt) == false)
    {
      queue_done += prev_cnt;
    }
  }

  return queue_done;
}

time_t status_get_sec_etc_queue (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  time_t sec_etc = 0;

  const u128 queue_keyspace = status_get_queue_keyspace (hashcat_ctx);

  if (queue_keyspace > 0)
  {
    if (status_ctx->devices_status != STATUS_CRACKED)
    {
      const u128 queue_done = status_get_queue_progress_done (hashcat_ctx);

      const double hashes_msec_all = status_get_hashes_msec_all (hashcat_ctx);

      if ((queue_keyspace > queue_done) && (hashes_msec_all > 0))
      {
        const u128 queue_left = queue_keyspace - queue_done;

        // A cracked salt is skipped for the rest of the round in progress and for every round after
        // it, so its work comes out of the estimate the way status_get_progress_ignore () leaves it
        // out of Time.Estimated. The rounds after the one in progress are sized per salt, and each
        // cracked salt takes their whole keyspace with it.

        u128 progress_ignore = status_get_progress_ignore (hashcat_ctx);

        const hashes_t   *hashes   = hashcat_ctx->hashes;
        const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

        if ((mask_ctx->masks_prefix_cnt != NULL) && (mask_ctx->masks_pos + 1 < mask_ctx->masks_cnt))
        {
          const u32 cracked_cnt = hashes->salts_done;

          if (cracked_cnt > 0)
          {
            // The prefix sums were sized once at init, so this is a plain read, safe on the
            // status thread.

            const u128 prefix_cnt = mask_ctx->masks_prefix_cnt[mask_ctx->masks_pos + 1];

            if ((prefix_cnt != KEYSPACE_UNSIZED) && (status_ctx->words_queue_cnt >= prefix_cnt))
            {
              const u128 rounds_left_cnt = status_ctx->words_queue_cnt - prefix_cnt;

              if (overflow_check_u128_mul (rounds_left_cnt, cracked_cnt) == false)
              {
                const u128 queue_ignore = rounds_left_cnt * cracked_cnt;

                if (overflow_check_u128_add (progress_ignore, queue_ignore) == false)
                {
                  progress_ignore += queue_ignore;
                }
              }
            }
          }
        }

        // The same salt ordering caveat as Time.Estimated: a live salt can pass the ignored work of
        // a cracked one, and then there is no estimate to give.

        if (progress_ignore > queue_left) return 0;

        const double msec_left_f = (double) (queue_left - progress_ignore) / hashes_msec_all;

        sec_etc = status_msec_to_sec (msec_left_f);
      }
    }
  }

  return sec_etc;
}

static char *status_format_time_estimated_absolute (const time_t sec_etc)
{
  time_t now;
  time (&now);

  char buf[32] = { 0 };

  char *etc;

  if ((double) sec_etc >= ETA_SEC_BIG_BANG)
  {
    etc = (char *) ETA_ABSOLUTE_MAX_EXCEEDED;
  }
  else if ((double) sec_etc >= ETA_SEC_CENTURY)
  {
    etc = (char *) ETA_ABSOLUTE_CENTURY;
  }
  else if ((sizeof (time_t) < 8) && (sec_etc > (INT32_MAX - now)))
  {
    // A 32-bit time_t ends in January 2038, so a later date takes the century marker early, the
    // estimates held at ETA_SEC_UNMEASURABLE among them.

    etc = (char *) ETA_ABSOLUTE_CENTURY;
  }
  else if (overflow_check_u64_add (now, sec_etc) == true)
  {
    etc = (char *) ETA_ABSOLUTE_CENTURY;
  }
  else
  {
    time_t end = now + sec_etc;

    etc = ctime_r (&end, buf);

    if (etc == NULL) etc = (char *) ETA_ABSOLUTE_CENTURY;
  }

  const size_t etc_len = strlen (etc);

  if (etc[etc_len - 1] == '\n') etc[etc_len - 1] = 0;
  if (etc[etc_len - 2] == '\r') etc[etc_len - 2] = 0;

  return strdup (etc);
}

char *status_get_time_estimated_absolute (const hashcat_ctx_t *hashcat_ctx)
{
  const time_t sec_etc = status_get_sec_etc (hashcat_ctx);

  char *etc = status_format_time_estimated_absolute (sec_etc);

  return etc;
}

char *status_get_time_estimated_absolute_queue (const hashcat_ctx_t *hashcat_ctx)
{
  const time_t sec_etc = status_get_sec_etc_queue (hashcat_ctx);

  char *etc = status_format_time_estimated_absolute (sec_etc);

  return etc;
}

static char *status_format_time_estimated_relative (const hashcat_ctx_t *hashcat_ctx, const time_t sec_etc)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  char *display = (char *) hcmalloc (HCBUFSIZ_TINY);

  // On a 64-bit time_t ETA_SEC_UNMEASURABLE is the Big Bang marker. On a 32-bit one it is every
  // estimate of 68 years or more, and the century marker is the one it takes early.

  if ((double) sec_etc >= ETA_SEC_BIG_BANG)
  {
    snprintf (display, HCBUFSIZ_TINY, "%s", ETA_RELATIVE_MAX_EXCEEDED);
  }
  else if (((double) sec_etc >= ETA_SEC_CENTURY) || (sec_etc >= ETA_SEC_UNMEASURABLE))
  {
    snprintf (display, HCBUFSIZ_TINY, "%s", ETA_RELATIVE_CENTURY);
  }
  else
  {
    struct tm  tm;
    struct tm *tmp = gmtime_r (&sec_etc, &tm);

    if (tmp == NULL) snprintf (display, HCBUFSIZ_TINY, "%s", ETA_RELATIVE_CENTURY);
    else             format_timer_display (tmp, display, HCBUFSIZ_TINY);
  }

  if (user_options->runtime > 0)
  {
    const int runtime_left = get_runtime_left (hashcat_ctx);

    char *tmp_display = strdup (display);

    if (runtime_left > 0)
    {
      time_t sec_left = runtime_left;

      struct tm *tmp_left;
      struct tm  tm_left;

      tmp_left = gmtime_r (&sec_left, &tm_left);

      char *display_left = (char *) hcmalloc (HCBUFSIZ_TINY);

      format_timer_display (tmp_left, display_left, HCBUFSIZ_TINY);

      snprintf (display, HCBUFSIZ_TINY, "%s; Runtime limited: %s", tmp_display, display_left);

      hcfree (display_left);
    }
    else
    {
      snprintf (display, HCBUFSIZ_TINY, "%s; Runtime limit exceeded", tmp_display);
    }

    hcfree (tmp_display);
  }

  return display;
}

char *status_get_time_estimated_relative (const hashcat_ctx_t *hashcat_ctx)
{
  const time_t sec_etc = status_get_sec_etc (hashcat_ctx);

  char *display = status_format_time_estimated_relative (hashcat_ctx, sec_etc);

  return display;
}

char *status_get_time_estimated_relative_queue (const hashcat_ctx_t *hashcat_ctx)
{
  const time_t sec_etc = status_get_sec_etc_queue (hashcat_ctx);

  char *display = status_format_time_estimated_relative (hashcat_ctx, sec_etc);

  return display;
}

u128 status_get_restore_point (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  const u128 restore_point = status_ctx->words_cur;

  return restore_point;
}

u128 status_get_restore_total (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  // A pipe's words_base is the unknown keyspace. The hint counts the same base words the restore
  // point does, so under --stdin-count it is the total.

  const u128 restore_total = (status_get_stdin_count_end (hashcat_ctx) > 0) ? user_options->stdin_count : status_ctx->words_base;

  return restore_total;
}

double status_get_restore_percent (const hashcat_ctx_t *hashcat_ctx)
{
  double restore_percent = 0;

  const u128 restore_point = status_get_restore_point (hashcat_ctx);
  const u128 restore_total = status_get_restore_total (hashcat_ctx);

  if (restore_total > 0)
  {
    restore_percent = ((double) restore_point / (double) restore_total) * 100;
  }

  return restore_percent;
}

int status_get_progress_mode (const hashcat_ctx_t *hashcat_ctx)
{
  const u128 progress_end_relative_skip = status_get_progress_end_relative_skip (hashcat_ctx);

  if (progress_end_relative_skip > 0)
  {
    return PROGRESS_MODE_KEYSPACE_KNOWN;
  }
  return PROGRESS_MODE_KEYSPACE_UNKNOWN;
}

double status_get_progress_finished_percent (const hashcat_ctx_t *hashcat_ctx)
{
  const u128 progress_cur_relative_skip = status_get_progress_cur_relative_skip (hashcat_ctx);
  const u128 progress_end_relative_skip = status_get_progress_end_relative_skip (hashcat_ctx);

  double progress_finished_percent = 0;

  if (progress_end_relative_skip > 0)
  {
    progress_finished_percent = ((double) progress_cur_relative_skip / (double) progress_end_relative_skip) * 100;
  }

  return progress_finished_percent;
}

u128 status_get_progress_done (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t     *hashes     = hashcat_ctx->hashes;
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  u128 progress_done = 0;

  for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
  {
    progress_done += status_ctx->words_progress_done[salt_pos];
  }

  return progress_done;
}

u128 status_get_progress_rejected (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t     *hashes     = hashcat_ctx->hashes;
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  u128 progress_rejected = 0;

  for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
  {
    progress_rejected += status_ctx->words_progress_rejected[salt_pos];
  }

  return progress_rejected;
}

#ifdef WITH_BRAIN
u128 status_get_brain_rejects_attacks (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  return status_ctx->brain_rejects_attacks;
}

u64 status_get_brain_rejects_hashes (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  return status_ctx->brain_rejects_hashes;
}
#endif

u64 status_get_mask_rejects (const hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  return status_ctx->mask_rejects;
}

double status_get_progress_rejected_percent (const hashcat_ctx_t *hashcat_ctx)
{
  // The status line prints this percentage next to the fraction it belongs to, and that fraction is
  // measured against the work this run was asked for. Measuring the percentage against the whole
  // keyspace instead made the two disagree as soon as --skip left anything out.

  const u128 progress_cur_relative_skip = status_get_progress_cur_relative_skip (hashcat_ctx);
  const u128 progress_rejected          = status_get_progress_rejected          (hashcat_ctx);

  double percent_rejected = 0;

  if (progress_cur_relative_skip)
  {
    percent_rejected = ((double) (progress_rejected) / (double) progress_cur_relative_skip) * 100;
  }

  return percent_rejected;
}

u128 status_get_progress_restored (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t     *hashes     = hashcat_ctx->hashes;
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  u128 progress_restored = 0;

  for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
  {
    progress_restored += status_ctx->words_progress_restored[salt_pos];
  }

  return progress_restored;
}

u128 status_get_progress_cur (const hashcat_ctx_t *hashcat_ctx)
{
  const u128 progress_done     = status_get_progress_done     (hashcat_ctx);
  const u128 progress_rejected = status_get_progress_rejected (hashcat_ctx);
  const u128 progress_restored = status_get_progress_restored (hashcat_ctx);

  const u128 progress_cur = progress_done + progress_rejected + progress_restored;

  return progress_cur;
}

u128 status_get_progress_ignore (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t       *hashes       = hashcat_ctx->hashes;
  const status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
  {
    // we have no salt based skips in this attack mode
    // ?? words_progress_restored[]

    return 0;
  }

  // Per salt, so the salt count never goes on and this figure cannot overflow. What it is summed into
  // below is bounded by the total, so once that reports no answer the sum is never read.

  bool overflow = false;

  u128 words_cnt = status_end_per_salt (hashcat_ctx, &overflow);

  // A pipe has no words_cnt, so what is left of a cracked salt would be counted down from zero and
  // wrap. The hint stands in for it. A --limit answers before the hint does, which is what the order
  // here used to say by overwriting.

  if ((status_ctx->words_limit == 0) && (status_get_stdin_count_end (hashcat_ctx) > 0)) words_cnt = status_get_stdin_count_words (hashcat_ctx);

  // Important for ETA only

  u128 progress_ignore = 0;

  for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
  {
    if (hashes->salts_shown[salt_pos] == 1)
    {
      const u128 all = status_ctx->words_progress_done[salt_pos]
                     + status_ctx->words_progress_rejected[salt_pos]
                     + status_ctx->words_progress_restored[salt_pos];

      // The total can be an estimate a salt is already past, and nothing of that salt is left then.

      const u128 left = (words_cnt > all) ? (words_cnt - all) : 0;

      progress_ignore += left;
    }
  }

  return progress_ignore;
}

u128 status_get_progress_end (const hashcat_ctx_t *hashcat_ctx)
{
  bool overflow = false;

  u128 progress_end = status_progress_end_less (hashcat_ctx, 0, &overflow);

  // Zero is how this file says a figure has no answer, and status_get_progress_mode () reports an
  // unknown keyspace for it rather than a wrapped total with a percentage taken from it.

  if (overflow == true) progress_end = 0;

  return progress_end;
}

u128 status_get_progress_skip (const hashcat_ctx_t *hashcat_ctx)
{
  // This one is allowed to wrap and the flag is ignored on purpose. The status view only ever shows
  // the skip taken off a counter built the same way, and that subtraction is exact however far either
  // side wrapped. Reporting no answer here would throw away a figure the counter gets right.

  bool overflow = false;

  const u128 skip_per_salt = status_skip_per_salt (hashcat_ctx, &overflow);

  const u128 progress_skip = status_salts_mul (hashcat_ctx, skip_per_salt, &overflow);

  return progress_skip;
}

u128 status_get_progress_cur_relative_skip (const hashcat_ctx_t *hashcat_ctx)
{
  const u128 progress_skip = status_get_progress_skip (hashcat_ctx);
  const u128 progress_cur  = status_get_progress_cur  (hashcat_ctx);

  u128 progress_cur_relative_skip = 0;

  if (progress_cur > 0)
  {
    progress_cur_relative_skip = progress_cur - progress_skip;
  }

  return progress_cur_relative_skip;
}

u128 status_get_progress_end_relative_skip (const hashcat_ctx_t *hashcat_ctx)
{
  // Taking the skip off while both are still candidates for one salt, before the salt count goes on,
  // is what makes this exact. A remainder that fits the type is reported whether or not the whole
  // keyspace does, and only a remainder that does not fit has no answer.

  bool overflow = false;

  u128 progress_end_relative_skip = status_end_relative_skip (hashcat_ctx, &overflow);

  if (overflow == true) progress_end_relative_skip = 0;

  return progress_end_relative_skip;
}

double status_get_hashes_msec_all (const hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  double hashes_all_msec = 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hashes_all_msec += status_get_hashes_msec_dev (hashcat_ctx, backend_devices_idx);
  }

  return hashes_all_msec;
}

double status_get_hashes_msec_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  u64    speed_cnt  = 0;
  double speed_msec = 0;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  // An idle device's last speed would otherwise count towards Speed.#* and Time.Estimated.

  if (status_get_idle_dev (hashcat_ctx, backend_devices_idx) == true) return 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    const u32 speed_pos = MAX (device_param->speed_pos, 1);

    for (u32 i = 0; i < speed_pos; i++)
    {
      speed_cnt  += device_param->speed_cnt[i];
      speed_msec += device_param->speed_msec[i];
    }

    speed_cnt  /= speed_pos;
    speed_msec /= speed_pos;
  }

  double hashes_dev_msec = 0;

  if (speed_msec > 0)
  {
    hashes_dev_msec = (double) speed_cnt / speed_msec;
  }

  return hashes_dev_msec;
}

// How close to the fastest launch of a run another launch has to be to count towards the figure a
// benchmark prints.

#define BENCHMARK_SLOT_FRACTION 0.98

// A benchmark measures only its own launches, not the startup and autotune in front of them, which
// is why it does not use the function above. The launches are not alike: the one that starts a chunk
// of base words also pays about seven percent for preparing it, so a figure taken from a single
// launch depends on where the keyspace happens to end. Pooling the launches that ran within the
// fraction above of the fastest one keeps that out of the figure, and drops a launch that something
// else on the device interrupted along with it.

double status_get_hashes_msec_dev_benchmark (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  u64    speed_cnt  = 0;
  double speed_msec = 0;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    const u32 speed_pos = MAX (device_param->speed_pos, 1);

    double rate_best = 0;

    for (u32 i = 0; i < speed_pos; i++)
    {
      if (device_param->speed_msec[i] <= 0) continue;

      const double rate = (double) device_param->speed_cnt[i] / device_param->speed_msec[i];

      rate_best = MAX (rate_best, rate);
    }

    // The fastest launches stand for the device when every launch does the same work, as with the one
    // hash of the benchmark. The salts of a list take turns in the speed ring and can cost different
    // amounts, so there the fastest launches are only the cheapest salts, and every launch counts. A
    // device that tests many salts in one launch runs every launch at the same rate, whatever the size
    // of its group of salts.

    const bool salts_take_turns = (salts_in_turn (hashcat_ctx) > 1) && (device_param->salt_sweep == false);

    const double rate_floor = (salts_take_turns == true) ? 0 : rate_best * BENCHMARK_SLOT_FRACTION;

    for (u32 i = 0; i < speed_pos; i++)
    {
      if (device_param->speed_msec[i] <= 0) continue;

      const double rate = (double) device_param->speed_cnt[i] / device_param->speed_msec[i];

      if (rate < rate_floor) continue;

      speed_cnt  += device_param->speed_cnt[i];
      speed_msec += device_param->speed_msec[i];
    }
  }

  double hashes_dev_msec = 0;

  if (speed_msec > 0)
  {
    hashes_dev_msec = (double) speed_cnt / speed_msec;
  }

  return hashes_dev_msec;
}

double status_get_exec_msec_all (const hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  double exec_all_msec = 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    exec_all_msec += status_get_exec_msec_dev (hashcat_ctx, backend_devices_idx);
  }

  return exec_all_msec;
}

double status_get_exec_msec_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  double exec_dev_msec = 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    exec_dev_msec = get_avg_exec_time (device_param, EXEC_CACHE);
  }

  return exec_dev_msec;
}

char *status_get_speed_sec_all (const hashcat_ctx_t *hashcat_ctx)
{
  const double hashes_msec_all = status_get_hashes_msec_all (hashcat_ctx);

  char *display = (char *) hcmalloc (HCBUFSIZ_TINY);

  format_speed_display (hashes_msec_all * 1000, display, HCBUFSIZ_TINY);

  return display;
}

char *status_get_speed_sec_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const double hashes_msec_dev = status_get_hashes_msec_dev (hashcat_ctx, backend_devices_idx);

  char *display = (char *) hcmalloc (HCBUFSIZ_TINY);

  format_speed_display (hashes_msec_dev * 1000, display, HCBUFSIZ_TINY);

  return display;
}

// The cracks inside a trailing window, summed off the per second history. A slot whose second falls
// outside the window is either older than it or was never written, and reads as nothing either way,
// so a window shorter than the run needs no special case and neither does a run shorter than the
// window: before a minute has passed the minute count is everything cracked so far, which is what a
// count over the last minute means.

static int cpt_cur (const hashcat_ctx_t *hashcat_ctx, const time_t window)
{
  const cpt_ctx_t    *cpt_ctx    = hashcat_ctx->cpt_ctx;
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  if (status_ctx->accessible == false) return 0;

  // cpt_ctx_init () leaves the buffer out in identify mode and in the other modes that crack nothing

  if (cpt_ctx->enabled == false) return 0;

  const time_t now = time (NULL);

  int cracked = 0;

  for (int i = 0; i < CPT_SECONDS; i++)
  {
    if ((cpt_ctx->cpt_buf[i].timestamp + window) > now) cracked += (int) cpt_ctx->cpt_buf[i].cracked;
  }

  return cracked;
}

int status_get_cpt_cur_min (const hashcat_ctx_t *hashcat_ctx)
{
  const int cracked = cpt_cur (hashcat_ctx, 60);

  return cracked;
}

int status_get_cpt_cur_hour (const hashcat_ctx_t *hashcat_ctx)
{
  const int cracked = cpt_cur (hashcat_ctx, 60 * 60);

  return cracked;
}

int status_get_cpt_cur_day (const hashcat_ctx_t *hashcat_ctx)
{
  const int cracked = cpt_cur (hashcat_ctx, 60 * 60 * 24);

  return cracked;
}

double status_get_cpt_avg_min (const hashcat_ctx_t *hashcat_ctx)
{
  const cpt_ctx_t *cpt_ctx = hashcat_ctx->cpt_ctx;

  const double msec_real = status_get_msec_real (hashcat_ctx);

  const double min_real = (msec_real / 1000) / 60;

  double cpt_avg_min = 0;

  if (min_real > 1)
  {
    cpt_avg_min = (double) cpt_ctx->cpt_total / min_real;
  }

  return cpt_avg_min;
}

double status_get_cpt_avg_hour (const hashcat_ctx_t *hashcat_ctx)
{
  const cpt_ctx_t *cpt_ctx = hashcat_ctx->cpt_ctx;

  const double msec_real = status_get_msec_real (hashcat_ctx);

  const double hour_real = (msec_real / 1000) / (60 * 60);

  double cpt_avg_hour = 0;

  if (hour_real > 1)
  {
    cpt_avg_hour = (double) cpt_ctx->cpt_total / hour_real;
  }

  return cpt_avg_hour;
}

double status_get_cpt_avg_day (const hashcat_ctx_t *hashcat_ctx)
{
  const cpt_ctx_t *cpt_ctx = hashcat_ctx->cpt_ctx;

  const double msec_real = status_get_msec_real (hashcat_ctx);

  const double day_real = (msec_real / 1000) / (60 * 60 * 24);

  double cpt_avg_day = 0;

  if (day_real > 1)
  {
    cpt_avg_day = (double) cpt_ctx->cpt_total / day_real;
  }

  return cpt_avg_day;
}

// Fit what is still to find against the candidates spent, as a number this attack never reaches plus
// a power law falling onto it:
//
//   M(g) = never + A g^-beta
//
// With never fixed the rest is a straight line in log space, log (M - never) = log A - beta log g,
// so never is the only thing gridded and the line behind it is solved in closed form. The error is
// measured in digests rather than in logs, so the grid compares candidates in the unit the answer is
// read in.
//
// Both coordinates come off counters hashcat already keeps exactly, so there is nothing to smooth
// and no rate to difference. Differencing is what makes a rate too noisy to read: on an RTX 4090
// measuring example0.hash, consecutive five second rates swung by an order of magnitude while the
// cumulative pairs they were taken from carried no scatter at all.
//
// Nothing here is tuned. The fit decides for itself how much data it needs, which floor to settle
// on and whether either answer is worth printing, all out of the scatter of the points about the
// line. A threshold written into the source would be a guess about runs nobody has made yet.

typedef struct curve_line
{
  // The line itself: the probit of the share against the logarithm of the candidates spent.

  double inter;
  double slope;

  // What the residuals say about it. s is the scatter of the points about the line, xbar and sxx
  // place the line's own span, and n is how many points carry it. Those four give the standard
  // error of anything read off the line, and that error grows with how far beyond the span the
  // question reaches, which is what makes a day ahead answerable later than a minute ahead.

  double s;
  double xbar;
  double sxx;
  double sse;

  int    n;

  bool   ok;

} curve_line_t;

// The share of the ever crackable digests found by a given point, as a normal distribution over the
// logarithm of the candidates spent. A password's position in a grammar's output is spread over
// orders of magnitude rather than over a range, which is why the logarithm is the variable that
// behaves. A distribution over it also has to end, and that is the part a power law gets wrong: a
// power law's remainder decays polynomially for ever, so an extrapolation keeps promising cracks
// after the measured runs have stopped delivering any. Fitted to the first minute of a run on
// example0.hash, a power law said 6178 digests by this time tomorrow and kept lowering that by
// hundreds as the data arrived, where this shape said 5507 and then moved by seven.
//
// Fitted exactly as the power law was. For a fixed floor the model is a straight line, this time
// against the probit of the share rather than the logarithm of the remainder, so the same closed
// form solves it and the same search finds the floor.

static double curve_ndtr (const double x)
{
  const double p = 0.5 * (1.0 + erf (x / sqrt (2.0)));

  return p;
}

// The probit, by Newton on the function above, whose derivative is the normal density and so is
// closed form. It runs until a step stops moving the answer, which is the arithmetic saying it is
// done rather than a tolerance written here. An approximation's coefficient table would be a page
// of constants in the source whatever their provenance, so there is none.

static double curve_ndtri (const double p)
{
  const double pi = acos (-1.0);

  double x = 0;

  for (int i = 0; i < 64; i++)
  {
    const double pdf = exp (-0.5 * x * x) / sqrt (2.0 * pi);

    if (pdf <= 0.0) break;

    const double step = (curve_ndtr (x) - p) / pdf;

    const double next = x - step;

    if (next == x) break;

    x = next;
  }

  return x;
}

// The straight line through the probit of the share against log (progress), by least squares, which
// is the one fit that also says how far the points lie from it. Answers ok false when there is no
// line to speak of: too few points to have a residual at all, a span of candidates too short to
// separate a rising share from a flat one, or a share that has not moved, which fits every floor
// perfectly with a slope made of rounding dust.

static void curve_solve (const cpt_ctx_t *cpt_ctx, const u32 never, curve_line_t *out)
{
  out->ok = false;

  if (cpt_ctx->curve_total <= never) return;

  // The digests this attack can still reach, which is everything but the floor. The share is what
  // it has reached of that, so the floor being searched for moves the share of every point.

  const double amp = (double) (cpt_ctx->curve_total - never);

  double sum_x  = 0;
  double sum_y  = 0;
  double sum_xx = 0;
  double sum_xy = 0;
  double sum_yy = 0;

  int n = 0;

  for (int i = 0; i < cpt_ctx->curve_cnt; i++)
  {
    if (cpt_ctx->curve_buf[i].on_curve  == false) continue;
    if (cpt_ctx->curve_buf[i].progress  == 0)     continue;
    if (cpt_ctx->curve_buf[i].remaining <= never) continue;

    const double done = (double) (cpt_ctx->curve_total - cpt_ctx->curve_buf[i].remaining);

    const double share = done / amp;

    if (share <= 0.0) continue;
    if (share >= 1.0) continue;

    const double x = log ((double) cpt_ctx->curve_buf[i].progress);
    const double y = curve_ndtri (share);

    sum_x  += x;
    sum_y  += y;
    sum_xx += x * x;
    sum_xy += x * y;
    sum_yy += y * y;

    n++;
  }

  // Two parameters, and one point left over to measure the scatter with. Fewer than that is an
  // interpolation calling itself a fit, and it is the degrees of freedom saying so rather than a
  // sample count anyone chose.

  if (n < 3) return;

  const double xbar = sum_x / (double) n;
  const double ybar = sum_y / (double) n;

  const double sxx = sum_xx - ((double) n * xbar * xbar);
  const double syy = sum_yy - ((double) n * ybar * ybar);

  if (sxx <= 0) return;

  // A share that has not moved leaves syy at zero, give or take the last bits of the sums, and the
  // slope is then whatever those bits round to. A run restarted on a list an earlier one stripped
  // is exactly that case, and with the floor searched over a range rather than solved for, some of
  // the floors tried come out of the rounding with a slope of the right sign and a perfect fit. On
  // a 7900 XTX measuring example0.hash, 34 of the 64 floors an earlier version gridded did, and
  // the arbitrary winner had the line claiming one more digest by this time tomorrow. Asking
  // whether the share moved at all is what catches it, and it is the same quantity the scatter is
  // measured against.

  if (syy <= 0) return;

  const double sxy = sum_xy - ((double) n * xbar * ybar);

  const double slope = sxy / sxx;

  // The share can only grow as the candidates are spent. A fit that says otherwise is not this
  // curve.

  if (slope <= 0) return;

  const double inter = ybar - (slope * xbar);

  double sse = 0;

  for (int i = 0; i < cpt_ctx->curve_cnt; i++)
  {
    if (cpt_ctx->curve_buf[i].on_curve  == false) continue;
    if (cpt_ctx->curve_buf[i].progress  == 0)     continue;
    if (cpt_ctx->curve_buf[i].remaining <= never) continue;

    const double done = (double) (cpt_ctx->curve_total - cpt_ctx->curve_buf[i].remaining);

    const double share = done / amp;

    if (share <= 0.0) continue;
    if (share >= 1.0) continue;

    const double x = log ((double) cpt_ctx->curve_buf[i].progress);
    const double y = curve_ndtri (share);

    const double d = y - (inter + (slope * x));

    sse += d * d;
  }

  out->inter = inter;
  out->slope = slope;
  out->sse   = sse;
  out->s    = sqrt (sse / (double) (n - 2));
  out->xbar = xbar;
  out->sxx  = sxx;
  out->n    = n;
  out->ok   = true;
}

// The floor is the one number the line cannot solve for, so it is searched for. The residual is not
// a bowl: on a run whose recoveries pause for a while it has a second, worse dip near a floor of
// zero, and a search that only walks downhill falls into whichever one it starts above. A 7900 XTX
// measuring example0.hash did exactly that at 243 seconds, where the day column jumped from 5423
// to 6125 and the ceiling vanished, while an exhaustive grid over the same samples stayed at 5411.
//
// So the range is swept first and then refined. The sweep takes as many probes as there are points
// on the curve, because a floor cannot be resolved more finely than the data that has to tell it
// apart, and the refinement is a golden section inside the winning interval which stops when its
// bracket is under one digest.

static bool curve_floor (const cpt_ctx_t *cpt_ctx, const u32 top, u32 *best)
{
  const int probes = cpt_ctx->curve_cnt;

  if (probes < 1) return false;

  double  at   = 0;
  double  sse  = 0;
  bool    have = false;

  const double step = (double) top / (double) probes;

  for (int i = 0; i <= probes; i++)
  {
    const double try_at = (double) i * step;

    curve_line_t f;

    curve_solve (cpt_ctx, (u32) try_at, &f);

    if (f.ok == false) continue;

    if ((have == false) || (f.sse < sse))
    {
      at   = try_at;
      sse  = f.sse;
      have = true;
    }
  }

  if (have == false) return false;

  // The reciprocal of the golden ratio, which is what makes each step reuse one of the last step's
  // two probes. It is a property of the search, not a setting.

  const double gr = (sqrt (5.0) - 1.0) / 2.0;

  double lo = at - step;
  double hi = at + step;

  if (lo < 0) lo = 0;
  if (hi > (double) top) hi = (double) top;

  double c = hi - (gr * (hi - lo));
  double d = lo + (gr * (hi - lo));

  curve_line_t fc;
  curve_line_t fd;

  curve_solve (cpt_ctx, (u32) c, &fc);
  curve_solve (cpt_ctx, (u32) d, &fd);

  while ((hi - lo) > 1.0)
  {
    const bool c_better = (fc.ok == true) && ((fd.ok == false) || (fc.sse <= fd.sse));

    if (c_better == true)
    {
      hi = d;
      d  = c;
      fd = fc;
      c  = hi - (gr * (hi - lo));

      curve_solve (cpt_ctx, (u32) c, &fc);
    }
    else
    {
      lo = c;
      c  = d;
      fc = fd;
      d  = lo + (gr * (hi - lo));

      curve_solve (cpt_ctx, (u32) d, &fd);
    }
  }

  const double mid = (lo + hi) / 2.0;

  curve_line_t fm;

  curve_solve (cpt_ctx, (u32) mid, &fm);

  // The refinement only ever improves on the sweep's winner, and if it somehow cannot, the winner
  // stands.

  if ((fm.ok == true) && (fm.sse <= sse))
  {
    *best = (u32) mid;

    return true;
  }

  *best = (u32) at;

  return true;
}

// How wide the floor's answer really is: every floor whose fit is as good as the best one, allowing
// for the scatter the best one leaves. That is the standard one parameter likelihood band, so its
// width is the ceiling's error bar and nothing in it was picked. Bisecting outwards from the best
// floor finds each edge to one digest.

static u32 curve_floor_edge (const cpt_ctx_t *cpt_ctx, const u32 from, const u32 to, const double worst)
{
  u32 keep = from;

  u32 lo = from;
  u32 hi = to;

  while (true)
  {
    const u32 mid = lo + ((hi - lo) / 2);

    if (mid == lo) break;

    curve_line_t f;

    curve_solve (cpt_ctx, mid, &f);

    if ((f.ok == true) && (f.sse <= worst))
    {
      keep = mid;
      lo   = mid;
    }
    else
    {
      hi = mid;
    }
  }

  return keep;
}

// The fit as the status view reads it out of cpt_ctx. The search for the floor takes tens of passes
// over the points, so it fills one of these first, and status_curve_sample () publishes it whole.

typedef struct curve_fit
{
  u32    never;
  double inter;
  double slope;
  bool   have;

  double s;
  double xbar;
  double sxx;
  int    n;

  bool   bounded;

  u32    never_lo;
  u32    never_hi;

} curve_fit_t;

// Returns false when there is not enough curve to fit anything.

static bool curve_fit (const cpt_ctx_t *cpt_ctx, const u32 remaining, curve_fit_t *fit)
{
  memset (fit, 0, sizeof (curve_fit_t));

  if (remaining == 0) return false;

  u32 never = 0;

  if (curve_floor (cpt_ctx, remaining - 1, &never) == false) return false;

  curve_line_t f;

  curve_solve (cpt_ctx, never, &f);

  if (f.ok == false) return false;

  fit->never = never;
  fit->inter = f.inter;
  fit->slope = f.slope;
  fit->s     = f.s;
  fit->xbar  = f.xbar;
  fit->sxx   = f.sxx;
  fit->n     = f.n;
  fit->have  = true;

  // The band the floor could be anywhere in. One more parameter than the line costs one degree of
  // freedom, and a fit inside that much of the best one is a fit this data cannot tell apart from
  // it.
  //
  // There are two ways to end up with no band at all, and the band is the whole searched range in
  // both. Three points fit a three parameter model exactly, so there is no residual to hold a rival
  // floor against. And with more points the winner can still fit them exactly, which scales the band
  // to zero and has the fit claiming a precision the data cannot carry.

  if (f.n <= 3)
  {
    fit->never_lo = 0;
    fit->never_hi = remaining - 1;

    return true;
  }

  fit->never_lo = never;
  fit->never_hi = never;
  fit->bounded  = true;

  const double worst = f.sse * (1.0 + (1.0 / (double) (f.n - 3)));

  fit->never_hi = curve_floor_edge (cpt_ctx, never, remaining - 1, worst);

  // Downwards the same bisection runs with the ends swapped, so it is written out rather than
  // folded into one function with a direction flag.

  u32 lo = 0;
  u32 hi = never;

  fit->never_lo = never;

  while (true)
  {
    const u32 mid = lo + ((hi - lo) / 2);

    if (mid == lo) break;

    curve_line_t g;

    curve_solve (cpt_ctx, mid, &g);

    if ((g.ok == true) && (g.sse <= worst))
    {
      fit->never_lo = mid;

      hi = mid;
    }
    else
    {
      lo = mid;
    }
  }

  // The bisections resolve each edge to one digest, so a band that comes back with no width is one
  // where no other floor could be told from the winner. That is the exact fit above. A 7900 XTX did
  // it five seconds into a run on example0.hash: four points lay on one line for a floor of 2384,
  // the band around it was a single digest wide, and both lines then reported a list that stops at
  // 4110 digests against the 5386 it went on to reach.

  if (fit->never_lo >= fit->never_hi)
  {
    fit->never_lo = 0;
    fit->never_hi = remaining - 1;

    fit->bounded = false;
  }

  return true;
}

// A point every tick, thinned when the buffer fills. A tick is as fine as the timestamps go, and
// keeping every second point when it fills doubles the spacing while leaving both the span and the
// shape intact. There is no threshold on how much the candidate count must grow first: a span too
// short to fit over shows up as a wide standard error, which is the same test everything else here
// is decided by.

void status_curve_sample (hashcat_ctx_t *hashcat_ctx)
{
  cpt_ctx_t    *cpt_ctx    = hashcat_ctx->cpt_ctx;
  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  if (cpt_ctx->enabled == false) return;
  if (status_ctx->accessible == false) return;

  const u128 progress = status_get_progress_done (hashcat_ctx);

  if (progress == 0) return;

  if (cpt_ctx->curve_cnt > 0)
  {
    if (progress <= cpt_ctx->curve_buf[cpt_ctx->curve_cnt - 1].progress) return;
  }

  const u32 digests_cnt  = status_get_digests_cnt  (hashcat_ctx);
  const u32 digests_done = status_get_digests_done (hashcat_ctx);

  if (digests_done > digests_cnt) return;

  const u32 remaining = digests_cnt - digests_done;

  // A list carrying cracks in from a potfile is not on its curve until this run cracks one of its
  // own, because until then the remainder it reports was reached by candidates somebody else spent.

  const u32 digests_done_pot = status_get_digests_done_pot (hashcat_ctx);

  bool on_curve = true;

  if (digests_done_pot > 0)
  {
    if (digests_done <= digests_done_pot) on_curve = false;
  }

  const double msec_real = status_get_msec_real (hashcat_ctx);

  // The status view reads the points and the fit under mux_display, on the keypress thread and on the
  // main thread at the end of a round, so they change only under it as well. The search for the floor
  // takes tens of passes over the points, so the fit runs outside the lock and is published whole. A
  // view in the middle of the search would read a band of no width, which the rest of the search then
  // widens.

  hc_thread_mutex_lock (status_ctx->mux_display);

  if (cpt_ctx->curve_cnt == CURVE_SAMPLES)
  {
    for (int i = 0; i < (CURVE_SAMPLES / 2); i++)
    {
      cpt_ctx->curve_buf[i] = cpt_ctx->curve_buf[i * 2];
    }

    cpt_ctx->curve_cnt = CURVE_SAMPLES / 2;
  }

  cpt_ctx->curve_total = digests_cnt;

  cpt_ctx->curve_buf[cpt_ctx->curve_cnt].progress  = progress;
  cpt_ctx->curve_buf[cpt_ctx->curve_cnt].remaining = remaining;
  cpt_ctx->curve_buf[cpt_ctx->curve_cnt].msec_real = msec_real;
  cpt_ctx->curve_buf[cpt_ctx->curve_cnt].on_curve  = on_curve;

  cpt_ctx->curve_cnt++;

  const int curve_cnt = cpt_ctx->curve_cnt;

  hc_thread_mutex_unlock (status_ctx->mux_display);

  // Only this thread adds points, so the ones the fit reads hold still.

  curve_fit_t fit;

  curve_fit (cpt_ctx, remaining, &fit);

  hc_thread_mutex_lock (status_ctx->mux_display);

  // A round that started meanwhile has cleared the points, and this fit is of the round before it.

  if (cpt_ctx->curve_cnt == curve_cnt)
  {
    cpt_ctx->curve_never    = fit.never;
    cpt_ctx->curve_inter    = fit.inter;
    cpt_ctx->curve_slope    = fit.slope;
    cpt_ctx->curve_have     = fit.have;
    cpt_ctx->curve_s        = fit.s;
    cpt_ctx->curve_xbar     = fit.xbar;
    cpt_ctx->curve_sxx      = fit.sxx;
    cpt_ctx->curve_n        = fit.n;
    cpt_ctx->curve_bounded  = fit.bounded;
    cpt_ctx->curve_never_lo = fit.never_lo;
    cpt_ctx->curve_never_hi = fit.never_hi;
  }

  hc_thread_mutex_unlock (status_ctx->mux_display);
}

// The candidates a second the run has achieved, over its whole span. A window would be a choice of
// window, and the span is what the run has actually done. It lags a speed that is still climbing,
// which makes the conversion conservative, and the conversion is the only part of the outlook that
// knows about time at all.
//
// The span is measured on the clock of the attack, which stops while the run is paused. A pause
// spends no candidates, and on the wall clock it would lower the rate until the run had made up for it.

static double curve_rate (const cpt_ctx_t *cpt_ctx)
{
  if (cpt_ctx->curve_cnt < 2) return 0;

  const curve_point_t *first = &cpt_ctx->curve_buf[0];
  const curve_point_t *last  = &cpt_ctx->curve_buf[cpt_ctx->curve_cnt - 1];

  const double span = (last->msec_real - first->msec_real) / 1000;

  if (span <= 0) return 0;
  if (last->progress <= first->progress) return 0;

  const double rate = (double) (last->progress - first->progress) / span;

  return rate;
}

// What the run will have recovered after this many more seconds, and how wide that answer is. The
// width is the regression's own prediction standard error, which carries the scatter of the points
// and the leverage of asking about a point beyond their span. A day ahead is further beyond the span
// than an hour, so it earns a wider band from the same fit rather than from a rule about horizons.
//
// Answers zero when there is nothing worth saying, which the view reads as nothing to say. That
// covers a fit that has not happened, a fit that never bounded its floor, and a fit whose band is as
// wide as the gain it is claiming: a projection of thirty more digests give or take forty is not an
// outlook.

static u32 curve_project (const hashcat_ctx_t *hashcat_ctx, const time_t seconds)
{
  const cpt_ctx_t *cpt_ctx = hashcat_ctx->cpt_ctx;

  if (cpt_ctx->enabled == false) return 0;
  if (cpt_ctx->curve_have == false) return 0;
  if (cpt_ctx->curve_slope <= 0) return 0;
  if (cpt_ctx->curve_n < 3) return 0;

  // A share of the digests above the floor is not an answer when the search never bounded the floor
  // at all. An exact fit is that case: it admits no rival, so the band around it comes out with no
  // width and the whole searched range is the honest answer instead. A 7900 XTX did it five seconds
  // into a run on example0.hash, where four points lay on one line for a floor of 2384 and both
  // lines reported a list that stops at 4110 digests against the 5386 it went on to reach.
  //
  // A band that merely reaches zero is a different thing and is not refused. That was tried and
  // measured on other attack modes, where it reads as the floor being unresolved and is not: a
  // straight wordlist attack over a list of found passwords recovers 6479 of this list's 6494
  // digests, so a floor of zero is very nearly right there, and the projection off one lands within
  // 0.2 percent of the count the run exhausted at. Refusing those would cost a correct answer at
  // every tick of such a run.

  if (cpt_ctx->curve_bounded == false) return 0;

  const double rate = curve_rate (cpt_ctx);

  if (rate <= 0) return 0;

  const curve_point_t *last = &cpt_ctx->curve_buf[cpt_ctx->curve_cnt - 1];

  const double ahead = (double) last->progress + (rate * (double) seconds);

  const double x = log (ahead);

  const double d = x - cpt_ctx->curve_xbar;

  const double se = cpt_ctx->curve_s * sqrt (1.0 + (1.0 / (double) cpt_ctx->curve_n) + ((d * d) / cpt_ctx->curve_sxx));

  const double mid = cpt_ctx->curve_inter + (cpt_ctx->curve_slope * x);

  const u32 digests_cnt  = status_get_digests_cnt  (hashcat_ctx);
  const u32 digests_done = status_get_digests_done (hashcat_ctx);

  if (digests_cnt <= cpt_ctx->curve_never) return 0;

  const double amp = (double) (digests_cnt - cpt_ctx->curve_never);

  // The share is bounded by its own shape, so the band on it is too, and a band that would reach
  // past the floor cannot.

  const double done    = amp * curve_ndtr (mid);
  const double done_lo = amp * curve_ndtr (mid - se);
  const double done_hi = amp * curve_ndtr (mid + se);

  // A projection at or below what is already in hand is the fit disagreeing with the counters, and
  // the counters are the truth. It used to be raised to the recovered count, which reads as a
  // considered answer that the run is finished. Saying nothing is the honest form of not knowing.

  if (done <= (double) digests_done) return 0;

  const double gain = done - (double) digests_done;
  const double band = (done_hi - done_lo) / 2.0;

  if (gain <= band) return 0;

  const u32 out = (u32) done;

  return out;
}

int status_get_recovered_est_min (const hashcat_ctx_t *hashcat_ctx)
{
  const u32 est = curve_project (hashcat_ctx, 60);

  return (int) est;
}

int status_get_recovered_est_hour (const hashcat_ctx_t *hashcat_ctx)
{
  const u32 est = curve_project (hashcat_ctx, 60 * 60);

  return (int) est;
}

int status_get_recovered_est_day (const hashcat_ctx_t *hashcat_ctx)
{
  const u32 est = curve_project (hashcat_ctx, 60 * 60 * 24);

  return (int) est;
}

// Where this attack ends up if it runs forever, which is the floor the fit settled on read as a
// count of digests. It is reported only when the data can tell that floor apart from its
// neighbours: the band of floors the fit cannot distinguish has to be narrower than the gain the
// ceiling is claiming over what is already in hand. A band reaching down to no floor at all is the
// data saying it has not seen the bend yet.

u32 status_get_recovered_limit (const hashcat_ctx_t *hashcat_ctx)
{
  const cpt_ctx_t *cpt_ctx = hashcat_ctx->cpt_ctx;

  if (cpt_ctx->enabled == false) return 0;
  if (cpt_ctx->curve_have == false) return 0;
  if (cpt_ctx->curve_never == 0) return 0;
  if (cpt_ctx->curve_never_lo == 0) return 0;

  const u32 digests_cnt  = status_get_digests_cnt  (hashcat_ctx);
  const u32 digests_done = status_get_digests_done (hashcat_ctx);

  if (cpt_ctx->curve_never >= digests_cnt) return 0;

  const u32 limit = digests_cnt - cpt_ctx->curve_never;

  if (limit <= digests_done) return 0;

  const u32 gain = limit - digests_done;
  const u32 band = (cpt_ctx->curve_never_hi - cpt_ctx->curve_never_lo) / 2;

  if (gain <= band) return 0;

  return limit;
}

double status_get_recovered_limit_percent (const hashcat_ctx_t *hashcat_ctx)
{
  const u32 digests_cnt = status_get_digests_cnt (hashcat_ctx);

  if (digests_cnt == 0) return 0;

  const u32 recovered_limit = status_get_recovered_limit (hashcat_ctx);

  const double percent = ((double) recovered_limit / (double) digests_cnt) * 100;

  return percent;
}

// One projection of the Recovered/Time line. Zero is curve_project () saying it has nothing worth
// saying, which is not a forecast of no digests at all.

static void status_est_format (char *buf, const size_t buf_size, const int est)
{
  if (est > 0)
  {
    snprintf (buf, buf_size, "%d", est);

    return;
  }

  snprintf (buf, buf_size, "N/A");
}

char *status_get_cpt (const hashcat_ctx_t *hashcat_ctx)
{
  char *cpt;

  const int cpt_cur_min  = status_get_cpt_cur_min  (hashcat_ctx);
  const int cpt_cur_hour = status_get_cpt_cur_hour (hashcat_ctx);
  const int cpt_cur_day  = status_get_cpt_cur_day  (hashcat_ctx);

  // The three counts are counts and need no waiting: before an hour has passed the hour count is
  // everything cracked so far, which is what a count over the last hour means. They used to be
  // withheld until their whole period had gone by, which left the line reading N/A throughout the
  // first minute, and on a run whose rate collapses that is where nearly all of the recovery is.

  // The second half of the line used to be the same mean three times over, per minute, per hour and
  // per day, each the one before it multiplied by 60. What a reader wants from it is the outlook, how
  // much will be recovered by then, and a mean cannot answer that on a run whose rate collapses. So
  // the three windows now hold what the curve says the total will be once that much more time has
  // passed, which is a projection in candidates converted back into the clock. The mean is still
  // available through status_get_cpt_avg_min () and the two multiplied out forms through _hour () and
  // _day ().

  // Each window passes or fails the test in curve_project () on its own, so each one says N/A for
  // itself. Following the minute for all three would hide an hour and a day that pass behind a minute
  // that does not, and print a window that does not pass as a total of 0.

  char est_min[16];
  char est_hour[16];
  char est_day[16];

  status_est_format (est_min,  sizeof (est_min),  status_get_recovered_est_min  (hashcat_ctx));
  status_est_format (est_hour, sizeof (est_hour), status_get_recovered_est_hour (hashcat_ctx));
  status_est_format (est_day,  sizeof (est_day),  status_get_recovered_est_day  (hashcat_ctx));

  hc_asprintf (&cpt, "CUR:%d,%d,%d EST:%s,%s,%s (Min,Hour,Day)",
    cpt_cur_min,
    cpt_cur_hour,
    cpt_cur_day,
    est_min,
    est_hour,
    est_day);

  return cpt;
}

int status_get_salt_pos_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  int salt_pos = 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    salt_pos = (int) device_param->kernel_param.salt_pos_host;
  }

  return salt_pos;
}

u64 status_get_innerloop_pos_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  u64 innerloop_pos = 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    innerloop_pos = device_param->innerloop_pos;
  }

  return innerloop_pos;
}

u64 status_get_innerloop_left_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  u64 innerloop_left = 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    innerloop_left = device_param->innerloop_left;
  }

  return innerloop_left;
}

int status_get_iteration_pos_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  int iteration_pos = 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    iteration_pos = (int) device_param->kernel_param.loop_pos;
  }

  return iteration_pos;
}

int status_get_iteration_left_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  int iteration_left = 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    iteration_left = (int) device_param->kernel_param.loop_cnt;
  }

  return iteration_left;
}

char *status_get_device_name (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  return device_param->device_name;
}

cl_device_type status_get_device_type (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  return device_param->opencl_device_type;
}

#ifdef WITH_BRAIN
int status_get_brain_link_client_id_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  int brain_client_id = -1;

  // A device holds one link per pipeline slot and the display has room for one id, so it names the
  // first link that is up. Which is also what the status beside it answers about.

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    for (int slot_pos = 0; slot_pos < PW_PIPE_SLOTS; slot_pos++)
    {
      if (device_param->brain_link[slot_pos].client_fd == -1) continue;

      brain_client_id = device_param->brain_link[slot_pos].client_fd;

      break;
    }
  }

  return brain_client_id;
}

int status_get_brain_link_status_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  int brain_link_status_dev = 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    // Connected while any slot has a link. A slot whose link dropped retries it on its next batch,
    // and a slot an attack never uses never opens one, so neither is the device losing the brain.

    for (int slot_pos = 0; slot_pos < PW_PIPE_SLOTS; slot_pos++)
    {
      if (device_param->brain_link[slot_pos].client_fd == -1) continue;

      brain_link_status_dev = BRAIN_LINK_STATUS_CONNECTED;

      break;
    }

    if (device_param->brain_link_recv_active == true) brain_link_status_dev = BRAIN_LINK_STATUS_RECEIVING;
    if (device_param->brain_link_send_active == true) brain_link_status_dev = BRAIN_LINK_STATUS_SENDING;
  }

  return brain_link_status_dev;
}

char *status_get_brain_link_recv_bytes_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  u64 brain_link_recv_bytes = 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    brain_link_recv_bytes = device_param->brain_link_recv_bytes;
  }

  char *display = (char *) hcmalloc (HCBUFSIZ_TINY);

  format_speed_display_1k (brain_link_recv_bytes, display, HCBUFSIZ_TINY);

  return display;
}

char *status_get_brain_rx_all (const hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;
  double brain_rx_all = 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if ((device_param->skipped == false) && (device_param->skipped_warning == false))
    {
      brain_rx_all += device_param->brain_link_recv_bytes;
    }
  }

  char *display = (char *) hcmalloc (HCBUFSIZ_TINY);

  format_speed_display_1k (brain_rx_all, display, HCBUFSIZ_TINY);

  return display;
}

char *status_get_brain_link_send_bytes_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  u64 brain_link_send_bytes = 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    brain_link_send_bytes = device_param->brain_link_send_bytes;
  }

  char *display = (char *) hcmalloc (HCBUFSIZ_TINY);

  format_speed_display_1k (brain_link_send_bytes, display, HCBUFSIZ_TINY);

  return display;
}

char *status_get_brain_tx_all (const hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;
  double brain_tx_all = 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if ((device_param->skipped == false) && (device_param->skipped_warning == false))
    {
      brain_tx_all += device_param->brain_link_send_bytes;
    }
  }

  char *display = (char *) hcmalloc (HCBUFSIZ_TINY);

  format_speed_display_1k (brain_tx_all, display, HCBUFSIZ_TINY);

  return display;

}

char *status_get_brain_link_recv_bytes_sec_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  u64 brain_link_recv_bytes = 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    for (int idx = 0; idx < LINK_SPEED_COUNT; idx++)
    {
      double ms = hc_timer_get (device_param->brain_link_recv_speed.timer[idx]);

      if (ms >= 1000) continue;

      brain_link_recv_bytes += device_param->brain_link_recv_speed.bytes[idx];
    }
  }

  char *display = (char *) hcmalloc (HCBUFSIZ_TINY);

  snprintf (display, HCBUFSIZ_TINY, "%.2f M", (double) (brain_link_recv_bytes * 8) / 1024 / 1024);

  return display;
}

char *status_get_brain_link_send_bytes_sec_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  u64 brain_link_send_bytes = 0;

  if ((device_param->skipped == false) && (device_param->skipped_warning == false))
  {
    for (int idx = 0; idx < LINK_SPEED_COUNT; idx++)
    {
      double ms = hc_timer_get (device_param->brain_link_send_speed.timer[idx]);

      if (ms >= 1000) continue;

      brain_link_send_bytes += device_param->brain_link_send_speed.bytes[idx];
    }
  }

  char *display = (char *) hcmalloc (HCBUFSIZ_TINY);

 snprintf (display, HCBUFSIZ_TINY, "%.2f M", (double) (brain_link_send_bytes * 8) / 1024 / 1024);

  return display;
}
#endif

#if defined (__APPLE__)
char *status_get_hwmon_fan_dev (const hashcat_ctx_t *hashcat_ctx)
{
  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  char *fanspeed_str = (char *) hcmalloc (HCBUFSIZ_TINY);

  hc_thread_mutex_lock (status_ctx->mux_hwmon);

  hm_get_fanspeed_apple ((hashcat_ctx_t *) hashcat_ctx, fanspeed_str);

  hc_thread_mutex_unlock (status_ctx->mux_hwmon);

  return fanspeed_str;
}
#endif

char *status_get_hwmon_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if (device_param->skipped == true) return NULL;
  if (device_param->skipped_warning == true) return NULL;

  // Several backend devices can share one piece of hardware, and then they share its sensors too.
  // Only the first device of each group reports, so a machine with one card does not print the same
  // temperature once per virtual device. Returning NULL here is what the callers already treat as
  // "this device has nothing to show".

  if (hm_is_hwmon_group_leader ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx) == false) return NULL;

  // Then the DISPLAY's own grouping, which is a separate question from which devices carry sensors.
  // A group is one line whatever it is made of, and the line below is built by walking its members. The watchdog above walks every device and is deliberately not narrowed by this.

  if (backend_ctx_device_is_group_leader (hashcat_ctx, backend_devices_idx) == false) return NULL;

  char *output_buf = (char *) hcmalloc (HCBUFSIZ_TINY);

  snprintf (output_buf, HCBUFSIZ_TINY, "N/A");

  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  hc_thread_mutex_lock (status_ctx->mux_hwmon);

  const int num_temperature = hm_get_temperature_with_devices_idx ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx);
  const int num_fanspeed    = hm_get_fanspeed_with_devices_idx    ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx);
  const int num_utilization = hm_get_utilization_with_devices_idx ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx);
  const int num_corespeed   = hm_get_corespeed_with_devices_idx   ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx);
  const int num_memoryspeed = hm_get_memoryspeed_with_devices_idx ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx);
  const int num_buslanes    = hm_get_buslanes_with_devices_idx    ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx);
  const int num_busgen      = hm_get_busgen_with_devices_idx      ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx);
  const int64_t num_power   = hm_get_power_with_devices_idx       ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx);

  int output_len = 0;

  // A bridge unit carrying several temperature sensors renders its own field, so all of the readings
  // show on one line. The plain reading is still what the abort watchdog uses, because the unit is
  // only as cool as its hottest sensor.

  // Wide enough for a large group. A group names the hottest few of its members, and a name plus a
  // reading is far longer than the "62/61/59/58c" a single device produces.

  char temp_str[256];

  temp_str[0] = 0;

  // A bridge unit that renders its own field renders the WHOLE line, and the fields below are skipped
  // for it. They describe one piece of hardware and a unit can be forty, so a single clock and a single
  // lane count would be picking one member to speak for all of them. What does not change during a run
  // is reported once at startup instead, per member, which is where a large unit needs it anyway.

  // A GROUP of several devices renders its own field across its members, because a group is what the
  // user is looking at and every member is a separate piece of hardware with its own sensor.
  //
  // The hottest few, NAMED, re-picked on every refresh so the set is dynamic. That is readable at
  // sixty four members and it never hides the hot one, which an average would. The rest are counted
  // rather than listed, and members with no sensor are counted separately: a group where five members
  // show a temperature and fifty nine show nothing looks broken until you can see that fifty nine
  // have no sensor fitted.

  const int group_size = backend_ctx_device_group_size (hashcat_ctx, backend_devices_idx, NULL);

  if (group_size > 1)
  {
    const backend_ctx_t *backend_ctx_grp = hashcat_ctx->backend_ctx;

    const hc_device_param_t *leader_param = &backend_ctx_grp->devices_param[backend_devices_idx];

    int hottest_idx[HWMON_GROUP_SHOW];
    int hottest_val[HWMON_GROUP_SHOW];

    int shown = 0;
    int with_sensor = 0;
    int without_sensor = 0;

    for (int i = backend_devices_idx; i < backend_ctx_grp->backend_devices_cnt; i++)
    {
      const hc_device_param_t *member_param = &backend_ctx_grp->devices_param[i];

      if (member_param->skipped == true) continue;
      if (member_param->skipped_warning == true) continue;
      if (member_param->group_id != leader_param->group_id) continue;

      const int temp = hm_get_temperature_with_devices_idx ((hashcat_ctx_t *) hashcat_ctx, i);

      if (temp < 0)
      {
        without_sensor++;

        continue;
      }

      with_sensor++;

      // insertion sort into the top list, which is cheap because the list is five long

      int pos = shown;

      for (int k = 0; k < shown; k++)
      {
        if (temp > hottest_val[k]) { pos = k; break; }
      }

      if (pos >= HWMON_GROUP_SHOW) continue;

      for (int k = MIN (shown, HWMON_GROUP_SHOW - 1); k > pos; k--)
      {
        hottest_val[k] = hottest_val[k - 1];
        hottest_idx[k] = hottest_idx[k - 1];
      }

      hottest_val[pos] = temp;
      hottest_idx[pos] = i;

      if (shown < HWMON_GROUP_SHOW) shown++;
    }

    int len = snprintf (output_buf, HCBUFSIZ_TINY, "Temp:");

    for (int k = 0; k < shown; k++)
    {
      len += snprintf (output_buf + len, HCBUFSIZ_TINY - len, " #%02u:%dc", hottest_idx[k] + 1, hottest_val[k]);
    }

    if (with_sensor > shown) len += snprintf (output_buf + len, HCBUFSIZ_TINY - len, " +%d", with_sensor - shown);

    if (without_sensor > 0) len += snprintf (output_buf + len, HCBUFSIZ_TINY - len, " %dxN/A", without_sensor);

    if (with_sensor == 0) snprintf (output_buf, HCBUFSIZ_TINY, "Temp: N/A (%d devices, no sensors)", without_sensor);

    hc_thread_mutex_unlock (status_ctx->mux_hwmon);

    return output_buf;
  }

  if (hm_get_bridge_temperature_str ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx, temp_str, sizeof (temp_str)) == true)
  {
    snprintf (output_buf, HCBUFSIZ_TINY, "%s", temp_str);

    hc_thread_mutex_unlock (status_ctx->mux_hwmon);

    return output_buf;
  }

  if (num_temperature >= 0)
  {
    output_len += snprintf (output_buf + output_len, HCBUFSIZ_TINY - output_len, "Temp:%3dc ", num_temperature);
  }
  else if (hm_bridge_owns_device ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx) == true)
  {
    // A bridge unit with no reading at all, which is a property of the hardware rather than a failure
    // to read it: a 1.15y clone is built without the die sensors and says so, and a design without a
    // system monitor has nothing to report either.
    //
    // Say so. Dropping the field leaves a line that reads as though the temperature were forgotten,
    // next to sibling units that show one, and the obvious reading of that is that something broke.

    output_len += snprintf (output_buf + output_len, HCBUFSIZ_TINY - output_len, "Temp: N/A ");
  }

  if (num_fanspeed >= 0)
  {
    output_len += snprintf (output_buf + output_len, HCBUFSIZ_TINY - output_len, "Fan:%3d%% ", num_fanspeed);
  }

  if (num_utilization >= 0)
  {
    output_len += snprintf (output_buf + output_len, HCBUFSIZ_TINY - output_len, "Util:%3d%% ", num_utilization);
  }

  if (num_corespeed >= 0)
  {
    output_len += snprintf (output_buf + output_len, HCBUFSIZ_TINY - output_len, "Core:%4dMHz ", num_corespeed);
  }

  if (num_memoryspeed >= 0)
  {
    output_len += snprintf (output_buf + output_len, HCBUFSIZ_TINY - output_len, "Mem:%4dMHz ", num_memoryspeed);
  }

  // The generation goes beside the lanes as Bus:16x4. A field of its own would cost 6 columns on a
  // line that is already one of the longest in the status block, this costs 2.

  if ((num_buslanes >= 0) && (num_busgen > 0))
  {
    output_len += snprintf (output_buf + output_len, HCBUFSIZ_TINY - output_len, "Bus:%ux%u ", num_buslanes, num_busgen);
  }
  else if (num_buslanes >= 0)
  {
    output_len += snprintf (output_buf + output_len, HCBUFSIZ_TINY - output_len, "Bus:%u ", num_buslanes);
  }
  else
  {
    // Lanes are a PCIe idea and a unit reached some other way has none, so the bridge reports no
    // number here and it is right not to. Dropping the field is what misleads: beside sibling units
    // that DO show a lane count, a line ending after the clock reads as a unit attached to nothing.
    //
    // So let it say what the link actually is. "USB 480Mb/s" answers the same question a lane count
    // answers, how fat the pipe is, and answers it better than a placeholder would.

    char bus_str[64];

    if (hm_get_bridge_buslanes_str ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx, bus_str, sizeof (bus_str)) == true)
    {
      output_len += snprintf (output_buf + output_len, HCBUFSIZ_TINY - output_len, "%s ", bus_str);
    }
    else if (hm_bridge_owns_device ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx) == true)
    {
      output_len += snprintf (output_buf + output_len, HCBUFSIZ_TINY - output_len, "Bus: N/A ");
    }
  }

  if (num_power >= 0)
  {
    output_len += snprintf (output_buf + output_len, HCBUFSIZ_TINY - output_len, "Pwr:%" PRId64 "mW ", num_power);
  }

  if (output_len > 0)
  {
    // trims the trailing space

    output_buf[output_len - 1] = 0;
  }
  else
  {
    snprintf (output_buf, HCBUFSIZ_TINY, "N/A");
  }

  hc_thread_mutex_unlock (status_ctx->mux_hwmon);

  return output_buf;
}

int status_get_corespeed_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if (device_param->skipped == true) return -1;
  if (device_param->skipped_warning == true) return -1;

  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  hc_thread_mutex_lock (status_ctx->mux_hwmon);

  const int num_corespeed = hm_get_corespeed_with_devices_idx ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx);

  hc_thread_mutex_unlock (status_ctx->mux_hwmon);

  return num_corespeed;
}

int status_get_memoryspeed_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if (device_param->skipped == true) return -1;
  if (device_param->skipped_warning == true) return -1;

  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  hc_thread_mutex_lock (status_ctx->mux_hwmon);

  const int num_memoryspeed = hm_get_memoryspeed_with_devices_idx ((hashcat_ctx_t *) hashcat_ctx, backend_devices_idx);

  hc_thread_mutex_unlock (status_ctx->mux_hwmon);

  return num_memoryspeed;
}

u64 status_get_progress_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if (device_param->skipped == true) return 0;
  if (device_param->skipped_warning == true) return 0;

  return device_param->outerloop_progress;
}

double status_get_runtime_msec_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if (device_param->skipped == true) return 0;
  if (device_param->skipped_warning == true) return 0;

  return device_param->outerloop_msec;
}

// --progress-only measures each device on a slice of the attack. The base words per millisecond add
// up across the devices, and the base words of the whole attack divided by that sum is how long it
// would run. A bridge reports one total over its units, measured over the slowest of them.

double status_get_progress_only_msec (const hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;
  const bridge_ctx_t  *bridge_ctx  = hashcat_ctx->bridge_ctx;
  const status_ctx_t  *status_ctx  = hashcat_ctx->status_ctx;

  u64    progress_all         = 0;
  double runtime_msec_highest = 0;
  double words_per_msec       = 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    const u64    progress_dev     = status_get_progress_dev     (hashcat_ctx, backend_devices_idx);
    const double runtime_msec_dev = status_get_runtime_msec_dev (hashcat_ctx, backend_devices_idx);

    progress_all += progress_dev;

    runtime_msec_highest = MAX (runtime_msec_highest, runtime_msec_dev);

    if (runtime_msec_dev > 0) words_per_msec += (double) progress_dev / runtime_msec_dev;
  }

  if (bridge_ctx->enabled == true)
  {
    words_per_msec = (runtime_msec_highest > 0) ? (double) progress_all / runtime_msec_highest : 0;
  }

  if (words_per_msec > 0)
  {
    const u128 words_end  = (status_ctx->words_limit == 0) ? status_ctx->words_base : MIN (status_ctx->words_limit, status_ctx->words_base);
    const u128 words_todo = (words_end >= status_ctx->words_skip) ? words_end - status_ctx->words_skip : 0;

    const double msec_total = (double) words_todo / words_per_msec;

    return msec_total;
  }

  return -1;
}

char *status_get_progress_only_estimate (const hashcat_ctx_t *hashcat_ctx)
{
  const double msec_total = status_get_progress_only_msec (hashcat_ctx);

  char *display = (char *) hcmalloc (HCBUFSIZ_TINY);

  snprintf (display, HCBUFSIZ_TINY, "N/A");

  if (msec_total < 0) return display;

  // The same markers Time.Estimated shows, at the same two thresholds.

  const double sec_total = msec_total / 1000;

  if (sec_total >= ETA_SEC_BIG_BANG)
  {
    snprintf (display, HCBUFSIZ_TINY, "%s", ETA_RELATIVE_MAX_EXCEEDED);

    return display;
  }

  if (sec_total >= ETA_SEC_CENTURY)
  {
    snprintf (display, HCBUFSIZ_TINY, "%s", ETA_RELATIVE_CENTURY);

    return display;
  }

  // A 32-bit time_t ends at 68 years, so there a longer estimate takes the century marker early
  // rather than leaving the time_t range in the conversion for gmtime_r.

  if ((sizeof (time_t) < 8) && (sec_total >= (double) INT32_MAX))
  {
    snprintf (display, HCBUFSIZ_TINY, "%s", ETA_RELATIVE_CENTURY);

    return display;
  }

  const time_t sec_run = (time_t) sec_total;

  struct tm  tm;
  struct tm *tmp = gmtime_r (&sec_run, &tm);

  if (tmp == NULL)
  {
    snprintf (display, HCBUFSIZ_TINY, "%s", ETA_RELATIVE_CENTURY);

    return display;
  }

  format_timer_display (tmp, display, HCBUFSIZ_TINY);

  return display;
}

int status_get_kernel_accel_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if (device_param->skipped == true) return 0;
  if (device_param->skipped_warning == true) return 0;

  if (device_param->kernel_accel_prev) return device_param->kernel_accel_prev;

  return device_param->kernel_accel;
}

int status_get_kernel_loops_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if (device_param->skipped == true) return 0;
  if (device_param->skipped_warning == true) return 0;

  // The device engine has no loop count to report: a base word becomes its whole cell of candidates in
  // one launch, and kernel_loops is pinned and unread there. What the field means for every other
  // attack, how many candidates one base word turns into, is the mean cell, which is the same figure
  // the progress total and --keyspace already multiply by.

  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
  {
    // Unless the rules are applied inside it. Then kernel_loops is read again, and it sizes the chunk of
    // the ruleset the launch was given, which is what this field says for a straight attack with rules:
    // -a 0 over 66 rules shows 66. So that run falls through to the general answer below.

    if (hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].global_ctx.dev_rules == false)
    {
      const u32 dev_avg = hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_avg;

      if (dev_avg > 0) return (int) dev_avg;
    }
  }

  if (device_param->kernel_loops_prev) return device_param->kernel_loops_prev;

  return device_param->kernel_loops;
}

int status_get_kernel_threads_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if (device_param->skipped == true) return 0;
  if (device_param->skipped_warning == true) return 0;

  if (device_param->kernel_threads_prev) return device_param->kernel_threads_prev;

  return device_param->kernel_threads;
}

u64 status_get_kernel_power_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if (device_param->skipped == true) return 0;
  if (device_param->skipped_warning == true) return 0;

  return device_param->kernel_power;
}

int status_get_vector_width_dev (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  if (device_param->skipped == true) return 0;
  if (device_param->skipped_warning == true) return 0;

  return device_param->vector_width;
}

int status_progress_init (hashcat_ctx_t *hashcat_ctx)
{
  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;
  hashes_t     *hashes     = hashcat_ctx->hashes;

  status_ctx->words_progress_done     = (u128 *) hccalloc (hashes->salts_cnt, sizeof (u128));
  status_ctx->words_progress_rejected = (u128 *) hccalloc (hashes->salts_cnt, sizeof (u128));
  status_ctx->words_progress_restored = (u128 *) hccalloc (hashes->salts_cnt, sizeof (u128));

  return 0;
}

void status_progress_destroy (hashcat_ctx_t *hashcat_ctx)
{
  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  hcfree (status_ctx->words_progress_done);
  hcfree (status_ctx->words_progress_rejected);
  hcfree (status_ctx->words_progress_restored);

  status_ctx->words_progress_done     = NULL;
  status_ctx->words_progress_rejected = NULL;
  status_ctx->words_progress_restored = NULL;
}

void status_progress_reset (hashcat_ctx_t *hashcat_ctx)
{
  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;
  hashes_t     *hashes     = hashcat_ctx->hashes;

  memset (status_ctx->words_progress_done,     0, hashes->salts_cnt * sizeof (u128));
  memset (status_ctx->words_progress_rejected, 0, hashes->salts_cnt * sizeof (u128));
  memset (status_ctx->words_progress_restored, 0, hashes->salts_cnt * sizeof (u128));

  #ifdef WITH_BRAIN
  status_ctx->brain_rejects_attacks = 0;
  status_ctx->brain_rejects_hashes  = 0;
  #endif

  status_ctx->mask_rejects = 0;
}

int status_ctx_init (hashcat_ctx_t *hashcat_ctx)
{
  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  status_ctx->devices_status = STATUS_INIT;

  status_clear_rc_error (hashcat_ctx);

  status_ctx->run_main_level1     = true;
  status_ctx->run_main_level2     = true;
  status_ctx->run_main_level3     = true;
  status_ctx->run_thread_level1   = true;
  status_ctx->run_thread_level2   = true;

  status_ctx->shutdown_inner      = false;
  status_ctx->shutdown_outer      = false;

  status_ctx->checkpoint_shutdown = false;
  status_ctx->checkpoint_taken    = false;
  status_ctx->finish_shutdown     = false;

  status_ctx->hashcat_status_final = (hashcat_status_t *) hcmalloc (sizeof (hashcat_status_t));

  hc_thread_mutex_init (status_ctx->mux_dispatcher);
  hc_thread_mutex_init (status_ctx->mux_counter);
  hc_thread_mutex_init (status_ctx->mux_hwmon);

  hc_thread_mutex_init      (status_ctx->mux_shutdown_inner);
  hc_thread_cond_init_timed (status_ctx->cond_shutdown_inner);

  // The event callback runs with mux_display held, for a crack and for a status refresh, and a
  // program that embeds the library may pause or resume from it. hashcat_session_pause () and
  // hashcat_session_resume () take mux_display as well, so the same thread locks it a second time.

  hc_thread_mutex_init_recursive (status_ctx->mux_display);

  return 0;
}

void status_ctx_destroy (hashcat_ctx_t *hashcat_ctx)
{
  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  hc_thread_mutex_delete (status_ctx->mux_dispatcher);
  hc_thread_mutex_delete (status_ctx->mux_counter);
  hc_thread_mutex_delete (status_ctx->mux_display);
  hc_thread_mutex_delete (status_ctx->mux_hwmon);

  hc_thread_cond_delete  (status_ctx->cond_shutdown_inner);
  hc_thread_mutex_delete (status_ctx->mux_shutdown_inner);

  // The last round's strings and per device arrays are still in this struct, and this is the only
  // place left that can give them back. accessible is false by now and status_status_destroy ()
  // returns early when it is, so the flag is raised for this one call and the memset below clears
  // it again. Raising it is safe here because every thread has been joined before this runs.

  status_ctx->accessible = true;

  status_status_destroy (hashcat_ctx, status_ctx->hashcat_status_final);

  hcfree (status_ctx->hashcat_status_final);

  memset (status_ctx, 0, sizeof (status_ctx_t));
}

void status_status_destroy (hashcat_ctx_t *hashcat_ctx, hashcat_status_t *hashcat_status)
{
  const status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  if (status_ctx == NULL) return;

  if (status_ctx->accessible == false) return;

  hcfree (hashcat_status->hash_target);
  hcfree (hashcat_status->hash_name);
  hcfree (hashcat_status->session);
  hcfree (hashcat_status->time_estimated_absolute);
  hcfree (hashcat_status->time_estimated_relative);
  hcfree (hashcat_status->queue_time_estimated_absolute);
  hcfree (hashcat_status->queue_time_estimated_relative);
  hcfree (hashcat_status->time_started_absolute);
  hcfree (hashcat_status->time_started_relative);
  hcfree (hashcat_status->speed_sec_all);
  hcfree (hashcat_status->guess_base);
  hcfree (hashcat_status->guess_mod);
  hcfree (hashcat_status->guess_mod_q);
  hcfree (hashcat_status->guess_charset);
  hcfree (hashcat_status->cpt);
  #ifdef WITH_BRAIN
  hcfree (hashcat_status->brain_rx_all);
  hcfree (hashcat_status->brain_tx_all);
  #endif

  hashcat_status->hash_target                   = NULL;
  hashcat_status->hash_name                     = NULL;
  hashcat_status->session                       = NULL;
  hashcat_status->time_estimated_absolute       = NULL;
  hashcat_status->time_estimated_relative       = NULL;
  hashcat_status->queue_time_estimated_absolute = NULL;
  hashcat_status->queue_time_estimated_relative = NULL;
  hashcat_status->time_started_absolute         = NULL;
  hashcat_status->time_started_relative         = NULL;
  hashcat_status->speed_sec_all                 = NULL;
  hashcat_status->guess_base                    = NULL;
  hashcat_status->guess_mod                     = NULL;
  hashcat_status->guess_mod_q                   = NULL;
  hashcat_status->guess_charset                 = NULL;
  hashcat_status->cpt                           = NULL;
  #ifdef WITH_BRAIN
  hashcat_status->brain_rx_all                  = NULL;
  hashcat_status->brain_tx_all                  = NULL;
  #endif

  // hwmon_fan_dev below is allocated by status_get_hwmon_fan_dev () next to speed_sec_dev,
  // guess_candidates_dev and hwmon_dev, and was released by nothing at all. Its declaration in
  // include/types.h is Apple only and so is this, which is why it sits inside a guard the other
  // three do not need.

  for (int device_id = 0; device_id < hashcat_status->device_info_cnt; device_id++)
  {
    device_info_t *device_info = hashcat_status->device_info_buf + device_id;

    hcfree (device_info->speed_sec_dev);
    hcfree (device_info->guess_candidates_dev);
    hcfree (device_info->hwmon_dev);
    #if defined (__APPLE__)
    hcfree (device_info->hwmon_fan_dev);
    #endif
    #ifdef WITH_BRAIN
    hcfree (device_info->brain_link_recv_bytes_dev);
    hcfree (device_info->brain_link_send_bytes_dev);
    hcfree (device_info->brain_link_recv_bytes_sec_dev);
    hcfree (device_info->brain_link_send_bytes_sec_dev);
    #endif

    device_info->speed_sec_dev                  = NULL;
    device_info->guess_candidates_dev           = NULL;
    device_info->hwmon_dev                      = NULL;
    #if defined (__APPLE__)
    device_info->hwmon_fan_dev                  = NULL;
    #endif
    #ifdef WITH_BRAIN
    device_info->brain_link_recv_bytes_dev      = NULL;
    device_info->brain_link_send_bytes_dev      = NULL;
    device_info->brain_link_recv_bytes_sec_dev  = NULL;
    device_info->brain_link_send_bytes_sec_dev  = NULL;
    #endif
  }
}
