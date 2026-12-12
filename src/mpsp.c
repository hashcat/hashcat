/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "memory.h"
#include "event.h"
#include "bitops.h"
#include "logfile.h"
#include "convert.h"
#include "filehandling.h"
#include "backend.h"
#include "shared.h"
#include "path.h"
#include "feed_ctx.h"
#include "ext_lzma.h"
#include "mpsp.h"
#include "status_rc.h"

static const char *const DEF_MASK = "?1?2?2?2?2?2?2?3?3?3?3?d?d?d?d";

#define MAX_MFS 9 // 8*charset, 1*mask

// Most frequent first, and equal counts by character, lowest first. qsort () is not stable everywhere:
// glibc's keeps tied entries in the order they came, which is that one, but the C libraries of
// Windows and macOS do not. Without the second key the same mask and --skip gave different candidates
// on those two.

static int sp_comp_val (const void *p1, const void *p2)
{
  const hcstat_table_t *b1 = (const hcstat_table_t *) p1;
  const hcstat_table_t *b2 = (const hcstat_table_t *) p2;

  const u64 v1 = b1->val;
  const u64 v2 = b2->val;

  if (v1 < v2) return  1;
  if (v1 > v2) return -1;

  const u32 k1 = b1->key;
  const u32 k2 = b2->key;

  if (k1 > k2) return  1;
  if (k1 < k2) return -1;

  return 0;
}

// the base side a run kernel session has to keep when it takes a fourth right position

#define RUN_KERNEL_BASE_WORDS (1024 * 1024)

static void mp_css_split_cnt (hashcat_ctx_t *hashcat_ctx, const u32 css_cnt_orig, u32 css_cnt_lr[2])
{
  const mask_ctx_t     *mask_ctx     = hashcat_ctx->mask_ctx;
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const user_options_t *user_options = hashcat_ctx->user_options;

  u32 css_cnt_l = mask_ctx->css_cnt;
  u32 css_cnt_r;

  if (user_options->slow_candidates == true)
  {
    css_cnt_r = 0;
  }
  else
  {
    if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
    {
      if (css_cnt_orig < 6)
      {
        css_cnt_r = 1;
      }
      else if (css_cnt_orig == 6)
      {
        css_cnt_r = 2;
      }
      else
      {
        if ((hashconfig->opts_type & OPTS_TYPE_PT_UTF16LE) || (hashconfig->opts_type & OPTS_TYPE_PT_UTF16BE))
        {
          if (css_cnt_orig == 8 || css_cnt_orig == 10)
          {
            css_cnt_r = 2;
          }
          else
          {
            css_cnt_r = 4;
          }
        }
        else
        {
          // The run kernels of an 8 bit mode fix the low three bytes of w0 across a run of right
          // words, which needs byte 3 on the right side, so a session that loads them gets all
          // four bytes of w0 on the right. Only while the base side keeps a million words, since
          // a fourth right position divides it by a charset and a device wants its base words.
          // Every other session keeps the split below, and with it the base word count its restore
          // files and --skip values count in. A UTF-16 mode has taken the branch above.

          u64 base_words = 1;

          for (u32 i = 4; i < css_cnt_orig; i++) base_words = MIN (base_words * mask_ctx->css_buf[i].cs_len, RUN_KERNEL_BASE_WORDS);

          if ((css_cnt_orig >= 8) && (base_words >= RUN_KERNEL_BASE_WORDS) && (run_kernels_wanted (hashcat_ctx) == true))
          {
            css_cnt_r = 4;
          }
          else if ((mask_ctx->css_buf[0].cs_len * mask_ctx->css_buf[1].cs_len * mask_ctx->css_buf[2].cs_len) > 256)
          {
            css_cnt_r = 3;
          }
          else
          {
            css_cnt_r = 4;
          }
        }
      }
    }
    else
    {
      css_cnt_r = 1;

      /* unfinished code?
      int sum = css_buf[css_cnt_r - 1].cs_len;

      for (u32 i = 1; i < 4 && i < css_cnt; i++)
      {
        if (sum > 1) break; // we really don't need alot of amplifier them for slow hashes

        css_cnt_r++;

        sum *= css_buf[css_cnt_r - 1].cs_len;
      }
      */
    }
  }

  css_cnt_l -= css_cnt_r;

  css_cnt_lr[0] = css_cnt_l;
  css_cnt_lr[1] = css_cnt_r;
}

static int mp_css_append_salt (hashcat_ctx_t *hashcat_ctx, salt_t *salt_buf)
{
  mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

  u32  salt_len     =        salt_buf->salt_len;
  u8  *salt_buf_ptr = (u8 *) salt_buf->salt_buf;

  if ((mask_ctx->css_cnt + salt_len) > 256) return -1;

  for (u32 i = 0, j = mask_ctx->css_cnt; i < salt_len; i++, j++)
  {
    mask_ctx->css_buf[j].cs_buf[0] = salt_buf_ptr[i];
    mask_ctx->css_buf[j].cs_len    = 1;

    mask_ctx->css_cnt++;
  }

  return 0;
}

static int mp_css_utf16le_expand (hashcat_ctx_t *hashcat_ctx)
{
  mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

  u32 css_cnt_utf16le = mask_ctx->css_cnt * 2;

  if (css_cnt_utf16le > 256) return -1;

  cs_t *css_buf_utf16le = (cs_t *) hccalloc (css_cnt_utf16le, sizeof (cs_t));

  for (u32 i = 0, j = 0; i < mask_ctx->css_cnt; i += 1, j += 2)
  {
    memcpy (&css_buf_utf16le[j + 0], &mask_ctx->css_buf[i], sizeof (cs_t));

    css_buf_utf16le[j + 1].cs_buf[0] = 0;
    css_buf_utf16le[j + 1].cs_len    = 1;
  }

  memcpy (mask_ctx->css_buf, css_buf_utf16le, css_cnt_utf16le * sizeof (cs_t));

  mask_ctx->css_cnt = css_cnt_utf16le;

  hcfree (css_buf_utf16le);

  return 0;
}

static int mp_css_utf16be_expand (hashcat_ctx_t *hashcat_ctx)
{
  mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

  u32 css_cnt_utf16be = mask_ctx->css_cnt * 2;

  if (css_cnt_utf16be > 256) return -1;

  cs_t *css_buf_utf16be = (cs_t *) hccalloc (css_cnt_utf16be, sizeof (cs_t));

  for (u32 i = 0, j = 0; i < mask_ctx->css_cnt; i += 1, j += 2)
  {
    css_buf_utf16be[j + 0].cs_buf[0] = 0;
    css_buf_utf16be[j + 0].cs_len    = 1;

    memcpy (&css_buf_utf16be[j + 1], &mask_ctx->css_buf[i], sizeof (cs_t));
  }

  memcpy (mask_ctx->css_buf, css_buf_utf16be, css_cnt_utf16be * sizeof (cs_t));

  mask_ctx->css_cnt = css_cnt_utf16be;

  hcfree (css_buf_utf16be);

  return 0;
}

static int mp_css_to_uniq_tbl (hashcat_ctx_t *hashcat_ctx, u32 css_cnt, cs_t *css, u32 **uniq_tbls)
{
  /* generates a lookup table where key is the char itself for fastest possible lookup performance */

  if (css_cnt > SP_PW_MAX)
  {
    event_log_error (hashcat_ctx, "Mask length is too long.");

    return -1;
  }

  for (u32 css_pos = 0; css_pos < css_cnt; css_pos++)
  {
    u32 *uniq_tbl = uniq_tbls[css_pos];

    u32 *cs_buf = css[css_pos].cs_buf;
    u32  cs_len = css[css_pos].cs_len;

    for (u32 cs_pos = 0; cs_pos < cs_len; cs_pos++)
    {
      u32 c = cs_buf[cs_pos] & 0xff;

      uniq_tbl[c] = 1;
    }
  }

  return 0;
}

static int mp_add_cs_buf (hashcat_ctx_t *hashcat_ctx, const u32 *in_buf, size_t in_len, cs_t *css, u32 css_cnt)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  if (css_cnt == 256)
  {
    event_log_error (hashcat_ctx, "Invalid mask length.");

    return -1;
  }

  cs_t *cs = &css[css_cnt];

  size_t css_uniq_sz = CHARSIZ * sizeof (u32);

  u32 *css_uniq = (u32 *) hcmalloc (css_uniq_sz);

  size_t i;

  for (i = 0; i < cs->cs_len; i++)
  {
    const u32 u = cs->cs_buf[i];

    css_uniq[u] = 1;
  }

  for (i = 0; i < in_len; i++)
  {
    u32 u = in_buf[i] & 0xff;

    if (hashconfig->opts_type & OPTS_TYPE_PT_UPPER) u = (u32) toupper (u);
    if (hashconfig->opts_type & OPTS_TYPE_PT_LOWER) u = (u32) tolower (u);

    if (css_uniq[u] == 1) continue;

    css_uniq[u] = 1;

    cs->cs_buf[cs->cs_len] = u;

    cs->cs_len++;
  }

  hcfree (css_uniq);

  return 0;
}

static int mp_expand (hashcat_ctx_t *hashcat_ctx, const char *in_buf, size_t in_len, cs_t *mp_sys, cs_t *mp_usr, u32 mp_usr_offset, int interpret)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  size_t in_pos;

  for (in_pos = 0; in_pos < in_len; in_pos++)
  {
    u32 p0 = in_buf[in_pos] & 0xff;

    if (interpret == 1 && p0 == '?')
    {
      in_pos++;

      if (in_pos == in_len)
      {
        event_log_error (hashcat_ctx, "Syntax error in mask: %s", in_buf);

        return -1;
      }

      u32 p1 = in_buf[in_pos] & 0xff;

      int rc = 0;

      switch (p1)
      {
        case 'l': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[0].cs_buf, mp_sys[0].cs_len, mp_usr, mp_usr_offset);
                  break;
        case 'u': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[1].cs_buf, mp_sys[1].cs_len, mp_usr, mp_usr_offset);
                  break;
        case 'd': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[2].cs_buf, mp_sys[2].cs_len, mp_usr, mp_usr_offset);
                  break;
        case 's': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[3].cs_buf, mp_sys[3].cs_len, mp_usr, mp_usr_offset);
                  break;
        case 'a': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[4].cs_buf, mp_sys[4].cs_len, mp_usr, mp_usr_offset);
                  break;
        case 'b': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[5].cs_buf, mp_sys[5].cs_len, mp_usr, mp_usr_offset);
                  break;
        case 'h': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[6].cs_buf, mp_sys[6].cs_len, mp_usr, mp_usr_offset);
                  break;
        case 'H': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[7].cs_buf, mp_sys[7].cs_len, mp_usr, mp_usr_offset);
                  break;
        case '1': if (mp_usr[0].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 1 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[0].cs_buf, mp_usr[0].cs_len, mp_usr, mp_usr_offset);
                  break;
        case '2': if (mp_usr[1].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 2 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[1].cs_buf, mp_usr[1].cs_len, mp_usr, mp_usr_offset);
                  break;
        case '3': if (mp_usr[2].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 3 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[2].cs_buf, mp_usr[2].cs_len, mp_usr, mp_usr_offset);
                  break;
        case '4': if (mp_usr[3].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 4 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[3].cs_buf, mp_usr[3].cs_len, mp_usr, mp_usr_offset);
                  break;
        case '5': if (mp_usr[4].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 5 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[4].cs_buf, mp_usr[4].cs_len, mp_usr, mp_usr_offset);
                  break;
        case '6': if (mp_usr[5].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 6 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[5].cs_buf, mp_usr[5].cs_len, mp_usr, mp_usr_offset);
                  break;
        case '7': if (mp_usr[6].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 7 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[6].cs_buf, mp_usr[6].cs_len, mp_usr, mp_usr_offset);
                  break;
        case '8': if (mp_usr[7].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 8 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[7].cs_buf, mp_usr[7].cs_len, mp_usr, mp_usr_offset);
                  break;
        case '?': rc = mp_add_cs_buf (hashcat_ctx, &p0, 1, mp_usr, mp_usr_offset);
                  break;
        default:  event_log_error (hashcat_ctx, "Syntax error in mask: %s", in_buf);
                  return -1;
      }

      if (rc == -1) return -1;
    }
    else
    {
      if (hashconfig->opts_type & OPTS_TYPE_MT_HEX)
      {
        in_pos++;

        if (in_pos == in_len)
        {
          event_log_error (hashcat_ctx, "The hex-charset option expects exactly 2 hexadecimal chars. Failed mask: %s", in_buf);

          return -1;
        }

        u32 p1 = in_buf[in_pos] & 0xff;

        if ((is_valid_hex_char ((u8) p0) == false) || (is_valid_hex_char ((u8) p1) == false))
        {
          event_log_error (hashcat_ctx, "Invalid hex character detected in mask %s", in_buf);

          return -1;
        }

        u32 chr = 0;

        chr  = (u32) hex_convert ((u8) p1) << 0;
        chr |= (u32) hex_convert ((u8) p0) << 4;

        const int rc = mp_add_cs_buf (hashcat_ctx, &chr, 1, mp_usr, mp_usr_offset);

        if (rc == -1) return -1;
      }
      else
      {
        u32 chr = p0;

        const int rc = mp_add_cs_buf (hashcat_ctx, &chr, 1, mp_usr, mp_usr_offset);

        if (rc == -1) return -1;
      }
    }
  }

  return 0;
}

// ?w marks where the base word goes. It is a position and not a charset, so it contributes no css
// entry and the caller has to put the css index back after it is seen.

static int mp_set_w_marker (hashcat_ctx_t *hashcat_ctx, const char *mask_buf, const size_t css_pos)
{
  mask_ctx_t           *mask_ctx     = hashcat_ctx->mask_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  // The attack mode the run uses, not the one the user typed, because the masks of the three modes
  // that are rewritten into attack-mode 12 carry a ?w this put there. A user who writes their own ?w
  // into an aliased mode's mask ends up with two of them and the check below says so.

  // The hybrid feed is attack-mode 12 rewritten once more, into -a 8, so its masks still carry the
  // markers and still mean what they meant. Only the generator moved.

  if ((user_options->attack_mode != ATTACK_MODE_HYBRID) && (mask_feed_kind (user_options) != MASK_FEED_HYBRID))
  {
    event_log_error (hashcat_ctx, "?w is supported in attack-mode 12 only. Failed mask: %s", mask_buf);

    return -1;
  }

  if (mask_ctx->has_w == true)
  {
    event_log_error (hashcat_ctx, "A mask can hold only one ?w. Failed mask: %s", mask_buf);

    return -1;
  }

  mask_ctx->has_w   = true;
  mask_ctx->pre_len = (u32) css_pos;

  return 0;
}

// ?q marks a word from a second wordlist. It is optional, it may only follow ?w, and like ?w it is a
// position rather than a charset.

static int mp_set_q_marker (hashcat_ctx_t *hashcat_ctx, const char *mask_buf, const size_t css_pos)
{
  mask_ctx_t           *mask_ctx     = hashcat_ctx->mask_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if ((user_options->attack_mode != ATTACK_MODE_HYBRID) && (mask_feed_kind (user_options) != MASK_FEED_HYBRID))
  {
    event_log_error (hashcat_ctx, "?q is supported in attack-mode 12 only. Failed mask: %s", mask_buf);

    return -1;
  }

  if (mask_ctx->has_w == false)
  {
    event_log_error (hashcat_ctx, "?q names the second word, so it has to come after ?w. Failed mask: %s", mask_buf);

    return -1;
  }

  if (mask_ctx->has_q == true)
  {
    event_log_error (hashcat_ctx, "A mask can hold only one ?q. Failed mask: %s", mask_buf);

    return -1;
  }

  mask_ctx->has_q   = true;
  mask_ctx->mid_len = (u32) css_pos - mask_ctx->pre_len;

  return 0;
}

// Does a mask carry the given marker? Asked before the mask is parsed into a css, because which of the
// work arguments are wordlists depends on whether ?q is there and generic_ctx_init runs first.
//
// A '?' escapes itself, so "??q" is a literal question mark followed by a literal q and not a marker.

bool mask_has_marker (const char *mask, const char marker)
{
  if (mask == NULL) return false;

  const size_t mask_len = strlen (mask);

  for (size_t i = 0; i < mask_len; i++)
  {
    if (mask[i] != '?') continue;

    i++;

    if (i == mask_len) break;

    if (mask[i] == marker) return true;
  }

  return false;
}

// Is the given marker the last thing in the mask? Asked of a -a 12 mask about its ?w, because a mask
// that ends in the base word is the one shape whose base words the mask processor can produce: the
// word goes behind them and the mask in front of it never has to be fed again.
//
// The same escaping applies, so "??w" ends in a literal w and not in a marker. Walking the whole mask
// rather than looking at the last two bytes is what tells those apart.

bool mask_ends_with_marker (const char *mask, const char marker)
{
  if (mask == NULL) return false;

  const size_t mask_len = strlen (mask);

  bool ends = false;

  for (size_t i = 0; i < mask_len; i++)
  {
    ends = false;

    if (mask[i] != '?') continue;

    i++;

    if (i == mask_len) break;

    if (mask[i] != marker) continue;

    ends = (i == (mask_len - 1));
  }

  return ends;
}

static int mp_gen_css_marked (hashcat_ctx_t *hashcat_ctx, char *mask_buf, size_t mask_len, cs_t *mp_sys, cs_t *mp_usr, cs_t *css_buf, u32 *css_cnt, const bool places_word)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

  memset (css_buf, 0, 256 * sizeof (cs_t));

  // Every mask is parsed from scratch, so the markers found in the previous one must not survive into
  // this one. With a mask file the masks differ and only some of them may carry a ?w.

  mask_ctx->has_w   = false;
  mask_ctx->has_q   = false;
  mask_ctx->pre_len = 0;
  mask_ctx->mid_len = 0;

  size_t mask_pos;
  size_t css_pos;

  for (mask_pos = 0, css_pos = 0; mask_pos < mask_len; mask_pos++, css_pos++)
  {
    char p0 = mask_buf[mask_pos];

    if (p0 == '?')
    {
      mask_pos++;

      if (mask_pos == mask_len)
      {
        event_log_error (hashcat_ctx, "Syntax error in mask: %s", mask_buf);

        return -1;
      }

      char p1 = mask_buf[mask_pos];

      u32 chr = (u32) p1;

      int rc = 0;

      switch (p1)
      {
        case 'l': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[0].cs_buf, mp_sys[0].cs_len, css_buf, css_pos);
                  break;
        case 'u': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[1].cs_buf, mp_sys[1].cs_len, css_buf, css_pos);
                  break;
        case 'd': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[2].cs_buf, mp_sys[2].cs_len, css_buf, css_pos);
                  break;
        case 's': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[3].cs_buf, mp_sys[3].cs_len, css_buf, css_pos);
                  break;
        case 'a': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[4].cs_buf, mp_sys[4].cs_len, css_buf, css_pos);
                  break;
        case 'b': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[5].cs_buf, mp_sys[5].cs_len, css_buf, css_pos);
                  break;
        case 'h': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[6].cs_buf, mp_sys[6].cs_len, css_buf, css_pos);
                  break;
        case 'H': rc = mp_add_cs_buf (hashcat_ctx, mp_sys[7].cs_buf, mp_sys[7].cs_len, css_buf, css_pos);
                  break;
        case '1': if (mp_usr[0].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 1 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[0].cs_buf, mp_usr[0].cs_len, css_buf, css_pos);
                  break;
        case '2': if (mp_usr[1].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 2 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[1].cs_buf, mp_usr[1].cs_len, css_buf, css_pos);
                  break;
        case '3': if (mp_usr[2].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 3 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[2].cs_buf, mp_usr[2].cs_len, css_buf, css_pos);
                  break;
        case '4': if (mp_usr[3].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 4 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[3].cs_buf, mp_usr[3].cs_len, css_buf, css_pos);
                  break;
        case '5': if (mp_usr[4].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 5 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[4].cs_buf, mp_usr[4].cs_len, css_buf, css_pos);
                  break;
        case '6': if (mp_usr[5].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 6 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[5].cs_buf, mp_usr[5].cs_len, css_buf, css_pos);
                  break;
        case '7': if (mp_usr[6].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 7 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[6].cs_buf, mp_usr[6].cs_len, css_buf, css_pos);
                  break;
        case '8': if (mp_usr[7].cs_len == 0) { event_log_error (hashcat_ctx, "Custom-charset 8 is undefined."); return -1; }
                  rc = mp_add_cs_buf (hashcat_ctx, mp_usr[7].cs_buf, mp_usr[7].cs_len, css_buf, css_pos);
                  break;
        case '?': rc = mp_add_cs_buf (hashcat_ctx, &chr, 1, css_buf, css_pos);
                  break;
        case 'w': rc = mp_set_w_marker (hashcat_ctx, mask_buf, css_pos);
                  css_pos--; // no css entry was added, and the loop is about to step css_pos on
                  break;
        case 'q': rc = mp_set_q_marker (hashcat_ctx, mask_buf, css_pos);
                  css_pos--; // same, ?q is a position and not a charset
                  break;
        default:  event_log_error (hashcat_ctx, "Syntax error in mask: %s", mask_buf);
                  return -1;
      }

      if (rc == -1) return -1;
    }
    else
    {
      if (hashconfig->opts_type & OPTS_TYPE_MT_HEX)
      {
        mask_pos++;

        // if there is no 2nd hex character, show an error:

        if (mask_pos == mask_len)
        {
          event_log_error (hashcat_ctx, "The hex-charset option expects exactly 2 hexadecimal chars. Failed mask: %s", mask_buf);

          return -1;
        }

        char p1 = mask_buf[mask_pos];

        // if they are not valid hex character, show an error:

        if ((is_valid_hex_char ((u8) p0) == false) || (is_valid_hex_char ((u8) p1) == false))
        {
          event_log_error (hashcat_ctx, "Invalid hex character detected in mask %s", mask_buf);

          return -1;
        }

        u32 chr = 0;

        chr |= (u32) hex_convert ((u8) p1) << 0;
        chr |= (u32) hex_convert ((u8) p0) << 4;

        const int rc = mp_add_cs_buf (hashcat_ctx, &chr, 1, css_buf, css_pos);

        if (rc == -1) return -1;
      }
      else
      {
        u32 chr = (u32) p0;

        const int rc = mp_add_cs_buf (hashcat_ctx, &chr, 1, css_buf, css_pos);

        if (rc == -1) return -1;
      }
    }
  }

  // -a 12 is defined by where the word sits, so a mask that does not say where that is has no meaning
  // in this mode. Checked here rather than at option parsing time because a mask file supplies masks
  // one at a time and every one of them has to carry the marker. A mask that only selects candidates
  // places no word, so it is not asked for one.

  const bool wants_w = (places_word == true) && ((hashcat_ctx->user_options->attack_mode == ATTACK_MODE_HYBRID) || (mask_feed_kind (hashcat_ctx->user_options) == MASK_FEED_HYBRID));

  if ((wants_w == true) && (mask_ctx->has_w == false))
  {
    event_log_error (hashcat_ctx, "Attack-mode 12 needs a ?w in the mask to say where the word goes. Failed mask: %s", mask_buf);

    return -1;
  }

  // A mask of ?w alone is a plain wordlist run with extra steps, but it is not a syntax error and the
  // length check below would reject it for the wrong reason.

  if ((css_pos == 0) && (mask_ctx->has_w == false))
  {
    event_log_error (hashcat_ctx, "Invalid mask length (0).");

    return -1;
  }

  *css_cnt = css_pos;

  return 0;
}

static int mp_gen_css (hashcat_ctx_t *hashcat_ctx, char *mask_buf, size_t mask_len, cs_t *mp_sys, cs_t *mp_usr, cs_t *css_buf, u32 *css_cnt)
{
  const int rc = mp_gen_css_marked (hashcat_ctx, mask_buf, mask_len, mp_sys, mp_usr, css_buf, css_cnt, true);

  return rc;
}

static int mp_get_truncated_mask (hashcat_ctx_t *hashcat_ctx, const char *mask_buf, const size_t mask_len, const u32 len, char *new_mask_buf, const size_t new_mask_sz)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  u32 mask_pos;

  u32 css_pos;

  for (mask_pos = 0, css_pos = 0; mask_pos < mask_len; mask_pos++, css_pos++)
  {
    if (css_pos == len) break;

    // the mask comes from a mask file and its length is not checked against the buffer anywhere on
    // the way here, and the two character forms below write at mask_pos + 1 as well

    if ((mask_pos + 2) > new_mask_sz)
    {
      event_log_error (hashcat_ctx, "Mask is too long: %s", mask_buf);

      return -1;
    }

    char p0 = mask_buf[mask_pos];

    new_mask_buf[mask_pos] = p0;

    if (p0 == '?')
    {
      mask_pos++;

      if (mask_pos == mask_len) break;

      new_mask_buf[mask_pos] = mask_buf[mask_pos];
    }
    else
    {
      if (hashconfig->opts_type & OPTS_TYPE_MT_HEX)
      {
        mask_pos++;

        if (mask_pos == mask_len)
        {
          event_log_error (hashcat_ctx, "The hex-charset option expects exactly 2 hexadecimal chars. Failed mask: %s", mask_buf);

          return -1;
        }

        char p1 = mask_buf[mask_pos];

        // if they are not valid hex character, show an error:

        if ((is_valid_hex_char ((u8) p0) == false) || (is_valid_hex_char ((u8) p1) == false))
        {
          event_log_error (hashcat_ctx, "Invalid hex character detected in mask: %s", mask_buf);

          return -1;
        }

        new_mask_buf[mask_pos] = p1;
      }
    }
  }

  return 0;
}

static void mp_setup_sys (cs_t *mp_sys)
{
  u32 pos;
  u32 chr;
  u32 donec[CHARSIZ] = { 0 };

  for (pos =  0, chr =  'a'; chr <=  'z'; chr++) { donec[chr] = 1;
                                                   mp_sys[0].cs_buf[pos++] = chr;
                                                   mp_sys[0].cs_len = pos; }

  for (pos =  0, chr =  'A'; chr <=  'Z'; chr++) { donec[chr] = 1;
                                                   mp_sys[1].cs_buf[pos++] = chr;
                                                   mp_sys[1].cs_len = pos; }

  for (pos =  0, chr =  '0'; chr <=  '9'; chr++) { donec[chr] = 1;
                                                   mp_sys[2].cs_buf[pos++] = chr;
                                                   mp_sys[2].cs_len = pos; }

  for (pos =  0, chr = 0x20; chr <= 0x7e; chr++) { if (donec[chr]) continue;
                                                   mp_sys[3].cs_buf[pos++] = chr;
                                                   mp_sys[3].cs_len = pos; }

  for (pos =  0, chr = 0x20; chr <= 0x7e; chr++) { mp_sys[4].cs_buf[pos++] = chr;
                                                   mp_sys[4].cs_len = pos; }

  for (pos =  0, chr = 0x00; chr <= 0xff; chr++) { mp_sys[5].cs_buf[pos++] = chr;
                                                   mp_sys[5].cs_len = pos; }

  for (pos =  0, chr = 0x30; chr <= 0x39; chr++) { mp_sys[6].cs_buf[pos++] = chr;
                                                   mp_sys[6].cs_len = pos; }
  for (pos = 10, chr = 0x61; chr <= 0x66; chr++) { mp_sys[6].cs_buf[pos++] = chr;
                                                   mp_sys[6].cs_len = pos; }

  for (pos =  0, chr = 0x30; chr <= 0x39; chr++) { mp_sys[7].cs_buf[pos++] = chr;
                                                   mp_sys[7].cs_len = pos; }
  for (pos = 10, chr = 0x41; chr <= 0x46; chr++) { mp_sys[7].cs_buf[pos++] = chr;
                                                   mp_sys[7].cs_len = pos; }
}

// A charset given as text belongs to whoever gave it: the command line for -1 to -8, the mask file
// for a charset field on one of its lines. rc_error says which, and a charset file is always the task.

static int mp_setup_usr (hashcat_ctx_t *hashcat_ctx, cs_t *mp_sys, cs_t *mp_usr, const char *buf, const u32 userindex, const rc_final_t rc_error)
{
  HCFILE fp;

  if (hc_fopen (&fp, buf, "rb") == false)
  {
    const int rc = mp_expand (hashcat_ctx, buf, strlen (buf), mp_sys, mp_usr, userindex, 1);

    if (rc == -1)
    {
      status_set_rc_error (hashcat_ctx, rc_error);

      return -1;
    }
  }
  else
  {
    char mp_file[1024];

    const size_t nread = hc_fread (mp_file, 1, sizeof (mp_file) - 1, &fp);

    // (size_t) -1 is a decode error rather than a length, and mp_file[nread] below would write the
    // terminator at the end of the address space. A compressed file that stops decoding ends there
    // without that, and only hc_ferror () tells it from a short file.

    if ((nread == (size_t) -1) || (hc_ferror (&fp) != 0))
    {
      event_log_error (hashcat_ctx, "%s: Custom charset file could not be read.", buf);

      hc_fclose (&fp);

      // A directory opens, and then reads as an error or as no end, so this is where one given as a
      // charset ends up. It is the command's, as a directory is everywhere else.

      status_set_rc_error (hashcat_ctx, (hc_path_is_directory (buf) == true) ? RC_FINAL_ERROR_COMMAND : RC_FINAL_ERROR_TASK);

      return -1;
    }

    if (!hc_feof (&fp))
    {
      event_log_error (hashcat_ctx, "%s: Custom charset file is too large.", buf);

      hc_fclose (&fp);

      status_set_rc_error (hashcat_ctx, (hc_path_is_directory (buf) == true) ? RC_FINAL_ERROR_COMMAND : RC_FINAL_ERROR_TASK);

      return -1;
    }

    hc_fclose (&fp);

    if (nread == 0)
    {
      event_log_error (hashcat_ctx, "%s: Custom charset file is empty.", buf);

      status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

      return -1;
    }

    mp_file[nread] = 0;

    const size_t len = superchop_with_length (mp_file, nread);

    if (len == 0)
    {
      event_log_error (hashcat_ctx, "%s: Custom charset file is corrupted.", buf);

      status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

      return -1;
    }

    const int rc = mp_expand (hashcat_ctx, mp_file, len, mp_sys, mp_usr, userindex, 0);

    if (rc == -1)
    {
      status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

      return -1;
    }
  }

  return 0;
}

static void mp_reset_usr (cs_t *mp_usr, const u32 userindex)
{
  mp_usr[userindex].cs_len = 0;

  memset (mp_usr[userindex].cs_buf, 0, sizeof (mp_usr[userindex].cs_buf));
}

// One mask through the parser a round of the attack uses, on charsets of its own, leaving the mask
// context as it found it. charsets holds the eight custom charsets, NULL where one is not defined.

static int mp_css_parse_charsets (hashcat_ctx_t *hashcat_ctx, const char *const *charsets, const char *mask, cs_t *css_buf, u32 *css_cnt, const bool markers_allowed)
{
  mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

  // Charsets of this call's own, not the mask context's. An attack mode that walks no mask never
  // allocates those, and one that does owns them for its own rounds.

  cs_t *mp_sys = (cs_t *) hccalloc (8, sizeof (cs_t));
  cs_t *mp_usr = (cs_t *) hccalloc (8, sizeof (cs_t));

  if ((mp_sys == NULL) || (mp_usr == NULL))
  {
    hcfree (mp_sys);
    hcfree (mp_usr);

    return -1;
  }

  // mp_gen_css () records the markers it passes in the mask context, so what a round of a mask attack
  // put there is put back before returning.

  const bool was_w = mask_ctx->has_w;
  const bool was_q = mask_ctx->has_q;

  const u32 was_pre = mask_ctx->pre_len;
  const u32 was_mid = mask_ctx->mid_len;

  int rc = 0;

  mp_setup_sys (mp_sys);

  for (u32 userindex = 0; userindex < 8; userindex++)
  {
    if (charsets[userindex] == NULL) continue;

    if (mp_setup_usr (hashcat_ctx, mp_sys, mp_usr, charsets[userindex], userindex, RC_FINAL_ERROR_COMMAND) == -1) rc = -1;
  }

  // A copy because mp_gen_css_marked () takes it non const, which it does for its callers rather than because it
  // writes to it.

  char *tmp = (rc == 0) ? hcstrdup (mask) : NULL;

  if (tmp != NULL)
  {
    rc = mp_gen_css_marked (hashcat_ctx, tmp, strlen (tmp), mp_sys, mp_usr, css_buf, css_cnt, markers_allowed);

    hcfree (tmp);
  }
  else
  {
    rc = -1;
  }

  // A ?w or a ?q says where a word goes, which is a question a hybrid attack asks. A caller that places
  // no word asks for them to be refused, because a marker would quietly stand for no position at all.

  if ((rc == 0) && (markers_allowed == false) && ((mask_ctx->has_w == true) || (mask_ctx->has_q == true)))
  {
    event_log_error (hashcat_ctx, "This mask cannot carry a ?w or a ?q, because it selects candidates rather than placing a word.");

    rc = -1;
  }

  mask_ctx->has_w   = was_w;
  mask_ctx->has_q   = was_q;
  mask_ctx->pre_len = was_pre;
  mask_ctx->mid_len = was_mid;

  hcfree (mp_sys);
  hcfree (mp_usr);

  return rc;
}

// The same on the custom charsets of the command line. mask_css_parse () below is one caller and
// mask_ctx_check_arg () the other.

static int mp_css_parse_detached (hashcat_ctx_t *hashcat_ctx, const char *mask, cs_t *css_buf, u32 *css_cnt, const bool markers_allowed)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  const char *const charsets[8] =
  {
    user_options->custom_charset_1,
    user_options->custom_charset_2,
    user_options->custom_charset_3,
    user_options->custom_charset_4,
    user_options->custom_charset_5,
    user_options->custom_charset_6,
    user_options->custom_charset_7,
    user_options->custom_charset_8,
  };

  const int rc = mp_css_parse_charsets (hashcat_ctx, charsets, mask, css_buf, css_cnt, markers_allowed);

  return rc;
}

// The characters a mask allows at each of its positions. A feed that filters what it produces by a
// mask, or tests a candidate against one, wants the charsets rather than the candidate generator, and
// this is the second and last part of the mask processor a plugin may reach.
//
// It is the same parser -a 3 uses, so ?a, a custom charset given with -1 through -8, a charset read
// from a file and an uppercase only hash mode all mean here what they mean there. Writing a second
// parser instead is how the two come to disagree about what a mask says.

HC_PLUGIN_API int mask_css_parse (hashcat_ctx_t *hashcat_ctx, const char *mask, cs_t *css_buf, const u32 css_max, u32 *css_cnt)
{
  if (hashcat_ctx == NULL) return -1;

  // The parser clears and fills a fixed 256 entries whatever the mask holds, so a caller that sized its
  // buffer for the mask it wrote rather than for the parser would be written past. Asked for rather than
  // assumed, because this is an entry point a feed outside this tree also calls.

  if (css_max < 256) return -1;

  if (hashcat_ctx->mask_ctx == NULL) return -1;

  if (hashcat_ctx->hashconfig == NULL) return -1;

  const int rc = mp_css_parse_detached (hashcat_ctx, mask, css_buf, css_cnt, false);

  return rc;
}

static int sp_setup_tbl (hashcat_ctx_t *hashcat_ctx)
{
  folder_config_t *folder_config = hashcat_ctx->folder_config;
  mask_ctx_t      *mask_ctx      = hashcat_ctx->mask_ctx;
  user_options_t  *user_options  = hashcat_ctx->user_options;

  char *shared_dir = folder_config->shared_dir;

  char *hcstat  = user_options->markov_hcstat2;
  u32   markov  = user_options->markov;
  u32   classic = user_options->markov_classic;
  bool  inverse = user_options->markov_inverse;

  hcstat_table_t *root_table_buf   = mask_ctx->root_table_buf;
  hcstat_table_t *markov_table_buf = mask_ctx->markov_table_buf;

  // Every pass below is bounded by this rather than by SP_PW_MAX. The markov index is
  // pw_pos * CHARSIZ * CHARSIZ + prev * CHARSIZ + cur, so the position is the outermost dimension and
  // the slices a run can reach are a prefix. That is what lets the decompression stop early as well as
  // the loops: a prefix of the stream is a shorter read, not a strided one.

  const u32 markov_pos_cnt = mask_ctx->sp_pw_max_used;

  const u64 markov_cnt = (u64) markov_pos_cnt * CHARSIZ * CHARSIZ;

  /**
   * Initialize hcstats
   */

  u64 *root_stats_buf = (u64 *) hccalloc (SP_ROOT_CNT, sizeof (u64));

  u64 *root_stats_ptr = root_stats_buf;

  u64 *root_stats_buf_by_pos[SP_PW_MAX];

  for (int i = 0; i < SP_PW_MAX; i++)
  {
    root_stats_buf_by_pos[i] = root_stats_ptr;

    root_stats_ptr += CHARSIZ;
  }

  u64 *markov_stats_buf = (u64 *) hccalloc (markov_cnt, sizeof (u64));

  u64 *markov_stats_ptr = markov_stats_buf;

  u64 *(*markov_stats_buf_by_key)[CHARSIZ] = (u64 *(*)[CHARSIZ]) hcmalloc (markov_pos_cnt * sizeof (*markov_stats_buf_by_key));

  for (u32 i = 0; i < markov_pos_cnt; i++)
  {
    for (int j = 0; j < CHARSIZ; j++)
    {
      markov_stats_buf_by_key[i][j] = markov_stats_ptr;

      markov_stats_ptr += CHARSIZ;
    }
  }

  /**
   * Load hcstats File
   */

  // A cut path names a file that is not there, and the error then blames the stats file rather than
  // the install path, so a path that does not fit is refused here.

  char hcstat_tmp[HCBUFSIZ_TINY];

  if (hcstat == NULL)
  {
    const int hcstat_len = snprintf (hcstat_tmp, sizeof (hcstat_tmp), "%s/%s", shared_dir, SP_HCSTAT);

    if ((hcstat_len >= (int) sizeof (hcstat_tmp)) || (hcstat_len < 0))
    {
      event_log_error (hashcat_ctx, "%s/%s: Path does not fit in %d bytes.", shared_dir, SP_HCSTAT, HCBUFSIZ_TINY);

      hcfree (root_stats_buf);
      hcfree (markov_stats_buf);
      hcfree (markov_stats_buf_by_key);

      return -1;
    }

    hcstat = hcstat_tmp;
  }

  struct stat s;

  if (stat (hcstat, &s) == -1)
  {
    event_log_error (hashcat_ctx, "%s: %s", hcstat, strerror (errno));

    hcfree (root_stats_buf);
    hcfree (markov_stats_buf);
    hcfree (markov_stats_buf_by_key);

    return -1;
  }

  HCFILE fp;

  if (hc_fopen_raw (&fp, hcstat, "rb") == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", hcstat, strerror (errno));

    hcfree (root_stats_buf);
    hcfree (markov_stats_buf);
    hcfree (markov_stats_buf_by_key);

    return -1;
  }

  u8 *inbuf = (u8 *) hcmalloc (s.st_size);

  size_t inlen = hc_fread (inbuf, 1, s.st_size, &fp);

  if (inlen != (size_t) s.st_size)
  {
    event_log_error (hashcat_ctx, "%s: Could not read data.", hcstat);

    hc_fclose (&fp);

    hcfree (inbuf);

    hcfree (root_stats_buf);
    hcfree (markov_stats_buf);
    hcfree (markov_stats_buf_by_key);

    return -1;
  }

  hc_fclose (&fp);

  // Header, the whole root table, then only the markov slices this run can address. hc_lzma2_decompress
  // fills the buffer it is given and reports what it wrote, and it is asked whether it filled it, so a
  // short buffer is a request for a prefix rather than a failure.

  const size_t want_len = (sizeof (u64) * 2) + (sizeof (u64) * SP_ROOT_CNT) + (sizeof (u64) * markov_cnt);

  u8 *outbuf = (u8 *) hcmalloc (want_len);

  size_t outlen = want_len;

  const char props = 0x1c; // lzma properties constant, retrieved with 7z2hashcat

  // The table is 128 MiB expanded and 235 KiB on disk, so it ships compressed and there is no version
  // that does not need a decompressor. When liblzma is missing every mask attack fails here, and
  // "Could not uncompress data" sends the user looking at the file rather than at the library. Say
  // which it is, and how to fix it, because the answer differs per platform.

  if (hc_lzma () == NULL)
  {
    event_log_error (hashcat_ctx, "%s: xz support is unavailable: %s.", hcstat, hc_lzma_error ());

    event_log_warning (hashcat_ctx, "This file is compressed and hashcat cannot read it without that library.");
    event_log_warning (hashcat_ctx, "Attack modes that use Markov statistics cannot run until it is present.");
    event_log_warning (hashcat_ctx, "To fix this, %s", hc_lzma_hint ());
    event_log_warning (hashcat_ctx, NULL);

    hcfree (inbuf);
    hcfree (outbuf);

    hcfree (root_stats_buf);
    hcfree (markov_stats_buf);
    hcfree (markov_stats_buf_by_key);

    return -1;
  }

  const bool res = hc_lzma2_decompress (inbuf, &inlen, outbuf, &outlen, &props);

  if (res == false)
  {
    event_log_error (hashcat_ctx, "%s: Could not uncompress data.", hcstat);

    hcfree (inbuf);
    hcfree (outbuf);

    hcfree (root_stats_buf);
    hcfree (markov_stats_buf);
    hcfree (markov_stats_buf_by_key);

    return -1;
  }

  if (outlen != want_len)
  {
    event_log_error (hashcat_ctx, "%s: Could not uncompress data.", hcstat);

    hcfree (inbuf);
    hcfree (outbuf);

    hcfree (root_stats_buf);
    hcfree (markov_stats_buf);
    hcfree (markov_stats_buf_by_key);

    return -1;
  }

  u64 *ptr = (u64 *) outbuf;

  u64 v = *ptr++;
  u64 z = *ptr++;

  memcpy (root_stats_buf,   ptr, sizeof (u64) * SP_ROOT_CNT);   ptr += SP_ROOT_CNT;
  memcpy (markov_stats_buf, ptr, sizeof (u64) * markov_cnt); // ptr += markov_cnt;

  hcfree (inbuf);
  hcfree (outbuf);

  /**
   * switch endianess
   */

  v = byte_swap_64 (v);
  z = byte_swap_64 (z);

  for (int i = 0; i < SP_ROOT_CNT; i++)   root_stats_buf[i]   = byte_swap_64 (root_stats_buf[i]);
  for (u64 i = 0; i < markov_cnt; i++)    markov_stats_buf[i] = byte_swap_64 (markov_stats_buf[i]);

  /**
   * markov inverse: https://github.com/hashcat/hashcat/issues/1058
   */

  if (inverse == true)
  {
    for (int i = 0; i < SP_ROOT_CNT; i++)   root_stats_buf[i]   = 0 - (1 + root_stats_buf[i]);
    for (u64 i = 0; i < markov_cnt; i++)    markov_stats_buf[i] = 0 - (1 + markov_stats_buf[i]);
  }

  /**
   * verify header
   */

  if (v != SP_VERSION)
  {
    event_log_error (hashcat_ctx, "%s: Invalid header", hcstat);

    hcfree (root_stats_buf);
    hcfree (markov_stats_buf);
    hcfree (markov_stats_buf_by_key);

    return -1;
  }

  if (z != 0)
  {
    event_log_error (hashcat_ctx, "%s: Invalid header", hcstat);

    hcfree (root_stats_buf);
    hcfree (markov_stats_buf);
    hcfree (markov_stats_buf_by_key);

    return -1;
  }

  /**
   * Markov modifier of hcstat_table on user request
   */

  if (markov == false)
  {
    memset (root_stats_buf,   0, SP_ROOT_CNT   * sizeof (u64));
    memset (markov_stats_buf, 0, markov_cnt * sizeof (u64));
  }

  if (classic)
  {
    /* Add all stats to first position */

    for (int i = 1; i < SP_PW_MAX; i++)
    {
      u64 *out = root_stats_buf_by_pos[0];
      u64 *in  = root_stats_buf_by_pos[i];

      for (int j = 0; j < CHARSIZ; j++)
      {
        *out++ += *in++;
      }
    }

    for (u32 i = 1; i < markov_pos_cnt; i++)
    {
      u64 *out = markov_stats_buf_by_key[0][0];
      u64 *in  = markov_stats_buf_by_key[i][0];

      for (int j = 0; j < CHARSIZ; j++)
      {
        for (int k = 0; k < CHARSIZ; k++)
        {
          *out++ += *in++;
        }
      }
    }

    /* copy them to all pw_positions */

    for (int i = 1; i < SP_PW_MAX; i++)
    {
      memcpy (root_stats_buf_by_pos[i], root_stats_buf_by_pos[0], CHARSIZ * sizeof (u64));
    }

    for (u32 i = 1; i < markov_pos_cnt; i++)
    {
      memcpy (markov_stats_buf_by_key[i][0], markov_stats_buf_by_key[0][0], CHARSIZ * CHARSIZ * sizeof (u64));
    }
  }

  /**
   * Initialize tables
   */

  hcstat_table_t *root_table_ptr = root_table_buf;

  hcstat_table_t *root_table_buf_by_pos[SP_PW_MAX];

  for (int i = 0; i < SP_PW_MAX; i++)
  {
    root_table_buf_by_pos[i] = root_table_ptr;

    root_table_ptr += CHARSIZ;
  }

  hcstat_table_t *markov_table_ptr = markov_table_buf;

  hcstat_table_t *(*markov_table_buf_by_key)[CHARSIZ] = (hcstat_table_t *(*)[CHARSIZ]) hcmalloc (markov_pos_cnt * sizeof (*markov_table_buf_by_key));

  for (u32 i = 0; i < markov_pos_cnt; i++)
  {
    for (int j = 0; j < CHARSIZ; j++)
    {
      markov_table_buf_by_key[i][j] = markov_table_ptr;

      markov_table_ptr += CHARSIZ;
    }
  }

  /**
   * Convert hcstat to tables
   */

  for (int i = 0; i < SP_ROOT_CNT; i++)
  {
    u32 key = i % CHARSIZ;

    root_table_buf[i].key = key;
    root_table_buf[i].val = root_stats_buf[i];
  }

  for (u64 i = 0; i < markov_cnt; i++)
  {
    u32 key = i % CHARSIZ;

    markov_table_buf[i].key = key;
    markov_table_buf[i].val = markov_stats_buf[i];
  }

  hcfree (root_stats_buf);
  hcfree (markov_stats_buf);
  hcfree (markov_stats_buf_by_key);


  /**
   * Finally sort them
   */

  for (int i = 0; i < SP_PW_MAX; i++)
  {
    qsort (root_table_buf_by_pos[i], CHARSIZ, sizeof (hcstat_table_t), sp_comp_val);
  }

  for (u32 i = 0; i < markov_pos_cnt; i++)
  {
    for (int j = 0; j < CHARSIZ; j++)
    {
      qsort (markov_table_buf_by_key[i][j], CHARSIZ, sizeof (hcstat_table_t), sp_comp_val);
    }
  }

  hcfree (markov_table_buf_by_key);

  return 0;
}

static int sp_get_sum (const u32 start, const u32 stop, const cs_t *root_css_buf, u128 *result)
{
  u128 sum = 1;

  u32 i;

  for (i = start; i < stop; i++)
  {
    if (overflow_check_u128_mul (sum, root_css_buf[i].cs_len) == true) return -1;

    sum *= root_css_buf[i].cs_len;
  }

  *result = sum;

  return 0;
}

// For the counts that stay u64: a mask piece the hybrid feed counts, an amplifier, an inner loop. The
// keyspace of a -a 3 mask, with or without rules, is the one count that may pass 2^64, and it takes
// sp_get_sum () directly.

static int sp_get_sum_u64 (const u32 start, const u32 stop, const cs_t *root_css_buf, u64 *result)
{
  u128 sum = 0;

  if (sp_get_sum (start, stop, root_css_buf, &sum) == -1) return -1;

  if (u128_fits_u64 (sum) == false) return -1;

  *result = u128_lo (sum);

  return 0;
}

// css_cnt bounds the markov half of the work. The table has one cs_t per (position, previous
// character), and a round only ever reads the rows belonging to its own positions: sp_exec () and
// generate_pw () index markov_css_buf[(i * CHARSIZ) + k] for i below css_cnt.
//
// markov_max is how many positions mask_ctx_init () allocated markov_css_buf for, on the host and on
// each device. It is a maximum over the whole mask queue, taken with mp_css_utf16le_expand () and
// mp_css_append_salt () allowed for, so no round can exceed it. Clamping css_cnt to it would hide a
// round that did, because the readers above have no bound of their own, so this checks instead.
//
// The root half stays whole. It is 256 entries against 65536, so there is nothing to win and one
// less thing to reason about.

static int sp_tbl_to_css (hashcat_ctx_t *hashcat_ctx, hcstat_table_t *root_table_buf, hcstat_table_t *markov_table_buf, cs_t *root_css_buf, cs_t *markov_css_buf, u32 threshold, u32 **uniq_tbls, const u32 css_cnt, const u32 markov_max)
{
  if (css_cnt > markov_max)
  {
    event_log_error (hashcat_ctx, "Mask reaches %u character positions, but only %u were prepared.", css_cnt, markov_max);

    return -1;
  }

  const u32 markov_cnt = css_cnt * CHARSIZ * CHARSIZ;

  memset (root_css_buf, 0, SP_PW_MAX * sizeof (cs_t));

  if (css_cnt > 0) memset (markov_css_buf, 0, (size_t) css_cnt * CHARSIZ * sizeof (cs_t));

  /**
   * Convert tables to css
   */

  for (u32 i = 0; i < SP_ROOT_CNT; i++)
  {
    u32 pw_pos = i / CHARSIZ;

    cs_t *cs = &root_css_buf[pw_pos];

    if (cs->cs_len == threshold) continue;

    u32 key = root_table_buf[i].key;

    if (uniq_tbls[pw_pos][key] == 0) continue;

    cs->cs_buf[cs->cs_len] = key;

    cs->cs_len++;
  }

  /**
   * Convert table to css
   */

  for (u32 i = 0; i < markov_cnt; i++)
  {
    u32 c = i / CHARSIZ;

    cs_t *cs = &markov_css_buf[c];

    if (cs->cs_len == threshold) continue;

    u32 pw_pos = c / CHARSIZ;

    u32 key = markov_table_buf[i].key;

    if ((pw_pos + 1) < SP_PW_MAX) if (uniq_tbls[pw_pos + 1][key] == 0) continue;

    cs->cs_buf[cs->cs_len] = key;

    cs->cs_len++;
  }

  /*
  for (u32 i = 0; i < 8; i++)
  {
    for (u32 j = 0x20; j < 0x80; j++)
    {
      cs_t *ptr = &markov_css_buf[(i * CHARSIZ) + j];

      printf ("pos:%u key:%u len:%u" EOL, i, j, ptr->cs_len);

      for (u32 k = 0; k < 10; k++)
      {
        printf ("  %u" EOL,  ptr->cs_buf[k]);
      }
    }
  }
  */

  return 0;
}

// One position of the walk, shared by both decoders below: the digit selects the character, which is
// written out and chooses the charset of the next position. The digits are taken in the order
// generate_pw () in the markov kernels takes them, so a crack decodes to the candidate the device
// hashed.

static inline const cs_t *sp_exec_step (const cs_t *cs, const cs_t *markov_css_buf, char *pw_buf, const u32 start, const u32 i, const u32 m)
{
  const u32 k = cs->cs_buf[m];

  pw_buf[i - start] = (char) k;

  const cs_t *next = &markov_css_buf[(i * CHARSIZ) + k];

  return next;
}

// The rest of a walk below 2^64, from the position from on, where cs is the charset that position
// takes.

static inline void sp_exec_walk (u64 v, char *pw_buf, const cs_t *cs, const cs_t *markov_css_buf, const u32 start, const u32 from, const u32 stop)
{
  for (u32 i = from; i < stop; i++)
  {
    const u64 m = v % cs->cs_len;
    const u64 d = v / cs->cs_len;

    v = d;

    cs = sp_exec_step (cs, markov_css_buf, pw_buf, start, i, (u32) m);
  }
}

void sp_exec (u64 ctx, char *pw_buf, cs_t *root_css_buf, cs_t *markov_css_buf, u32 start, u32 stop)
{
  sp_exec_walk (ctx, pw_buf, &root_css_buf[start], markov_css_buf, start, start, stop);
}

// Each position divides by a charset size, so a position past 2^64 drops below it after a few steps.
// Only those steps divide in 128 bits, and the u64 walk takes over from there. A position below 2^64
// goes straight to the walk, which keeps the library calls of the wide division out of its loop.

void sp_exec_u128 (const u128 ctx, char *pw_buf, const cs_t *root_css_buf, const cs_t *markov_css_buf, const u32 start, const u32 stop)
{
  u128 v = ctx;

  const cs_t *cs = &root_css_buf[start];

  u32 i = start;

  while ((i < stop) && (u128_fits_u64 (v) == false))
  {
    const u32 m = (u32) (v % cs->cs_len);

    v /= cs->cs_len;

    cs = sp_exec_step (cs, markov_css_buf, pw_buf, start, i, m);

    i++;
  }

  sp_exec_walk (u128_lo (v), pw_buf, cs, markov_css_buf, start, i, stop);
}

// The right side of a split mask, the amplifier the device walks in its inner loop, is walked with
// its highest position as its lowest digit, so that consecutive right words share their low bytes.
// The run kernels of MD4 and NTLM hoist work out of their loop on that. sp_exec () and the markov
// kernel's generate_pw () take the lowest position as the lowest digit, and every position has a
// fixed radix, so the two offsets of one candidate convert into each other by taking the digits in
// one order and assembling them in the other. r_markov does the same conversion on the device.

static u64 sp_right_to_left (u64 right, const cs_t *root_css_buf, const u32 start, const u32 stop)
{
  u64 left = 0;

  for (u32 i = stop; i > start; i--)
  {
    const u64 len = root_css_buf[i - 1].cs_len;

    left = (left * len) + (right % len);

    right /= len;
  }

  return left;
}

static u64 sp_left_to_right (u64 left, const cs_t *root_css_buf, const u32 start, const u32 stop)
{
  u64 right = 0;

  for (u32 i = start; i < stop; i++)
  {
    const u64 len = root_css_buf[i].cs_len;

    right = (right * len) + (left % len);

    left /= len;
  }

  return right;
}

void sp_exec_r (u64 ctx, char *pw_buf, cs_t *root_css_buf, cs_t *markov_css_buf, u32 start, u32 stop)
{
  const u64 left = sp_right_to_left (ctx, root_css_buf, start, stop);

  sp_exec (left, pw_buf, root_css_buf, markov_css_buf, start, stop);
}

// sp_exec () read backwards: the offset that produces a given stretch of a candidate.
//
// Going forward, each position takes one digit off the offset, lowest position first, writes the
// character that digit selects, and lets that character choose the next position's charset. Every
// position has a fixed radix, which is what lets sp_get_sum () call the keyspace a plain product, so
// coming back is a Horner accumulation: find the character in the charset the walk has arrived at and
// that is the digit.
//
// The walk starts from root_css_buf[start] and not from a markov charset, exactly as sp_exec () does,
// which is what makes the two halves of a split mask invertible one at a time.
//
// A character the arrived-at charset does not hold is a real refusal and the position is reported, so
// the caller can say whether the mask never allowed it there or --markov-threshold dropped it.

static bool sp_rank (const cs_t *root_css_buf, const cs_t *markov_css_buf, const u8 *pw_buf, const u32 start, const u32 stop, u128 *result, u32 *fail_pos)
{
  u128 off = 0;
  u128 mul = 1;

  const cs_t *cs = &root_css_buf[start];

  for (u32 i = start; i < stop; i++)
  {
    const u32 k = pw_buf[i];

    u32 m;

    for (m = 0; m < cs->cs_len; m++)
    {
      if (cs->cs_buf[m] == k) break;
    }

    if (m == cs->cs_len)
    {
      *fail_pos = i;

      return false;
    }

    off += ((u128) m) * mul;
    mul *= cs->cs_len;

    cs = &markov_css_buf[(i * CHARSIZ) + k];
  }

  *result = off;

  return true;
}

// sp_rank () for a piece of a mask that sp_get_sum_u64 () sized, so its offset fits a u64.

static bool sp_rank_u64 (const cs_t *root_css_buf, const cs_t *markov_css_buf, const u8 *pw_buf, const u32 start, const u32 stop, u64 *result, u32 *fail_pos)
{
  u128 off = 0;

  if (sp_rank (root_css_buf, markov_css_buf, pw_buf, start, stop, &off, fail_pos) == false) return false;

  *result = u128_lo (off);

  return true;
}

// sp_rank () for the right side, whose offset counts the other way.

static bool sp_rank_r (const cs_t *root_css_buf, const cs_t *markov_css_buf, const u8 *pw_buf, const u32 start, const u32 stop, u64 *result, u32 *fail_pos)
{
  u64 left = 0;

  if (sp_rank_u64 (root_css_buf, markov_css_buf, pw_buf, start, stop, &left, fail_pos) == false) return false;

  *result = sp_left_to_right (left, root_css_buf, start, stop);

  return true;
}

// Whether the mask itself allows a character at a position, as opposed to whether the tables built
// from it still hold that character. The two differ only under --markov-threshold, and telling them
// apart is the difference between "this mask cannot spell it" and "raise -t and it can".

static bool mp_css_allows (const cs_t *css_buf, const u32 css_pos, const u32 chr)
{
  const cs_t *cs = &css_buf[css_pos];

  for (u32 i = 0; i < cs->cs_len; i++)
  {
    if (cs->cs_buf[i] == chr) return true;
  }

  return false;
}

// Whether -S would reach the candidate, which is the same mask walked in one piece rather than in
// the two the devices need. Asked on both the hit and the miss path, because the two engines can
// each hold a candidate the other does not.

static bool mask_ctx_lookup_whole (const mask_ctx_t *mask_ctx, const u8 *pw_buf, const u32 css_cnt_orig)
{
  u128 whole = 0;

  u32 whole_fail = 0;

  return sp_rank (mask_ctx->root_css_buf, mask_ctx->markov_css_buf, pw_buf, 0, css_cnt_orig, &whole, &whole_fail);
}

// Where this round's mask reaches the candidate --lookup asked about.
//
// The run does not walk a mask in one piece. mp_css_split_cnt () cuts it into the amplifier, the
// css_cnt_r lowest positions, and the base word, everything above them, and the two are enumerated
// separately: the base word walk starts from root_css_buf[css_cnt_r] rather than from the markov
// charset the character below it would have chosen. So the cut is walked back the same way, in two
// pieces, or the answer would be the offset of a candidate this run never produces.
//
// css_cnt_orig is the mask's own length. mask_ctx->css_cnt can be longer, because an appended salt
// adds fixed positions to it, and those are not the user's to spell. They cost nothing to leave out:
// a fixed position has radix 1, so it contributes no digit and multiplies the offset by nothing.

static void mask_ctx_lookup (hashcat_ctx_t *hashcat_ctx, const u32 css_cnt_orig, const u32 css_cnt_r)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const user_options_t *user_options = hashcat_ctx->user_options;

  mask_ctx_t    *mask_ctx = hashcat_ctx->mask_ctx;
  mask_lookup_t *lookup   = &mask_ctx->lookup;

  if (user_options->lookup == NULL) return;

  // The queue is walked in the order the run walks it, so the first round that reaches the candidate
  // is where the run reaches it and no later round can be nearer.

  if (lookup->hit == true) return;

  const u8 *arg     = (const u8 *) user_options->lookup;
  const u32 arg_len = (u32) strlen (user_options->lookup);

  u8 cand[PW_MAX];

  u32 cand_len = 0;

  // A ?b mask produces candidates that no command line can carry, and a shell cannot pass a NUL byte
  // at all. $HEX[...] is how the rest of hashcat writes such a word, in the potfile and in --show,
  // so a candidate is accepted in it here for the same reason.

  if (is_hexify (arg, arg_len) == true)
  {
    cand_len = (u32) exec_unhexify (arg, arg_len, cand, sizeof (cand));
  }
  else
  {
    if (arg_len > sizeof (cand)) return;

    memcpy (cand, arg, arg_len);

    cand_len = arg_len;
  }

  // A mode that hashes in upper case has had every charset folded by mp_add_cs_buf (), so a lower
  // case candidate would be refused by a run that does reach it, spelled the mode's way.

  if (hashconfig->opts_type & OPTS_TYPE_PT_UPPER)
  {
    for (u32 i = 0; i < cand_len; i++) cand[i] = (u8) toupper (cand[i]);

    lookup->uppered = true;
  }

  if (hashconfig->opts_type & OPTS_TYPE_PT_LOWER)
  {
    for (u32 i = 0; i < cand_len; i++) cand[i] = (u8) tolower (cand[i]);

    lookup->lowered = true;
  }

  // The candidate as the mask spells it. A mode that hashes UTF-16 has had its css expanded to two
  // entries per character, one of them a fixed zero, and the run compares against that rather than
  // against what the user typed.

  u8 pw_buf[PW_MAX * 2];

  u32 pw_len = 0;

  // How many css entries one character of the candidate occupies, which is two for a UTF-16 mode and
  // one for everything else. Every position the user is told about is divided back down by it, so a
  // refusal is reported at the character they typed and not at the byte the mask counts.

  u32 stride = 1;

  if ((user_options->slow_candidates == false) && (hashconfig->opts_type & OPTS_TYPE_PT_UTF16LE))
  {
    for (u32 i = 0; i < cand_len; i++)
    {
      pw_buf[(i * 2) + 0] = cand[i];
      pw_buf[(i * 2) + 1] = 0;
    }

    pw_len = cand_len * 2;
    stride = 2;
  }
  else if ((user_options->slow_candidates == false) && (hashconfig->opts_type & OPTS_TYPE_PT_UTF16BE))
  {
    for (u32 i = 0; i < cand_len; i++)
    {
      pw_buf[(i * 2) + 0] = 0;
      pw_buf[(i * 2) + 1] = cand[i];
    }

    pw_len = cand_len * 2;
    stride = 2;
  }
  else
  {
    memcpy (pw_buf, cand, cand_len);

    pw_len = cand_len;
  }

  // A mask of the wrong length holds no offset at all. It is still worth recording, because a queue
  // in which no mask is the right length is a different answer from one where the lengths are there
  // and the characters are not.

  if (pw_len != css_cnt_orig)
  {
    if (lookup->miss == MASK_LOOKUP_MISS_NONE)
    {
      lookup->miss       = MASK_LOOKUP_MISS_LENGTH;
      lookup->round_miss = mask_ctx->masks_pos;
      lookup->miss_pos   = 0;
      lookup->miss_chr   = 0;

      snprintf (lookup->mask_miss, sizeof (lookup->mask_miss), "%s", mask_ctx->mask);
    }

    return;
  }

  u64  amp  = 0;
  u128 word = 0;

  u32 fail_pos = 0;

  const bool got = sp_rank_r (mask_ctx->root_css_buf, mask_ctx->markov_css_buf, pw_buf, 0, css_cnt_r, &amp, &fail_pos)
                && sp_rank (mask_ctx->root_css_buf, mask_ctx->markov_css_buf, pw_buf, css_cnt_r, css_cnt_orig, &word, &fail_pos);

  if (got == false)
  {
    // The other engine, asked the same question. -S walks the mask in one piece, so a character the
    // split refused at the boundary can still be there, and saying so is the difference between
    // "change the mask" and "add -S". Only the direction that costs one walk is answered: a run that
    // already has -S has no second engine to offer, because the split is what the devices need.

    // Sticky across the queue, because the claim it backs is about the queue: some mask in it is one
    // -S would reach. A plain assignment would leave the last round's answer rather than the queue's.

    if (css_cnt_r > 0)
    {
      lookup->other_probed = true;

      if (mask_ctx_lookup_whole (mask_ctx, pw_buf, css_cnt_orig) == true) lookup->other = true;
    }

    // A miss from a mask of the right length always beats one from a mask of the wrong length, and
    // among those the one that got furthest along the candidate is the one worth naming.

    if ((lookup->miss == MASK_LOOKUP_MISS_NONE) || (lookup->miss == MASK_LOOKUP_MISS_LENGTH) || (((fail_pos / stride) + 1) > lookup->miss_pos))
    {
      const u32 chr = pw_buf[fail_pos];

      lookup->miss       = (mp_css_allows (mask_ctx->css_buf, fail_pos, chr) == true) ? MASK_LOOKUP_MISS_MARKOV : MASK_LOOKUP_MISS_CHARSET;
      lookup->round_miss = mask_ctx->masks_pos;
      lookup->miss_pos   = (fail_pos / stride) + 1;
      lookup->miss_chr   = chr;

      snprintf (lookup->mask_miss, sizeof (lookup->mask_miss), "%s", mask_ctx->mask);
    }

    return;
  }

  // The same question of the other engine, now that this one has answered. A candidate the split
  // reaches can be one -S does not: the split walk restarts from root_css_buf[css_cnt_r], and under
  // --markov-threshold root holds characters the markov table at that position does not. Handing out
  // an offset without saying that would send a user who later adds -S past their own password.

  if (css_cnt_r > 0)
  {
    lookup->other_probed = true;
    lookup->other        = mask_ctx_lookup_whole (mask_ctx, pw_buf, css_cnt_orig);
  }

  lookup->hit     = true;
  lookup->round   = mask_ctx->masks_pos;
  lookup->word    = word;
  lookup->amp     = amp;
  lookup->amp_cnt = mask_ctx->bfs_cnt;

  snprintf (lookup->mask, sizeof (lookup->mask), "%s", mask_ctx->mask);
}

// Copy one piece of a -a 12 candidate without running past out_max, the size of the buffer it goes
// into, and report how much was taken.

static u32 hybrid_append (u8 *out_buf, const u32 out_len, const u32 out_max, const u8 *src, const u32 src_len)
{
  if (out_len >= out_max) return 0;

  const u32 copy_len = MIN (src_len, out_max - out_len);

  // an absent piece is passed as NULL with a length of 0, and memcpy () must not be handed NULL even
  // for 0 bytes

  if (copy_len == 0) return 0;

  memcpy (out_buf + out_len, src, copy_len);

  return copy_len;
}

// The mask value at an amplifier position, produced whole. With a ?q an amplifier position covers a
// mask value and a word from the second wordlist together, and the word index runs fastest so that one
// pass of the mask is one pass of that wordlist.

u32 hybrid_amp_mask (hashcat_ctx_t *hashcat_ctx, const u64 off, char *mask_buf)
{
  const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

  u64 mask_pos = off;

  if (mask_ctx->has_q == true)
  {
    const u64 words_cnt = generic_ctx_keyspace_u64 (hashcat_ctx, GENERIC_ROLE_AMP);

    mask_pos = off / words_cnt;
  }

  sp_exec (mask_pos, mask_buf, mask_ctx->root_css_buf, mask_ctx->markov_css_buf, 0, mask_ctx->css_cnt);

  return mask_ctx->css_cnt;
}

// Put one -a 12 candidate together out of the amplifier the fill already built, rather than out of
// the amplifier position. Two reasons it has to come from the buffer.
//
// The bytes in it are the bytes the kernel was given. The second word has been through the -k rule
// and the encoding options, and reading the feed again here would report the word before any of that.
// It would also be a second reader of a feed the device thread is in the middle of: the fill seeks
// once per chunk and then reads forward through it, so a status refresh landing mid chunk would move
// the shared position and the rest of that chunk would get the wrong words.
//
// And the item is no longer at the position it belongs to. A ?q word the transform refuses gives up
// its item, so everything the fill accepted after it has moved up, and only the fill knows by how
// much. The buffer is the record of what it decided.

u32 hybrid_amp_rebuild (hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param, const u32 il_pos, u8 *out_buf, const u32 out_max, const u8 *base_buf, const u32 base_len)
{
  const combinator_ctx_t *combinator_ctx = hashcat_ctx->combinator_ctx;

  u32 out_len = 0;

  if (combinator_ctx->combs_mode == COMBINATOR_MODE_BASE_MIDDLE)
  {
    const pw_t *pre_ptr  = &device_param->combs_buf[((u64) il_pos * COMBS_PIECE_CNT) + COMBS_PIECE_PRE];
    const pw_t *mid_ptr  = &device_param->combs_buf[((u64) il_pos * COMBS_PIECE_CNT) + COMBS_PIECE_MID];
    const pw_t *word_ptr = &device_param->combs_buf[((u64) il_pos * COMBS_PIECE_CNT) + COMBS_PIECE_WORD];
    const pw_t *post_ptr = &device_param->combs_buf[((u64) il_pos * COMBS_PIECE_CNT) + COMBS_PIECE_POST];

    out_len += hybrid_append (out_buf, out_len, out_max, (const u8 *) pre_ptr->i,  pre_ptr->pw_len);
    out_len += hybrid_append (out_buf, out_len, out_max, base_buf,                 base_len);
    out_len += hybrid_append (out_buf, out_len, out_max, (const u8 *) mid_ptr->i,  mid_ptr->pw_len);
    out_len += hybrid_append (out_buf, out_len, out_max, (const u8 *) word_ptr->i, word_ptr->pw_len);
    out_len += hybrid_append (out_buf, out_len, out_max, (const u8 *) post_ptr->i, post_ptr->pw_len);

    return out_len;
  }

  // One buffer, and which side of the base word it goes on is the whole difference between the two
  // layouts that use one.

  const pw_t *one_ptr = &device_param->combs_buf[il_pos];

  if (combinator_ctx->combs_mode == COMBINATOR_MODE_BASE_RIGHT)
  {
    out_len += hybrid_append (out_buf, out_len, out_max, (const u8 *) one_ptr->i, one_ptr->pw_len);
    out_len += hybrid_append (out_buf, out_len, out_max, base_buf,                base_len);

    return out_len;
  }

  out_len += hybrid_append (out_buf, out_len, out_max, base_buf,                base_len);
  out_len += hybrid_append (out_buf, out_len, out_max, (const u8 *) one_ptr->i, one_ptr->pw_len);

  return out_len;
}

// Put one -a 12 candidate together from its pieces, in the one order the amplifier kernel also uses:
// mask, base word, mask, second word, mask. Any of the five may be empty. out_max is the size of
// out_buf.

u32 hybrid_assemble_max (hashcat_ctx_t *hashcat_ctx, u8 *out_buf, const u32 out_max, const char *mask_buf, const u8 *base_buf, const u32 base_len, const u8 *word_buf, const u32 word_len)
{
  const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

  const u32 pre_len  = mask_ctx->pre_len;
  const u32 mid_len  = mask_ctx->mid_len;
  const u32 post_len = mask_ctx->css_cnt - pre_len - mid_len;

  const u8 *mask_ptr = (const u8 *) mask_buf;

  u32 out_len = 0;

  out_len += hybrid_append (out_buf, out_len, out_max, mask_ptr,                     pre_len);
  out_len += hybrid_append (out_buf, out_len, out_max, base_buf,                     base_len);
  out_len += hybrid_append (out_buf, out_len, out_max, mask_ptr + pre_len,           mid_len);
  out_len += hybrid_append (out_buf, out_len, out_max, word_buf,                     word_len);
  out_len += hybrid_append (out_buf, out_len, out_max, mask_ptr + pre_len + mid_len, post_len);

  return out_len;
}

// A candidate the host builds goes into a pw_t, so it is cut at PW_MAX.

u32 hybrid_assemble (hashcat_ctx_t *hashcat_ctx, u8 *out_buf, const char *mask_buf, const u8 *base_buf, const u32 base_len, const u8 *word_buf, const u32 word_len)
{
  const u32 out_len = hybrid_assemble_max (hashcat_ctx, out_buf, PW_MAX, mask_buf, base_buf, base_len, word_buf, word_len);

  return out_len;
}

static int mask_append_final (hashcat_ctx_t *hashcat_ctx, const char *mask, const size_t mask_pos)
{
  mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

  const user_options_t *user_options = hashcat_ctx->user_options;

  if (mask_ctx->masks_avail == mask_ctx->masks_cnt)
  {
    char **tmp = (char **) hcrealloc (mask_ctx->masks, mask_ctx->masks_avail * sizeof (char *), INCR_MASKS * sizeof (char *));

    if (tmp == NULL) return -1;

    mask_ctx->masks = tmp;

    mask_ctx->masks_avail += INCR_MASKS;
  }

  // -a 6 and -a 7 are -a 12 masks with the ?w at one end, and this is where it goes on. Here rather
  // than on the argument, because every mask arrives here and this is the last thing that happens to
  // one: an --increment mask arrives already truncated and already mirrored, so -i keeps working with
  // no change to the increment machinery at all. A mask file line still carries its charsets in front
  // of the mask, and mask_pos is where the mask itself starts, so a leading ?w goes there and not
  // into the first charset.

  char mask_buf[256];

  if (user_options->marker_policy != MARKER_POLICY_NONE)
  {
    int mask_buf_len = 0;

    if (user_options->marker_policy == MARKER_POLICY_PREFIX_W)
    {
      mask_buf_len = snprintf (mask_buf, sizeof (mask_buf), "%.*s?w%s", (int) mask_pos, mask, mask + mask_pos);
    }
    else
    {
      mask_buf_len = snprintf (mask_buf, sizeof (mask_buf), "%s?w", mask);
    }

    if (mask_buf_len >= (int) sizeof (mask_buf))
    {
      event_log_error (hashcat_ctx, "%s: mask is too long.", mask);

      return -1;
    }

    mask = mask_buf;
  }

  mask_ctx->masks[mask_ctx->masks_cnt] = hcstrdup (mask);

  mask_ctx->masks_cnt++;

  return 0;
}

// ?l?u?d -> ?d?u?l
static char* reverseMask (const char *mask, const char *prepend)
{
  u32 maskLength = strlen (mask);
  u32 prependLength = strlen (prepend);

  // The buffer was a fixed 256 bytes while both loops below index by the lengths of the two strings
  // they are given, and a mask file line can carry more than that. The prepend copy writes
  // prependLength + 1 bytes and the reversal writes maskLength, so the buffer holds both.

  char *tmp_buf = (char *) hcmalloc (maskLength + prependLength + 2);

  u32 i = 0;

  // Add prepend section to tmp_buf, avoiding reversal
  if (prependLength != 0)
  {
    for (i = 0; i < prependLength ; i++)
    {
      tmp_buf[i] = prepend[i];
    }
    tmp_buf[i++] = ',';
  }

  // The reversal below starts j at maskLength - 1, which an empty mask underflows to 0xffffffff.
  // The loop condition underflows with it, so every pass writes far outside the buffer. No caller
  // passes an empty mask today and this no longer depends on that.

  if (maskLength == 0)
  {
    tmp_buf[i] = 0;

    return tmp_buf;
  }

  for (u32 j = maskLength - 1; i <= maskLength - 1 ; i++)
  {
    if (mask[i] == '?' && mask[i + 1] != '\0')
    {
        tmp_buf[j--] = mask[i + 1];
        tmp_buf[j--] = mask[i];
        i++;
    }
    else
    {
        tmp_buf[j--] = mask[i];
    }
  }

  // The string ended only because hcmalloc () hands back a zeroed buffer. Terminating it here says
  // so rather than relying on it.

  tmp_buf[maskLength] = 0;

  return tmp_buf;
}

static int mask_append (hashcat_ctx_t *hashcat_ctx, const char *mask, const char *prepend)
{
  hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->increment != INCREMENT_NONE)
  {
    const u32 mask_length = mp_get_length (mask, hashconfig->opts_type);

    u32 increment_min = user_options->increment_min;
    u32 increment_max = user_options->increment_max;

    increment_max = MIN (increment_max, mask_length);

    if (user_options->attack_mode == ATTACK_MODE_BF)
    {
      const u32 pw_min = hashconfig->pw_min;
      const u32 pw_max = hashconfig->pw_max;

      increment_min = MAX (increment_min, pw_min);
      increment_max = MIN (increment_max, pw_max);
    }

    for (u32 increment_len = increment_min; increment_len <= increment_max; increment_len++)
    {
      // 256 usable bytes and one more for a terminator. mp_get_truncated_mask fills the usable part
      // and the callers below run strlen over the result, so the last byte has to stay zero.

      char *mask_truncated = (char *) hcmalloc (256 + 1);

      char *mask_truncated_next = mask_truncated;

      if (prepend)
      {
        // this happens with maskfiles only

        // snprintf returns what it would have written, so a long prefix from a mask file moved the
        // cursor past the end of the buffer before anything else was written into it

        const int prepend_len = snprintf (mask_truncated, 256, "%s,", prepend);

        if ((prepend_len < 0) || (prepend_len >= 256))
        {
          event_log_error (hashcat_ctx, "Mask is too long: %s", mask);

          hcfree (mask_truncated);

          break;
        }

        mask_truncated_next += prepend_len;
      }

      // reverseMask () below hands back a new buffer that starts with the same prefix, so the offset
      // of the mask is taken here, while mask_truncated_next still points into this one.

      const size_t mask_pos = (size_t) (mask_truncated_next - mask_truncated);

      if (user_options->increment == INCREMENT_INVERSED)
      {
        char *mask_reversed = reverseMask (mask, "");

        const int rc_truncated = mp_get_truncated_mask (hashcat_ctx, mask_reversed, strlen (mask), increment_len, mask_truncated_next, 256 - (size_t) (mask_truncated_next - mask_truncated));

        hcfree (mask_reversed);

        if (rc_truncated == -1)
        {
          hcfree (mask_truncated);

          break;
        }

        char *mask_restored = NULL;

        if (prepend)
        {
          mask_restored = reverseMask (mask_truncated, prepend);
        }
        else
        {
          mask_restored = reverseMask (mask_truncated, "");
        }

        hcfree (mask_truncated);

        mask_truncated = mask_restored;
      }
      else
      {
        if (mp_get_truncated_mask (hashcat_ctx, mask, strlen (mask), increment_len, mask_truncated_next, 256 - (size_t) (mask_truncated_next - mask_truncated)) == -1)
        {
          hcfree (mask_truncated);

          break;
        }
      }

      const int rc = mask_append_final (hashcat_ctx, mask_truncated, mask_pos);

      hcfree (mask_truncated);

      if (rc == -1) return -1;
    }
  }
  else
  {
    if (prepend)
    {
      // this happens with maskfiles only

      char *prepend_mask = NULL;

      hc_asprintf (&prepend_mask, "%s,%s", prepend, mask);

      const int rc = mask_append_final (hashcat_ctx, prepend_mask, strlen (prepend) + 1);

      hcfree (prepend_mask);

      if (rc == -1) return -1;
    }
    else
    {
      if (mask_append_final (hashcat_ctx, mask, 0) == -1) return -1;
    }
  }

  return 0;
}

// Whether the mask is a feed's source rather than the device's own generator.
//
// -a 3 given rules cannot generate on the device, because no kernel both walks a mask and applies a
// rule, so user_options_alias_attack_mode () rewrites it to -a 8 with the mask feed and the rules
// amplify the feed's candidates the way they do for every other feed. attack_mode_typed is what the
// user asked for and survives the rewrite, so the pair is what identifies the case.
//
// Everything the mask processor does is still wanted here. The one thing it must not do is cut the
// mask in two so that a suffix is generated on the device, because under the feed there is no
// device side to generate it.

mask_feed_kind_t mask_feed_kind (const user_options_t *user_options)
{
  if (user_options->attack_mode != ATTACK_MODE_GENERIC) return MASK_FEED_NONE;

  // What the user typed is what says which feed this is, because the rewrite has already happened by
  // the time anyone asks. -a 1, -a 6 and -a 7 are one attack below the option parser, so all four of
  // the hybrid shapes answer together.

  if (user_options->attack_mode_typed == ATTACK_MODE_BF) return MASK_FEED_MASK;

  if (user_options->attack_mode_typed == ATTACK_MODE_COMBI)   return MASK_FEED_HYBRID;
  if (user_options->attack_mode_typed == ATTACK_MODE_HYBRID1) return MASK_FEED_HYBRID;
  if (user_options->attack_mode_typed == ATTACK_MODE_HYBRID2) return MASK_FEED_HYBRID;
  if (user_options->attack_mode_typed == ATTACK_MODE_HYBRID)  return MASK_FEED_HYBRID;

  return MASK_FEED_NONE;
}

bool mask_is_feed (const user_options_t *user_options)
{
  const bool is_feed = (mask_feed_kind (user_options) != MASK_FEED_NONE);

  return is_feed;
}

u32 mp_get_length (const char *mask, const u32 opts_type)
{
  bool ignore_next = false;

  u32 len = 0;

  const size_t mask_len = strlen (mask);

  for (size_t i = 0; i < mask_len; i++)
  {
    if (ignore_next == true)
    {
      ignore_next = false;
    }
    else
    {
      if (mask[i] == '?')
      {
        ignore_next = true;
      }

      if (opts_type & OPTS_TYPE_MT_HEX)
      {
        ignore_next = true;
      }

      len++;
    }
  }

  return len;
}

static char *mask_ctx_parse_maskfile_find_mask (char *line_buf, const size_t line_len)
{
  char *mask_buf = line_buf;

  bool escaped = false;

  for (size_t i = 0; i < line_len; i++)
  {
    if (escaped == true)
    {
      escaped = false;
    }
    else
    {
      if (line_buf[i] == '\\')
      {
        escaped = true;
      }
      else if (line_buf[i] == ',')
      {
        mask_buf = line_buf + i + 1;
      }
    }
  }

  return mask_buf;
}

// Does the mask start with the given marker? That is the first token and nothing before it, so the
// test is the first two bytes and no walk is needed. "??w" starts with a literal question mark.

bool mask_starts_with_marker (const char *mask, const char marker)
{
  if (mask == NULL) return false;

  if (mask[0] != '?') return false;

  if (mask[1] != marker) return false;

  return true;
}

// Does every mask a work argument names end in the given marker? Every one of them, because the base
// word source is chosen once for the whole session and a mask file cannot change it halfway through.
// A file whose lines disagree answers false and the run keeps the wordlist as its base, which
// produces the same candidates in a different order.

bool mask_arg_ends_with_marker (const char *arg, const char marker)
{
  if (arg == NULL) return false;

  if (hc_path_exist (arg) == false) return mask_ends_with_marker (arg, marker);

  if (hc_path_is_file (arg) == false) return false;

  HCFILE mask_fp;

  if (hc_fopen (&mask_fp, arg, "r") == false) return false;

  char *line_buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

  bool all = false;

  while (hc_feof (&mask_fp) == 0)
  {
    const size_t line_len = fgetl (&mask_fp, line_buf, HCBUFSIZ_LARGE);

    if (line_len == 0) continue;

    if (line_buf[0] == '#') continue;

    const char *mask_buf = mask_ctx_parse_maskfile_find_mask (line_buf, line_len);

    if (mask_ends_with_marker (mask_buf, marker) == false)
    {
      all = false;

      break;
    }

    all = true;
  }

  hcfree (line_buf);

  hc_fclose (&mask_fp);

  return all;
}

// Defined below, next to the report that reads what it finds, and called from the hybrid branch of
// the loop below.

static void mask_ctx_lookup_combi (hashcat_ctx_t *hashcat_ctx);

int mask_ctx_update_loop (hashcat_ctx_t *hashcat_ctx)
{
  combinator_ctx_t     *combinator_ctx     = hashcat_ctx->combinator_ctx;
  hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  hashes_t             *hashes             = hashcat_ctx->hashes;
  logfile_ctx_t        *logfile_ctx        = hashcat_ctx->logfile_ctx;
  mask_ctx_t           *mask_ctx           = hashcat_ctx->mask_ctx;
  status_ctx_t         *status_ctx         = hashcat_ctx->status_ctx;
  user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;
  user_options_t       *user_options       = hashcat_ctx->user_options;

  // A mask typed on the command line is part of the attack command. One read from a mask file is
  // part of the task.

  const rc_final_t mask_error = (mask_ctx->mask_from_file == true) ? RC_FINAL_ERROR_TASK : RC_FINAL_ERROR_COMMAND;

  // The two feeds are asked about first, because their attack_kern is ATTACK_KERN_STRAIGHT and they
  // would answer neither of the two tests below.

  if (mask_feed_kind (user_options) == MASK_FEED_HYBRID)
  {
    mask_ctx->mask = mask_ctx->masks[mask_ctx->masks_pos];

    if (mask_ctx_parse_maskfile (hashcat_ctx) == -1)
    {
      status_set_rc_error (hashcat_ctx, mask_error);

      return -1;
    }

    // This is where the markers are found, so has_w, has_q, pre_len and mid_len are settled by it,
    // and those are what say where the words go in the candidate.

    if (mp_gen_css (hashcat_ctx, mask_ctx->mask, strlen (mask_ctx->mask), mask_ctx->mp_sys, mask_ctx->mp_usr, mask_ctx->css_buf, &mask_ctx->css_cnt) == -1)
    {
      status_set_rc_error (hashcat_ctx, mask_error);

      return -1;
    }

    // No length check on the mask here, unlike the other three arms. The mask is one piece of the
    // candidate and the words are the rest, so a three character mask under a hash mode with an
    // eight character minimum is not too short: it is a mask that will be given five more.

    u32 **uniq_tbls = (u32 **) hcmalloc (SP_PW_MAX * sizeof (u32 *));

    for (int i = 0; i < SP_PW_MAX; i++) uniq_tbls[i] = (u32 *) hcmalloc (CHARSIZ * sizeof (u32));

    mp_css_to_uniq_tbl (hashcat_ctx, mask_ctx->css_cnt, mask_ctx->css_buf, uniq_tbls);

    const int rc_tbl_to_css = sp_tbl_to_css (hashcat_ctx, mask_ctx->root_table_buf, mask_ctx->markov_table_buf, mask_ctx->root_css_buf, mask_ctx->markov_css_buf, user_options->markov_threshold, uniq_tbls, mask_ctx->css_cnt, mask_ctx->sp_pw_max_used);

    for (int i = 0; i < SP_PW_MAX; i++) hcfree (uniq_tbls[i]);

    hcfree (uniq_tbls);

    if (rc_tbl_to_css == -1) return -1;

    // How many values this mask holds, and nothing else. The ?q wordlist is not multiplied in here
    // the way the combinator arm multiplies it, because the feed owns both wordlists and counts them
    // itself. What the feed cannot count is the mask, so that is what this reports.
    //
    // The hybrid feed steps through the mask in a u64, so a mask past 2^64 is refused here, as it is
    // for the same hybrid without rules.

    u64 mask_cnt = 0;

    if (sp_get_sum_u64 (0, mask_ctx->css_cnt, mask_ctx->root_css_buf, &mask_cnt) == -1)
    {
      event_log_error (hashcat_ctx, "Integer overflow detected in keyspace of mask: %s", mask_ctx->mask);

      status_set_rc_error (hashcat_ctx, mask_error);

      return -1;
    }

    mask_ctx->feed_keyspace = mask_cnt;

    // Nothing carries any of this to a device. There is no combinator on the device to tell about
    // the mask pieces, no mask processor kernel to load the tables into, and the css buffers are
    // allocated four bytes wide for a straight kernel, so writing them over would be a write into an
    // allocation that was never made for them.
  }
  else if (mask_feed_kind (user_options) == MASK_FEED_MASK)
  {
    mask_ctx->mask = mask_ctx->masks[mask_ctx->masks_pos];

    if (mask_ctx_parse_maskfile (hashcat_ctx) == -1)
    {
      status_set_rc_error (hashcat_ctx, mask_error);

      return -1;
    }

    if (mp_gen_css (hashcat_ctx, mask_ctx->mask, strlen (mask_ctx->mask), mask_ctx->mp_sys, mask_ctx->mp_usr, mask_ctx->css_buf, &mask_ctx->css_cnt) == -1)
    {
      status_set_rc_error (hashcat_ctx, mask_error);

      return -1;
    }

    // A mask the hash mode cannot take is passed over rather than run, exactly as it is for -a 3.
    // The rules do not change which lengths the mode accepts: they are applied to this candidate on
    // the device and a rule that lengthens it is the mode's business, not the mask's.

    if ((mask_ctx->css_cnt < hashconfig->pw_min) || (mask_ctx->css_cnt > hashconfig->pw_max))
    {
      if (mask_ctx->css_cnt < hashconfig->pw_min)
      {
        event_log_warning (hashcat_ctx, "Skipping mask '%s' because it is smaller than the minimum password length.", mask_ctx->mask);
        event_log_warning (hashcat_ctx, NULL);
      }

      if (mask_ctx->css_cnt > hashconfig->pw_max)
      {
        event_log_warning (hashcat_ctx, "Skipping mask '%s' because it is larger than the maximum password length.", mask_ctx->mask);
        event_log_warning (hashcat_ctx, NULL);
      }

      mask_ctx->lookup.skipped++;

      logfile_sub_msg ("STOP");

      return -1;
    }

    // No utf16 expansion and no appended salt. Both rewrite the mask into the bytes the kernel wants
    // to see, and what the kernel is given here is a base word that the rule engine will rewrite
    // again. Expanding it first would have the rule mangle the padding, and appending the salt first
    // would have the rule mangle the salt.

    u32 **uniq_tbls = (u32 **) hcmalloc (SP_PW_MAX * sizeof (u32 *));

    for (int i = 0; i < SP_PW_MAX; i++) uniq_tbls[i] = (u32 *) hcmalloc (CHARSIZ * sizeof (u32));

    mp_css_to_uniq_tbl (hashcat_ctx, mask_ctx->css_cnt, mask_ctx->css_buf, uniq_tbls);

    const int rc_tbl_to_css = sp_tbl_to_css (hashcat_ctx, mask_ctx->root_table_buf, mask_ctx->markov_table_buf, mask_ctx->root_css_buf, mask_ctx->markov_css_buf, user_options->markov_threshold, uniq_tbls, mask_ctx->css_cnt, mask_ctx->sp_pw_max_used);

    for (int i = 0; i < SP_PW_MAX; i++) hcfree (uniq_tbls[i]);

    hcfree (uniq_tbls);

    if (rc_tbl_to_css == -1) return -1;

    // The whole mask, because the feed produces the whole candidate. status_ctx->words_cnt is not
    // set here: the feed reports this as its keyspace and straight_ctx_update_loop multiplies it by
    // the rule count, which is the same arrangement every other feed is counted under.
    //
    // Sized in 128 bits, as -a 3 sizes a mask without rules, because the feed seeks in 128 bits.

    if (sp_get_sum (0, mask_ctx->css_cnt, mask_ctx->root_css_buf, &mask_ctx->feed_keyspace) == -1)
    {
      event_log_error (hashcat_ctx, "Integer overflow detected in keyspace of mask: %s", mask_ctx->mask);

      status_set_rc_error (hashcat_ctx, mask_error);

      return -1;
    }
  }
  else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)
  {
  // The mask is the base word source, so its size is the base word count and the amplifier count
    // belongs to the wordlist. That is -a 7 under a pure kernel, and -a 12 under a pure kernel
    // whenever its mask ends in ?w.

    if (user_options_extra->base_source == BASE_SOURCE_MASK)
    {
      mask_ctx->mask = mask_ctx->masks[mask_ctx->masks_pos];

      if (mask_ctx_parse_maskfile (hashcat_ctx) == -1)
      {
        status_set_rc_error (hashcat_ctx, mask_error);

        return -1;
      }

      if (mp_gen_css (hashcat_ctx, mask_ctx->mask, strlen (mask_ctx->mask), mask_ctx->mp_sys, mask_ctx->mp_usr, mask_ctx->css_buf, &mask_ctx->css_cnt) == -1)
      {
        status_set_rc_error (hashcat_ctx, mask_error);

        return -1;
      }

      u32 **uniq_tbls = (u32 **) hcmalloc (SP_PW_MAX * sizeof(u32 *));

      for (int i = 0; i < SP_PW_MAX; i++) uniq_tbls[i] = (u32 *) hcmalloc(CHARSIZ * sizeof(u32));

      mp_css_to_uniq_tbl (hashcat_ctx, mask_ctx->css_cnt, mask_ctx->css_buf, uniq_tbls);

      const int rc_tbl_to_css = sp_tbl_to_css (hashcat_ctx, mask_ctx->root_table_buf, mask_ctx->markov_table_buf, mask_ctx->root_css_buf, mask_ctx->markov_css_buf, user_options->markov_threshold, uniq_tbls, mask_ctx->css_cnt, mask_ctx->sp_pw_max_used);

      for (int i = 0; i < SP_PW_MAX; i++) hcfree (uniq_tbls[i]);

      hcfree (uniq_tbls);

      if (rc_tbl_to_css == -1) return -1;

      if (sp_get_sum_u64 (0, mask_ctx->css_cnt, mask_ctx->root_css_buf, &mask_ctx->bfs_cnt) == -1)
      {
        event_log_error (hashcat_ctx, "Integer overflow detected in keyspace of mask: %s", mask_ctx->mask);

        status_set_rc_error (hashcat_ctx, mask_error);

        return -1;
      }

      if (backend_session_update_mp (hashcat_ctx) == -1) return -1;
    }
    else
    {
      mask_ctx->mask = mask_ctx->masks[mask_ctx->masks_pos];

      if (mask_ctx_parse_maskfile (hashcat_ctx) == -1)
      {
        status_set_rc_error (hashcat_ctx, mask_error);

        return -1;
      }

      if (mp_gen_css (hashcat_ctx, mask_ctx->mask, strlen (mask_ctx->mask), mask_ctx->mp_sys, mask_ctx->mp_usr, mask_ctx->css_buf, &mask_ctx->css_cnt) == -1)
      {
        status_set_rc_error (hashcat_ctx, mask_error);

        return -1;
      }

      u32 **uniq_tbls = (u32 **) hcmalloc (SP_PW_MAX * sizeof(u32 *));

      for (int i = 0; i < SP_PW_MAX; i++) uniq_tbls[i] = (u32 *) hcmalloc(CHARSIZ * sizeof(u32));

      mp_css_to_uniq_tbl (hashcat_ctx, mask_ctx->css_cnt, mask_ctx->css_buf, uniq_tbls);

      const int rc_tbl_to_css = sp_tbl_to_css (hashcat_ctx, mask_ctx->root_table_buf, mask_ctx->markov_table_buf, mask_ctx->root_css_buf, mask_ctx->markov_css_buf, user_options->markov_threshold, uniq_tbls, mask_ctx->css_cnt, mask_ctx->sp_pw_max_used);

      for (int i = 0; i < SP_PW_MAX; i++) hcfree (uniq_tbls[i]);

      hcfree (uniq_tbls);

      if (rc_tbl_to_css == -1) return -1;

      if (sp_get_sum_u64 (0, mask_ctx->css_cnt, mask_ctx->root_css_buf, &combinator_ctx->combs_cnt) == -1)
      {
        event_log_error (hashcat_ctx, "Integer overflow detected in keyspace of mask: %s", mask_ctx->mask);

        status_set_rc_error (hashcat_ctx, mask_error);

        return -1;
      }

      // A ?q puts a second word in every candidate, and that word amplifies the base word the same
      // way the mask does. Both live in the one amplifier rather than in two, so the amplifier count
      // is the product and an amplifier position divides back into a mask index and a word index.
      // With no mask left at all, ?w?q, the product is just the second wordlist, which is -a 1.

      if (mask_ctx->has_q == true)
      {
        const u64 words_cnt = generic_ctx_keyspace_u64 (hashcat_ctx, GENERIC_ROLE_AMP);

        if (words_cnt == GENERIC_KEYSPACE_UNKNOWN)
        {
          event_log_error (hashcat_ctx, "?q: feed cannot report a keyspace.");

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

          return -1;
        }

        // No instance was opened, so the amplifier count would be multiplied by nothing and the
        // round would compute an empty keyspace without saying so.

        if (words_cnt == 0)
        {
          event_log_error (hashcat_ctx, "%s: has a ?q, but no wordlist was given for it.", mask_ctx->mask);

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

          return -1;
        }

        if (overflow_check_u64_mul (combinator_ctx->combs_cnt, words_cnt) == true)
        {
          event_log_error (hashcat_ctx, "Integer overflow detected in keyspace of mask: %s", mask_ctx->mask);

          status_set_rc_error (hashcat_ctx, mask_error);

          return -1;
        }

        combinator_ctx->combs_cnt *= words_cnt;
      }

      // Nothing in front of the base word means everything else is behind it, and everything behind
      // it is contiguous: the mask between the words, the second word, the mask after it. So the
      // host can hand the kernel one buffer instead of four, which is the layout every other attack
      // mode already uses and a quarter of the upload.
      //
      // That covers ?w?d?d and ?w?q, and also ?w?d?q, ?w?q?d and ?w?d?q?d, which are only five
      // pieces on paper.
      //
      // The mirror image is one buffer as well. Nothing behind the word and no ?q leaves the whole
      // mask in front of it, which is the layout -a 7 uses. Only an optimized kernel can be given
      // it: a pure kernel appends its amplifier to a context that has already absorbed the base
      // word, so it has no way to put anything in front.
      //
      // Anything else really is five pieces, because the base word splits the amplifier in two.
      //
      // The mask is parsed per mask, so this is decided per mask as well, and
      // backend_session_update_combinator () carries it to the devices.

      if (user_options->attack_mode == ATTACK_MODE_HYBRID)
      {
        const u32 post_len = mask_ctx->css_cnt - mask_ctx->pre_len - mask_ctx->mid_len;

        const bool mask_in_front = (post_len == 0) && (mask_ctx->has_q == false);

        const bool optimized_kernel = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL) != 0;

        if (combinator_ctx->roles_swapped == true)
        {
          // The two wordlists were swapped so that the bigger one is the base word source, so the
          // smaller one goes in front of it and the candidate still comes out in the order it was
          // typed.

          combinator_ctx->combs_mode = COMBINATOR_MODE_BASE_RIGHT;
        }
        else if (mask_ctx->pre_len == 0)
        {
          combinator_ctx->combs_mode = COMBINATOR_MODE_BASE_LEFT;
        }
        else if ((mask_in_front == true) && (optimized_kernel == true))
        {
          combinator_ctx->combs_mode = COMBINATOR_MODE_BASE_RIGHT;
        }
        else
        {
          combinator_ctx->combs_mode = COMBINATOR_MODE_BASE_MIDDLE;
        }
      }

      // do not allow modifier count > 32 bit
      // https://github.com/hashcat/hashcat/issues/2482

      // if (combinator_ctx->combs_cnt > 0xffffffff)
      // {
      //   event_log_error (hashcat_ctx, "Integer overflow detected in keyspace of mask: %s", mask_ctx->mask);

      //   return -1;
      // }

      if (backend_session_update_mp (hashcat_ctx) == -1) return -1;
    }

    // Everything a hybrid lookup needs is settled by here and nowhere earlier: the mask tables, the
    // three mask piece lengths, and combs_cnt, which the ?q multiplication above is part of.

    mask_ctx_lookup_combi (hashcat_ctx);

    if (backend_session_update_combinator (hashcat_ctx) == -1) return -1;
  }
  else if (user_options_extra->attack_kern == ATTACK_KERN_BF)
  {
    mask_ctx->mask = mask_ctx->masks[mask_ctx->masks_pos];

    if (mask_ctx_parse_maskfile (hashcat_ctx) == -1)
    {
      status_set_rc_error (hashcat_ctx, mask_error);

      return -1;
    }

    if (user_options->attack_mode == ATTACK_MODE_BF) // always true
    {
      if (mp_gen_css (hashcat_ctx, mask_ctx->mask, strlen (mask_ctx->mask), mask_ctx->mp_sys, mask_ctx->mp_usr, mask_ctx->css_buf, &mask_ctx->css_cnt) == -1)
      {
        status_set_rc_error (hashcat_ctx, mask_error);

        return -1;
      }

      // special case for benchmark

      u32 pw_min = hashconfig->pw_min;
      u32 pw_max = hashconfig->pw_max;

      if (user_options->benchmark == true)
      {
        pw_min = mp_get_length (mask_ctx->mask, hashconfig->opts_type);
        pw_max = pw_min;
      }

      hashconfig->pw_min = pw_min;
      hashconfig->pw_max = pw_max;

      // check if mask is not too large or too small for pw_min/pw_max

      u32 mask_min = hashconfig->pw_min;
      u32 mask_max = hashconfig->pw_max;

      if ((mask_ctx->css_cnt < mask_min) || (mask_ctx->css_cnt > mask_max))
      {
        if (mask_ctx->css_cnt < mask_min)
        {
          event_log_warning (hashcat_ctx, "Skipping mask '%s' because it is smaller than the minimum password length.", mask_ctx->mask);
          event_log_warning (hashcat_ctx, NULL);
        }

        if (mask_ctx->css_cnt > mask_max)
        {
          event_log_warning (hashcat_ctx, "Skipping mask '%s' because it is larger than the maximum password length.", mask_ctx->mask);
          event_log_warning (hashcat_ctx, NULL);
        }

        // Counted because --lookup has to be able to say the run passed over a mask, rather than
        // report the queue it was left with as though that were the queue the user asked for.

        mask_ctx->lookup.skipped++;

        // skip to next mask

        logfile_sub_msg ("STOP");

        return -1;
      }

      if (user_options->slow_candidates == false)
      {
        if (hashconfig->opts_type & OPTS_TYPE_PT_UTF16LE)
        {
          if (mp_css_utf16le_expand (hashcat_ctx) == -1) return -1;
        }
        else if (hashconfig->opts_type & OPTS_TYPE_PT_UTF16BE)
        {
          if (mp_css_utf16be_expand (hashcat_ctx) == -1) return -1;
        }
      }

      u32 css_cnt_orig = mask_ctx->css_cnt;

      if (hashconfig->opti_type & OPTI_TYPE_SINGLE_HASH)
      {
        if (hashconfig->opti_type & OPTI_TYPE_APPENDED_SALT)
        {
          if (mp_css_append_salt (hashcat_ctx, &hashes->salts_buf[0]) == -1) return -1;
        }
      }

      u32 **uniq_tbls = (u32 **) hcmalloc (SP_PW_MAX * sizeof(u32 *));

      for (int i = 0; i < SP_PW_MAX; i++) uniq_tbls[i] = (u32 *) hcmalloc(CHARSIZ * sizeof(u32));

      mp_css_to_uniq_tbl (hashcat_ctx, mask_ctx->css_cnt, mask_ctx->css_buf, uniq_tbls);

      const int rc_tbl_to_css = sp_tbl_to_css (hashcat_ctx, mask_ctx->root_table_buf, mask_ctx->markov_table_buf, mask_ctx->root_css_buf, mask_ctx->markov_css_buf, user_options->markov_threshold, uniq_tbls, mask_ctx->css_cnt, mask_ctx->sp_pw_max_used);

      for (int i = 0; i < SP_PW_MAX; i++) hcfree (uniq_tbls[i]);

      hcfree (uniq_tbls);

      if (rc_tbl_to_css == -1) return -1;

      if (sp_get_sum (0, mask_ctx->css_cnt, mask_ctx->root_css_buf, &status_ctx->words_cnt) == -1)
      {
        event_log_error (hashcat_ctx, "Integer overflow detected in keyspace of mask: %s", mask_ctx->mask);

        status_set_rc_error (hashcat_ctx, mask_error);

        return -1;
      }

      // copy + args

      u32 css_cnt_lr[2];

      mp_css_split_cnt (hashcat_ctx, css_cnt_orig, css_cnt_lr);

      // The right side varies its highest position fastest, so consecutive right words share the
      // low bytes of w0 for as many words as the positions above those bytes can spell. A run
      // kernel fixes three bytes, or two for UTF-16, where the second character starts at byte 2.
      // A mode without run kernels gets no run at all.

      mask_ctx->bfs_run      = 0;
      mask_ctx->bfs_run_mask = 0;

      if (hashconfig->opts_type & OPTS_TYPE_RUN_KERNEL)
      {
        const u32 run_fixed = (hashconfig->opts_type & OPTS_TYPE_PT_UTF16LE) ? 2 : 3;

        u64 bfs_run = 1;

        if (run_fixed < css_cnt_lr[1])
        {
          if (sp_get_sum_u64 (run_fixed, css_cnt_lr[1], mask_ctx->root_css_buf, &bfs_run) == -1)
          {
            event_log_error (hashcat_ctx, "Integer overflow detected in keyspace of mask: %s", mask_ctx->mask);

            status_set_rc_error (hashcat_ctx, mask_error);

            return -1;
          }
        }

        mask_ctx->bfs_run      = (u32) MIN (bfs_run, 0xffffffff);
        mask_ctx->bfs_run_mask = (1u << (run_fixed * 8)) - 1;
      }

      if (sp_get_sum_u64 (0, css_cnt_lr[1], mask_ctx->root_css_buf, &mask_ctx->bfs_cnt) == -1)
      {
        event_log_error (hashcat_ctx, "Integer overflow detected in keyspace of mask: %s", mask_ctx->mask);

        status_set_rc_error (hashcat_ctx, mask_error);

        return -1;
      }

      // Everything a lookup needs is here and nowhere else: the tables the run will enumerate, the
      // cut it will enumerate them in two halves at, and the mask's own length before an appended
      // salt was added to it. The next round overwrites all three.

      mask_ctx_lookup (hashcat_ctx, css_cnt_orig, css_cnt_lr[1]);

      if (backend_session_update_mp_rl (hashcat_ctx, css_cnt_lr[0], css_cnt_lr[1]) == -1) return -1;
    }
  }

  return 0;
}

// Where a hybrid attack reaches the candidate --lookup asked about.
//
// -a 1, -a 6, -a 7 and -a 12 are one attack below the option parser, and hybrid_assemble () is the
// definition of what it produces:
//
//   mask[0, pre_len)  base word  mask[pre_len, pre_len + mid_len)  ?q word  mask[.., css_cnt)
//
// Only the two word lengths are free, so the inversion is: for each way of splitting the candidate,
// look the base word up in its feed, the ?q word up in its own, and rank what is left as a mask.
//
// The splits are not searched one at a time. Wherever the cut falls, the base word is a prefix of
// whatever follows the mask in front of it and the ?q word is a suffix of whatever precedes the mask
// behind it, so one pass of each feed answers every length at once.
//
// The mask is walked in ONE piece here, unlike -a 3. mp_css_split_cnt () is called only in the
// brute force branch; a hybrid run enumerates its mask with a single sp_exec () over the whole of it,
// so a single sp_rank () over the whole of it is the inverse. It also applies neither the UTF-16
// expansion nor the appended salt, so there is no stride and no css_cnt_orig to keep apart.

static void mask_ctx_lookup_combi (hashcat_ctx_t *hashcat_ctx)
{
  const combinator_ctx_t     *combinator_ctx     = hashcat_ctx->combinator_ctx;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  mask_ctx_t     *mask_ctx = hashcat_ctx->mask_ctx;
  combi_lookup_t *lookup   = &mask_ctx->lookup_combi;

  if (user_options->lookup == NULL) return;

  if (lookup->hit == true) return;

  const u8 *arg     = (const u8 *) user_options->lookup;
  const u32 arg_len = (u32) strlen (user_options->lookup);

  u8 cand[PW_MAX];

  u32 cand_len = 0;

  if (is_hexify (arg, arg_len) == true)
  {
    cand_len = (u32) exec_unhexify (arg, arg_len, cand, sizeof (cand));
  }
  else
  {
    if (arg_len > sizeof (cand)) return;

    memcpy (cand, arg, arg_len);

    cand_len = arg_len;
  }

  const u32 css_cnt  = mask_ctx->css_cnt;
  const u32 pre_len  = mask_ctx->pre_len;
  const u32 mid_len  = mask_ctx->mid_len;
  const u32 post_len = css_cnt - pre_len - mid_len;

  const bool has_q = mask_ctx->has_q;

  // Recorded now rather than with the rest of the answer, because the miss report reads it too and a
  // miss reaches none of the assignments below. Left until then it stayed at its zero value, so a
  // -a 1 run that reached nothing was described as a wordlist and a mask rather than as two
  // wordlists. Nothing above this can clobber a hit: a round that already found one returns at the
  // top of this function.

  lookup->has_q = has_q;

  // The mirror shape: the mask is the base word and the dictionary amplifies it, which is -a 7 under
  // a pure kernel and -a 12 under one when its mask ends in ?w. The rewrite puts the ?w last, so the
  // mask spells the front of the candidate and one word follows it, and there is nothing to split:
  // the mask's length is known, so the word's is what is left.
  //
  // The two halves swap jobs with it. The mask offset is the base word, which is what -s counts, and
  // the word index is the position inside its cell.

  if (user_options_extra->base_source == BASE_SOURCE_MASK)
  {
    if ((has_q == true) || (pre_len != css_cnt))
    {
      lookup->unsupported = true;

      return;
    }

    if (cand_len < (css_cnt + 1))
    {
      if (lookup->miss == MASK_LOOKUP_MISS_NONE)
      {
        lookup->miss = MASK_LOOKUP_MISS_LENGTH;

        snprintf (lookup->mask_miss, sizeof (lookup->mask_miss), "%s", mask_ctx->mask);
      }

      return;
    }

    const u32 word_len = cand_len - css_cnt;

    u64 word_at  = 0;
    u64 amp_word = 0;

    if (generic_ctx_word_family (hashcat_ctx, GENERIC_ROLE_AMP, cand + cand_len, word_len, word_len, true, &word_at, &amp_word) == -1) return;

    if (word_at == GENERIC_KEYSPACE_UNKNOWN)
    {
      if (lookup->miss == MASK_LOOKUP_MISS_NONE) snprintf (lookup->mask_miss, sizeof (lookup->mask_miss), "%s", mask_ctx->mask);

      return;
    }

    u64 mask_off = 0;

    u32 fail_pos = 0;

    if (sp_rank_u64 (mask_ctx->root_css_buf, mask_ctx->markov_css_buf, cand, 0, css_cnt, &mask_off, &fail_pos) == false)
    {
      const u32 chr = cand[fail_pos];

      if ((lookup->miss == MASK_LOOKUP_MISS_NONE) || (lookup->miss == MASK_LOOKUP_MISS_LENGTH))
      {
        lookup->miss     = (mp_css_allows (mask_ctx->css_buf, fail_pos, chr) == true) ? MASK_LOOKUP_MISS_MARKOV : MASK_LOOKUP_MISS_CHARSET;
        lookup->miss_pos = fail_pos + 1;
        lookup->miss_chr = chr;

        snprintf (lookup->mask_miss, sizeof (lookup->mask_miss), "%s", mask_ctx->mask);
      }

      return;
    }

    lookup->hit       = true;
    lookup->round     = mask_ctx->masks_pos;
    lookup->word      = mask_off;
    lookup->amp       = word_at;
    lookup->amp_cnt   = combinator_ctx->combs_cnt;
    lookup->base_len  = css_cnt;
    lookup->q_len     = word_len;
    lookup->mask_base = true;

    snprintf (lookup->mask, sizeof (lookup->mask), "%s", mask_ctx->mask);

    return;
  }

  // Every mask byte is spelled out in the candidate, and so is at least one byte of a base word.
  // Anything shorter than that cannot be this round's.

  const u32 words_min = (has_q == true) ? 2 : 1;

  if (cand_len < (css_cnt + words_min))
  {
    if (lookup->miss == MASK_LOOKUP_MISS_NONE)
    {
      lookup->miss = MASK_LOOKUP_MISS_LENGTH;

      snprintf (lookup->mask_miss, sizeof (lookup->mask_miss), "%s", mask_ctx->mask);
    }

    return;
  }

  const u32 words_len = cand_len - css_cnt;

  // How much of the candidate the base word can be. With a ?q the two words share what the mask does
  // not spell and the cut between them is free, so every split is tried. Without one there is only
  // one word and it is all of it: a shorter base word would leave bytes belonging to nothing, and
  // taking the mask from the far end regardless would match a decomposition the run never builds.

  const u32 base_min = (has_q == true) ? 1                : words_len;
  const u32 base_max = (has_q == true) ? (words_len - 1)  : words_len;

  // Which feed each half of the candidate came out of. -a 1 under an optimized kernel makes the
  // larger wordlist the base so that the smaller one amplifies it, and the candidate still comes out
  // in the order it was typed. The word in front is then the amplifier and the word behind is the
  // base word, which is the opposite of every other shape here. Reading the two roles the wrong way
  // round finds nothing, and reports a password that is in the run as absent from it.

  const bool swapped = combinator_ctx->roles_swapped;

  const generic_role_t role_pre = (swapped == true) ? GENERIC_ROLE_AMP  : GENERIC_ROLE_BASE;
  const generic_role_t role_suf = (swapped == true) ? GENERIC_ROLE_BASE : GENERIC_ROLE_AMP;

  u64 pre_idx[PW_MAX];
  u64 suf_idx[PW_MAX];

  u64 pre_words = 0;
  u64 suf_words = 0;

  if (generic_ctx_word_family (hashcat_ctx, role_pre, cand + pre_len, base_min, base_max, false, pre_idx, &pre_words) == -1) return;

  if (has_q == true)
  {
    const u32 q_min = 1;
    const u32 q_max = words_len - 1;

    if (generic_ctx_word_family (hashcat_ctx, role_suf, cand + (cand_len - post_len), q_min, q_max, true, suf_idx, &suf_words) == -1) return;
  }

  bool found = false;

  u64 best_word = 0;
  u64 best_amp  = 0;
  u32 best_base = 0;

  for (u32 base_len = base_min; base_len <= base_max; base_len++)
  {
    if (pre_idx[base_len - base_min] == GENERIC_KEYSPACE_UNKNOWN) continue;

    const u64 pre_at = pre_idx[base_len - base_min];

    const u32 q_len = words_len - base_len;

    u64 suf_at = 0;

    if (has_q == true)
    {
      if (suf_idx[q_len - 1] == GENERIC_KEYSPACE_UNKNOWN) continue;

      suf_at = suf_idx[q_len - 1];
    }

    // The mask, back in mask order: the piece in front of the base word, the piece between the two
    // words, and the piece behind the second one, with the words themselves taken out.

    u8 pw_buf[PW_MAX];

    u32 pw_len = 0;

    memcpy (pw_buf + pw_len, cand, pre_len);                                   pw_len += pre_len;
    memcpy (pw_buf + pw_len, cand + pre_len + base_len, mid_len);              pw_len += mid_len;
    memcpy (pw_buf + pw_len, cand + (cand_len - post_len), post_len);          pw_len += post_len;

    u64 mask_off = 0;

    u32 fail_pos = 0;

    if (css_cnt > 0)
    {
      if (sp_rank_u64 (mask_ctx->root_css_buf, mask_ctx->markov_css_buf, pw_buf, 0, css_cnt, &mask_off, &fail_pos) == false)
      {
        const u32 chr = pw_buf[fail_pos];

        if ((lookup->miss == MASK_LOOKUP_MISS_NONE) || (lookup->miss == MASK_LOOKUP_MISS_LENGTH))
        {
          lookup->miss     = (mp_css_allows (mask_ctx->css_buf, fail_pos, chr) == true) ? MASK_LOOKUP_MISS_MARKOV : MASK_LOOKUP_MISS_CHARSET;
          lookup->miss_pos = fail_pos + 1;
          lookup->miss_chr = chr;

          snprintf (lookup->mask_miss, sizeof (lookup->mask_miss), "%s", mask_ctx->mask);
        }

        continue;
      }
    }

    // A ?q puts a second word in every candidate and it amplifies the base word alongside the mask,
    // so one amplifier position holds both, with the word index running fastest.

    // A ?q word and a mask value live in one amplifier position together, with the word running
    // fastest. Which word that is follows the roles: the amplifier is the half of the candidate the
    // base word is not.

    const u64 amp = (swapped == true)
                  ? ((mask_off * pre_words) + pre_at)
                  : ((has_q == true) ? ((mask_off * suf_words) + suf_at) : mask_off);

    const u64 word = (swapped == true) ? suf_at : pre_at;

    // Several splits can be real at once, and the run reaches the earliest of them first.

    if ((found == false) || (word < best_word) || ((word == best_word) && (amp < best_amp)))
    {
      found     = true;
      best_word = word;
      best_amp  = amp;
      best_base = base_len;
    }
  }

  if (found == false) return;

  lookup->hit      = true;
  lookup->round    = mask_ctx->masks_pos;
  lookup->word     = best_word;
  lookup->amp      = best_amp;
  lookup->amp_cnt  = combinator_ctx->combs_cnt;
  lookup->base_len = best_base;
  lookup->q_len    = words_len - best_base;

  snprintf (lookup->mask, sizeof (lookup->mask), "%s", mask_ctx->mask);
}

// One byte of a candidate, written so that a ?b mask's answer is readable. The same two spellings
// the potfile uses, and for the same reason: a byte that is not a character has to be shown as one
// or the line says nothing.

static const char *mask_lookup_chr (const u32 chr, char *buf, const size_t buf_sz)
{
  if ((chr >= 0x20) && (chr <= 0x7e))
  {
    snprintf (buf, buf_sz, "'%c'", (char) chr);
  }
  else
  {
    snprintf (buf, buf_sz, "0x%02x", chr);
  }

  return buf;
}

// What --lookup found, said once the queue of rounds has been walked and sized.
//
// The numbers are in the units the run counts, which is the reason for answering from inside hashcat
// rather than from a program alongside it. -a 3 counts -s in base words, and a base word is a cell
// the devices expand into bfs_cnt candidates, so the offset that reaches a candidate is not the
// candidate's own ordinal. Under -S there is no cell: the mask is walked in one piece on the host and
// -s counts candidates. The same question has two answers and only the run knows which one it wants.

// What --lookup found for a hybrid attack. The unit is the base word, as everywhere else, and the
// split of the candidate is named because it is the part of the answer the user cannot see for
// themselves: two wordlists and a mask can cut one password in more than one place, and the run
// reaches whichever cut comes first.

void combi_ctx_lookup_report (hashcat_ctx_t *hashcat_ctx)
{
  const mask_ctx_t     *mask_ctx     = hashcat_ctx->mask_ctx;
  const status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->lookup == NULL) return;

  if (user_options->attack_mode != ATTACK_MODE_HYBRID) return;

  const combi_lookup_t *lookup = &mask_ctx->lookup_combi;

  event_log_info (hashcat_ctx, "lookup: '%s'", user_options->lookup);

  if ((lookup->hit == false) && (lookup->unsupported == true))
  {
    event_log_info (hashcat_ctx, "lookup: this run takes its base words from the mask and amplifies them with the wordlist");

    event_log_info (hashcat_ctx, "lookup: that shape is not inverted yet, so there is no offset to give rather than a wrong one");

    event_log_info (hashcat_ctx, "lookup: -O runs the same attack with the wordlist as the base word, which is answered. ask again with it");

    return;
  }

  if (status_ctx->words_walk_base == 0)
  {
    event_log_info (hashcat_ctx, "lookup: this run has no rounds in it to search");

    return;
  }

  if (lookup->hit == false)
  {
    event_log_info (hashcat_ctx, "lookup: nothing in this run produces it");

    if (lookup->miss == MASK_LOOKUP_MISS_LENGTH)
    {
      event_log_info (hashcat_ctx, "lookup: it is too short for the mask %s and a word on top of it", lookup->mask_miss);
    }
    else if (lookup->miss == MASK_LOOKUP_MISS_MARKOV)
    {
      char chr[8];

      event_log_info (hashcat_ctx, "lookup: mask %s gets furthest: position %u wants %s, which the mask allows and --markov-threshold %u dropped from the table",
        lookup->mask_miss, lookup->miss_pos, mask_lookup_chr (lookup->miss_chr, chr, sizeof (chr)), user_options->markov_threshold);
    }
    else if (lookup->miss == MASK_LOOKUP_MISS_CHARSET)
    {
      char chr[8];

      event_log_info (hashcat_ctx, "lookup: mask %s gets furthest: position %u wants %s and that mask does not allow it there",
        lookup->mask_miss, lookup->miss_pos, mask_lookup_chr (lookup->miss_chr, chr, sizeof (chr)));
    }
    else if (lookup->has_q == true)
    {
      event_log_info (hashcat_ctx, "lookup: no way of cutting it in two leaves a word in each wordlist");
    }
    else
    {
      event_log_info (hashcat_ctx, "lookup: no way of cutting it leaves a word this wordlist holds and a mask value beside it");
    }

    return;
  }

  if (mask_ctx->masks_cnt > 1)
  {
    // The ?w the rewrite glued on is not part of the mask the user typed, so it comes off again
    // before the mask is named back to them.

    char shown[0x400];

    snprintf (shown, sizeof (shown), "%s", lookup->mask);

    const size_t shown_len = strlen (shown);

    if (shown_len >= 2)
    {
      if (user_options->marker_policy == MARKER_POLICY_PREFIX_W)
      {
        memmove (shown, shown + 2, shown_len - 1);
      }
      else if (user_options->marker_policy == MARKER_POLICY_SUFFIX_W)
      {
        shown[shown_len - 2] = 0;
      }
    }

    event_log_info (hashcat_ctx, "lookup: round %u of %u, mask %s, reaches it", lookup->round + 1, mask_ctx->masks_cnt, shown);
  }

  if (lookup->mask_base == true)
  {
    event_log_info (hashcat_ctx, "lookup: cut as %u bytes of the mask and %u of the wordlist, and the mask is the base word here", lookup->base_len, lookup->q_len);
  }
  else if (lookup->has_q == true)
  {
    event_log_info (hashcat_ctx, "lookup: cut as %u bytes of the first wordlist and %u of the second", lookup->base_len, lookup->q_len);
  }
  else
  {
    event_log_info (hashcat_ctx, "lookup: cut as %u bytes of the wordlist and the rest from the mask", lookup->base_len);
  }

  // The segments are a feed's dictionaries, whose positions are u64.

  const char *segment = (lookup->mask_base == true) ? NULL : generic_ctx_segment_of (hashcat_ctx, GENERIC_ROLE_BASE, u128_lo (lookup->word));

  const double pct = (double) lookup->word * 100.0 / (double) status_ctx->words_walk_base;

  char lk_buf1[U128_DEC_SIZE];
  char lk_buf2[U128_DEC_SIZE];

  if (segment != NULL)
  {
    event_log_info (hashcat_ctx, "lookup: base word %s of %s, in %s, %.4f%% into the run", u128_to_dec (lk_buf1, lookup->word), u128_to_dec (lk_buf2, status_ctx->words_walk_base), segment, pct);
  }
  else
  {
    event_log_info (hashcat_ctx, "lookup: base word %s of %s, %.4f%% into the run", u128_to_dec (lk_buf1, lookup->word), u128_to_dec (lk_buf2, status_ctx->words_walk_base), pct);
  }

  event_log_info (hashcat_ctx, "lookup: this run reaches it at -s %s, because it counts -s in base words", u128_to_dec (lk_buf1, lookup->word));

  event_log_info (hashcat_ctx, "lookup: -s %s -l 1 runs the one cell of %" PRIu64 " candidates that holds it, where it is number %" PRIu64,
    u128_to_dec (lk_buf1, lookup->word), lookup->amp_cnt, lookup->amp + 1);

  if ((user_options->skip != 0) || (user_options->limit != 0))
  {
    const u128 from = user_options->skip;
    const u128 upto = (user_options->limit > 0) ? user_options->limit : status_ctx->words_walk_base;

    if ((lookup->word >= from) && (lookup->word < upto))
    {
      event_log_info (hashcat_ctx, "lookup: the -s %s -l %s window given here covers it", u128_to_dec (lk_buf1, from), u128_to_dec (lk_buf2, upto - from));
    }
    else
    {
      event_log_info (hashcat_ctx, "lookup: the -s %s -l %s window given here does not cover it", u128_to_dec (lk_buf1, from), u128_to_dec (lk_buf2, upto - from));
    }
  }
}

void mask_ctx_lookup_report (hashcat_ctx_t *hashcat_ctx)
{
  const mask_ctx_t     *mask_ctx     = hashcat_ctx->mask_ctx;
  const status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->lookup == NULL) return;

  // Two report functions are called one after the other and each answers for one attack mode, so the
  // one this is not for says nothing at all rather than reporting an empty search.

  if (user_options->attack_mode != ATTACK_MODE_BF) return;

  const mask_lookup_t *lookup = &mask_ctx->lookup;

  event_log_info (hashcat_ctx, "lookup: '%s'", user_options->lookup);

  if (lookup->uppered == true)
  {
    event_log_info (hashcat_ctx, "lookup: this mode hashes in upper case, so every candidate in the run is, and this one was folded to match");
  }

  if (lookup->lowered == true)
  {
    event_log_info (hashcat_ctx, "lookup: this mode hashes in lower case, so every candidate in the run is, and this one was folded to match");
  }

  // No round was sized at all, so there was nothing to search. A mask outside the mode's password
  // length is skipped before its tables are built, and a queue of nothing but those leaves this.

  // A mask the run declined is not one the answer may be silent about, whether or not anything was
  // left to search afterwards.

  if (lookup->skipped > 0)
  {
    event_log_info (hashcat_ctx, "lookup: %u mask(s) were passed over for being outside this mode's password length, and are not part of the run",
      lookup->skipped);
  }

  if (status_ctx->words_walk_base == 0)
  {
    event_log_info (hashcat_ctx, "lookup: this run has no rounds in it to search");

    return;
  }

  const bool queue = (mask_ctx->masks_cnt > 1);

  if (lookup->hit == false)
  {
    event_log_info (hashcat_ctx, "lookup: nothing in this run produces it");

    if (lookup->miss == MASK_LOOKUP_MISS_LENGTH)
    {
      event_log_info (hashcat_ctx, "lookup: no mask in this run is that many characters long, and a mask only ever produces its own length");
    }
    else if (lookup->miss == MASK_LOOKUP_MISS_MARKOV)
    {
      char chr[8];

      event_log_info (hashcat_ctx, "lookup: mask %s gets furthest: position %u wants %s, which the mask allows and --markov-threshold %u dropped from the table",
        lookup->mask_miss, lookup->miss_pos, mask_lookup_chr (lookup->miss_chr, chr, sizeof (chr)), user_options->markov_threshold);

      event_log_info (hashcat_ctx, "lookup: raise -t, or drop it, and that mask reaches it");
    }
    else if (lookup->miss == MASK_LOOKUP_MISS_CHARSET)
    {
      char chr[8];

      event_log_info (hashcat_ctx, "lookup: mask %s gets furthest: position %u wants %s and that mask does not allow it there",
        lookup->mask_miss, lookup->miss_pos, mask_lookup_chr (lookup->miss_chr, chr, sizeof (chr)));
    }

    // The run walks a mask in two pieces and -S walks it in one. Under --markov-threshold that is not
    // a reordering of the same candidates but a different set of them, so an engine this run did not
    // get can hold a candidate this one does not.

    if (lookup->other == true)
    {
      event_log_info (hashcat_ctx, "lookup: -S does reach it, because the host engine walks a mask in one piece where the devices need it in two");
      event_log_info (hashcat_ctx, "lookup: ask again with -S for the offset, which is a different number in a differently ordered run");
    }

    return;
  }

  if (queue == true)
  {
    event_log_info (hashcat_ctx, "lookup: round %u of %u, mask %s, reaches it", lookup->round + 1, mask_ctx->masks_cnt, lookup->mask);
  }
  else
  {
    event_log_info (hashcat_ctx, "lookup: mask %s reaches it", lookup->mask);
  }

  const double pct = (double) lookup->word * 100.0 / (double) status_ctx->words_walk_base;

  char lk_buf1[U128_DEC_SIZE];
  char lk_buf2[U128_DEC_SIZE];

  if (lookup->amp_cnt > 1)
  {
    event_log_info (hashcat_ctx, "lookup: base word %s of %s, %.4f%% into the run", u128_to_dec (lk_buf1, lookup->word), u128_to_dec (lk_buf2, status_ctx->words_walk_base), pct);

    event_log_info (hashcat_ctx, "lookup: this run reaches it at -s %s, because -a 3 counts -s in base words", u128_to_dec (lk_buf1, lookup->word));

    event_log_info (hashcat_ctx, "lookup: -s %s -l 1 runs the one cell of %" PRIu64 " candidates that holds it, where it is number %" PRIu64,
      u128_to_dec (lk_buf1, lookup->word), lookup->amp_cnt, lookup->amp + 1);
  }
  else
  {
    event_log_info (hashcat_ctx, "lookup: candidate %s of %s, %.4f%% into the run", u128_to_dec (lk_buf1, lookup->word), u128_to_dec (lk_buf2, status_ctx->words_walk_base), pct);

    event_log_info (hashcat_ctx, "lookup: this run reaches it at -s %s, because -S counts -s in candidates", u128_to_dec (lk_buf1, lookup->word));

    event_log_info (hashcat_ctx, "lookup: -s %s -l 1 runs the one candidate", u128_to_dec (lk_buf1, lookup->word));
  }

  // The other engine holds a different set of candidates whenever --markov-threshold prunes, so an
  // offset handed out without this can send a user who later adds -S past their own password.

  if ((lookup->other_probed == true) && (lookup->other == false))
  {
    event_log_info (hashcat_ctx, "lookup: -S would NOT reach it, because the host engine walks a mask in one piece and --markov-threshold %u makes that a different set of candidates",
      user_options->markov_threshold);
  }

  // A --skip or --limit on the command line is a chunk somebody was handed, and whether it held the
  // password is a different question from whether the attack did. The offset above answers the
  // attack, because the window is not applied to a run that only sizes its rounds, so the window is
  // answered here instead of being silently ignored.
  //
  // --limit had --skip added to it in user_options_preprocess (), so the two are the ends of one
  // window and not an offset and a length.

  if ((user_options->skip != 0) || (user_options->limit != 0))
  {
    const u128 from = user_options->skip;
    const u128 upto = (user_options->limit > 0) ? user_options->limit : status_ctx->words_walk_base;

    if ((lookup->word >= from) && (lookup->word < upto))
    {
      event_log_info (hashcat_ctx, "lookup: the -s %s -l %s window given here covers it", u128_to_dec (lk_buf1, from), u128_to_dec (lk_buf2, upto - from));
    }
    else
    {
      event_log_info (hashcat_ctx, "lookup: the -s %s -l %s window given here does not cover it", u128_to_dec (lk_buf1, from), u128_to_dec (lk_buf2, upto - from));
    }
  }
}

// A mask typed on the command line is otherwise parsed only when its first round starts, which is after
// the hashes are loaded, the bitmaps are built, every device is set up and the self-test has run. On a
// big hash list or a box with many devices that is a long wait before a typo in the mask is reported.
// This parses it at session start instead, the same way a round will, and changes nothing a round sees.

int mask_ctx_check_arg (hashcat_ctx_t *hashcat_ctx)
{
  const status_ctx_t         *status_ctx         = hashcat_ctx->status_ctx;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;
  const user_options_t       *user_options       = hashcat_ctx->user_options;

  if (user_options->usage         > 0)    return 0;
  if (user_options->backend_info  > 0)    return 0;
  if (user_options->hash_info     > 0)    return 0;

  if (user_options->left         == true) return 0;
  if (user_options->show         == true) return 0;
  if (user_options->version      == true) return 0;
  if (user_options->benchmark    == true) return 0;

  // --hex-charset reads every literal of the mask as hex, and the flag that says so is set when the
  // hash-mode is loaded, which has not happened yet. Such a mask is checked when its round starts.

  if (user_options->hex_charset == true) return 0;

  // The mask is found where mask_ctx_init () finds it.

  const mask_feed_kind_t feed_kind = mask_feed_kind (user_options);

  const bool is_mask   = (user_options->attack_mode == ATTACK_MODE_BF)     || (feed_kind == MASK_FEED_MASK);
  const bool is_hybrid = (user_options->attack_mode == ATTACK_MODE_HYBRID) || (feed_kind == MASK_FEED_HYBRID);

  if ((is_mask == false) && (is_hybrid == false)) return 0;

  const int mask_at = (feed_kind == MASK_FEED_NONE) ? 0 : 1;

  if (mask_at >= user_options_extra->hc_workc) return 0;

  const char *arg = user_options_extra->hc_workv[mask_at];

  // A mask file is read when the queue is built, and each of its lines can carry charsets of its own,
  // so its masks are left to the check each one gets when its round starts.

  if (hc_path_exist (arg) == true) return 0;

  // -a 6 and -a 7 have their ?w put on when the mask joins the queue, in mask_append_final (), and it
  // is put on here in the same way. Without it -a 12 would refuse each of them for having no ?w.

  char *mask = NULL;

  if (user_options->marker_policy == MARKER_POLICY_NONE)
  {
    mask = hcstrdup (arg);
  }
  else
  {
    const int mask_len = (user_options->marker_policy == MARKER_POLICY_PREFIX_W) ? hc_asprintf (&mask, "?w%s", arg) : hc_asprintf (&mask, "%s?w", arg);

    if (mask_len == -1) return -1;

    if (mask_len >= 256)
    {
      event_log_error (hashcat_ctx, "%s: mask is too long.", arg);

      hcfree (mask);

      status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

      return -1;
    }
  }

  if (mask == NULL) return -1;

  cs_t *css_buf = (cs_t *) hccalloc (256, sizeof (cs_t));

  u32 css_cnt = 0;

  const int rc = (css_buf == NULL) ? -1 : mp_css_parse_detached (hashcat_ctx, mask, css_buf, &css_cnt, true);

  hcfree (css_buf);
  hcfree (mask);

  if (rc == 0) return 0;

  // A custom charset that failed to load has already said which kind of failure it was. What is left
  // is the mask, and a mask on the command line is part of the command.

  if (status_ctx->rc_error == RC_FINAL_OK) status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

  return -1;
}

// Defined next to mask_ctx_parse_maskfile (), the other caller.

static int maskfile_split (hashcat_ctx_t *hashcat_ctx, const char *mask_buf, mf_t *mfs_buf, size_t *mfs_cnt_out);

// The keyspace of a range of the mask queue, summed ahead of the first round, so that the status
// screen can measure the run against the whole queue rather than against the round in progress.
// The caller of the whole queue is mask_ctx_init (), and the sum lands in
// status_ctx->words_queue_cnt, and Queue.Keyspace and Queue.Estimated are the lines that read it.
// The caller of a prefix is outer_loop () after a restore: a run restored into a later round
// starts its walk there, and the rounds before it are part of the queue's progress, so their sum
// is seeded into words_walk_cnt as if this run had sized them itself.
//
// A round reports its keyspace out of the tables sp_tbl_to_css () builds, but those add a
// position's own characters and stop at --markov-threshold, so what a position contributes is the
// smaller of the two. The product of that over the mask is the round's keyspace, and the tables are
// not needed to size a mask. The UTF-16 expansion and an appended salt add positions of one
// character each, which multiply the product by one, so they are not reproduced here either.
//
// A mask a run would pass over adds nothing, exactly as when its round is reached: one outside the
// mode's length range, one that does not parse, and one whose keyspace does not fit the keyspace
// type. A mask that does not parse is reported here and reported again when its round parses it,
// because the parsers are the shared ones and they say what they fail on. A sum that does not fit is
// KEYSPACE_UNSIZED.

static u128 mask_ctx_queue_keyspace (hashcat_ctx_t *hashcat_ctx, const u32 start_pos, const u32 end_pos)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const user_options_t *user_options = hashcat_ctx->user_options;

  mask_ctx_t   *mask_ctx   = hashcat_ctx->mask_ctx;

  const u32 threshold = user_options->markov_threshold;

  // The parse records a mask's markers in the mask context, and the first round parses its own mask
  // again, so nothing the walk leaves there may outlive it. The same holds for the run's error: a
  // mask that fails here fails its round again, and the error belongs to that round.

  const bool was_w = mask_ctx->has_w;
  const bool was_q = mask_ctx->has_q;

  const u32 was_pre = mask_ctx->pre_len;
  const u32 was_mid = mask_ctx->mid_len;

  const rc_final_t rc_saved = status_get_rc_error (hashcat_ctx);

  mf_t *mfs_buf = (mf_t *) hccalloc (MAX_MFS, sizeof (mf_t));
  cs_t *mp_usr  = (cs_t *) hccalloc (8, sizeof (cs_t));

  u128 queue_cnt = 0;

  for (u32 mask_pos = start_pos; mask_pos < end_pos; mask_pos++)
  {
    // A queue read from a mask file holds lines, each the charsets it defines and then the mask, so
    // it is split the way mask_ctx_parse_maskfile () splits the round's: what the command line gave
    // is not inherited by a mask file. A queue the command line built, which is what --increment
    // produces, holds masks, and they are read against the command line's charsets.

    char *mask    = mask_ctx->masks[mask_pos];
    cs_t *mask_cs = mask_ctx->mp_usr;

    if (mask_ctx->mask_from_file == true)
    {
      size_t mfs_cnt = 0;

      if (maskfile_split (hashcat_ctx, mask, mfs_buf, &mfs_cnt) == -1) continue;

      for (u32 i = 0; i < 8; i++) mp_reset_usr (mp_usr, i);

      bool mask_ok = true;

      for (size_t i = 0; i < mfs_cnt; i++)
      {
        if (mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mp_usr, mfs_buf[i].mf_buf, (u32) i, RC_FINAL_ERROR_TASK) == -1)
        {
          mask_ok = false;

          break;
        }
      }

      if (mask_ok == false) continue;

      mask    = mfs_buf[mfs_cnt].mf_buf;
      mask_cs = mp_usr;
    }

    u32 css_cnt = 0;

    if (mp_gen_css (hashcat_ctx, mask, strlen (mask), mask_ctx->mp_sys, mask_cs, mask_ctx->css_buf, &css_cnt) == -1) continue;

    if ((css_cnt < hashconfig->pw_min) || (css_cnt > hashconfig->pw_max)) continue;

    u128 mask_cnt = 1;

    for (u32 i = 0; i < css_cnt; i++)
    {
      const u64 cs_len = MIN (mask_ctx->css_buf[i].cs_len, threshold);

      if (overflow_check_u128_mul (mask_cnt, cs_len) == true)
      {
        mask_cnt = 0;

        break;
      }

      mask_cnt *= cs_len;
    }

    if (mask_cnt == 0) continue;

    if (overflow_check_u128_add (queue_cnt, mask_cnt) == true)
    {
      queue_cnt = KEYSPACE_UNSIZED;

      break;
    }

    queue_cnt += mask_cnt;
  }

  mask_ctx->has_w   = was_w;
  mask_ctx->has_q   = was_q;
  mask_ctx->pre_len = was_pre;
  mask_ctx->mid_len = was_mid;

  hcfree (mfs_buf);
  hcfree (mp_usr);

  if (rc_saved == RC_FINAL_OK) status_clear_rc_error (hashcat_ctx);

  return queue_cnt;
}

int mask_ctx_init (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const hashes_t             *hashes             = hashcat_ctx->hashes;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  mask_ctx_t                 *mask_ctx           = hashcat_ctx->mask_ctx;

  mask_ctx->enabled = false;

  if (user_options->usage         > 0)    return 0;
  if (user_options->backend_info  > 0)    return 0;
  if (user_options->hash_info     > 0)    return 0;

  if (user_options->left         == true) return 0;
  if (user_options->show         == true) return 0;
  if (user_options->version      == true) return 0;

  if (user_options->attack_mode  == ATTACK_MODE_STRAIGHT)    return 0;
  if (user_options->attack_mode  == ATTACK_MODE_ASSOCIATION) return 0;

  // -a 8 has no mask of its own, except when the mask is what the feed reads. Then the mask
  // processor is the feed's generator and everything below is still its work to do.

  if ((user_options->attack_mode == ATTACK_MODE_GENERIC) && (mask_is_feed (user_options) == false)) return 0;

  mask_ctx->enabled = true;

  mask_ctx->mp_sys  = (cs_t *) hccalloc (8, sizeof (cs_t));
  mask_ctx->mp_usr  = (cs_t *) hccalloc (8, sizeof (cs_t));

  mask_ctx->css_buf = (cs_t *) hccalloc (256, sizeof (cs_t));
  mask_ctx->css_cnt = 0;

  mask_ctx->root_table_buf   = (hcstat_table_t *) hccalloc (SP_ROOT_CNT,   sizeof (hcstat_table_t));

  // markov_table_buf, markov_css_buf and sp_setup_tbl () are at the end of this function rather than
  // here, because how much of them a run needs is a property of the mask queue and the queue does not
  // exist yet. Nothing between here and there reads any of them: sp_tbl_to_css () is the only reader
  // of the tables, sp_exec (), sp_exec_u128 () and sp_rank () are the only readers of the css, and all
  // four run per round.

  mask_ctx->root_css_buf   = (cs_t *) hccalloc (SP_PW_MAX, sizeof (cs_t));

  mask_ctx->mask_from_file = false;

  // Cleared here rather than relied on, because outer_loop () runs mask_ctx_init () once per hash
  // mode and the answer belongs to the queue this one is about to build.

  memset (&mask_ctx->lookup, 0, sizeof (mask_ctx->lookup));
  memset (&mask_ctx->lookup_combi, 0, sizeof (mask_ctx->lookup_combi));

  mask_ctx->masks     = NULL;
  mask_ctx->masks_pos = 0;
  mask_ctx->masks_cnt = 0;

  mask_ctx->mfs = (mf_t *) hccalloc (MAX_MFS, sizeof (mf_t));

  mp_setup_sys (mask_ctx->mp_sys);

  if (user_options->custom_charset_1) { if (mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_1, 0, RC_FINAL_ERROR_COMMAND) == -1) return -1; }
  if (user_options->custom_charset_2) { if (mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_2, 1, RC_FINAL_ERROR_COMMAND) == -1) return -1; }
  if (user_options->custom_charset_3) { if (mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_3, 2, RC_FINAL_ERROR_COMMAND) == -1) return -1; }
  if (user_options->custom_charset_4) { if (mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_4, 3, RC_FINAL_ERROR_COMMAND) == -1) return -1; }
  if (user_options->custom_charset_5) { if (mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_5, 4, RC_FINAL_ERROR_COMMAND) == -1) return -1; }
  if (user_options->custom_charset_6) { if (mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_6, 5, RC_FINAL_ERROR_COMMAND) == -1) return -1; }
  if (user_options->custom_charset_7) { if (mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_7, 6, RC_FINAL_ERROR_COMMAND) == -1) return -1; }
  if (user_options->custom_charset_8) { if (mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_8, 7, RC_FINAL_ERROR_COMMAND) == -1) return -1; }

  if (user_options->benchmark == true)
  {
    if (hashconfig->benchmark_charset != NULL)
    {
      if (mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, hashconfig->benchmark_charset, 0, RC_FINAL_ERROR_COMMAND) == -1) return -1;
    }
  }

  if ((user_options->attack_mode == ATTACK_MODE_BF) || (mask_feed_kind (user_options) == MASK_FEED_MASK))
  {
    if (user_options->benchmark == false)
    {
      // A feed reads its work arguments with the feed name in front of them, so the mask sits one
      // place further along than it does under -a 3. Everything after it is still the queue: several
      // masks, or several mask files, are what they always were.

      const int mask_from = (mask_feed_kind (user_options) == MASK_FEED_MASK) ? 1 : 0;

      if (user_options_extra->hc_workc > mask_from)
      {
        char *arg = user_options_extra->hc_workv[mask_from];

        if (hc_path_exist (arg) == false)
        {
          if (mask_append (hashcat_ctx, arg, NULL) == -1)
          {
            status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

            return -1;
          }
        }
        else
        {
          mask_ctx->mask_from_file = true;

          for (int i = mask_from; i < user_options_extra->hc_workc; i++)
          {
            arg = user_options_extra->hc_workv[i];

            if (hc_path_is_file (arg) == true)
            {
              HCFILE mask_fp;

              if (hc_fopen (&mask_fp, arg, "r") == false)
              {
                event_log_error (hashcat_ctx, "%s: %s", arg, hc_fopen_strerror ());

                return -1;
              }

              char *line_buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

              while (!hc_feof (&mask_fp))
              {
                const size_t line_len = fgetl (&mask_fp, line_buf, HCBUFSIZ_LARGE);

                if (line_len == 0) continue;

                if (line_buf[0] == '#') continue;

                char *mask_buf = mask_ctx_parse_maskfile_find_mask (line_buf, line_len);

                char *prepend_buf = NULL;

                if (line_buf != mask_buf)
                {
                  // if we have custom charsets

                  prepend_buf = line_buf;

                  mask_buf[-1] = 0;
                }

                if (mask_append (hashcat_ctx, mask_buf, prepend_buf) == -1)
                {
                  hc_fclose (&mask_fp);

                  status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

                  return -1;
                }
              }

              hcfree (line_buf);

              // as in kernel_rules_load (): a damaged compressed mask file is refused, not cut short

              if (hc_ferror (&mask_fp) != 0)
              {
                event_log_error (hashcat_ctx, "%s: The file could not be read to its end.", arg);

                hc_fclose (&mask_fp);

                status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

                return -1;
              }

              hc_fclose (&mask_fp);
            }
            else
            {
              event_log_error (hashcat_ctx, "%s: unsupported file type.", arg);

              status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

              return -1;
            }
          }
        }
      }
      else
      {
        const char *mask = DEF_MASK;

        if (mask_append (hashcat_ctx, mask, NULL) == -1) return -1;
      }
    }
    else
    {
      const char *mask = hashconfig->benchmark_mask;

      if (mask_append (hashcat_ctx, mask, NULL) == -1) return -1;
    }
  }
  else if ((user_options->attack_mode == ATTACK_MODE_HYBRID) || (mask_feed_kind (user_options) == MASK_FEED_HYBRID))
  {
    // display

    // The mask is the first work argument, and the dictionaries follow it. The hybrid feed reads the
    // same arguments with its own name in front of them, so there the mask is one place further
    // along. Either way it is one argument and it can be a mask file: what comes after it is a
    // dictionary and must not be read as another mask.

    const int mask_at = (mask_feed_kind (user_options) == MASK_FEED_HYBRID) ? 1 : 0;

    char *arg = user_options_extra->hc_workv[mask_at];

    // mod

    if (hc_path_exist (arg) == false)
    {
      if (mask_append (hashcat_ctx, arg, NULL) == -1)
      {
        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }
    }
    else
    {
      if (hc_path_is_file (arg) == true)
      {
        mask_ctx->mask_from_file = true;

        HCFILE mask_fp;

        if (hc_fopen (&mask_fp, arg, "r") == false)
        {
          event_log_error (hashcat_ctx, "%s: %s", arg, hc_fopen_strerror ());

          return -1;
        }

        char *line_buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

        while (!hc_feof (&mask_fp))
        {
          const size_t line_len = fgetl (&mask_fp, line_buf, HCBUFSIZ_LARGE);

          if (line_len == 0) continue;

          if (line_buf[0] == '#') continue;

          char *mask_buf = mask_ctx_parse_maskfile_find_mask (line_buf, line_len);

          char *prepend_buf = NULL;

          if (line_buf != mask_buf)
          {
            // if we have custom charsets

            prepend_buf = line_buf;

            mask_buf[-1] = 0;
          }

          if (mask_append (hashcat_ctx, mask_buf, prepend_buf) == -1)
          {
            hc_fclose (&mask_fp);

            status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

            return -1;
          }
        }

        hcfree (line_buf);

        // as in kernel_rules_load (): a damaged compressed mask file is refused, not cut short

        if (hc_ferror (&mask_fp) != 0)
        {
          event_log_error (hashcat_ctx, "%s: The file could not be read to its end.", arg);

          hc_fclose (&mask_fp);

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

          return -1;
        }

        hc_fclose (&mask_fp);
      }
      else
      {
        event_log_error (hashcat_ctx, "%s: unsupported file type.", arg);

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }
    }
  }
  if (mask_ctx->masks_cnt == 0)
  {
    event_log_error (hashcat_ctx, "Invalid mask.");

    status_set_rc_error (hashcat_ctx, (mask_ctx->mask_from_file == true) ? RC_FINAL_ERROR_TASK : RC_FINAL_ERROR_COMMAND);

    return -1;
  }

  mask_ctx->mask = mask_ctx->masks[0];

  // Does any mask in this run put the base word inside the amplifier rather than at one end of it?
  // Only such a mask reaches the five piece assembly, and the kernels compile that block in only when
  // the answer is yes, so a mask with the word at one end builds the kernel every other attack mode
  // builds. The three modes rewritten into this one are all word at one end.
  //
  // A mask that starts with ?w has everything behind the word, which is one buffer. A mask that ends
  // with ?w has everything in front of it, which is one buffer too, but only an optimized kernel can
  // be handed it that way round, or a pure kernel that took its base words from the mask instead.
  //
  // Read off the mask strings rather than off a parse, because the parse happens per round and this
  // has to be settled before the kernels are built.

  mask_ctx->needs_middle = false;

  const bool optimized_kernel = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL) != 0;

  const bool mask_is_base = (user_options_extra->base_source == BASE_SOURCE_MASK);

  if (user_options->attack_mode == ATTACK_MODE_HYBRID)
  {
    for (u32 mask_pos = 0; mask_pos < mask_ctx->masks_cnt; mask_pos++)
    {
      const char *mask = mask_ctx->masks[mask_pos];

      if (mask_starts_with_marker (mask, 'w') == true) continue;

      if ((mask_ends_with_marker (mask, 'w') == true) && ((optimized_kernel == true) || (mask_is_base == true))) continue;

      mask_ctx->needs_middle = true;

      break;
    }
  }

  // The last work argument is the wordlist a ?q names, so there has to be a ?q somewhere to name it.
  // Every mask is in memory by now, so this reads them rather than the file they may have come from.

  if (user_options_extra->hybrid_q == true)
  {
    bool has_q = false;

    for (u32 mask_pos = 0; mask_pos < mask_ctx->masks_cnt; mask_pos++)
    {
      if (mask_has_marker (mask_ctx->masks[mask_pos], 'q') == false) continue;

      has_q = true;

      break;
    }

    if (has_q == false)
    {
      event_log_error (hashcat_ctx, "%s: given as the wordlist a ?q names, but no mask has a ?q.", user_options_extra->hc_workv[user_options_extra->hc_workc - 1]);

      status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

      return -1;
    }
  }

  // How far into the markov statistics this queue can reach, and therefore how much of them is worth
  // building. A mask string is never shorter than the number of positions it produces, so the longest
  // string in the queue bounds the longest css_cnt without parsing a single mask: ?l and ?1 spend two
  // characters on one position, ?w and ?q spend two on none, and a maskfile line's charset prefix
  // spends characters on none. What comes after mp_gen_css () can still grow css_cnt, so both of those
  // are allowed for: the utf16 expansion at most doubles it, and an appended salt adds its own length.
  //
  // Erring high is free and erring low is not, which is why this is a strlen bound and not a parse.

  u32 want = 0;

  for (u32 mask_pos = 0; mask_pos < mask_ctx->masks_cnt; mask_pos++)
  {
    const char *mask = mask_ctx->masks[mask_pos];

    u32 mask_len = mp_get_length (mask, hashconfig->opts_type);

    // mp_get_length () counts the positions a mask spells, so it already reads ?l and ?1 as one and an
    // escaped ?? as one rather than as a marker, and it counts a hex mask at its own rate. What it does
    // not do is drop the markers, because a ?w or a ?q spells nothing. The two helpers find a marker at
    // either end, which is where the three attack modes rewritten into this one put theirs.
    //
    // A marker in the middle, which only -a 12 can write, is seen by neither helper and leaves the
    // count one high per marker. That is the safe direction.

    if ((mask_starts_with_marker (mask, 'w') == true) && (mask_len > 0)) mask_len--;
    if ((mask_ends_with_marker   (mask, 'w') == true) && (mask_len > 0)) mask_len--;
    if ((mask_starts_with_marker (mask, 'q') == true) && (mask_len > 0)) mask_len--;
    if ((mask_ends_with_marker   (mask, 'q') == true) && (mask_len > 0)) mask_len--;

    if (mask_len > want) want = mask_len;
  }

  // Only a mode that hashes the candidate as utf16 doubles css_cnt, and only mp_css_utf16le_expand ()
  // and its big endian twin do the doubling, so this is the one place it belongs.

  if (hashconfig->opts_type & (OPTS_TYPE_PT_UTF16LE | OPTS_TYPE_PT_UTF16BE)) want *= 2;

  if ((hashconfig->opti_type & OPTI_TYPE_SINGLE_HASH) && (hashconfig->opti_type & OPTI_TYPE_APPENDED_SALT))
  {
    want += hashes->salts_buf[0].salt_len;
  }

  // --markov-classic sums every position into the first one and then copies the first back over all of
  // them, so its answer for any position depends on all 256. It is the one option that genuinely needs
  // the whole table, and it keeps it.

  if (user_options->markov_classic == true) want = SP_PW_MAX;

  mask_ctx->sp_pw_max_used = MIN (want, SP_PW_MAX);

  // A queue whose masks are all markers reaches no position at all, which is what -a 1 is: it arrives
  // here as the mask ?w?q. mp_css_to_uniq_tbl () then marks nothing, so both loops in sp_tbl_to_css ()
  // add nothing and the tables are never read. Building them would be 128 MB of decompression for a
  // table with no usable slice in it.

  if (mask_ctx->sp_pw_max_used > 0)
  {
    mask_ctx->markov_table_buf = (hcstat_table_t *) hccalloc ((size_t) mask_ctx->sp_pw_max_used * CHARSIZ * CHARSIZ, sizeof (hcstat_table_t));

    // One cs_t per (position, previous character), same as the table it is built from, so the same
    // bound sizes it. At the full 256 positions this is 67 MB that an eight character mask uses two
    // of, and it was carried on the host and again on every device.

    mask_ctx->markov_css_buf = (cs_t *) hccalloc ((size_t) mask_ctx->sp_pw_max_used * CHARSIZ, sizeof (cs_t));

    if (sp_setup_tbl (hashcat_ctx) == -1) return -1;
  }

  // One mask is one round and the per round lines already measure it. From two masks on, the run is
  // a queue and the total is worth sizing. Only the brute force arm is sized: a hybrid round draws
  // its keyspace from wordlists as well, and the feed modes report theirs through the feed.

  if (user_options_extra->attack_kern == ATTACK_KERN_BF)
  {
    if (mask_ctx->masks_cnt > 1)
    {
      status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

      // The prefix sums are sized here on the main thread, next to the total: the status thread
      // reads them for every estimate, and re-parsing masks there would race the round's own
      // parse of this same context.

      mask_ctx->masks_prefix_cnt = (u128 *) hccalloc (mask_ctx->masks_cnt + 1, sizeof (u128));

      for (u32 mask_pos = 0; mask_pos < mask_ctx->masks_cnt; mask_pos++)
      {
        const u128 mask_cnt = mask_ctx_queue_keyspace (hashcat_ctx, mask_pos, mask_pos + 1);

        if ((mask_cnt == KEYSPACE_UNSIZED) || (overflow_check_u128_add (mask_ctx->masks_prefix_cnt[mask_pos], mask_cnt) == true))
        {
          mask_ctx->masks_prefix_cnt[mask_pos + 1] = KEYSPACE_UNSIZED;
        }
        else
        {
          mask_ctx->masks_prefix_cnt[mask_pos + 1] = mask_ctx->masks_prefix_cnt[mask_pos] + mask_cnt;
        }
      }

      status_ctx->words_queue_cnt = mask_ctx->masks_prefix_cnt[mask_ctx->masks_cnt];
    }
  }

  return 0;
}

void mask_ctx_destroy (hashcat_ctx_t *hashcat_ctx)
{
  mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

  if (mask_ctx->enabled == false) return;

  hcfree (mask_ctx->mp_sys);
  hcfree (mask_ctx->mp_usr);

  hcfree (mask_ctx->css_buf);

  hcfree (mask_ctx->root_css_buf);
  hcfree (mask_ctx->markov_css_buf);

  hcfree (mask_ctx->root_table_buf);
  hcfree (mask_ctx->markov_table_buf);

  for (u32 mask_pos = 0; mask_pos < mask_ctx->masks_cnt; mask_pos++)
  {
    hcfree (mask_ctx->masks[mask_pos]);
  }

  hcfree (mask_ctx->masks);

  hcfree (mask_ctx->masks_prefix_cnt);

  hcfree (mask_ctx->mfs);

  memset (mask_ctx, 0, sizeof (mask_ctx_t));
}

// A mask file line is the charsets it defines and then the mask itself, comma separated, with a
// backslash escaping the next character. Split a line into those fields: mfs_buf[0..mfs_cnt) are
// the charsets and mfs_buf[mfs_cnt] is the mask. mask_ctx_parse_maskfile () applies that to the
// round in progress, mask_ctx_queue_keyspace () to a queue it is only sizing.

static int maskfile_split (hashcat_ctx_t *hashcat_ctx, const char *mask_buf, mf_t *mfs_buf, size_t *mfs_cnt_out)
{
  mfs_buf[0].mf_len = 0;
  mfs_buf[1].mf_len = 0;
  mfs_buf[2].mf_len = 0;
  mfs_buf[3].mf_len = 0;
  mfs_buf[4].mf_len = 0;
  mfs_buf[5].mf_len = 0;
  mfs_buf[6].mf_len = 0;
  mfs_buf[7].mf_len = 0;
  mfs_buf[8].mf_len = 0;

  size_t mfs_cnt = 0;

  const size_t mask_len = strlen (mask_buf);

  bool escaped = false;

  for (size_t i = 0; i < mask_len; i++)
  {
    mf_t *mf = mfs_buf + mfs_cnt;

    // mf_len is the int that sits directly after mf_buf in the same struct, so a write past the end
    // of the buffer lands on the index itself and every write after that goes wherever those bytes
    // say. The room for the terminator written after the loop is kept as well.

    if (mf->mf_len >= (int) (sizeof (mf->mf_buf) - 1))
    {
      event_log_error (hashcat_ctx, "Invalid line '%s' in maskfile.", mask_buf);

      return -1;
    }

    if (escaped == true)
    {
      escaped = false;

      mf->mf_buf[mf->mf_len] = mask_buf[i];

      mf->mf_len++;
    }
    else
    {
      if (mask_buf[i] == '\\')
      {
        escaped = true;
      }
      else if (mask_buf[i] == ',')
      {
        mf->mf_buf[mf->mf_len] = 0;

        mfs_cnt++;

        if (mfs_cnt == MAX_MFS)
        {
          event_log_error (hashcat_ctx, "Invalid line '%s' in maskfile.", mask_buf);

          return -1;
        }
      }
      else
      {
        mf->mf_buf[mf->mf_len] = mask_buf[i];

        mf->mf_len++;
      }
    }
  }

  mf_t *mf = mfs_buf + mfs_cnt;

  mf->mf_buf[mf->mf_len] = 0;

  *mfs_cnt_out = mfs_cnt;

  return 0;
}

int mask_ctx_parse_maskfile (hashcat_ctx_t *hashcat_ctx)
{
  mask_ctx_t     *mask_ctx     = hashcat_ctx->mask_ctx;
  user_options_t *user_options = hashcat_ctx->user_options;

  if (mask_ctx->enabled == false) return 0;

  if (mask_ctx->mask_from_file == false) return 0;

  mf_t *mfs_buf = mask_ctx->mfs;

  size_t mfs_cnt = 0;

  if (maskfile_split (hashcat_ctx, mask_ctx->mask, mfs_buf, &mfs_cnt) == -1) return -1;

  user_options->custom_charset_1 = NULL;
  user_options->custom_charset_2 = NULL;
  user_options->custom_charset_3 = NULL;
  user_options->custom_charset_4 = NULL;
  user_options->custom_charset_5 = NULL;
  user_options->custom_charset_6 = NULL;
  user_options->custom_charset_7 = NULL;
  user_options->custom_charset_8 = NULL;

  mp_reset_usr (mask_ctx->mp_usr, 0);
  mp_reset_usr (mask_ctx->mp_usr, 1);
  mp_reset_usr (mask_ctx->mp_usr, 2);
  mp_reset_usr (mask_ctx->mp_usr, 3);
  mp_reset_usr (mask_ctx->mp_usr, 4);
  mp_reset_usr (mask_ctx->mp_usr, 5);
  mp_reset_usr (mask_ctx->mp_usr, 6);
  mp_reset_usr (mask_ctx->mp_usr, 7);

  for (size_t i = 0; i < mfs_cnt; i++)
  {
    switch (i)
    {
      case 0:
        user_options->custom_charset_1 = mfs_buf[0].mf_buf;
        mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_1, 0, RC_FINAL_ERROR_TASK);
        break;

      case 1:
        user_options->custom_charset_2 = mfs_buf[1].mf_buf;
        mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_2, 1, RC_FINAL_ERROR_TASK);
        break;

      case 2:
        user_options->custom_charset_3 = mfs_buf[2].mf_buf;
        mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_3, 2, RC_FINAL_ERROR_TASK);
        break;

      case 3:
        user_options->custom_charset_4 = mfs_buf[3].mf_buf;
        mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_4, 3, RC_FINAL_ERROR_TASK);
        break;

      case 4:
        user_options->custom_charset_5 = mfs_buf[4].mf_buf;
        mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_5, 4, RC_FINAL_ERROR_TASK);
        break;

      case 5:
        user_options->custom_charset_6 = mfs_buf[5].mf_buf;
        mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_6, 5, RC_FINAL_ERROR_TASK);
        break;

      case 6:
        user_options->custom_charset_7 = mfs_buf[6].mf_buf;
        mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_7, 6, RC_FINAL_ERROR_TASK);
        break;

      case 7:
        user_options->custom_charset_8 = mfs_buf[7].mf_buf;
        mp_setup_usr (hashcat_ctx, mask_ctx->mp_sys, mask_ctx->mp_usr, user_options->custom_charset_8, 7, RC_FINAL_ERROR_TASK);
        break;
    }
  }

  mask_ctx->mask = mfs_buf[mfs_cnt].mf_buf;

  return 0;
}

// A node with no edges yet. The tree grows by doubling, because a mask file adds one mask at a time.

static u32 mask_reject_node_new (mask_reject_tree_t *tree)
{
  if (tree->nodes_cnt == tree->nodes_max)
  {
    const u32 grow = (tree->nodes_max == 0) ? 64 : tree->nodes_max;

    tree->nodes_buf = (u32 *) hcrealloc (tree->nodes_buf, tree->nodes_max * sizeof (u32), grow * sizeof (u32));

    tree->nodes_max += grow;
  }

  const u32 node = tree->nodes_cnt;

  tree->nodes_buf[node] = MASK_REJECT_NONE;

  tree->nodes_cnt++;

  return node;
}

// The node a position's charset leads to from this one. Masks with the same charset at the same place
// after the same prefix share it, so a mask file that lists one mask twice adds nothing the second time.

static u32 mask_reject_edge_follow (mask_reject_tree_t *tree, const u32 node, const u32 *bits)
{
  for (u32 edge_idx = tree->nodes_buf[node]; edge_idx != MASK_REJECT_NONE; edge_idx = tree->edges_buf[edge_idx].next)
  {
    const mask_reject_edge_t *edge = &tree->edges_buf[edge_idx];

    if (memcmp (edge->bits, bits, sizeof (edge->bits)) == 0) return edge->node;
  }

  if (tree->edges_cnt == tree->edges_max)
  {
    const u32 grow = (tree->edges_max == 0) ? 64 : tree->edges_max;

    tree->edges_buf = (mask_reject_edge_t *) hcrealloc (tree->edges_buf, tree->edges_max * sizeof (mask_reject_edge_t), grow * sizeof (mask_reject_edge_t));

    tree->edges_max += grow;
  }

  const u32 child = mask_reject_node_new (tree);

  const u32 edge_idx = tree->edges_cnt;

  mask_reject_edge_t *edge = &tree->edges_buf[edge_idx];

  memcpy (edge->bits, bits, sizeof (edge->bits));

  edge->node = child;
  edge->next = tree->nodes_buf[node];

  tree->nodes_buf[node] = edge_idx;

  tree->edges_cnt++;

  return child;
}

// File one parsed mask in the tree of its length.

static int mask_reject_add (hashcat_ctx_t *hashcat_ctx, const char *const *charsets, const char *mask, cs_t *css_buf)
{
  mask_reject_t *mask_reject = hashcat_ctx->mask_reject;

  u32 css_cnt = 0;

  if (mp_css_parse_charsets (hashcat_ctx, charsets, mask, css_buf, &css_cnt, false) == -1) return -1;

  if (css_cnt == 0) return 0;

  if (css_cnt > PW_MAX) return 0;

  mask_reject_tree_t *tree = &mask_reject->trees[css_cnt];

  if (tree->nodes_cnt == 0) mask_reject_node_new (tree);

  u32 node = 0;

  for (u32 css_pos = 0; css_pos < css_cnt; css_pos++)
  {
    const cs_t *cs = &css_buf[css_pos];

    u32 bits[8] = { 0 };

    for (u32 i = 0; i < cs->cs_len; i++)
    {
      const u32 chr = cs->cs_buf[i] & 0xff;

      bits[chr >> 5] |= 1u << (chr & 31);
    }

    node = mask_reject_edge_follow (tree, node, bits);
  }

  return 0;
}

// --reject-masks takes what -a 3 takes: one mask on the custom charsets of the command line, or a
// mask file whose lines define their own, exactly as a line of a mask attack does.

int mask_reject_init (hashcat_ctx_t *hashcat_ctx)
{
  mask_reject_t        *mask_reject  = hashcat_ctx->mask_reject;
  const user_options_t *user_options = hashcat_ctx->user_options;

  memset (mask_reject, 0, sizeof (mask_reject_t));

  if (user_options->reject_masks == NULL) return 0;

  if (user_options->slow_candidates == false) return 0;

  mask_reject->enabled = true;

  const char *arg = user_options->reject_masks;

  cs_t *css_buf = (cs_t *) hccalloc (256, sizeof (cs_t));

  if (hc_path_exist (arg) == false)
  {
    const char *const charsets[8] =
    {
      user_options->custom_charset_1,
      user_options->custom_charset_2,
      user_options->custom_charset_3,
      user_options->custom_charset_4,
      user_options->custom_charset_5,
      user_options->custom_charset_6,
      user_options->custom_charset_7,
      user_options->custom_charset_8,
    };

    const int rc = mask_reject_add (hashcat_ctx, charsets, arg, css_buf);

    hcfree (css_buf);

    if (rc == -1) status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

    return rc;
  }

  HCFILE fp;

  if (hc_fopen (&fp, arg, "r") == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", arg, hc_fopen_strerror ());

    hcfree (css_buf);

    status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

    return -1;
  }

  mf_t *mfs_buf = (mf_t *) hccalloc (MAX_MFS, sizeof (mf_t));

  char *line_buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

  int rc = 0;

  while (!hc_feof (&fp))
  {
    const size_t line_len = fgetl (&fp, line_buf, HCBUFSIZ_LARGE);

    if (line_len == 0) continue;

    if (line_buf[0] == '#') continue;

    size_t mfs_cnt = 0;

    if (maskfile_split (hashcat_ctx, line_buf, mfs_buf, &mfs_cnt) == -1)
    {
      rc = -1;

      break;
    }

    const char *charsets[8] = { NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

    for (size_t i = 0; i < mfs_cnt; i++)
    {
      charsets[i] = mfs_buf[i].mf_buf;
    }

    if (mask_reject_add (hashcat_ctx, charsets, mfs_buf[mfs_cnt].mf_buf, css_buf) == -1)
    {
      event_log_error (hashcat_ctx, "%s: Invalid line '%s'", arg, line_buf);

      rc = -1;

      break;
    }
  }

  hc_fclose (&fp);

  hcfree (line_buf);
  hcfree (mfs_buf);
  hcfree (css_buf);

  if (rc == -1) status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

  return rc;
}

void mask_reject_destroy (hashcat_ctx_t *hashcat_ctx)
{
  mask_reject_t *mask_reject = hashcat_ctx->mask_reject;

  if (mask_reject->enabled == false) return;

  for (u32 len = 0; len <= PW_MAX; len++)
  {
    hcfree (mask_reject->trees[len].nodes_buf);
    hcfree (mask_reject->trees[len].edges_buf);
  }

  memset (mask_reject, 0, sizeof (mask_reject_t));
}

// Every node of a tree is as deep as the position it stands for, so the candidate is spelled out once
// pw_pos reaches its length. An edge is only taken when its charset holds the next character. Where
// two charsets at the same place overlap, both are tried.

static bool mask_reject_walk (const mask_reject_tree_t *tree, const u32 node, const u8 *pw_buf, const u32 pw_len, const u32 pw_pos)
{
  if (pw_pos == pw_len) return true;

  const u32 chr = pw_buf[pw_pos];

  for (u32 edge_idx = tree->nodes_buf[node]; edge_idx != MASK_REJECT_NONE; edge_idx = tree->edges_buf[edge_idx].next)
  {
    const mask_reject_edge_t *edge = &tree->edges_buf[edge_idx];

    if ((edge->bits[chr >> 5] & (1u << (chr & 31))) == 0) continue;

    if (mask_reject_walk (tree, edge->node, pw_buf, pw_len, pw_pos + 1) == true) return true;
  }

  return false;
}

// Whether a candidate is one of the masks, so a finished attack on that mask has already tried it.

bool mask_reject_match (const mask_reject_t *mask_reject, const u8 *pw_buf, const u32 pw_len)
{
  if (pw_len > PW_MAX) return false;

  const mask_reject_tree_t *tree = &mask_reject->trees[pw_len];

  if (tree->nodes_cnt == 0) return false;

  const bool match = mask_reject_walk (tree, 0, pw_buf, pw_len, 0);

  return match;
}
