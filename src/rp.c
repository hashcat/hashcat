/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "memory.h"
#include "convert.h"
#include "event.h"
#include "shared.h"
#include "system.h"
#include "filehandling.h"
#include "rp.h"
#include "rp_cpu.h"
#include "status_rc.h"
#include "paw64.h"

static const char grp_op_nop[] =
{
  RULE_OP_MANGLE_LREST,
  RULE_OP_MANGLE_UREST,
  RULE_OP_MANGLE_LREST_UFIRST,
  RULE_OP_MANGLE_UREST_LFIRST,
  RULE_OP_MANGLE_TREST,
  RULE_OP_MANGLE_SHIFT_CASE,
  RULE_OP_MANGLE_REVERSE,
  RULE_OP_MANGLE_DUPEWORD,
  RULE_OP_MANGLE_REFLECT,
  RULE_OP_MANGLE_DELETE_FIRST,
  RULE_OP_MANGLE_DELETE_LAST,
  RULE_OP_MANGLE_ROTATE_LEFT,
  RULE_OP_MANGLE_ROTATE_RIGHT,
  RULE_OP_MANGLE_SWITCH_FIRST,
  RULE_OP_MANGLE_SWITCH_LAST,
  RULE_OP_MANGLE_DUPECHAR_ALL,
  RULE_OP_MANGLE_TITLE,
  RULE_OP_MANGLE_TO_HEX_LOWER,
  RULE_OP_MANGLE_TO_HEX_UPPER
};

static const char grp_op_pos_p0[] =
{
  RULE_OP_MANGLE_TOGGLE_AT,
  RULE_OP_MANGLE_DELETE_AT,
  RULE_OP_MANGLE_TRUNCATE_AT,
  RULE_OP_MANGLE_CHR_INCR,
  RULE_OP_MANGLE_CHR_DECR,
  RULE_OP_MANGLE_CHR_SHIFTL,
  RULE_OP_MANGLE_CHR_SHIFTR,
  RULE_OP_MANGLE_REPLACE_NP1,
  RULE_OP_MANGLE_REPLACE_NM1
};

static const char grp_op_pos_p1[] =
{
  RULE_OP_MANGLE_DUPEWORD_TIMES,
  RULE_OP_MANGLE_DUPECHAR_FIRST,
  RULE_OP_MANGLE_DUPECHAR_LAST,
  RULE_OP_MANGLE_DUPEBLOCK_FIRST,
  RULE_OP_MANGLE_DUPEBLOCK_LAST
};

static const char grp_op_chr[] =
{
  RULE_OP_MANGLE_APPEND,
  RULE_OP_MANGLE_PREPEND,
  RULE_OP_MANGLE_PURGECHAR,
  RULE_OP_MANGLE_TITLE_SEP
};

static const char grp_op_chr_chr[] =
{
  RULE_OP_MANGLE_REPLACE
};

static const char grp_op_pos_chr[] =
{
  RULE_OP_MANGLE_INSERT,
  RULE_OP_MANGLE_INSERT_EVERY,
  RULE_OP_MANGLE_OVERSTRIKE,
  RULE_OP_MANGLE_TOGGLE_AT_SEP,
  RULE_OP_MANGLE_CHR_ADD
};

static const char grp_op_pos_pos0[] =
{
  RULE_OP_MANGLE_SWITCH_AT
};

static const char grp_op_pos_pos1[] =
{
  RULE_OP_MANGLE_EXTRACT,
  RULE_OP_MANGLE_OMIT
};

static const char grp_op_pos_chr_chr[] =
{
  RULE_OP_MANGLE_REPLACE_NTH
};

static const char grp_pos[] =
{
  '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B'
};

bool class_num (const u8 c)
{
  return ((c >= '0') && (c <= '9'));
}

bool class_lower (const u8 c)
{
  return ((c >= 'a') && (c <= 'z'));
}

bool class_upper (const u8 c)
{
  return ((c >= 'A') && (c <= 'Z'));
}

bool class_lower_hex (const u8 c)
{
  return ((c >= '0') && (c <= '9')) || ((c >= 'a') && (c <= 'f'));
}

bool class_upper_hex (const u8 c)
{
  return ((c >= '0') && (c <= '9')) || ((c >= 'A') && (c <= 'F'));
}

bool class_sym (const u8 c)
{
  return ((c == ' ') || ((c >= '!') && (c <= '/')) || ((c >= ':') && (c <= '@')) || ((c >= '[') && (c <= '`')) || ((c >= '{') && (c <= '~')));
}

bool class_alpha (const u8 c)
{
  return (class_lower (c) || class_upper (c));
}

int conv_ctoi (const u8 c)
{
  if (class_num (c)) return c - '0';
  if (class_upper (c)) return c - 'A' + 10;

  return -1;
}

int conv_itoc (const u8 c)
{
  if (c < 10) return c + '0';
  if (c < 37) return c + 'A' - 10;

  return -1;
}

// get_random_num () includes its upper bound: it returns a value in [min, max]. The draws below that
// index a buffer therefore need the last index as their bound and not the count. The draws that build
// a character instead, get_random_num (0x20, 0x7e), were already right and are left alone.
//
// grp_pos holds twelve characters, so sizeof (grp_pos) named one past its end. Each *_selection buffer
// is allocated at the size of the group it draws from, while its count is only what the selection
// kept, so a count that filled the buffer named one past the end of it and a smaller count named a
// byte hcmalloc () had zeroed. kernel_rules_generate () refuses an empty alias list, so every count
// reached here is at least one and the subtraction cannot wrap.

int generate_random_rule (char rule_buf[RP_RULE_SIZE], const u32 rp_gen_func_min, const u32 rp_gen_func_max, const rp_gen_ops_t *rp_gen_ops)
{
  // generate them

  const u32 rp_gen_num = get_random_num (rp_gen_func_min, rp_gen_func_max);

  u32 rule_pos = 0;

  for (u32 j = 0; j < rp_gen_num; j++)
  {
    u32 r  = 0;
    u32 p1 = 0;
    u32 p2 = 0;
    u32 p3 = 0;

    const int group_num = get_random_num (0, rp_gen_ops->grp_op_alias_cnt - 1);

    const int group_num_alias = rp_gen_ops->grp_op_alias_buf[group_num];

    switch (group_num_alias)
    {
      case 0:
        r = get_random_num (0, rp_gen_ops->grp_op_nop_cnt - 1);
        rule_buf[rule_pos++] = rp_gen_ops->grp_op_nop_selection[r];
        break;

      case 1:
        r = get_random_num (0, rp_gen_ops->grp_op_pos_p0_cnt - 1);
        rule_buf[rule_pos++] = rp_gen_ops->grp_op_pos_p0_selection[r];
        p1 = get_random_num (0, sizeof (grp_pos) - 1);
        rule_buf[rule_pos++] = grp_pos[p1];
        break;

      case 2:
        r = get_random_num (0, rp_gen_ops->grp_op_pos_p1_cnt - 1);
        rule_buf[rule_pos++] = rp_gen_ops->grp_op_pos_p1_selection[r];
        p1 = get_random_num (1, 6);
        rule_buf[rule_pos++] = grp_pos[p1];
        break;

      case 3:
        r = get_random_num (0, rp_gen_ops->grp_op_chr_cnt - 1);
        rule_buf[rule_pos++] = rp_gen_ops->grp_op_chr_selection[r];
        p1 = get_random_num (0x20, 0x7e);
        rule_buf[rule_pos++] = (char) p1;
        break;

      case 4:
        r = get_random_num (0, rp_gen_ops->grp_op_chr_chr_cnt - 1);
        rule_buf[rule_pos++] = rp_gen_ops->grp_op_chr_chr_selection[r];
        p1 = get_random_num (0x20, 0x7e);
        rule_buf[rule_pos++] = (char) p1;
        p2 = get_random_num (0x20, 0x7e);
        while (p1 == p2)
        p2 = get_random_num (0x20, 0x7e);
        rule_buf[rule_pos++] = (char) p2;
        break;

      case 5:
        r = get_random_num (0, rp_gen_ops->grp_op_pos_chr_cnt - 1);
        rule_buf[rule_pos++] = rp_gen_ops->grp_op_pos_chr_selection[r];
        p1 = get_random_num (0, sizeof (grp_pos) - 1);
        rule_buf[rule_pos++] = grp_pos[p1];
        p2 = get_random_num (0x20, 0x7e);
        rule_buf[rule_pos++] = (char) p2;
        break;

      case 6:
        r = get_random_num (0, rp_gen_ops->grp_op_pos_pos0_cnt - 1);
        rule_buf[rule_pos++] = rp_gen_ops->grp_op_pos_pos0_selection[r];
        p1 = get_random_num (0, sizeof (grp_pos) - 1);
        rule_buf[rule_pos++] = grp_pos[p1];
        p2 = get_random_num (0, sizeof (grp_pos) - 1);
        while (p1 == p2)
        p2 = get_random_num (0, sizeof (grp_pos) - 1);
        rule_buf[rule_pos++] = grp_pos[p2];
        break;

      case 7:
        r = get_random_num (0, rp_gen_ops->grp_op_pos_pos1_cnt - 1);
        rule_buf[rule_pos++] = rp_gen_ops->grp_op_pos_pos1_selection[r];
        p1 = get_random_num (0, sizeof (grp_pos) - 1);
        rule_buf[rule_pos++] = grp_pos[p1];
        p2 = get_random_num (1, sizeof (grp_pos) - 1);
        while (p1 == p2)
        p2 = get_random_num (1, sizeof (grp_pos) - 1);
        rule_buf[rule_pos++] = grp_pos[p2];
        break;

      case 8:
        r = get_random_num (0, rp_gen_ops->grp_op_pos_chr_chr_cnt - 1);
        rule_buf[rule_pos++] = rp_gen_ops->grp_op_pos_chr_chr_selection[r];
        p1 = get_random_num (0, sizeof (grp_pos) - 1);
        rule_buf[rule_pos++] = grp_pos[p1];
        p2 = get_random_num (0x20, 0x7e);
        rule_buf[rule_pos++] = (char) p2;
        p3 = get_random_num (0x20, 0x7e);
        while (p2 == p3)
        p3 = get_random_num (0x20, 0x7e);
        rule_buf[rule_pos++] = (char) p3;
        break;
    }
  }

  return rule_pos;
}

#define INCR_POS if (++rule_pos == rule_len) return (-1)

#define SET_NAME(rule,val) (rule)->cmds[rule_cnt]  = ((val) & 0xff) <<  0
#define SET_P0(rule,val)   do { INCR_POS; if (is_hex_notation (rule_buf, rule_len, rule_pos) == true) { (rule)->cmds[rule_cnt] |= (hex_convert (rule_buf[rule_pos + 3] & 0xff) <<  8) | (hex_convert (rule_buf[rule_pos + 2] & 0xff) << 12); rule_pos += 3; } else { (rule)->cmds[rule_cnt] |= ((val) & 0xff) <<  8; } } while(0)
#define SET_P1(rule,val)   do { INCR_POS; if (is_hex_notation (rule_buf, rule_len, rule_pos) == true) { (rule)->cmds[rule_cnt] |= (hex_convert (rule_buf[rule_pos + 3] & 0xff) << 16) | (hex_convert (rule_buf[rule_pos + 2] & 0xff) << 20); rule_pos += 3; } else { (rule)->cmds[rule_cnt] |= ((val) & 0xff) <<  16; } } while(0)
#define SET_P2(rule,val)   do { INCR_POS; if (is_hex_notation (rule_buf, rule_len, rule_pos) == true) { (rule)->cmds[rule_cnt] |= ((u32) hex_convert (rule_buf[rule_pos + 3] & 0xff) << 24) | ((u32) hex_convert (rule_buf[rule_pos + 2] & 0xff) << 28); rule_pos += 3; } else { (rule)->cmds[rule_cnt] |= ((u32) ((val) & 0xff)) << 24; } } while(0)
#define GET_NAME(rule)     rule_cmd = (((rule)->cmds[rule_cnt] >>  0) & 0xff)
#define GET_P0(rule)       INCR_POS; rule_pos = rule_operand_put (rule_buf, rule_pos, ((rule)->cmds[rule_cnt] >>  8) & 0xff)
#define GET_P1(rule)       INCR_POS; rule_pos = rule_operand_put (rule_buf, rule_pos, ((rule)->cmds[rule_cnt] >> 16) & 0xff)
#define GET_P2(rule)       INCR_POS; rule_pos = rule_operand_put (rule_buf, rule_pos, ((rule)->cmds[rule_cnt] >> 24) & 0xff)

// _old_apply_rule () decodes \xHH before it reads a rule, so a position written as \xHH is decoded
// here too. A byte that names no position fails the conversion, so a compiled position is always
// one the host engine reads the same way.

#define SET_P0_CONV(rule,val)  do { INCR_POS; u8 pos_c = (val); if (is_hex_notation (rule_buf, rule_len, rule_pos) == true) { pos_c = hex_to_u8 ((const u8 *) &rule_buf[rule_pos + 2]); rule_pos += 3; } const int pos_n = conv_ctoi (pos_c); if (pos_n == -1) return -1; (rule)->cmds[rule_cnt] |= ((u32) pos_n) <<  8; } while(0)
#define SET_P1_CONV(rule,val)  do { INCR_POS; u8 pos_c = (val); if (is_hex_notation (rule_buf, rule_len, rule_pos) == true) { pos_c = hex_to_u8 ((const u8 *) &rule_buf[rule_pos + 2]); rule_pos += 3; } const int pos_n = conv_ctoi (pos_c); if (pos_n == -1) return -1; (rule)->cmds[rule_cnt] |= ((u32) pos_n) << 16; } while(0)
#define GET_P0_CONV(rule)      INCR_POS; rule_buf[rule_pos] = (char) conv_itoc (((rule)->cmds[rule_cnt] >>  8) & 0xff)
#define GET_P1_CONV(rule)      INCR_POS; rule_buf[rule_pos] = (char) conv_itoc (((rule)->cmds[rule_cnt] >> 16) & 0xff)

bool is_hex_notation (const char *rule_buf, u32 rule_len, u32 rule_pos)
{
  if ((rule_pos + 4) > rule_len) return false;

  if (rule_buf[rule_pos + 0] != '\\') return false;
  if (rule_buf[rule_pos + 1] != 'x')  return false;

  if (is_valid_hex_char (rule_buf[rule_pos + 2]) == false) return false;
  if (is_valid_hex_char (rule_buf[rule_pos + 3]) == false) return false;

  return true;
}

// How many bytes the rule operand at this position occupies. More than one only when the bytes there
// are a well formed UTF-8 sequence with every continuation byte present inside the rule, so a rule
// holding raw bytes or a lone high byte keeps exactly the meaning it has today.
//
// The rule engine stays byte oriented. A multibyte operand is sugar for the byte operations a user
// would otherwise write out by hand, one per byte, and it compiles to exactly those. That is what
// keeps the host and the device in step: both run the same commands, including at the length limit,
// where each byte is dropped or kept on its own just as three separate operations would be.

u32 rule_utf8_len (const char *rule_buf, const u32 rule_len, const u32 rule_pos)
{
  // the operand of the last command in the rule is one byte past its end, and there is no operand
  // there to measure

  if (rule_pos >= rule_len) return 1;

  const u8 c = (u8) rule_buf[rule_pos];

  u32 need = 0;

  if      ((c & 0xe0) == 0xc0) need = 1;
  else if ((c & 0xf0) == 0xe0) need = 2;
  else if ((c & 0xf8) == 0xf0) need = 3;
  else                         return 1;

  if ((rule_pos + need) >= rule_len) return 1;

  for (u32 i = 1; i <= need; i++)
  {
    if (((u8) rule_buf[rule_pos + i] & 0xc0) != 0x80) return 1;
  }

  return need + 1;
}

// One byte of a rule, decoded the way _old_apply_rule () decodes the whole rule before reading it:
// a \xHH is the byte it names. Answers where the next byte starts.

static u32 rule_text_byte (const char *rule_buf, const u32 rule_len, const u32 rule_pos, u8 *out)
{
  if (is_hex_notation (rule_buf, rule_len, rule_pos) == true)
  {
    *out = hex_to_u8 ((const u8 *) &rule_buf[rule_pos + 2]);

    const u32 next = rule_pos + 4;

    return next;
  }

  *out = (u8) rule_buf[rule_pos];

  const u32 next = rule_pos + 1;

  return next;
}

// The device engines know the classes l, u, d, h, H and s. The host engine reads the class ?? as the
// byte '?', so its class command becomes the plain one: ~s??Y is s?Y, ~@?? is @? and ~e?? is e?.

static u32 rule_class_plain (const u32 cmd, const u8 name)
{
  if (((cmd >> 8) & 0xff) != '?') return cmd;

  const u32 out = (cmd & 0xffffff00) | name;

  return out;
}

int cpu_rule_to_kernel_rule (char *rule_buf, u32 rule_len, kernel_rule_t *rule)
{
  u32 rule_pos;
  u32 rule_cnt;

  for (rule_pos = 0, rule_cnt = 0; rule_pos < rule_len && rule_cnt < MAX_KERNEL_RULES; rule_pos++, rule_cnt++)
  {
    switch (rule_buf[rule_pos])
    {
      case ' ':
        rule_cnt--;
        break;

      case RULE_OP_MANGLE_NOOP:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_LREST:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_UREST:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_LREST_UFIRST:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_UREST_LFIRST:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_TREST:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_SHIFT_CASE:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_TOGGLE_AT:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_REVERSE:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_DUPEWORD:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_DUPEWORD_TIMES:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_REFLECT:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_ROTATE_LEFT:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_ROTATE_RIGHT:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_APPEND:
      {
        const u32 mb = rule_utf8_len (rule_buf, rule_len, rule_pos + 1);

        if (mb > 1)
        {
          if ((rule_cnt + mb) > MAX_KERNEL_RULES) return -1;

          for (u32 i = 0; i < mb; i++)
          {
            rule->cmds[rule_cnt + i] = (RULE_OP_MANGLE_APPEND & 0xff) | ((rule_buf[rule_pos + 1 + i] & 0xff) << 8);
          }

          rule_pos += mb;
          rule_cnt += mb - 1;

          break;
        }

        SET_NAME (rule, rule_buf[rule_pos]);
        SET_P0   (rule, rule_buf[rule_pos]);
        break;
      }

      case RULE_OP_MANGLE_PREPEND:
      {
        const u32 mb = rule_utf8_len (rule_buf, rule_len, rule_pos + 1);

        if (mb > 1)
        {
          if ((rule_cnt + mb) > MAX_KERNEL_RULES) return -1;

          // each prepend puts its byte in front of the one before it, so the bytes go in backwards
          // for the character to come out forwards

          for (u32 i = 0; i < mb; i++)
          {
            rule->cmds[rule_cnt + i] = (RULE_OP_MANGLE_PREPEND & 0xff) | ((rule_buf[rule_pos + mb - i] & 0xff) << 8);
          }

          rule_pos += mb;
          rule_cnt += mb - 1;

          break;
        }

        SET_NAME (rule, rule_buf[rule_pos]);
        SET_P0   (rule, rule_buf[rule_pos]);
        break;
      }

      case RULE_OP_MANGLE_DELETE_FIRST:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_DELETE_LAST:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_DELETE_AT:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_EXTRACT:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        SET_P1_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_OMIT:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        SET_P1_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_INSERT_STRING:
      {
        // AN"STR" becomes one command per byte of STR: appends for N = z, prepends in reverse for
        // N = 0, and inserts at N, N + 1 and on for the rest. _old_apply_rule () runs the same
        // sequence on the host.

        u32 pos = rule_pos + 1;

        if (pos >= rule_len) return -1;

        u8 at = 0;

        pos = rule_text_byte (rule_buf, rule_len, pos, &at);

        const bool at_end = (at == 'z');

        const int p0 = (at_end == true) ? 0 : conv_ctoi (at);

        if (p0 == -1) return -1;

        if (pos >= rule_len) return -1;

        u8 quote = 0;

        pos = rule_text_byte (rule_buf, rule_len, pos, &quote);

        u8  str[RP_RULE_SIZE];
        u32 str_len = 0;

        bool closed = false;

        while (pos < rule_len)
        {
          u8 b = 0;

          pos = rule_text_byte (rule_buf, rule_len, pos, &b);

          if (b == quote)
          {
            closed = true;

            break;
          }

          if (str_len == sizeof (str)) return -1;

          str[str_len] = b;

          str_len++;
        }

        if (closed == false) return -1;

        if ((at_end == false) && (str_len > 0) && ((p0 + (int) str_len - 1) > 35)) return -1;

        if ((rule_cnt + str_len) > MAX_KERNEL_RULES) return -1;

        for (u32 i = 0; i < str_len; i++)
        {
          if (at_end == true)
          {
            rule->cmds[rule_cnt + i] = (RULE_OP_MANGLE_APPEND & 0xff) | (str[i] << 8);
          }
          else if (p0 == 0)
          {
            rule->cmds[rule_cnt + i] = (RULE_OP_MANGLE_PREPEND & 0xff) | (str[str_len - 1 - i] << 8);
          }
          else
          {
            rule->cmds[rule_cnt + i] = (RULE_OP_MANGLE_INSERT & 0xff) | (((p0 + (int) i) & 0xff) << 8) | (str[i] << 16);
          }
        }

        // the loop moves one past rule_pos, which is the closing quote. An empty string takes no
        // command, and one byte or more take that many.

        rule_pos = pos - 1;

        if (str_len == 0)
        {
          rule_cnt--;
        }
        else
        {
          rule_cnt += str_len - 1;
        }

        break;
      }

      case RULE_OP_MANGLE_INSERT:
      {
        const u32 mb = rule_utf8_len (rule_buf, rule_len, rule_pos + 2);

        if (mb > 1)
        {
          if ((rule_cnt + mb) > MAX_KERNEL_RULES) return -1;

          const int p0 = conv_ctoi (rule_buf[rule_pos + 1]);

          if (p0 == -1) return -1;

          // each byte goes one place further along than the one before it, so the character lands whole

          for (u32 i = 0; i < mb; i++)
          {
            rule->cmds[rule_cnt + i] = (RULE_OP_MANGLE_INSERT & 0xff)
                                     | (((p0 + (int) i) & 0xff) << 8)
                                     | ((rule_buf[rule_pos + 2 + i] & 0xff) << 16);
          }

          rule_pos += mb + 1;
          rule_cnt += mb - 1;

          break;
        }

        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        SET_P1      (rule, rule_buf[rule_pos]);
        break;
      }

      case RULE_OP_MANGLE_INSERT_EVERY:
      {
        const u32 mb = rule_utf8_len (rule_buf, rule_len, rule_pos + 2);

        if (mb > 1)
        {
          if ((rule_cnt + mb) > MAX_KERNEL_RULES) return -1;

          const int p0 = conv_ctoi (rule_buf[rule_pos + 1]);

          if (p0 == -1) return -1;

          // the interval grows by one per byte, which is exactly what keeps the bytes together as the string grows under them

          for (u32 i = 0; i < mb; i++)
          {
            rule->cmds[rule_cnt + i] = (RULE_OP_MANGLE_INSERT_EVERY & 0xff)
                                     | (((p0 + (int) i) & 0xff) << 8)
                                     | ((rule_buf[rule_pos + 2 + i] & 0xff) << 16);
          }

          rule_pos += mb + 1;
          rule_cnt += mb - 1;

          break;
        }

        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        SET_P1      (rule, rule_buf[rule_pos]);
        break;
      }

      case RULE_OP_MANGLE_OVERSTRIKE:
      {
        const u32 mb = rule_utf8_len (rule_buf, rule_len, rule_pos + 2);

        if (mb > 1)
        {
          if ((rule_cnt + mb) > MAX_KERNEL_RULES) return -1;

          const int p0 = conv_ctoi (rule_buf[rule_pos + 1]);

          if (p0 == -1) return -1;

          // consecutive positions, so a character of this many bytes replaces that many bytes

          for (u32 i = 0; i < mb; i++)
          {
            rule->cmds[rule_cnt + i] = (RULE_OP_MANGLE_OVERSTRIKE & 0xff)
                                     | (((p0 + (int) i) & 0xff) << 8)
                                     | ((rule_buf[rule_pos + 2 + i] & 0xff) << 16);
          }

          rule_pos += mb + 1;
          rule_cnt += mb - 1;

          break;
        }

        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        SET_P1      (rule, rule_buf[rule_pos]);
        break;
      }

      case RULE_OP_MANGLE_TRUNCATE_AT:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_REPLACE:
        SET_NAME (rule, rule_buf[rule_pos]);
        SET_P0   (rule, rule_buf[rule_pos]);
        SET_P1   (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_REPLACE_NTH:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        SET_P1      (rule, rule_buf[rule_pos]);
        SET_P2      (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_PURGECHAR:
        SET_NAME (rule, rule_buf[rule_pos]);
        SET_P0   (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_TOGGLECASE_REC:
        return -1;

      case RULE_OP_MANGLE_DUPECHAR_FIRST:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_DUPECHAR_LAST:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_DUPECHAR_ALL:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_SWITCH_FIRST:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_SWITCH_LAST:
        SET_NAME (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_SWITCH_AT:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        SET_P1_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_CHR_SHIFTL:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_CHR_SHIFTR:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_CHR_INCR:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_CHR_DECR:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_CHR_ADD:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        SET_P1      (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_REPLACE_NP1:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_REPLACE_NM1:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_DUPEBLOCK_FIRST:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_DUPEBLOCK_LAST:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_TITLE:
        SET_NAME    (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_TITLE_SEP:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0      (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_TOGGLE_AT_SEP:
        SET_NAME    (rule, rule_buf[rule_pos]);
        SET_P0_CONV (rule, rule_buf[rule_pos]);
        SET_P1      (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_TO_HEX_LOWER:
        SET_NAME    (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_MANGLE_TO_HEX_UPPER:
        SET_NAME    (rule, rule_buf[rule_pos]);
        break;

      case RULE_OP_CLASS_BASED: // ~
        // the class operation is the only one that reads its selector before INCR_POS has moved
        // onto it, so it needs the length test the macro would otherwise have made. The ? after the
        // selector has to be the byte itself, because a \x3f there would be read as the class and its
        // operands.

        if ((rule_pos + 1) >= rule_len) return -1;

        switch (rule_buf[rule_pos+1])
        {
          case RULE_OP_MANGLE_REPLACE: // ~s?CY
            SET_NAME  (rule, RULE_OP_MANGLE_REPLACE_CLASS);
            INCR_POS;
            INCR_POS;
            if (rule_buf[rule_pos] != '?') return -1;
            SET_P0    (rule, rule_buf[rule_pos]);
            SET_P1    (rule, rule_buf[rule_pos]);
            rule->cmds[rule_cnt] = rule_class_plain (rule->cmds[rule_cnt], RULE_OP_MANGLE_REPLACE);
            break;

          case RULE_OP_MANGLE_PURGECHAR: // ~@?C
            SET_NAME  (rule, RULE_OP_MANGLE_PURGECHAR_CLASS);
            INCR_POS;
            INCR_POS;
            if (rule_buf[rule_pos] != '?') return -1;
            SET_P0    (rule, rule_buf[rule_pos]);
            rule->cmds[rule_cnt] = rule_class_plain (rule->cmds[rule_cnt], RULE_OP_MANGLE_PURGECHAR);
            break;

          case RULE_OP_MANGLE_TITLE_SEP: // ~e?C
            SET_NAME  (rule, RULE_OP_MANGLE_TITLE_SEP_CLASS);
            INCR_POS;
            INCR_POS;
            if (rule_buf[rule_pos] != '?') return -1;
            SET_P0    (rule, rule_buf[rule_pos]);
            rule->cmds[rule_cnt] = rule_class_plain (rule->cmds[rule_cnt], RULE_OP_MANGLE_TITLE_SEP);
            break;

          /*
          case '!': // ~!?C
            SET_NAME  (rule, RULE_OP_REJECT_CONTAIN_CLASS);
            INCR_POS;
            INCR_POS;
            SET_P0    (rule, rule_buf[rule_pos]);
            break;
          case '/': // ~/?C
            SET_NAME  (rule, RULE_OP_REJECT_NOT_CONTAIN_CLASS);
            INCR_POS;
            INCR_POS;
            SET_P0    (rule, rule_buf[rule_pos]);
            break;
          case '(': // ~(?C
            SET_NAME  (rule, RULE_OP_REJECT_EQUAL_FIRST_CLASS);
            INCR_POS;
            INCR_POS;
            SET_P0    (rule, rule_buf[rule_pos]);
            break;
          case '(': // ~)?C
            SET_NAME  (rule, RULE_OP_REJECT_EQUAL_LAST_CLASS);
            INCR_POS;
            INCR_POS;
            SET_P0    (rule, rule_buf[rule_pos]);
            break;
          case '=': // ~=N?C
            SET_NAME  (rule, RULE_OP_REJECT_EQUAL_AT_CLASS);
            INCR_POS;
            SET_P0    (rule, rule_buf[rule_pos]);
            INCR_POS;
            SET_P1    (rule, rule_buf[rule_pos]);
            break;
          case '%': // ~%N?C
            SET_NAME  (rule, RULE_OP_REJECT_CONTAINS_CLASS);
            INCR_POS;
            SET_P0    (rule, rule_buf[rule_pos]);
            INCR_POS;
            SET_P1    (rule, rule_buf[rule_pos]);
            break;
          */
          default:
            return -1;
        }

        break;

      default:
        return -1;
    }
  }

  if (rule_pos < rule_len) return -1;

  return 0;
}

// An operand written as an escape in the rule file arrives here as the byte it represents. A byte
// that cannot stand for itself in a line of rule text goes back out in the same \xHH form, so the
// rule loads again as the same rule. A control byte could end the line, a byte outside ASCII is one
// piece of a character the compiled rule holds a byte at a time, and a backslash would read as the
// start of an escape. Returns the position of the last byte written.

static u32 rule_operand_put (char *rule_buf, const u32 rule_pos, const u8 c)
{
  bool escape = false;

  if (c >= 0x7f) escape = true;
  if (c <  0x20) escape = true;
  if (c == '\\') escape = true;

  if (escape == false)
  {
    rule_buf[rule_pos] = (char) c;

    return rule_pos;
  }

  rule_buf[rule_pos + 0] = '\\';
  rule_buf[rule_pos + 1] = 'x';

  u8_to_hex (c, (u8 *) &rule_buf[rule_pos + 2]);

  const u32 rule_last = rule_pos + 3;

  return rule_last;
}

int kernel_rule_to_cpu_rule (char *rule_buf, kernel_rule_t *rule)
{
  u32 rule_cnt;
  u32 rule_pos;
  u32 rule_len = HCBUFSIZ_LARGE - 1; // maximum possible len

  for (rule_cnt = 0, rule_pos = 0; rule_pos < rule_len && rule_cnt < MAX_KERNEL_RULES; rule_pos++, rule_cnt++)
  {
    char rule_cmd;

    GET_NAME (rule);

    if (rule_cnt > 0) rule_buf[rule_pos++] = ' ';

    switch (rule_cmd)
    {
      case RULE_OP_MANGLE_NOOP:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_LREST:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_UREST:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_LREST_UFIRST:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_UREST_LFIRST:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_TREST:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_SHIFT_CASE:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_TOGGLE_AT:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_REVERSE:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_DUPEWORD:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_DUPEWORD_TIMES:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_REFLECT:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_ROTATE_LEFT:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_ROTATE_RIGHT:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_APPEND:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0 (rule);
        break;

      case RULE_OP_MANGLE_PREPEND:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0 (rule);
        break;

      case RULE_OP_MANGLE_DELETE_FIRST:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_DELETE_LAST:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_DELETE_AT:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_EXTRACT:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        GET_P1_CONV (rule);
        break;

      case RULE_OP_MANGLE_OMIT:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        GET_P1_CONV (rule);
        break;

      case RULE_OP_MANGLE_INSERT:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        GET_P1      (rule);
        break;

      case RULE_OP_MANGLE_INSERT_EVERY:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        GET_P1      (rule);
        break;

      case RULE_OP_MANGLE_OVERSTRIKE:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        GET_P1      (rule);
        break;

      case RULE_OP_MANGLE_TRUNCATE_AT:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_REPLACE:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0 (rule);
        GET_P1 (rule);
        break;

      case RULE_OP_MANGLE_REPLACE_NTH:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        GET_P1      (rule);
        GET_P2      (rule);
        break;

      case RULE_OP_MANGLE_PURGECHAR:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0 (rule);
        break;

      case RULE_OP_MANGLE_TOGGLECASE_REC:
        return -1;

      case RULE_OP_MANGLE_DUPECHAR_FIRST:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_DUPECHAR_LAST:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_DUPECHAR_ALL:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_SWITCH_FIRST:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_SWITCH_LAST:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_SWITCH_AT:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        GET_P1_CONV (rule);
        break;

      case RULE_OP_MANGLE_CHR_SHIFTL:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_CHR_SHIFTR:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_CHR_INCR:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_CHR_DECR:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_CHR_ADD:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        GET_P1      (rule);
        break;

      case RULE_OP_MANGLE_REPLACE_NP1:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_REPLACE_NM1:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_DUPEBLOCK_FIRST:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_DUPEBLOCK_LAST:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        break;

      case RULE_OP_MANGLE_TITLE:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_TITLE_SEP:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0 (rule);
        break;

      case RULE_OP_MANGLE_TOGGLE_AT_SEP:
        rule_buf[rule_pos] = rule_cmd;
        GET_P0_CONV (rule);
        GET_P1      (rule);
        break;

      case RULE_OP_MANGLE_TO_HEX_LOWER:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_TO_HEX_UPPER:
        rule_buf[rule_pos] = rule_cmd;
        break;

      case RULE_OP_MANGLE_REPLACE_CLASS:
        rule_buf[rule_pos++] = RULE_OP_CLASS_BASED;
        rule_buf[rule_pos++] = RULE_OP_MANGLE_REPLACE;
        rule_buf[rule_pos]   = '?';
        GET_P0 (rule);
        GET_P1 (rule);
        break;

      case RULE_OP_MANGLE_PURGECHAR_CLASS:
        rule_buf[rule_pos++] = RULE_OP_CLASS_BASED;
        rule_buf[rule_pos++] = RULE_OP_MANGLE_PURGECHAR;
        rule_buf[rule_pos]   = '?';
        GET_P0 (rule);
        break;

      case RULE_OP_MANGLE_TITLE_SEP_CLASS:
        rule_buf[rule_pos++] = RULE_OP_CLASS_BASED;
        rule_buf[rule_pos++] = RULE_OP_MANGLE_TITLE_SEP;
        rule_buf[rule_pos]   = '?';
        GET_P0 (rule);
        break;

      case 0:
        if (rule_pos == 0) return -1;
        return rule_pos - 1;

      default:
        return -1;
    }
  }

  return rule_pos;
}

bool kernel_rules_has_noop (const kernel_rule_t *kernel_rules_buf, const u32 kernel_rules_cnt)
{
  for (u32 kernel_rules_pos = 0; kernel_rules_pos < kernel_rules_cnt; kernel_rules_pos++)
  {
    if (kernel_rules_buf[kernel_rules_pos].cmds[0] != RULE_OP_MANGLE_NOOP) continue;
    if (kernel_rules_buf[kernel_rules_pos].cmds[1] != 0)                   continue;

    return true;
  }

  return false;
}

int kernel_rules_load (hashcat_ctx_t *hashcat_ctx, kernel_rule_t **out_buf, u32 *out_cnt)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  /**
   * load rules
   */

  u32 *all_kernel_rules_cnt = NULL;

  kernel_rule_t **all_kernel_rules_buf = NULL;

  if (user_options->rp_files_cnt)
  {
    all_kernel_rules_cnt = (u32 *) hccalloc (user_options->rp_files_cnt, sizeof (u32));

    all_kernel_rules_buf = (kernel_rule_t **) hccalloc (user_options->rp_files_cnt, sizeof (kernel_rule_t *));
  }

  char *rule_buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

  u32 rule_len = 0;

  for (u32 i = 0; i < user_options->rp_files_cnt; i++)
  {
    u32 kernel_rules_avail = 0;

    u32 kernel_rules_cnt = 0;

    kernel_rule_t *kernel_rules_buf = NULL;

    char *rp_file = user_options->rp_files[i];

    HCFILE fp;

    u32 rule_line = 0;

    if (hc_fopen (&fp, rp_file, "rb") == false)
    {
      event_log_error (hashcat_ctx, "%s: %s", rp_file, hc_fopen_strerror ());

      for (u32 j = 0; j < i; j++)
      {
        hcfree (all_kernel_rules_buf[j]);
      }

      hcfree (all_kernel_rules_cnt);
      hcfree (all_kernel_rules_buf);

      hcfree (rule_buf);

      return -1;
    }

    while (!hc_feof (&fp))
    {
      rule_len = (u32) fgetl (&fp, rule_buf, HCBUFSIZ_LARGE);

      if (rule_line == (u32) -1)
      {
        event_log_error (hashcat_ctx, "Unsupported number of lines in rule file %s.", rp_file);

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

        hc_fclose (&fp);

        hcfree (kernel_rules_buf);

        for (u32 j = 0; j < i; j++)
        {
          hcfree (all_kernel_rules_buf[j]);
        }

        hcfree (all_kernel_rules_cnt);
        hcfree (all_kernel_rules_buf);

        hcfree (rule_buf);

        return -1;
      }

      rule_line++;

      if (rule_len == 0) continue;

      if (rule_buf[0] == '#') continue;

      if (kernel_rules_avail == kernel_rules_cnt)
      {
        const u32 kernel_rules_avail_old = kernel_rules_avail;

        u32 kernel_rules_incr = kernel_rules_avail / 2;

        kernel_rules_incr = MAX (kernel_rules_incr, INCR_RULES);

        kernel_rules_avail += kernel_rules_incr;

        if (kernel_rules_avail < kernel_rules_avail_old) // u32 overflow
        {
          event_log_error (hashcat_ctx, "Unsupported number of rules in rule file %s.", rp_file);

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

          hc_fclose (&fp);

          hcfree (kernel_rules_buf);

          for (u32 j = 0; j < i; j++)
          {
            hcfree (all_kernel_rules_buf[j]);
          }

          hcfree (all_kernel_rules_cnt);
          hcfree (all_kernel_rules_buf);

          hcfree (rule_buf);

          return -1;
        }

        kernel_rule_t *kernel_rules_buf_new = (kernel_rule_t *) hcrealloc (kernel_rules_buf, kernel_rules_avail_old * sizeof (kernel_rule_t), kernel_rules_incr * sizeof (kernel_rule_t));

        if (kernel_rules_buf_new == NULL)
        {
          event_log_error (hashcat_ctx, "Cannot allocate memory for the rules in rule file %s.", rp_file);

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

          hc_fclose (&fp);

          hcfree (kernel_rules_buf);

          for (u32 j = 0; j < i; j++)
          {
            hcfree (all_kernel_rules_buf[j]);
          }

          hcfree (all_kernel_rules_cnt);
          hcfree (all_kernel_rules_buf);

          hcfree (rule_buf);

          return -1;
        }

        kernel_rules_buf = kernel_rules_buf_new;
      }

      char in[RP_PASSWORD_SIZE];
      char out[RP_PASSWORD_SIZE];

      memset (in,  0, sizeof (in));
      memset (out, 0, sizeof (out));

      int result = _old_apply_rule (rule_buf, rule_len, in, 1, out);

      if (result == -1)
      {
        if (user_options->quiet == false)
        {
          event_log_warning (hashcat_ctx, "Skipping invalid or unsupported rule in file %s on line %u: %s", rp_file, rule_line, rule_buf);
        }
        continue;
      }

      if (cpu_rule_to_kernel_rule (rule_buf, rule_len, &kernel_rules_buf[kernel_rules_cnt]) == -1)
      {
        if (user_options->quiet == false)
        {
          event_log_warning (hashcat_ctx, "Cannot convert rule for use on OpenCL device in file %s on line %u: %s", rp_file, rule_line, rule_buf);
        }
        memset (&kernel_rules_buf[kernel_rules_cnt], 0, sizeof (kernel_rule_t)); // needs to be cleared otherwise we could have some remaining data

        continue;
      }

      if (kernel_rules_cnt == (u32) -1)
      {
        event_log_error (hashcat_ctx, "Unsupported number of rules in rule file %s.", rp_file);

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

        hc_fclose (&fp);

        hcfree (kernel_rules_buf);

        for (u32 j = 0; j < i; j++)
        {
          hcfree (all_kernel_rules_buf[j]);
        }

        hcfree (all_kernel_rules_cnt);
        hcfree (all_kernel_rules_buf);

        hcfree (rule_buf);

        return -1;
      }

      kernel_rules_cnt++;
    }

    // A compressed rule file that does not decode to its end would leave its later rules out, and
    // its last one could be the fragment the decoder gave before it stopped.

    if (hc_ferror (&fp) != 0)
    {
      event_log_error (hashcat_ctx, "%s: The file could not be read to its end.", rp_file);

      status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

      hc_fclose (&fp);

      hcfree (kernel_rules_buf);

      for (u32 j = 0; j < i; j++)
      {
        hcfree (all_kernel_rules_buf[j]);
      }

      hcfree (all_kernel_rules_cnt);
      hcfree (all_kernel_rules_buf);

      hcfree (rule_buf);

      return -1;
    }

    hc_fclose (&fp);

    all_kernel_rules_cnt[i] = kernel_rules_cnt;
    all_kernel_rules_buf[i] = kernel_rules_buf;
  }

  hcfree (rule_buf);

  // One rule file is already the finished array. Chaining it with nothing copies every chain into a
  // second array of the same size, which for a large ruleset is hundreds of MiB allocated, filled
  // and then freed to arrive back at what we already had. The chain-overflow check cannot fire with
  // one file either, because cpu_rule_to_kernel_rule caps a rule at MAX_KERNEL_RULES commands.

  if (user_options->rp_files_cnt == 1)
  {
    kernel_rule_t *kernel_rules_buf = all_kernel_rules_buf[0];

    const u32 kernel_rules_cnt = all_kernel_rules_cnt[0];

    hcfree (all_kernel_rules_cnt);
    hcfree (all_kernel_rules_buf);

    if (kernel_rules_cnt == 0)
    {
      event_log_error (hashcat_ctx, "No valid rules left.");

      status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

      hcfree (kernel_rules_buf);

      return -1;
    }

    *out_cnt = kernel_rules_cnt;
    *out_buf = kernel_rules_buf;

    return 0;
  }

  // --rules-concat asks for one list rather than a chain: the rules of every file after each other, so
  // the count is the sum and not the product. It leaves early for the same reason the single file case
  // above does, because there is nothing to combine and a second pass would only copy the array.

  if (user_options->rp_files_concat == true)
  {
    u32 kernel_rules_cnt = 0;

    for (u32 i = 0; i < user_options->rp_files_cnt; i++)
    {
      if (overflow_check_u32_add (kernel_rules_cnt, all_kernel_rules_cnt[i]) == true)
      {
        event_log_error (hashcat_ctx, "Unsupported number of rules used in rule concatenation.");

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        for (u32 j = 0; j < user_options->rp_files_cnt; j++)
        {
          hcfree (all_kernel_rules_buf[j]);
        }

        hcfree (all_kernel_rules_cnt);
        hcfree (all_kernel_rules_buf);

        return -1;
      }

      kernel_rules_cnt += all_kernel_rules_cnt[i];
    }

    if (kernel_rules_cnt == 0)
    {
      event_log_error (hashcat_ctx, "No valid rules left.");

      status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

      for (u32 j = 0; j < user_options->rp_files_cnt; j++)
      {
        hcfree (all_kernel_rules_buf[j]);
      }

      hcfree (all_kernel_rules_cnt);
      hcfree (all_kernel_rules_buf);

      return -1;
    }

    kernel_rule_t *kernel_rules_buf = (kernel_rule_t *) hccalloc (kernel_rules_cnt, sizeof (kernel_rule_t));

    u32 offset = 0;

    for (u32 i = 0; i < user_options->rp_files_cnt; i++)
    {
      if (all_kernel_rules_cnt[i] > 0)
      {
        memcpy (&kernel_rules_buf[offset], all_kernel_rules_buf[i], all_kernel_rules_cnt[i] * sizeof (kernel_rule_t));

        offset += all_kernel_rules_cnt[i];
      }

      hcfree (all_kernel_rules_buf[i]);
    }

    hcfree (all_kernel_rules_cnt);
    hcfree (all_kernel_rules_buf);

    *out_cnt = kernel_rules_cnt;
    *out_buf = kernel_rules_buf;

    return 0;
  }

  /**
   * merge rules
   */

  u32 kernel_rules_cnt = 1;

  u32 *repeats = (u32 *) hccalloc (user_options->rp_files_cnt + 1, sizeof (u32));

  repeats[0] = kernel_rules_cnt;

  for (u32 i = 0; i < user_options->rp_files_cnt; i++)
  {
    if (overflow_check_u32_mul (kernel_rules_cnt, all_kernel_rules_cnt[i]) == true)
    {
      event_log_error (hashcat_ctx, "Unsupported number of rules used in rule chaining.");

      status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

      for (u32 j = 0; j < user_options->rp_files_cnt; j++)
      {
        hcfree (all_kernel_rules_buf[j]);
      }

      hcfree (all_kernel_rules_cnt);
      hcfree (all_kernel_rules_buf);

      hcfree (repeats);

      return -1;
    }

    kernel_rules_cnt *= all_kernel_rules_cnt[i];

    repeats[i + 1] = kernel_rules_cnt;
  }

  kernel_rule_t *kernel_rules_buf = (kernel_rule_t *) hccalloc (kernel_rules_cnt, sizeof (kernel_rule_t));

  if (kernel_rules_buf == NULL)
  {
    event_log_error (hashcat_ctx, "Not enough allocatable memory (RAM) for this ruleset.");

    for (u32 j = 0; j < user_options->rp_files_cnt; j++)
    {
      hcfree (all_kernel_rules_buf[j]);
    }

    hcfree (all_kernel_rules_cnt);
    hcfree (all_kernel_rules_buf);

    hcfree (repeats);

    return -1;
  }

  // Both counters count chains, because both are spent as chains: invalid_cnt is how many slots the
  // output has skipped so far, so it is the distance between the chain being built and where it is
  // written, and it is subtracted from kernel_rules_cnt at the end. Counting the functions dropped
  // instead makes that distance grow faster than i does, and the write index turns negative.
  //
  // A chain that does not fit is abandoned at the function that overflows it. The remaining files
  // have nowhere to put their functions either, so walking them only inflated the count.

  u32 invalid_cnt = 0;
  u32 valid_cnt = 0;

  for (u32 i = 0; i < kernel_rules_cnt; i++)
  {
    u32 out_pos = 0;

    kernel_rule_t *out = &kernel_rules_buf[i - invalid_cnt];

    // the slot is reused when an earlier chain was dropped, so the functions that chain wrote into
    // it have to go, or a shorter chain landing here later keeps them and runs them

    memset (out, 0, sizeof (kernel_rule_t));

    bool overflow = false;

    for (u32 j = 0; j < user_options->rp_files_cnt; j++)
    {
      u32 in_off = (i / repeats[j]) % all_kernel_rules_cnt[j];
      u32 in_pos;

      kernel_rule_t *in = &all_kernel_rules_buf[j][in_off];

      for (in_pos = 0; in->cmds[in_pos]; in_pos++)
      {
        // A passthrough does nothing, so in a chain it only takes one of the RULES_MAX - 1 slots
        // and shows up in --debug-mode output. It is left out, and a chain made of nothing else
        // gets a single one back below.

        if ((in->cmds[in_pos] & 0xff) == RULE_OP_MANGLE_NOOP) continue;

        if (out_pos == RULES_MAX - 1)
        {
          overflow = true;

          break;
        }

        out->cmds[out_pos] = in->cmds[in_pos];

        out_pos++;
      }

      if (overflow == true) break;
    }

    if ((overflow == false) && (out_pos == 0)) out->cmds[0] = RULE_OP_MANGLE_NOOP;

    if (overflow == true)
    {
      invalid_cnt++;
    }
    else
    {
      valid_cnt++;
    }
  }

  if (invalid_cnt > 0)
  {
    event_log_warning (hashcat_ctx, "Maximum functions per rule exceeded during chaining of rules.");
    event_log_warning (hashcat_ctx, "Skipped %u rule chains, %u valid chains remain.", invalid_cnt, valid_cnt);
    event_log_warning (hashcat_ctx, NULL);
  }

  hcfree (repeats);

  kernel_rules_cnt -= invalid_cnt;

  for (u32 j = 0; j < user_options->rp_files_cnt; j++)
  {
    hcfree (all_kernel_rules_buf[j]);
  }

  hcfree (all_kernel_rules_cnt);
  hcfree (all_kernel_rules_buf);

  if (kernel_rules_cnt == 0)
  {
    event_log_error (hashcat_ctx, "No valid rules left.");

    // Chaining that pushed every rule over the function limit is the choice of files, not one of them.

    status_set_rc_error (hashcat_ctx, (invalid_cnt > 0) ? RC_FINAL_ERROR_COMMAND : RC_FINAL_ERROR_TASK);

    hcfree (kernel_rules_buf);

    return -1;
  }

  *out_cnt = kernel_rules_cnt;
  *out_buf = kernel_rules_buf;

  return 0;
}

// The eight selection buffers, freed the same way whether the function refuses or succeeds.

static void rp_gen_ops_term (rp_gen_ops_t *rp_gen_ops)
{
  hcfree (rp_gen_ops->grp_op_nop_selection);
  hcfree (rp_gen_ops->grp_op_pos_p0_selection);
  hcfree (rp_gen_ops->grp_op_pos_p1_selection);
  hcfree (rp_gen_ops->grp_op_chr_selection);
  hcfree (rp_gen_ops->grp_op_chr_chr_selection);
  hcfree (rp_gen_ops->grp_op_pos_chr_selection);
  hcfree (rp_gen_ops->grp_op_pos_pos0_selection);
  hcfree (rp_gen_ops->grp_op_pos_pos1_selection);
  hcfree (rp_gen_ops->grp_op_pos_chr_chr_selection);
}

int kernel_rules_generate (hashcat_ctx_t *hashcat_ctx, kernel_rule_t **out_buf, u32 *out_cnt, const char *rp_gen_func_selection)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  u32            kernel_rules_cnt = 0;
  kernel_rule_t *kernel_rules_buf = (kernel_rule_t *) hccalloc (user_options->rp_gen, sizeof (kernel_rule_t));

  // operator selection

  rp_gen_ops_t rp_gen_ops;

  rp_gen_ops.grp_op_nop_selection      = hcmalloc (sizeof (grp_op_nop));
  rp_gen_ops.grp_op_pos_p0_selection   = hcmalloc (sizeof (grp_op_pos_p0));
  rp_gen_ops.grp_op_pos_p1_selection   = hcmalloc (sizeof (grp_op_pos_p1));
  rp_gen_ops.grp_op_chr_selection      = hcmalloc (sizeof (grp_op_chr));
  rp_gen_ops.grp_op_chr_chr_selection  = hcmalloc (sizeof (grp_op_chr_chr));
  rp_gen_ops.grp_op_pos_chr_selection  = hcmalloc (sizeof (grp_op_pos_chr));
  rp_gen_ops.grp_op_pos_pos0_selection = hcmalloc (sizeof (grp_op_pos_pos0));
  rp_gen_ops.grp_op_pos_pos1_selection = hcmalloc (sizeof (grp_op_pos_pos1));

  rp_gen_ops.grp_op_pos_chr_chr_selection = hcmalloc (sizeof (grp_op_pos_chr_chr));

  rp_gen_ops.grp_op_nop_cnt      = 0;
  rp_gen_ops.grp_op_pos_p0_cnt   = 0;
  rp_gen_ops.grp_op_pos_p1_cnt   = 0;
  rp_gen_ops.grp_op_chr_cnt      = 0;
  rp_gen_ops.grp_op_chr_chr_cnt  = 0;
  rp_gen_ops.grp_op_pos_chr_cnt  = 0;
  rp_gen_ops.grp_op_pos_pos0_cnt = 0;
  rp_gen_ops.grp_op_pos_pos1_cnt = 0;

  rp_gen_ops.grp_op_pos_chr_chr_cnt = 0;

  rp_gen_ops.grp_op_alias_cnt = 0;

  for (size_t i = 0; i < sizeof (grp_op_nop); i++)
  {
    if (rp_gen_func_selection == NULL)
    {
      rp_gen_ops.grp_op_nop_selection[rp_gen_ops.grp_op_nop_cnt] = grp_op_nop[i];

      rp_gen_ops.grp_op_nop_cnt++;
    }
    else
    {
      if (strchr (rp_gen_func_selection, grp_op_nop[i]) == NULL) continue;

      rp_gen_ops.grp_op_nop_selection[rp_gen_ops.grp_op_nop_cnt] = grp_op_nop[i];

      rp_gen_ops.grp_op_nop_cnt++;
    }
  }

  for (size_t i = 0; i < sizeof (grp_op_pos_p0); i++)
  {
    if (rp_gen_func_selection == NULL)
    {
      rp_gen_ops.grp_op_pos_p0_selection[rp_gen_ops.grp_op_pos_p0_cnt] = grp_op_pos_p0[i];

      rp_gen_ops.grp_op_pos_p0_cnt++;
    }
    else
    {
      if (strchr (rp_gen_func_selection, grp_op_pos_p0[i]) == NULL) continue;

      rp_gen_ops.grp_op_pos_p0_selection[rp_gen_ops.grp_op_pos_p0_cnt] = grp_op_pos_p0[i];

      rp_gen_ops.grp_op_pos_p0_cnt++;
    }
  }

  for (size_t i = 0; i < sizeof (grp_op_pos_p1); i++)
  {
    if (rp_gen_func_selection == NULL)
    {
      rp_gen_ops.grp_op_pos_p1_selection[rp_gen_ops.grp_op_pos_p1_cnt] = grp_op_pos_p1[i];

      rp_gen_ops.grp_op_pos_p1_cnt++;
    }
    else
    {
      if (strchr (rp_gen_func_selection, grp_op_pos_p1[i]) == NULL) continue;

      rp_gen_ops.grp_op_pos_p1_selection[rp_gen_ops.grp_op_pos_p1_cnt] = grp_op_pos_p1[i];

      rp_gen_ops.grp_op_pos_p1_cnt++;
    }
  }

  for (size_t i = 0; i < sizeof (grp_op_chr); i++)
  {
    if (rp_gen_func_selection == NULL)
    {
      rp_gen_ops.grp_op_chr_selection[rp_gen_ops.grp_op_chr_cnt] = grp_op_chr[i];

      rp_gen_ops.grp_op_chr_cnt++;
    }
    else
    {
      if (strchr (rp_gen_func_selection, grp_op_chr[i]) == NULL) continue;

      rp_gen_ops.grp_op_chr_selection[rp_gen_ops.grp_op_chr_cnt] = grp_op_chr[i];

      rp_gen_ops.grp_op_chr_cnt++;
    }
  }

  for (size_t i = 0; i < sizeof (grp_op_chr_chr); i++)
  {
    if (rp_gen_func_selection == NULL)
    {
      rp_gen_ops.grp_op_chr_chr_selection[rp_gen_ops.grp_op_chr_chr_cnt] = grp_op_chr_chr[i];

      rp_gen_ops.grp_op_chr_chr_cnt++;
    }
    else
    {
      if (strchr (rp_gen_func_selection, grp_op_chr_chr[i]) == NULL) continue;

      rp_gen_ops.grp_op_chr_chr_selection[rp_gen_ops.grp_op_chr_chr_cnt] = grp_op_chr_chr[i];

      rp_gen_ops.grp_op_chr_chr_cnt++;
    }
  }

  for (size_t i = 0; i < sizeof (grp_op_pos_chr); i++)
  {
    if (rp_gen_func_selection == NULL)
    {
      rp_gen_ops.grp_op_pos_chr_selection[rp_gen_ops.grp_op_pos_chr_cnt] = grp_op_pos_chr[i];

      rp_gen_ops.grp_op_pos_chr_cnt++;
    }
    else
    {
      if (strchr (rp_gen_func_selection, grp_op_pos_chr[i]) == NULL) continue;

      rp_gen_ops.grp_op_pos_chr_selection[rp_gen_ops.grp_op_pos_chr_cnt] = grp_op_pos_chr[i];

      rp_gen_ops.grp_op_pos_chr_cnt++;
    }
  }

  for (size_t i = 0; i < sizeof (grp_op_pos_pos0); i++)
  {
    if (rp_gen_func_selection == NULL)
    {
      rp_gen_ops.grp_op_pos_pos0_selection[rp_gen_ops.grp_op_pos_pos0_cnt] = grp_op_pos_pos0[i];

      rp_gen_ops.grp_op_pos_pos0_cnt++;
    }
    else
    {
      if (strchr (rp_gen_func_selection, grp_op_pos_pos0[i]) == NULL) continue;

      rp_gen_ops.grp_op_pos_pos0_selection[rp_gen_ops.grp_op_pos_pos0_cnt] = grp_op_pos_pos0[i];

      rp_gen_ops.grp_op_pos_pos0_cnt++;
    }
  }

  for (size_t i = 0; i < sizeof (grp_op_pos_pos1); i++)
  {
    if (rp_gen_func_selection == NULL)
    {
      rp_gen_ops.grp_op_pos_pos1_selection[rp_gen_ops.grp_op_pos_pos1_cnt] = grp_op_pos_pos1[i];

      rp_gen_ops.grp_op_pos_pos1_cnt++;
    }
    else
    {
      if (strchr (rp_gen_func_selection, grp_op_pos_pos1[i]) == NULL) continue;

      rp_gen_ops.grp_op_pos_pos1_selection[rp_gen_ops.grp_op_pos_pos1_cnt] = grp_op_pos_pos1[i];

      rp_gen_ops.grp_op_pos_pos1_cnt++;
    }
  }

  for (size_t i = 0; i < sizeof (grp_op_pos_chr_chr); i++)
  {
    if (rp_gen_func_selection == NULL)
    {
      rp_gen_ops.grp_op_pos_chr_chr_selection[rp_gen_ops.grp_op_pos_chr_chr_cnt] = grp_op_pos_chr_chr[i];

      rp_gen_ops.grp_op_pos_chr_chr_cnt++;
    }
    else
    {
      if (strchr (rp_gen_func_selection, grp_op_pos_chr_chr[i]) == NULL) continue;

      rp_gen_ops.grp_op_pos_chr_chr_selection[rp_gen_ops.grp_op_pos_chr_chr_cnt] = grp_op_pos_chr_chr[i];

      rp_gen_ops.grp_op_pos_chr_chr_cnt++;
    }
  }

  if (rp_gen_ops.grp_op_nop_cnt)      { rp_gen_ops.grp_op_alias_buf[rp_gen_ops.grp_op_alias_cnt++] = 0; };
  if (rp_gen_ops.grp_op_pos_p0_cnt)   { rp_gen_ops.grp_op_alias_buf[rp_gen_ops.grp_op_alias_cnt++] = 1; };
  if (rp_gen_ops.grp_op_pos_p1_cnt)   { rp_gen_ops.grp_op_alias_buf[rp_gen_ops.grp_op_alias_cnt++] = 2; };
  if (rp_gen_ops.grp_op_chr_cnt)      { rp_gen_ops.grp_op_alias_buf[rp_gen_ops.grp_op_alias_cnt++] = 3; };
  if (rp_gen_ops.grp_op_chr_chr_cnt)  { rp_gen_ops.grp_op_alias_buf[rp_gen_ops.grp_op_alias_cnt++] = 4; };
  if (rp_gen_ops.grp_op_pos_chr_cnt)  { rp_gen_ops.grp_op_alias_buf[rp_gen_ops.grp_op_alias_cnt++] = 5; };
  if (rp_gen_ops.grp_op_pos_pos0_cnt) { rp_gen_ops.grp_op_alias_buf[rp_gen_ops.grp_op_alias_cnt++] = 6; };
  if (rp_gen_ops.grp_op_pos_pos1_cnt) { rp_gen_ops.grp_op_alias_buf[rp_gen_ops.grp_op_alias_cnt++] = 7; };

  if (rp_gen_ops.grp_op_pos_chr_chr_cnt) { rp_gen_ops.grp_op_alias_buf[rp_gen_ops.grp_op_alias_cnt++] = 8; };

  // A selection that names no rule function at all leaves every group empty, and an empty alias list
  // has no index to draw. Refusing here is what lets every draw in generate_random_rule () subtract
  // one from a count that is at least one.

  if (rp_gen_ops.grp_op_alias_cnt == 0)
  {
    event_log_error (hashcat_ctx, "Invalid --generate-rules-func-sel value specified - it names no rule function.");

    rp_gen_ops_term (&rp_gen_ops);

    hcfree (kernel_rules_buf);

    return -1;
  }

  char *rule_buf = (char *) hcmalloc (RP_RULE_SIZE);

  // Every rule drawn is checked against the ones already kept, so -g N gives N different rules
  // where the selected functions allow that many. A repeat is drawn again. A long run of repeats
  // means the space is all but used up, and drawing stops with fewer rules than were asked for.
  //
  // Only a rule that converts takes a slot, so no slot is left holding what a failed conversion
  // wrote.

  const u32 rules_want = user_options->rp_gen;

  u64 set_size = 1;

  while (set_size < ((u64) rules_want * 2)) set_size <<= 1;

  const u64 set_mask = set_size - 1;

  // a slot holds the index of a kept rule plus one, so 0 is empty

  u32 *set = (u32 *) hccalloc (set_size, sizeof (u32));

  if (set == NULL)
  {
    event_log_error (hashcat_ctx, "Not enough allocatable memory (RAM) for %u generated rules.", rules_want);

    hcfree (rule_buf);

    rp_gen_ops_term (&rp_gen_ops);

    hcfree (kernel_rules_buf);

    return -1;
  }

  u32 repeats_in_a_row = 0;

  kernel_rules_cnt = 0;

  while (kernel_rules_cnt < rules_want)
  {
    if (repeats_in_a_row == RP_GEN_REPEATS_MAX) break;

    memset (rule_buf, 0, RP_RULE_SIZE);

    const int rule_len = generate_random_rule (rule_buf, user_options->rp_gen_func_min, user_options->rp_gen_func_max, &rp_gen_ops);

    kernel_rule_t *rule = &kernel_rules_buf[kernel_rules_cnt];

    memset (rule, 0, sizeof (kernel_rule_t));

    if (cpu_rule_to_kernel_rule (rule_buf, rule_len, rule) == -1)
    {
      repeats_in_a_row++;

      continue;
    }

    u64 slot = paw64 (rule, sizeof (kernel_rule_t), 0) & set_mask;

    bool repeat = false;

    while (set[slot] != 0)
    {
      if (memcmp (&kernel_rules_buf[set[slot] - 1], rule, sizeof (kernel_rule_t)) == 0)
      {
        repeat = true;

        break;
      }

      slot = (slot + 1) & set_mask;
    }

    if (repeat == true)
    {
      repeats_in_a_row++;

      continue;
    }

    set[slot] = kernel_rules_cnt + 1;

    kernel_rules_cnt++;

    repeats_in_a_row = 0;
  }

  hcfree (set);

  if (kernel_rules_cnt == 0)
  {
    event_log_error (hashcat_ctx, "No valid rules left.");

    hcfree (rule_buf);

    rp_gen_ops_term (&rp_gen_ops);

    hcfree (kernel_rules_buf);

    return -1;
  }

  if (kernel_rules_cnt < rules_want)
  {
    event_log_warning (hashcat_ctx, "Distinct rules generated: %u of the %u requested. The selected rule functions repeat too often to find more.", kernel_rules_cnt, rules_want);
    event_log_warning (hashcat_ctx, NULL);
  }

  hcfree (rule_buf);

  rp_gen_ops_term (&rp_gen_ops);

  *out_cnt = kernel_rules_cnt;
  *out_buf = kernel_rules_buf;

  return 0;
}
