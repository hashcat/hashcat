/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// Shared by the "openssl enc" modes 2300 and 2310, which differ only in how the key and the IV are
// derived from the password: the esalt, the part of the line that follows the salt, and the limits
// that keep a line under one false positive in 2^32. That part of the line is
//
//   LAST$I$[DLEN$DATA$]KPA[$KPT]
//
// as John the Ripper's openssl2john.py writes it, and each mode puts its own head in front.

#include "common.h"
#include "types.h"
#include "modules.h"
#include "bitops.h"
#include "convert.h"
#include "shared.h"
#include "parser.h"

#define OPENSSL_ENC_CIPHER_AES256 0
#define OPENSSL_ENC_CIPHER_AES128 1

#define OPENSSL_ENC_MD_MD5    0
#define OPENSSL_ENC_MD_SHA1   1
#define OPENSSL_ENC_MD_SHA256 2

#define OPENSSL_ENC_KPA_NONE  0
#define OPENSSL_ENC_KPA_TEXT  1
#define OPENSSL_ENC_KPA_ASCII 2

#define OPENSSL_ENC_DATA_MAX 256

// A wrong password only reaches the checks below if the last block decrypted to valid PKCS#7
// padding, which one candidate in 255 manages, so the padding cannot tell a right password from
// a wrong one on its own. These are the limits that keep what is left under one false positive
// in 2^32: 5 bytes of known plaintext, or an ascii share over a window of at least 18 bytes.

#define OPENSSL_ENC_KPT_MIN          5
#define OPENSSL_ENC_ASCII_WINDOW_MIN 18

// The minimum number of ASCII bytes that keeps the check under one false positive in 2^32,
// indexed by the window the parser can count on. A 0 means no percentage is enough for that
// window. Regenerate with ascii_count_min () of tools/openssl2hashcat.py rather than editing by
// hand.

static const u8 OPENSSL_ENC_ASCII_MIN[241] =
{
    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
    0,   0,  18,  19,  20,  20,  21,  22,  23,  23,  24,  24,  25,  26,  26,  27,
   28,  28,  29,  30,  30,  31,  31,  32,  33,  33,  34,  34,  35,  35,  36,  37,
   37,  38,  38,  39,  39,  40,  41,  41,  42,  42,  43,  43,  44,  45,  45,  46,
   46,  47,  47,  48,  48,  49,  49,  50,  50,  51,  52,  52,  53,  53,  54,  54,
   55,  55,  56,  56,  57,  57,  58,  58,  59,  59,  60,  60,  61,  61,  62,  63,
   63,  64,  64,  65,  65,  66,  66,  67,  67,  68,  68,  69,  69,  70,  70,  71,
   71,  72,  72,  73,  73,  74,  74,  75,  75,  76,  76,  77,  77,  78,  78,  79,
   79,  80,  80,  81,  81,  82,  82,  83,  83,  84,  84,  85,  85,  86,  86,  87,
   87,  87,  88,  88,  89,  89,  90,  90,  91,  91,  92,  92,  93,  93,  94,  94,
   95,  95,  96,  96,  97,  97,  98,  98,  99,  99, 100, 100, 101, 101, 101, 102,
  102, 103, 103, 104, 104, 105, 105, 106, 106, 107, 107, 108, 108, 109, 109, 110,
  110, 110, 111, 111, 112, 112, 113, 113, 114, 114, 115, 115, 116, 116, 117, 117,
  118, 118, 118, 119, 119, 120, 120, 121, 121, 122, 122, 123, 123, 124, 124, 125,
  125, 125, 126, 126, 127, 127, 128, 128, 129, 129, 130, 130, 131, 131, 132, 132,
  132,
};

// must stay identical to openssl_enc_t in OpenCL/inc_openssl_enc.h

typedef struct openssl_enc
{
  u32 cipher;
  u32 md;
  u32 salt[2];

  u32 inlined;
  u32 last[8];

  u32 data_len;
  u32 data[OPENSSL_ENC_DATA_MAX / 4];

  u32 kpa;
  u32 kpt_len;
  u32 kpt[64];
  u32 ascii_pct;

} openssl_enc_t;

// the three tokens LAST, I and the rest, starting at token idx, which must be the last three

static void openssl_enc_token_tail (hc_token_t *token, const int idx)
{
  // the last block, behind the one before it unless the file is a single block
  token->sep[idx + 0]     = '$';
  token->len_min[idx + 0] = 32;
  token->len_max[idx + 0] = 64;
  token->attr[idx + 0]    = TOKEN_ATTR_VERIFY_LENGTH
                          | TOKEN_ATTR_VERIFY_HEX;

  // inlined
  token->sep[idx + 1]     = '$';
  token->len[idx + 1]     = 1;
  token->attr[idx + 1]    = TOKEN_ATTR_FIXED_LENGTH
                          | TOKEN_ATTR_VERIFY_DIGIT;

  // the rest: [datalen$data$]kpa[$kpt]
  token->len_min[idx + 2] = 1;
  token->len_max[idx + 2] = 1024;
  token->attr[idx + 2]    = TOKEN_ATTR_VERIFY_LENGTH;
}

// Decodes the tokens openssl_enc_token_tail () set up and fills the esalt, all of it except the
// salt, which belongs to the mode. Nothing is written unless the line is accepted.

static int openssl_enc_decode_tail (openssl_enc_t *openssl_enc, const u32 cipher, const u32 md, const hc_token_t *token, const int idx)
{
  const u32 inlined = hc_strtoul ((const char *) token->buf[idx + 1], NULL, 10);

  if (inlined > 1) return (PARSER_HASH_VALUE);

  const u32 last_len = (inlined == 1) ? 16 : 32;

  if (token->len[idx + 0] != (int) (last_len * 2)) return (PARSER_CT_LENGTH);

  const u8 *tail_pos = token->buf[idx + 2];
  int       tail_len = token->len[idx + 2];

  u32 data_len = 0;

  const u8 *data_pos = NULL;

  if (inlined == 0)
  {
    hc_token_t token2;

    memset (&token2, 0, sizeof (hc_token_t));

    token2.token_cnt  = 3;

    // data length
    token2.sep[0]     = '$';
    token2.len_min[0] = 2;
    token2.len_max[0] = 3;
    token2.attr[0]    = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_DIGIT;

    // data
    token2.sep[1]     = '$';
    token2.len_min[1] = 32;
    token2.len_max[1] = OPENSSL_ENC_DATA_MAX * 2;
    token2.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_HEX;

    // kpa[$kpt]
    token2.len_min[2] = 1;
    token2.len_max[2] = 1024;
    token2.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH;

    const int rc_tokenizer2 = input_tokenizer (tail_pos, tail_len, &token2);

    if (rc_tokenizer2 != PARSER_OK) return (rc_tokenizer2);

    data_len = hc_strtoul ((const char *) token2.buf[0], NULL, 10);

    if ((data_len * 2) != (u32) token2.len[1]) return (PARSER_CT_LENGTH);

    if ((data_len % 16) != 0) return (PARSER_CT_LENGTH);

    data_pos = token2.buf[1];

    tail_pos = token2.buf[2];
    tail_len = token2.len[2];
  }

  // kpa 0 checks the padding only, 1 searches the decrypted data for kpt and 2 takes kpt as the
  // share of printable ASCII the data must reach, in percent

  const u32 kpa = tail_pos[0] - '0';

  if (kpa > OPENSSL_ENC_KPA_ASCII) return (PARSER_HASH_VALUE);

  u32 kpt_len = 0;

  const u8 *kpt_pos = NULL;

  if (tail_len > 1)
  {
    if (tail_pos[1] != '$') return (PARSER_SEPARATOR_UNMATCHED);

    kpt_pos = tail_pos + 2;
    kpt_len = tail_len - 2;

    if (kpt_len == 0) return (PARSER_PT_LENGTH);
    if (kpt_len > 255) return (PARSER_PT_LENGTH);
  }

  if ((kpa != OPENSSL_ENC_KPA_NONE) && (kpt_len == 0)) return (PARSER_PT_LENGTH);

  u32 ascii_pct = 0;

  if (kpa == OPENSSL_ENC_KPA_ASCII)
  {
    ascii_pct = hc_strtoul ((const char *) kpt_pos, NULL, 10);

    if (ascii_pct == 0) ascii_pct = 90;

    if (ascii_pct > 100) return (PARSER_HASH_VALUE);
  }

  // Refuse a hash whose checks leave a false positive rate worse than one in 2^32. The padding is
  // 1 in 255 by itself, so a line that checks nothing else can never qualify.

  if (kpa == OPENSSL_ENC_KPA_NONE) return (PARSER_HASH_VALUE);

  if (kpa == OPENSSL_ENC_KPA_TEXT)
  {
    if (kpt_len < OPENSSL_ENC_KPT_MIN) return (PARSER_PT_LENGTH);
  }
  else
  {
    // The kernel counts the plaintext that is left once the padding is stripped, and how much that
    // is depends on the password. The parser therefore takes the smallest it can be, 16 bytes short
    // of what the line carries, which is the weakest case and so the safe one to judge. An inlined
    // line carries no data field and leaves at most a single block, never enough.

    const u32 window = (inlined == 1) ? 0 : ((data_len > 16) ? data_len - 16 : 0);

    if (window < OPENSSL_ENC_ASCII_WINDOW_MIN) return (PARSER_HASH_VALUE);

    const u32 need = ((ascii_pct * window) + 99) / 100;

    if (need < OPENSSL_ENC_ASCII_MIN[window]) return (PARSER_HASH_VALUE);
  }

  memset (openssl_enc, 0, sizeof (openssl_enc_t));

  openssl_enc->cipher = cipher;
  openssl_enc->md     = md;

  openssl_enc->inlined = inlined;

  for (u32 i = 0; i < (last_len / 4); i++)
  {
    openssl_enc->last[i] = byte_swap_32 (hex_to_u32 (token->buf[idx + 0] + (i * 8)));
  }

  openssl_enc->data_len = data_len;

  for (u32 i = 0; i < (data_len / 4); i++)
  {
    openssl_enc->data[i] = byte_swap_32 (hex_to_u32 (data_pos + (i * 8)));
  }

  openssl_enc->kpa       = kpa;
  openssl_enc->kpt_len   = kpt_len;
  openssl_enc->ascii_pct = ascii_pct;

  if (kpt_len > 0) memcpy (openssl_enc->kpt, kpt_pos, kpt_len);

  return (PARSER_OK);
}

// The salt and the last block tell two files apart, and the check type keeps a padding-only line
// from standing in for a stronger one of the same file. The digest and the cipher keep two guesses
// at the parameters of one file apart: the kernel reads the parameters of a salt's first hash only,
// and with the same salt and digest a second line would be dropped as a duplicate. The mode has
// already put its own salt at the front of salt_buf, and this appends the rest at salt_len.

static void openssl_enc_salt_tail (salt_t *salt, const openssl_enc_t *openssl_enc)
{
  const u32 last_len = (openssl_enc->inlined == 1) ? 16 : 32;

  u8 *salt_ptr = (u8 *) salt->salt_buf;

  const u32 pos = salt->salt_len;

  memcpy (salt_ptr + pos, openssl_enc->last, last_len);

  salt_ptr[pos + last_len + 0] = (u8) openssl_enc->kpa;
  salt_ptr[pos + last_len + 1] = (u8) openssl_enc->md;
  salt_ptr[pos + last_len + 2] = (u8) openssl_enc->cipher;

  salt->salt_len = pos + last_len + 3;
}

// the digest is the last ciphertext block

static void openssl_enc_digest (u32 *digest, const openssl_enc_t *openssl_enc)
{
  const u32 last_len = (openssl_enc->inlined == 1) ? 16 : 32;

  const u32 last_pos = (last_len / 4) - 4;

  digest[0] = openssl_enc->last[last_pos + 0];
  digest[1] = openssl_enc->last[last_pos + 1];
  digest[2] = openssl_enc->last[last_pos + 2];
  digest[3] = openssl_enc->last[last_pos + 3];
}

// writes LAST$I$[DLEN$DATA$]KPA[$KPT] at line_len and returns the new length

static int openssl_enc_encode_tail (const openssl_enc_t *openssl_enc, char *line_buf, int line_len, const int line_size)
{
  const u32 last_words = (openssl_enc->inlined == 1) ? 4 : 8;

  for (u32 i = 0; i < last_words; i++)
  {
    u32_to_hex (byte_swap_32 (openssl_enc->last[i]), (u8 *) line_buf + line_len);

    line_len += 8;
  }

  line_len += snprintf (line_buf + line_len, line_size - line_len, "$%u$", openssl_enc->inlined);

  if (openssl_enc->inlined == 0)
  {
    line_len += snprintf (line_buf + line_len, line_size - line_len, "%u$", openssl_enc->data_len);

    for (u32 i = 0; i < (openssl_enc->data_len / 4); i++)
    {
      u32_to_hex (byte_swap_32 (openssl_enc->data[i]), (u8 *) line_buf + line_len);

      line_len += 8;
    }

    line_buf[line_len++] = '$';
  }

  line_buf[line_len++] = '0' + openssl_enc->kpa;

  if (openssl_enc->kpt_len > 0)
  {
    line_buf[line_len++] = '$';

    memcpy (line_buf + line_len, openssl_enc->kpt, openssl_enc->kpt_len);

    line_len += openssl_enc->kpt_len;
  }

  line_buf[line_len] = 0;

  return line_len;
}
