/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "modules.h"
#include "bitops.h"
#include "convert.h"
#include "shared.h"
#include "parser.h"
#include "memory.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_5;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_PRIVATE_KEY;
static const char *HASH_NAME      = "SAP PSE (PKCS#12 KDF SHA1, 3DES)";
static const u64   KERN_TYPE      = 50900;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP2;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u64   KERN_BITS      = KERN_BIT_INIT2
                                  | KERN_BIT_LOOP2;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$pse$1$10000$8$5c1e07d3a94b62f8$0$$8$bcd609e560f6207a";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/sappse2hashcat.py to extract the hash from a PIN-protected SAP PSE file.";
}

#define SAPPSE_PW_MAX   128
#define SAPPSE_SALT_MAX 32

// A PSE of version 4 is covered whole by its SHA1. It holds one object per trusted certificate, and
// the 112 roots of a Linux CA bundle take 119046 bytes.

#define SAPPSE_DATA_MAX 262144

// The first field of the line. 1 is what pse2john.py writes for a PSE of version 2, and that line
// is taken as it is. 4 is a PSE of version 4, which has two more fields.

#define SAPPSE_V2 1
#define SAPPSE_V4 4

// word position in salt_buf, behind the salt repeated to 64 bytes

#define SAPPSE_SALT_VERSION 16

typedef struct sappse_tmp
{
  u32 key1[5];
  u32 iv[5];
  u32 key2[5];

} sappse_tmp_t;

// data is the encrypted PIN for version 2 and the encrypted content for version 4

typedef struct sappse
{
  u32 data_len;

  u32 data[SAPPSE_DATA_MAX / 4];

} sappse_t;

static const char *SIGNATURE_SAPPSE = "$pse$";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (sappse_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (sappse_tmp_t);

  return tmp_size;
}

static u32 module_pw_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 pw_max = SAPPSE_PW_MAX;

  return pw_max;
}

// the length fields must print back to the same digits, so a leading zero is refused

static bool sappse_length (const hc_token_t *token, const u32 pos, const u32 want)
{
  if ((token->len[pos] > 1) && (token->buf[pos][0] == '0')) return false;

  const u32 len = hc_strtoul ((const char *) token->buf[pos], NULL, 10);

  if (len != want) return false;

  const bool match = ((u32) token->len[pos + 1] == (len * 2));

  return match;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  sappse_t *sappse = (sappse_t *) esalt_buf;

  memset (sappse, 0, sizeof (sappse_t));

  const bool is_v4 = (line_len > 6) && (line_buf[5] == '4');

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = (is_v4 == true) ? 11 : 9;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_SAPPSE;

  token.len[0]     = 5;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '$';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '$';
  token.len_min[2] = 1;
  token.len_max[2] = 10;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // salt

  token.sep[3]     = '$';
  token.len_min[3] = 1;
  token.len_max[3] = 2;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '$';
  token.len_min[4] = 2;
  token.len_max[4] = SAPPSE_SALT_MAX * 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the IV comes from the KDF, so its length is 0 and the field is empty

  token.sep[5]     = '$';
  token.len[5]     = 1;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[6]     = '$';
  token.len_min[6] = 0;
  token.len_max[6] = 0;
  token.attr[6]    = TOKEN_ATTR_VERIFY_LENGTH;

  // the encrypted PIN of version 2, the SHA1 of version 4

  token.sep[7]     = '$';
  token.len_min[7] = 1;
  token.len_max[7] = 3;
  token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[8]     = '$';
  token.len_min[8] = 16;
  token.len_max[8] = (SAPPSE_PW_MAX + 8) * 2;
  token.attr[8]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the encrypted content of version 4

  token.sep[9]      = '$';
  token.len_min[9]  = 1;
  token.len_max[9]  = 6;
  token.attr[9]     = TOKEN_ATTR_VERIFY_LENGTH
                    | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[10]     = '$';
  token.len_min[10] = 16;
  token.len_max[10] = SAPPSE_DATA_MAX * 2;
  token.attr[10]    = TOKEN_ATTR_VERIFY_LENGTH
                    | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  const u32 version = token.buf[1][0] - '0';

  if ((version != SAPPSE_V2) && (version != SAPPSE_V4)) return (PARSER_SIGNATURE_UNMATCHED);

  if ((token.len[2] > 1) && (token.buf[2][0] == '0')) return (PARSER_SALT_ITERATION);

  const u64 iter = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  if (iter < 1)          return (PARSER_SALT_ITERATION);
  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  if ((token.len[4] % 2) != 0) return (PARSER_SALT_LENGTH);

  const u32 salt_len = token.len[4] / 2;

  if (sappse_length (&token, 3, salt_len) == false) return (PARSER_SALT_LENGTH);

  if (token.buf[5][0] != '0') return (PARSER_IV_LENGTH);

  const u32 check_len = token.len[8] / 2;

  if ((token.len[8] % 2) != 0) return (PARSER_HASH_LENGTH);

  if (sappse_length (&token, 7, check_len) == false) return (PARSER_HASH_LENGTH);

  // pse2john.py writes a version 4 file as a version 2 line with the 20 byte SHA1 for the PIN and
  // without the content. It cannot be cracked and fails the block size here.

  if (version == SAPPSE_V2)
  {
    if ((check_len % 8) != 0) return (PARSER_HASH_LENGTH);

    sappse->data_len = hex_decode (token.buf[8], token.len[8], (u8 *) sappse->data);

    // a PIN below 8 bytes has one block, the other digest words stay zero

    for (u32 i = 0; i < 4; i++) digest[i] = sappse->data[i];

    digest[4] = 0;
  }
  else
  {
    if (check_len != 20) return (PARSER_HASH_LENGTH);

    if ((token.len[10] % 16) != 0) return (PARSER_CT_LENGTH);

    if (sappse_length (&token, 9, token.len[10] / 2) == false) return (PARSER_CT_LENGTH);

    hex_decode (token.buf[8], token.len[8], (u8 *) digest);

    for (u32 i = 0; i < 5; i++) digest[i] = byte_swap_32 (digest[i]);

    sappse->data_len = hex_decode (token.buf[10], token.len[10], (u8 *) sappse->data);
  }

  // the S part of the KDF, the salt repeated to one SHA1 block, as big-endian words

  u8 salt_raw[SAPPSE_SALT_MAX];

  hex_decode (token.buf[4], token.len[4], salt_raw);

  u8 *salt_ptr = (u8 *) salt->salt_buf;

  for (u32 i = 0; i < 64; i++) salt_ptr[i] = salt_raw[i % salt_len];

  for (u32 i = 0; i < 16; i++) salt->salt_buf[i] = byte_swap_32 (salt->salt_buf[i]);

  // the version gives the two checks salts of their own, so comp branches once per salt

  salt->salt_buf[SAPPSE_SALT_VERSION] = version;

  salt->salt_len = salt_len;

  salt->salt_iter  = (u32) (iter - 1);
  salt->salt_iter2 = (u32) (iter - 1);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const sappse_t *sappse = (const sappse_t *) esalt_buf;

  const u32 salt_len = salt->salt_len;
  const u32 version  = salt->salt_buf[SAPPSE_SALT_VERSION];

  u32 salt_le[8];

  for (u32 i = 0; i < 8; i++) salt_le[i] = byte_swap_32 (salt->salt_buf[i]);

  char salt_hex[(SAPPSE_SALT_MAX * 2) + 1] = { 0 };

  hex_encode ((const u8 *) salt_le, salt_len, (u8 *) salt_hex);

  char *data_hex = (char *) hccalloc (1, (sappse->data_len * 2) + 1);

  hex_encode ((const u8 *) sappse->data, sappse->data_len, (u8 *) data_hex);

  int line_len = 0;

  if (version == SAPPSE_V2)
  {
    line_len = snprintf (line_buf, line_size, "%s%u$%u$%u$%s$0$$%u$%s",
      SIGNATURE_SAPPSE,
      version,
      salt->salt_iter + 1,
      salt_len,
      salt_hex,
      sappse->data_len,
      data_hex);
  }
  else
  {
    u32 sha1_le[5];

    for (u32 i = 0; i < 5; i++) sha1_le[i] = byte_swap_32 (digest[i]);

    char sha1_hex[40 + 1] = { 0 };

    hex_encode ((const u8 *) sha1_le, 20, (u8 *) sha1_hex);

    line_len = snprintf (line_buf, line_size, "%s%u$%u$%u$%s$0$$20$%s$%u$%s",
      SIGNATURE_SAPPSE,
      version,
      salt->salt_iter + 1,
      salt_len,
      salt_hex,
      sha1_hex,
      sappse->data_len,
      data_hex);
  }

  hcfree (data_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_pw_max                   = module_pw_max;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
