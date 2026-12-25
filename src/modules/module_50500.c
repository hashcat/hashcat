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
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "KNX ETS6 project (PBKDF2-HMAC-SHA256, WinZip AES)";
static const u64   KERN_TYPE      = 50500;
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
static const char *ST_HASH        = "$knxproj$*3*9b1b9adbbd0249dcc5e0ac62d0ef3528*defb*137*bc5199fd7fc53dfeb497a467b14d2096549dfb6b8a6f299a5df4d60bfa6c2725bef900c6b55f1b9ba749d1db81be2f90c8398812e50f236a4491df68fc8719d0d5b095ae154b5e63f81d39edc6e5f8451749b440bf0873fe05363517611fa3737045fbad02b9b6c7e73f440f2db81155be647ff44b7ca4bf102e7593d0d7a7f11ba1713db5bab128f8*ae5450bb3dc0ba2102cb";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/knxproj2hashcat.py to extract the hash from a password-protected ETS6 project (.knxproj).";
}

typedef struct knxproj_tmp
{
  u32 ipad[8];
  u32 opad[8];

  u32 dgst[8];
  u32 out[8];

  u32 ipad2[5];
  u32 opad2[5];

  u32 dgst2[15];
  u32 out2[15];

} knxproj_tmp_t;

// The HMAC covers the ciphertext of the smallest entry of the inner zip, see knxproj2hashcat.py.
// In four real ETS6 projects that entry was 361 to 5029 bytes.

#define KNXPROJ_CT_MAX 262144

typedef struct knxproj
{
  u32 verifier;
  u32 ct_len;

  u32 ct[KNXPROJ_CT_MAX / 4];

} knxproj_t;

static const char *SIGNATURE_KNXPROJ = "$knxproj$*";

#define KNXPROJ_ITER1  65536
#define KNXPROJ_ITER2  1000
#define KNXPROJ_AUTH   10

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (knxproj_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (knxproj_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  knxproj_t *knxproj = (knxproj_t *) esalt_buf;

  memset (knxproj, 0, sizeof (knxproj_t));

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 7;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_KNXPROJ;

  token.len[0]     = 10;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // AES strength of the 0x9901 extra field: 1, 2, 3 for AES-128, AES-192, AES-256

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 16;
  token.len_max[2] = 32;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[3]     = '*';
  token.len[3]     = 4;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[4]     = '*';
  token.len_min[4] = 1;
  token.len_max[4] = 6;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[5]     = '*';
  token.len_min[5] = 0;
  token.len_max[5] = KNXPROJ_CT_MAX * 2;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[6]     = KNXPROJ_AUTH * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  const u32 strength = token.buf[1][0] - '0';

  if (strength < 1) return (PARSER_SALT_VALUE);
  if (strength > 3) return (PARSER_SALT_VALUE);

  // salt 8, 12 or 16 bytes for AES-128, AES-192, AES-256

  const int salt_len = 4 + (strength * 4);

  if (token.len[2] != (salt_len * 2)) return (PARSER_SALT_LENGTH);

  // the length field must print back to the same digits

  if ((token.len[4] > 1) && (token.buf[4][0] == '0')) return (PARSER_SALT_VALUE);

  const u32 ct_len = hc_strtoul ((const char *) token.buf[4], NULL, 10);

  if (ct_len > KNXPROJ_CT_MAX) return (PARSER_SALT_LENGTH);

  if ((u32) token.len[5] != (ct_len * 2)) return (PARSER_SALT_LENGTH);

  // salt_buf: the WinZip AES salt as big-endian words (0 to 3), the strength (4). The words past a
  // shorter salt are compared when hashcat groups salts, so they are cleared.

  memset (salt->salt_buf, 0, 16);

  u8 *salt_ptr = (u8 *) salt->salt_buf;

  hex_decode (token.buf[2], salt_len * 2, salt_ptr);

  for (u32 i = 0; i < 4; i++) salt->salt_buf[i] = byte_swap_32 (salt->salt_buf[i]);

  salt->salt_buf[4] = strength;

  salt->salt_len = salt_len;

  salt->salt_iter  = KNXPROJ_ITER1 - 1;
  salt->salt_iter2 = KNXPROJ_ITER2 - 1;

  u8 verifier[2];

  hex_decode (token.buf[3], 4, verifier);

  knxproj->verifier = ((u32) verifier[0] << 8) | ((u32) verifier[1] << 0);

  knxproj->ct_len = ct_len;

  hex_decode (token.buf[5], ct_len * 2, (u8 *) knxproj->ct);

  // the authentication code, the first 10 bytes of HMAC-SHA1, as big-endian words, zero padded

  u8 auth[16] = { 0 };

  hex_decode (token.buf[6], KNXPROJ_AUTH * 2, auth);

  memcpy (digest, auth, 16);

  for (u32 i = 0; i < 4; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const knxproj_t *knxproj = (const knxproj_t *) esalt_buf;

  u32 salt_le[4];

  for (u32 i = 0; i < 4; i++) salt_le[i] = byte_swap_32 (salt->salt_buf[i]);

  u32 auth_le[4];

  for (u32 i = 0; i < 4; i++) auth_le[i] = byte_swap_32 (digest[i]);

  char salt_hex[32 + 1] = { 0 };
  char auth_hex[(KNXPROJ_AUTH * 2) + 1] = { 0 };

  hex_encode ((const u8 *) salt_le, salt->salt_len, (u8 *) salt_hex);
  hex_encode ((const u8 *) auth_le, KNXPROJ_AUTH,   (u8 *) auth_hex);

  const u32 ct_len = knxproj->ct_len;

  char *ct_hex = (char *) hccalloc (1, (ct_len * 2) + 1);

  hex_encode ((const u8 *) knxproj->ct, ct_len, (u8 *) ct_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%s*%04x*%u*%s*%s",
    SIGNATURE_KNXPROJ,
    salt->salt_buf[4],
    salt_hex,
    knxproj->verifier,
    ct_len,
    ct_hex,
    auth_hex);

  hcfree (ct_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
