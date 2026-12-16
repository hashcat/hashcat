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
static const u32   DGST_SIZE      = DGST_SIZE_4_8;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_MESSAGING;
static const char *HASH_NAME      = "Matrix Secret Storage Passphrase (PBKDF2-HMAC-SHA512, AES-256-CTR, HMAC-SHA256)";
static const u64   KERN_TYPE      = 48200;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$matrix-ssss$*500000*564441387674615861434d494b4d54586e3254796b6366686a71767779595332*c63e0d3739f9063e7d0c0ecbd3a23d20*3d656fb30266680db5227f7f9f1fad92f8622b7be15dd3b63eb679862f28f7f0";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/matrixssss2hashcat.py to extract the hash from m.secret_storage.key account data. Only a key made from a passphrase has a hash.";
}

typedef struct pbkdf2_sha512_tmp
{
  u64 ipad[8];
  u64 opad[8];

  u64 dgst[8];
  u64 out[8];

} pbkdf2_sha512_tmp_t;

static const char *SIGNATURE_MATRIX_SSSS = "$matrix-ssss$*";

// the salt is a string, js-sdk and the rust sdk write 32 characters

#define SSSS_SALT_LEN_MAX 128
#define SSSS_IV_LEN       16
#define SSSS_MAC_LEN      32

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha512_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 5;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_MATRIX_SSSS;

  token.len[0]     = 14;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // PBKDF2 iterations and salt

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 10;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 2;
  token.len_max[2] = SSSS_SALT_LEN_MAX * 2;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the IV and the MAC of the key check

  token.sep[3]     = '*';
  token.len[3]     = SSSS_IV_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[4]     = SSSS_MAC_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if ((token.len[2] % 2) != 0) return (PARSER_SALT_LENGTH);

  // iterations

  const u64 iter = hc_strtoull ((const char *) token.buf[1], NULL, 10);

  if (iter < 1) return (PARSER_SALT_ITERATION);

  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) (iter - 1);

  // salt

  salt->salt_len = hex_decode (token.buf[2], token.len[2], (u8 *) salt->salt_buf);

  // the IV is the first counter block, kept in the word order the AES code works in

  hex_decode (token.buf[3], token.len[3], (u8 *) salt->salt_buf_pc);

  for (u32 i = 0; i < 4; i++) salt->salt_buf_pc[i] = byte_swap_32 (salt->salt_buf_pc[i]);

  salt->salt_len_pc = SSSS_IV_LEN;

  // MAC

  hex_decode (token.buf[4], token.len[4], (u8 *) digest);

  for (u32 i = 0; i < 8; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  u32 iv[4];
  u32 mac[8];

  for (u32 i = 0; i < 4; i++) iv[i] = byte_swap_32 (salt->salt_buf_pc[i]);

  for (u32 i = 0; i < 8; i++) mac[i] = byte_swap_32 (digest[i]);

  char salt_hex[(SSSS_SALT_LEN_MAX * 2) + 1] = { 0 };
  char iv_hex[(SSSS_IV_LEN * 2) + 1]         = { 0 };
  char mac_hex[(SSSS_MAC_LEN * 2) + 1]       = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len, (u8 *) salt_hex);
  hex_encode ((const u8 *) iv,             SSSS_IV_LEN,    (u8 *) iv_hex);
  hex_encode ((const u8 *) mac,            SSSS_MAC_LEN,   (u8 *) mac_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%s*%s*%s",
    SIGNATURE_MATRIX_SSSS,
    salt->salt_iter + 1,
    salt_hex,
    iv_hex,
    mac_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
