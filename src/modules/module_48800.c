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

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "Inno Setup 6.4+ (PBKDF2-HMAC-SHA256, XChaCha20)";
static const u64   KERN_TYPE      = 48800;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_SUGGEST_KG;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$innosetup$*220000*1567817c7283944996de9ccabd1d04dc*675ac6eed5b679bb6654eeac6e2921902c129e53814f1d38*6460d0c0";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/innosetup2hashcat.py to extract the hash from a password-protected installer built with Inno Setup 6.4 or later. The installer checks the password against a 32-bit value only, so about one wrong candidate in 2^32 also matches. Use --keep-guessing to continue after a hit, and confirm a recovered password with the installer itself.";
}

typedef struct pbkdf2_sha256_tmp
{
  u32  ipad[8];
  u32  opad[8];

  u32  dgst[8];
  u32  out[8];

} pbkdf2_sha256_tmp_t;

static const char *SIGNATURE_INNOSETUP = "$innosetup$*";

#define INNO_SALT_LEN  16
#define INNO_NONCE_LEN 24
#define INNO_TEST_LEN   4

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha256_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 5;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_INNOSETUP;

  token.len[0]     = 12;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 10;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len[2]     = INNO_SALT_LEN * 2;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[3]     = '*';
  token.len[3]     = INNO_NONCE_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[4]     = INNO_TEST_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // KDFIterations is a signed 32 bit Integer, the compiler takes 1 and up

  const u64 iter = hc_strtoull ((const char *) token.buf[1], NULL, 10);

  if (iter < 1)          return (PARSER_SALT_ITERATION);
  if (iter > 0x7fffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) iter - 1;

  salt->salt_len = hex_decode (token.buf[2], token.len[2], (u8 *) salt->salt_buf);

  // the base nonce goes into salt_buf_pc, so hashes of one installer share a salt only with
  // their nonce. The little-endian bytes are the XChaCha20 nonce words as they are.

  salt->salt_len_pc = hex_decode (token.buf[3], token.len[3], (u8 *) salt->salt_buf_pc);

  // PasswordTest, the first four keystream bytes as a little-endian word

  hex_decode (token.buf[4], token.len[4], (u8 *) digest);

  digest[1] = 0;
  digest[2] = 0;
  digest[3] = 0;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  char salt_hex[(INNO_SALT_LEN * 2) + 1];
  char nonce_hex[(INNO_NONCE_LEN * 2) + 1];
  char test_hex[(INNO_TEST_LEN * 2) + 1];

  const int salt_hex_len  = hex_encode ((const u8 *) salt->salt_buf,    INNO_SALT_LEN,  (u8 *) salt_hex);
  const int nonce_hex_len = hex_encode ((const u8 *) salt->salt_buf_pc, INNO_NONCE_LEN, (u8 *) nonce_hex);
  const int test_hex_len  = hex_encode ((const u8 *) digest,            INNO_TEST_LEN,  (u8 *) test_hex);

  salt_hex[salt_hex_len]   = 0;
  nonce_hex[nonce_hex_len] = 0;
  test_hex[test_hex_len]   = 0;

  const int line_len = snprintf (line_buf, line_size, "%s%u*%s*%s*%s",
    SIGNATURE_INNOSETUP,
    salt->salt_iter + 1,
    salt_hex,
    nonce_hex,
    test_hex);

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
