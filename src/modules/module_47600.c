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

#include <inttypes.h>

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_FBE;
static const char *HASH_NAME      = "Cryptomator Vault (scrypt, AES Key Wrap)";
static const u64   KERN_TYPE      = 47600;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MP_MULTI_DISABLE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_LOOP_PREPARE_CHUNKED
                                  | OPTS_TYPE_NATIVE_THREADS
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u64   KERN_BITS      = KERN_BIT_LOOP_PREPARE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$cryptomator$*32768*8*fe4cfeea7c5f0716*ac36e9d2e43125012e0369afbb48e47e03f36bd7e6bae610b90ccabc5913b3c839e7f3a7da7c3cdc*42730a0a158a5c16a88b51c99f468c0c57e7dc07e8d969af01b3663cc785f023a9551620b731aa95";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/cryptomator2hashcat.py to extract the hash from a masterkey.cryptomator file. The Cryptomator desktop app normalises passwords to Unicode NFC, so a wordlist with non-ASCII passwords needs them in NFC. A vault whose scrypt r differs from the self-test hash needs --self-test-disable.";
}

typedef struct cryptomator
{
  u32 enc_key[10];
  u32 mac_key[10];

} cryptomator_t;

static const char *SIGNATURE_CRYPTOMATOR = "$cryptomator$*";

static const u32 SCRYPT_THREADS = 32;

#include "scrypt_common.c"

// masterkey.cryptomator holds the scrypt salt, eight bytes as Cryptomator writes it, and the two
// 32 byte master keys, each wrapped with RFC 3394 into 40 bytes.

#define CRYPTOMATOR_SALT_LEN_MAX 64
#define CRYPTOMATOR_WRAPPED_LEN  40

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (cryptomator_t);

  return esalt_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 6;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_CRYPTOMATOR;

  token.len[0]     = 14;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 10;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 5;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 2;
  token.len_max[3] = CRYPTOMATOR_SALT_LEN_MAX * 2;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[4]     = '*';
  token.len[4]     = CRYPTOMATOR_WRAPPED_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[5]     = CRYPTOMATOR_WRAPPED_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // scrypt settings. Cryptomator fixes p at 1.

  const u64 scrypt_N = hc_strtoull ((const char *) token.buf[1], NULL, 10);
  const u64 scrypt_r = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  // the kernel picks a V element with N - 1 as a mask, so N has to be a power of two

  if (scrypt_N < 2) return (PARSER_SALT_VALUE);

  if (scrypt_N > 0x80000000) return (PARSER_SALT_VALUE);

  if ((scrypt_N & (scrypt_N - 1)) != 0) return (PARSER_SALT_VALUE);

  if (scrypt_r < 1) return (PARSER_SALT_VALUE);

  salt->scrypt_N = (u32) scrypt_N;
  salt->scrypt_r = (u32) scrypt_r;
  salt->scrypt_p = 1;

  salt->salt_iter    = salt->scrypt_N;
  salt->salt_repeats = salt->scrypt_p - 1;

  // salt

  if ((token.len[3] % 2) != 0) return (PARSER_SALT_LENGTH);

  salt->salt_len = hex_decode (token.buf[3], token.len[3], (u8 *) salt->salt_buf);

  // the wrapped encryption key and MAC key

  cryptomator_t *cryptomator = (cryptomator_t *) esalt_buf;

  hex_decode (token.buf[4], token.len[4], (u8 *) cryptomator->enc_key);
  hex_decode (token.buf[5], token.len[5], (u8 *) cryptomator->mac_key);

  // The kernel checks the keys itself. The digest only has to tell vaults apart, and the first 16
  // bytes of the wrapped encryption key do that.

  u32 *digest = (u32 *) digest_buf;

  memcpy (digest, cryptomator->enc_key, 16);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const cryptomator_t *cryptomator = (const cryptomator_t *) esalt_buf;

  char salt_hex[(CRYPTOMATOR_SALT_LEN_MAX * 2) + 1] = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len, (u8 *) salt_hex);

  char enc_hex[(CRYPTOMATOR_WRAPPED_LEN * 2) + 1] = { 0 };
  char mac_hex[(CRYPTOMATOR_WRAPPED_LEN * 2) + 1] = { 0 };

  hex_encode ((const u8 *) cryptomator->enc_key, CRYPTOMATOR_WRAPPED_LEN, (u8 *) enc_hex);
  hex_encode ((const u8 *) cryptomator->mac_key, CRYPTOMATOR_WRAPPED_LEN, (u8 *) mac_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%u*%s*%s*%s",
    SIGNATURE_CRYPTOMATOR,
    salt->scrypt_N,
    salt->scrypt_r,
    salt_hex,
    enc_hex,
    mac_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_benchmark_cost           = scrypt_module_benchmark_cost;
  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_extra_buffer_size        = scrypt_module_extra_buffer_size;
  module_ctx->module_extra_tmp_size           = scrypt_module_extra_tmp_size;
  module_ctx->module_extra_tuningdb_block     = scrypt_module_extra_tuningdb_block;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_jit_build_options        = scrypt_module_jit_build_options;
  module_ctx->module_kernel_accel_max         = scrypt_module_kernel_accel_max;
  module_ctx->module_kernel_loops_max         = scrypt_module_kernel_loops_max;
  module_ctx->module_kernel_loops_min         = scrypt_module_kernel_loops_min;
  module_ctx->module_kernel_threads_max       = scrypt_module_kernel_threads_max;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_register_options         = scrypt_module_register_options;
  module_ctx->module_tmp_size                 = scrypt_module_tmp_size;
  module_ctx->module_tune_variants            = scrypt_module_tune_variants;
  module_ctx->module_usage_notice             = module_usage_notice;
}
