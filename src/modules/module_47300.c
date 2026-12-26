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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "restic Repository (scrypt, Poly1305-AES)";
static const u64   KERN_TYPE      = 47300;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MP_MULTI_DISABLE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_LOOP_PREPARE_CHUNKED
                                  | OPTS_TYPE_NATIVE_THREADS;
static const u64   KERN_BITS      = KERN_BIT_LOOP_PREPARE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$restic$scrypt*32768*8*1*3b42d9d6740cdc4cbafe99a56e5bd1ae3a9092daf3abcfcaedfefec8887bebab0d68a8c138b668ffadd2def22f227307c01444c53ed86ea0d0f2dbb88b0cf41e*28214ba622d31ce7c93aaf451ea505e24f5dacf550cae0b187731a1c7ce3377a5e705cc698de2f0bd51100e4fe21ee3c37b241ba035d5a03f54636af23a3e08c8812913172b4f484f6fa1bdeeafe07b34b33d5d91f4c17b8a50c35f67c6b7bcf9a62246f6fda0ebe706ed534a57ad670ed6a3895a81bf9cf4f327b811217f4a242bedb929c145e76953cb91dbe60260a07a9e867f7cdd81bffa6b30138a1aef6";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/restic2hashcat.py to extract the hash from a restic repository key file. restic tunes p for each host, so a key file whose scrypt r or p differs from the self-test hash needs --self-test-disable.";
}

typedef struct restic
{
  u32 iv[4];
  u32 ct[128];
  u32 ct_len;

} restic_t;

// restic has only ever written scrypt into the kdf field of a key file

static const char *SIGNATURE_RESTIC = "$restic$scrypt*";

static const u32 SCRYPT_THREADS = 32;

#include "scrypt_common.c"

// A restic key file holds the scrypt salt, always 64 bytes, and the data field: a 16 byte IV, the
// master key JSON encrypted with AES-256-CTR, and a 16 byte Poly1305-AES MAC over the ciphertext.
// restic writes the JSON at 128 bytes. The ciphertext length is read from the line all the same.

#define RESTIC_SALT_LEN   64
#define RESTIC_IV_LEN     16
#define RESTIC_MAC_LEN    16
#define RESTIC_CT_LEN_MIN 1
#define RESTIC_CT_LEN_MAX 512

#define RESTIC_DATA_LEN_MIN (RESTIC_IV_LEN + RESTIC_CT_LEN_MIN + RESTIC_MAC_LEN)
#define RESTIC_DATA_LEN_MAX (RESTIC_IV_LEN + RESTIC_CT_LEN_MAX + RESTIC_MAC_LEN)

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (restic_t);

  return esalt_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 6;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_RESTIC;

  token.len[0]     = 15;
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
  token.len_min[3] = 1;
  token.len_max[3] = 5;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len[4]     = RESTIC_SALT_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[5]     = '*';
  token.len_min[5] = RESTIC_DATA_LEN_MIN * 2;
  token.len_max[5] = RESTIC_DATA_LEN_MAX * 2;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // scrypt settings

  const u64 scrypt_N = hc_strtoull ((const char *) token.buf[1], NULL, 10);
  const u64 scrypt_r = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u64 scrypt_p = hc_strtoull ((const char *) token.buf[3], NULL, 10);

  // the kernel picks a V element with N - 1 as a mask, so N has to be a power of two

  if (scrypt_N < 2) return (PARSER_SALT_VALUE);

  if (scrypt_N > 0x80000000) return (PARSER_SALT_VALUE);

  if ((scrypt_N & (scrypt_N - 1)) != 0) return (PARSER_SALT_VALUE);

  if (scrypt_r < 1) return (PARSER_SALT_VALUE);
  if (scrypt_p < 1) return (PARSER_SALT_VALUE);

  salt->scrypt_N = (u32) scrypt_N;
  salt->scrypt_r = (u32) scrypt_r;
  salt->scrypt_p = (u32) scrypt_p;

  salt->salt_iter    = salt->scrypt_N;
  salt->salt_repeats = salt->scrypt_p - 1;

  // salt

  salt->salt_len = hex_decode (token.buf[4], token.len[4], (u8 *) salt->salt_buf);

  // data: the IV, the ciphertext and the MAC, one after the other

  const u32 data_len = token.len[5];

  if ((data_len % 2) != 0) return (PARSER_HASH_LENGTH);

  u8 data_buf[RESTIC_DATA_LEN_MAX];

  const u32 data_bytes = hex_decode (token.buf[5], data_len, data_buf);

  const u32 ct_len = data_bytes - RESTIC_IV_LEN - RESTIC_MAC_LEN;

  restic_t *restic = (restic_t *) esalt_buf;

  memcpy (restic->iv, data_buf, RESTIC_IV_LEN);

  memcpy (restic->ct, data_buf + RESTIC_IV_LEN, ct_len);

  restic->ct_len = ct_len;

  // The MAC is the digest. Its words stay in memory byte order, as poly1305_final () writes them.

  u32 *digest = (u32 *) digest_buf;

  memcpy (digest, data_buf + RESTIC_IV_LEN + ct_len, RESTIC_MAC_LEN);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const restic_t *restic = (const restic_t *) esalt_buf;

  // the salt

  char salt_hex[(RESTIC_SALT_LEN * 2) + 1] = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len, (u8 *) salt_hex);

  // the data field, rebuilt from its three parts

  const u32 ct_len = restic->ct_len;

  u8 data_buf[RESTIC_DATA_LEN_MAX];

  memcpy (data_buf, restic->iv, RESTIC_IV_LEN);

  memcpy (data_buf + RESTIC_IV_LEN, restic->ct, ct_len);

  memcpy (data_buf + RESTIC_IV_LEN + ct_len, digest_buf, RESTIC_MAC_LEN);

  char data_hex[(RESTIC_DATA_LEN_MAX * 2) + 1] = { 0 };

  hex_encode (data_buf, RESTIC_IV_LEN + ct_len + RESTIC_MAC_LEN, (u8 *) data_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%u*%u*%s*%s",
    SIGNATURE_RESTIC,
    salt->scrypt_N,
    salt->scrypt_r,
    salt->scrypt_p,
    salt_hex,
    data_hex);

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
