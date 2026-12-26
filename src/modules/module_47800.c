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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_FBE;
static const char *HASH_NAME      = "age Encrypted File, passphrase (scrypt, ChaCha20-Poly1305)";
static const u64   KERN_TYPE      = 47800;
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
static const char *ST_HASH        = "$age$*18*1069e15e73fa291273ef5e65acd125c8*f9a23da4274adcb6132dfc00464c889f29d33d3794b66aa8a40d62a353a3de22";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/age2hashcat.py to extract the hash from a file encrypted with age -p. Every hash of one run needs the same scrypt work factor.";
}

typedef struct age
{
  u32 ct[4];

} age_t;

static const char *SIGNATURE_AGE = "$age$*";

static const u32 SCRYPT_THREADS = 32;

#include "scrypt_common.c"

// The scrypt salt is this label followed by the 16 byte salt of the stanza.

static const char *AGE_SCRYPT_LABEL = "age-encryption.org/v1/scrypt";

#define AGE_SCRYPT_LABEL_LEN 28
#define AGE_SALT_LEN         16
#define AGE_BODY_LEN         32

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (age_t);

  return esalt_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  age_t *age = (age_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 4;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_AGE;

  token.len[0]     = 6;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // the work factor, log2 of scrypt N

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 2;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len[2]     = AGE_SALT_LEN * 2;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the stanza body, the wrapped file key and its tag

  token.len[3]     = AGE_BODY_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // scrypt settings. age fixes r at 8 and p at 1.

  const u32 log_n = hc_strtoul ((const char *) token.buf[1], NULL, 10);

  if (log_n < 1)  return (PARSER_SALT_VALUE);
  if (log_n > 31) return (PARSER_SALT_VALUE);

  salt->scrypt_N = 1U << log_n;
  salt->scrypt_r = 8;
  salt->scrypt_p = 1;

  salt->salt_iter    = salt->scrypt_N;
  salt->salt_repeats = salt->scrypt_p - 1;

  // salt

  u8 *salt_buf = (u8 *) salt->salt_buf;

  memcpy (salt_buf, AGE_SCRYPT_LABEL, AGE_SCRYPT_LABEL_LEN);

  hex_decode (token.buf[2], token.len[2], salt_buf + AGE_SCRYPT_LABEL_LEN);

  salt->salt_len = AGE_SCRYPT_LABEL_LEN + AGE_SALT_LEN;

  // body

  u8 body[AGE_BODY_LEN];

  hex_decode (token.buf[3], token.len[3], body);

  memcpy (age->ct, body +  0, 16);
  memcpy (digest,  body + 16, 16);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const age_t *age = (const age_t *) esalt_buf;

  u32 log_n = 0;

  while ((1U << log_n) < salt->scrypt_N) log_n++;

  const u8 *salt_buf = (const u8 *) salt->salt_buf;

  char salt_hex[(AGE_SALT_LEN * 2) + 1] = { 0 };

  hex_encode (salt_buf + AGE_SCRYPT_LABEL_LEN, AGE_SALT_LEN, (u8 *) salt_hex);

  u8 body[AGE_BODY_LEN];

  memcpy (body +  0, age->ct,    16);
  memcpy (body + 16, digest_buf, 16);

  char body_hex[(AGE_BODY_LEN * 2) + 1] = { 0 };

  hex_encode (body, AGE_BODY_LEN, (u8 *) body_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%s*%s", SIGNATURE_AGE, log_n, salt_hex, body_hex);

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
