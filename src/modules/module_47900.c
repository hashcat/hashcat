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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_PASSWORD_MANAGER;
static const char *HASH_NAME      = "Aegis Authenticator Vault (scrypt, AES-256-GCM)";
static const u64   KERN_TYPE      = 47900;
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
static const char *ST_HASH        = "$aegis$*32768*8*1*30d4152f32f83f99dd8b9545da8565e22ce569043d91c751daf8ef2443c60da3*43315fb2bfe6aa0e2d04f464*39596fae00b4f65d6b15ca025f5fb17962b9988c023a4bf539ca861476079f78*87a1454de0fcc28604fcfd90ecb4cfa2";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/aegis2hashcat.py to extract the hash from an encrypted Aegis vault or export. Every hash of one run needs the same scrypt N. A slot that Aegis has not repaired (the extractor names it) may be keyed from a zero-padded copy of a long password, and then does not crack.";
}

typedef struct aegis
{
  u32 iv[4];
  u32 ct[8];

} aegis_t;

static const char *SIGNATURE_AEGIS = "$aegis$*";

static const u32 SCRYPT_THREADS = 32;

#include "scrypt_common.c"

#define AEGIS_SALT_LEN  32
#define AEGIS_NONCE_LEN 12
#define AEGIS_KEY_LEN   32
#define AEGIS_TAG_LEN   16

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (aegis_t);

  return esalt_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  aegis_t *aegis = (aegis_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 8;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_AEGIS;

  token.len[0]     = 8;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // scrypt N, r and p

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 10;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 6;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 6;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len[4]     = AEGIS_SALT_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[5]     = '*';
  token.len[5]     = AEGIS_NONCE_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the wrapped master key and its GCM tag

  token.sep[6]     = '*';
  token.len[6]     = AEGIS_KEY_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[7]     = AEGIS_TAG_LEN * 2;
  token.attr[7]    = TOKEN_ATTR_FIXED_LENGTH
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

  hex_decode (token.buf[4], token.len[4], (u8 *) salt->salt_buf);

  salt->salt_len = AEGIS_SALT_LEN;

  // nonce, wrapped key and tag, in the word order the GCM code works in

  hex_decode (token.buf[5], token.len[5], (u8 *) aegis->iv);
  hex_decode (token.buf[6], token.len[6], (u8 *) aegis->ct);
  hex_decode (token.buf[7], token.len[7], (u8 *) digest);

  for (u32 i = 0; i < 3; i++) aegis->iv[i] = byte_swap_32 (aegis->iv[i]);
  for (u32 i = 0; i < 8; i++) aegis->ct[i] = byte_swap_32 (aegis->ct[i]);
  for (u32 i = 0; i < 4; i++) digest[i]    = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const aegis_t *aegis = (const aegis_t *) esalt_buf;

  u32 iv[3];
  u32 ct[8];
  u32 tag[4];

  for (u32 i = 0; i < 3; i++) iv[i]  = byte_swap_32 (aegis->iv[i]);
  for (u32 i = 0; i < 8; i++) ct[i]  = byte_swap_32 (aegis->ct[i]);
  for (u32 i = 0; i < 4; i++) tag[i] = byte_swap_32 (digest[i]);

  char salt_hex[(AEGIS_SALT_LEN * 2) + 1]   = { 0 };
  char iv_hex[(AEGIS_NONCE_LEN * 2) + 1]    = { 0 };
  char ct_hex[(AEGIS_KEY_LEN * 2) + 1]      = { 0 };
  char tag_hex[(AEGIS_TAG_LEN * 2) + 1]     = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, AEGIS_SALT_LEN,  (u8 *) salt_hex);
  hex_encode ((const u8 *) iv,             AEGIS_NONCE_LEN, (u8 *) iv_hex);
  hex_encode ((const u8 *) ct,             AEGIS_KEY_LEN,   (u8 *) ct_hex);
  hex_encode ((const u8 *) tag,            AEGIS_TAG_LEN,   (u8 *) tag_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%u*%u*%s*%s*%s*%s",
    SIGNATURE_AEGIS,
    salt->scrypt_N,
    salt->scrypt_r,
    salt->scrypt_p,
    salt_hex,
    iv_hex,
    ct_hex,
    tag_hex);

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
