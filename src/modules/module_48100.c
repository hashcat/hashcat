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
static const char *HASH_NAME      = "Kopia Repository (scrypt, HKDF-SHA256, AES-256-GCM)";
static const u64   KERN_TYPE      = 48100;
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
static const char *ST_HASH        = "$kopia$*65536*8*1*b29f6993e8055f2aab5ad8690d12720777e99df8762b3476b5b33b5e33e07029*7e203bdf5cb34982d753996c*cd90c382a1ab9353e7f297156f30bab1f334ae7f8f879b32c4a5cc69bdb85e8ae85c8044faa22a0ac96c6e226a37efa13f1ea742a145760d2279e149894507e5d8e847313c6807f358850b0a276a836158c5f309fd359099a82f506c531bd53a051611e87ba5077c5164cd1f7fc2ecd007fd5fb21cc47be78edba4df68692484acadc64cf0fce8a717bc281da966e8b5de1a1e59ad99dd042c59787d844e61ed317ad419c31328fc1f22dfefa676012f7bf07830e61dc47fab2f57390adb59cff4ff93b71b09e3630853*576c6c4f209ce4bc55294a90551c4b94";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/kopia2hashcat.py to extract the hash from a kopia.repository file. Every hash of one run needs the same scrypt N.";
}

#define CT_LEN_MAX 4096

typedef struct kopia
{
  u32 iv[4];
  u32 ct[CT_LEN_MAX / 4];
  u32 ct_len;

} kopia_t;

static const char *SIGNATURE_KOPIA = "$kopia$*";

static const u32 SCRYPT_THREADS = 32;

#include "scrypt_common.c"

#define KOPIA_ID_LEN_MIN 16
#define KOPIA_ID_LEN_MAX 64
#define KOPIA_NONCE_LEN  12
#define KOPIA_TAG_LEN    16

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (kopia_t);

  return esalt_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  kopia_t *kopia = (kopia_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 8;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_KOPIA;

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

  // the repository unique ID, which salts both scrypt and HKDF

  token.sep[4]     = '*';
  token.len_min[4] = KOPIA_ID_LEN_MIN * 2;
  token.len_max[4] = KOPIA_ID_LEN_MAX * 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[5]     = '*';
  token.len[5]     = KOPIA_NONCE_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the sealed repository format and its GCM tag

  token.sep[6]     = '*';
  token.len_min[6] = 2;
  token.len_max[6] = CT_LEN_MAX * 2;
  token.attr[6]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[7]     = KOPIA_TAG_LEN * 2;
  token.attr[7]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if ((token.len[4] % 2) != 0) return (PARSER_SALT_LENGTH);
  if ((token.len[6] % 2) != 0) return (PARSER_HASH_LENGTH);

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

  // nonce, sealed format and tag, in the word order the GCM code works in

  hex_decode (token.buf[5], token.len[5], (u8 *) kopia->iv);

  kopia->ct_len = hex_decode (token.buf[6], token.len[6], (u8 *) kopia->ct);

  hex_decode (token.buf[7], token.len[7], (u8 *) digest);

  for (u32 i = 0; i < 3; i++) kopia->iv[i] = byte_swap_32 (kopia->iv[i]);

  for (u32 i = 0; i < (CT_LEN_MAX / 4); i++) kopia->ct[i] = byte_swap_32 (kopia->ct[i]);

  for (u32 i = 0; i < 4; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const kopia_t *kopia = (const kopia_t *) esalt_buf;

  u32 iv[3];
  u32 ct[CT_LEN_MAX / 4];
  u32 tag[4];

  for (u32 i = 0; i < 3; i++) iv[i] = byte_swap_32 (kopia->iv[i]);

  for (u32 i = 0; i < (CT_LEN_MAX / 4); i++) ct[i] = byte_swap_32 (kopia->ct[i]);

  for (u32 i = 0; i < 4; i++) tag[i] = byte_swap_32 (digest[i]);

  char salt_hex[(KOPIA_ID_LEN_MAX * 2) + 1] = { 0 };
  char iv_hex[(KOPIA_NONCE_LEN * 2) + 1]    = { 0 };
  char ct_hex[(CT_LEN_MAX * 2) + 1]         = { 0 };
  char tag_hex[(KOPIA_TAG_LEN * 2) + 1]     = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len,  (u8 *) salt_hex);
  hex_encode ((const u8 *) iv,             KOPIA_NONCE_LEN, (u8 *) iv_hex);
  hex_encode ((const u8 *) ct,             kopia->ct_len,   (u8 *) ct_hex);
  hex_encode ((const u8 *) tag,            KOPIA_TAG_LEN,   (u8 *) tag_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%u*%u*%s*%s*%s*%s",
    SIGNATURE_KOPIA,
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
