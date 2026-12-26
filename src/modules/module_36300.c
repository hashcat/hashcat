/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include <inttypes.h>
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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_OS;
static const char *HASH_NAME      = "scryptcrypt, scrypt (Unix)";
static const u64   KERN_TYPE      = 8900;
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
static const char *ST_HASH        = "$7$C6..../....nRiFmykMMn62$SxIhqyA0SkQFM1dimuhCTqWH4zlIFIvfF.1IzSL.Rb/";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *SIGNATURE_SCRYPTCRYPT = "$7$";

static const u32 SCRYPT_THREADS = 32;

// the setting carries one character of log2(N), then five of r, then five of p
#define SCRYPTCRYPT_PARAMS_LEN 11

#include "scrypt_common.c"

static int scryptcrypt_decode64 (u8 *dst, const int dst_size, const u8 *src, const int src_len)
{
  u32 acc = 0;
  int bits = 0;
  int out = 0;

  for (int i = 0; i < src_len; i++)
  {
    const u8 c = src[i];

    if (c < '.') return -1;
    if (c > 'z') return -1;

    acc |= ((u32) itoa64_to_int (c)) << bits;
    bits += 6;

    if (bits >= 8)
    {
      if (out >= dst_size) return -1;

      dst[out] = acc & 0xff;
      out++;

      acc >>= 8;
      bits -= 8;
    }
  }

  return out;
}

static int scryptcrypt_encode64 (u8 *dst, const u8 *src, const int src_len)
{
  u32 acc = 0;
  int bits = 0;
  int out = 0;

  for (int i = 0; i < src_len; i++)
  {
    acc |= ((u32) src[i]) << bits;
    bits += 8;

    while (bits >= 6)
    {
      dst[out] = int_to_itoa64 (acc & 0x3f);
      out++;

      acc >>= 6;
      bits -= 6;
    }
  }

  if (bits > 0)
  {
    dst[out] = int_to_itoa64 (acc & 0x3f);
    out++;
  }

  return out;
}

// the integers are little-endian 6-bit groups in the crypt alphabet
static u32 scryptcrypt_decode_uint (const u8 *src, const int len)
{
  u32 value = 0;

  for (int i = 0; i < len; i++)
  {
    const u8 c = src[i];

    if (c < '.') return 0;
    if (c > 'z') return 0;

    value |= ((u32) itoa64_to_int (c)) << (6 * i);
  }

  return value;
}

static void scryptcrypt_encode_uint (u8 *dst, const u32 value, const int len)
{
  for (int i = 0; i < len; i++)
  {
    dst[i] = int_to_itoa64 ((value >> (6 * i)) & 0x3f);
  }
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 3;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_SCRYPTCRYPT;

  token.len[0]     = 3;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '$';
  token.len_min[1] = SCRYPTCRYPT_PARAMS_LEN + 1;
  token.len_max[1] = SCRYPTCRYPT_PARAMS_LEN + 64;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH;

  token.len[2]     = 43;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64B;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // parameters

  const u8 *setting_pos = token.buf[1];
  const int setting_len = token.len[1];

  const u8 n_log2 = setting_pos[0];

  if (n_log2 < '.') return (PARSER_SALT_VALUE);
  if (n_log2 > 'z') return (PARSER_SALT_VALUE);

  const u32 N_log2 = itoa64_to_int (n_log2);

  if (N_log2 < 1)  return (PARSER_SALT_VALUE);
  if (N_log2 > 31) return (PARSER_SALT_VALUE);

  const u32 r = scryptcrypt_decode_uint (setting_pos + 1, 5);
  const u32 p = scryptcrypt_decode_uint (setting_pos + 6, 5);

  if (r == 0) return (PARSER_SALT_VALUE);
  if (p == 0) return (PARSER_SALT_VALUE);

  // salt, which is used as is and not decoded

  const u8 *salt_pos = setting_pos + SCRYPTCRYPT_PARAMS_LEN;
  const int salt_len = setting_len - SCRYPTCRYPT_PARAMS_LEN;

  if (salt_len < 1) return (PARSER_SALT_LENGTH);
  if (salt_len > 64) return (PARSER_SALT_LENGTH);

  u8 *salt_buf_ptr = (u8 *) salt->salt_buf;

  memcpy (salt_buf_ptr, salt_pos, salt_len);

  salt->salt_len = salt_len;

  salt->scrypt_N = 1u << N_log2;
  salt->scrypt_r = r;
  salt->scrypt_p = p;

  salt->salt_iter    = salt->scrypt_N;
  salt->salt_repeats = salt->scrypt_p - 1;

  // hash

  const u8 *hash_pos = token.buf[2];
  const int hash_len = token.len[2];

  u8 tmp_buf[100] = { 0 };

  const int tmp_len = scryptcrypt_decode64 (tmp_buf, sizeof (tmp_buf), hash_pos, hash_len);

  if (tmp_len != 32) return (PARSER_HASH_LENGTH);

  memcpy (digest, tmp_buf, 32);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  u32 N_log2 = 0;

  while ((1u << N_log2) < salt->scrypt_N) N_log2++;

  u8 params[SCRYPTCRYPT_PARAMS_LEN + 1] = { 0 };

  params[0] = int_to_itoa64 (N_log2 & 0x3f);

  scryptcrypt_encode_uint (params + 1, salt->scrypt_r, 5);
  scryptcrypt_encode_uint (params + 6, salt->scrypt_p, 5);

  char tmp_buf[64];

  scryptcrypt_encode64 ((u8 *) tmp_buf, (const u8 *) digest_buf, 32);

  tmp_buf[43] = 0; // cut it here

  const int line_len = snprintf (line_buf, line_size, "%s%s%s$%s", SIGNATURE_SCRYPTCRYPT, params, (const unsigned char *) salt->salt_buf, tmp_buf);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_benchmark_cost           = scrypt_module_benchmark_cost;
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
}
