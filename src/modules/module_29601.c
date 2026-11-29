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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_CRYPTOCURRENCY_WALLET;
static const char *HASH_NAME      = "Terra Station Wallet legacy (AES256-CBC(PBKDF2($pass)))";
static const u64   KERN_TYPE      = 29600;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_ST_HEX
                                  | OPTS_TYPE_ITERATION_OVERRIDE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "0d08478cad9683321e940c20d747dec9271936c0a3c9f992afadca08448e97eaalDF4tdt8wyMSkm2Vg6X5+T9uMcqk6CKl8KFPy0npqM6MSxIQr6pT1yMxaKdMjd9";

#include "hooks_common.c"

static const u32 ROUNDS_PBKDF_SHA_TERRA = 100;

typedef struct pbkdf_sha1_tmp
{
  u32  ipad[5];
  u32  opad[5];

  u32  dgst[32];
  u32  out[32];

} pbkdf_sha1_tmp_t;

typedef struct terra
{
  u32 salt_buf[8];
  u32 ct[16]; // 16 * 4 = 64 bytes (we have extra 16 bytes in digest: 64 + 16 = 80)
  u32 iv[4];

} terra_t;

static bool module_unstable_warning (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  if ((device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) && (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU))
  {
    if (device_param->is_metal == true)
    {
      if (strncmp (device_param->device_name, "Intel", 5) == 0)
      {
        // Intel Iris Graphics, Metal Version 244.303: failed to create 'm29600_init' pipeline, timeout reached
        // (this mode runs the same kernels, its KERN_TYPE is 29600)
        return true;
      }
    }
  }

  return false;
}

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (terra_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf_sha1_tmp_t);

  return tmp_size;
}

static u32 module_salt_min (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 salt_min = 16;

  return salt_min;
}

static u32 module_salt_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 salt_max = 16;

  return salt_max;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  terra_t *terra = (terra_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 3;

  // salt
  token.len[0]  = 32;
  token.attr[0] = TOKEN_ATTR_FIXED_LENGTH
                | TOKEN_ATTR_VERIFY_HEX;

  // iv
  token.len[1]  = 32;
  token.attr[1] = TOKEN_ATTR_FIXED_LENGTH
                | TOKEN_ATTR_VERIFY_HEX;

  // ciphertext: 48 bytes (32 raw key bytes + a full padding block), no base64 padding
  token.len[2]  = 64;
  token.attr[2] = TOKEN_ATTR_FIXED_LENGTH
                | TOKEN_ATTR_VERIFY_BASE64A;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // salt
  const u8 *salt_pos = token.buf[0];
  const int salt_len = token.len[0];

  // Populating salt buf even though it's unused - we use esalt below
  const bool parse_rc = generic_salt_decode (hashconfig, salt_pos, salt_len, (u8 *) salt->salt_buf, (int *) &salt->salt_len);

  if (parse_rc == false) return (PARSER_SALT_LENGTH);

  // Set the loop rounds - 1 round is done in the init function
  salt->salt_iter = ROUNDS_PBKDF_SHA_TERRA - 1;

  // Unhex the salt into the esalt buffer
  if (salt_len != 32) return (PARSER_HASH_LENGTH);

  terra->salt_buf[0] = hex_to_u32 (salt_pos +  0);
  terra->salt_buf[1] = hex_to_u32 (salt_pos +  8);
  terra->salt_buf[2] = hex_to_u32 (salt_pos + 16);
  terra->salt_buf[3] = hex_to_u32 (salt_pos + 24);

  // store IV
  const u8 *iv_pos = token.buf[1];
  const int iv_len = token.len[1];

  if (iv_len != 32) return (PARSER_SALT_LENGTH);

  terra->iv[0] = hex_to_u32 (iv_pos +  0);
  terra->iv[1] = hex_to_u32 (iv_pos +  8);
  terra->iv[2] = hex_to_u32 (iv_pos + 16);
  terra->iv[3] = hex_to_u32 (iv_pos + 24);

  // Base64 decode the ciphertext
  const u8 *hash_pos = token.buf[2];
  const int hash_len = token.len[2];

  u8  tmp_buf[512];
  int tmp_len;

  tmp_len = base64_decode (base64_to_int, hash_pos, hash_len, tmp_buf);

  if (tmp_len != 0x30) return (PARSER_HASH_LENGTH);

  u32 *whole_digest = (u32 *) tmp_buf;

  // Penultimate block xored with a whole padding block
  terra->ct[0] = byte_swap_32 (whole_digest[0x4] ^ 0x10101010);
  terra->ct[1] = byte_swap_32 (whole_digest[0x5] ^ 0x10101010);
  terra->ct[2] = byte_swap_32 (whole_digest[0x6] ^ 0x10101010);
  terra->ct[3] = byte_swap_32 (whole_digest[0x7] ^ 0x10101010);

  // First block, kept for hash_encode
  terra->ct[4] = whole_digest[0];
  terra->ct[5] = whole_digest[1];
  terra->ct[6] = whole_digest[2];
  terra->ct[7] = whole_digest[3];

  // Last block
  digest[0] = byte_swap_32 (whole_digest[0x8]);
  digest[1] = byte_swap_32 (whole_digest[0x9]);
  digest[2] = byte_swap_32 (whole_digest[0xa]);
  digest[3] = byte_swap_32 (whole_digest[0xb]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const terra_t *terra = (const terra_t *) esalt_buf;

  // salt:

  char salt_hex[32 + 1] = { 0 };

  hex_encode ((const u8 *) terra->salt_buf, 16, (u8 *) salt_hex); // or use: generic_salt_encode ()

  salt_hex[32] = 0;

  // iv:

  char iv_hex[32 + 1] = { 0 };

  hex_encode ((const u8 *) terra->iv, 16, (u8 *) iv_hex);

  iv_hex[32] = 0;

  // data:

  u32 data[12] = { 0 }; // total: 48 bytes

  data[0] = terra->ct[4];
  data[1] = terra->ct[5];
  data[2] = terra->ct[6];
  data[3] = terra->ct[7];

  data[4] = byte_swap_32 (terra->ct[0] ^ 0x10101010);
  data[5] = byte_swap_32 (terra->ct[1] ^ 0x10101010);
  data[6] = byte_swap_32 (terra->ct[2] ^ 0x10101010);
  data[7] = byte_swap_32 (terra->ct[3] ^ 0x10101010);

  data[ 8] = byte_swap_32 (digest[0]);
  data[ 9] = byte_swap_32 (digest[1]);
  data[10] = byte_swap_32 (digest[2]);
  data[11] = byte_swap_32 (digest[3]);

  char data_b64[64 + 1] = { 0 };

  base64_encode (int_to_base64, (u8 *) data, 48, (u8 *) data_b64);

  data_b64[64] = 0;

  const int line_len = snprintf (line_buf, line_size, "%s%s%s", salt_hex, iv_hex, data_b64);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_salt_max                 = module_salt_max;
  module_ctx->module_salt_min                 = module_salt_min;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_unstable_warning         = module_unstable_warning;
}
