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
static const u32   DGST_SIZE      = DGST_SIZE_4_8;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_PASSWORD_MANAGER;
static const char *HASH_NAME      = "Bitwarden Vault (PBKDF2-HMAC-SHA256)";
static const u64   KERN_TYPE      = 23420;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$bitwarden-vault$0*100000*aGFzaGNhdEBoYXNoY2F0Lm5ldA==*/5wgG8mm9yugAt96hYSohQ==*dTVFguLnb7u1DJyd5uAgMchVd8yXKU1YKKhFxujw/sh1RObJZldUQmo2+hr8PnQm2VOx0LLGODdAn1QXbWvb2KyXVVP3WBvYK2RlH8sOpGQ=*xexopD6T9/nsVplIhggglt2ORWarugzJNqPFZDwc5Ag=";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "Use tools/bitwarden2hashcat.py to extract the hashes. The line is the user key wrapped under the master key of an account whose KDF is PBKDF2";
}

// Same layout as the kernel of mode 23420, which this mode reuses

typedef struct bitwarden_pin_tmp
{
  u32 ipad[8];
  u32 opad[8];

  u32 dgst[8];
  u32 out[8];

} bitwarden_pin_tmp_t;

// The user key wrapped under the master key is an EncString of type 2: a 16 byte IV, the AES-CBC
// ciphertext of the user key (80 bytes for a 64 byte key), and an HMAC-SHA256 over iv || ct

#define BW_VAULT_IV_LEN     16
#define BW_VAULT_CT_LEN_MIN 16
#define BW_VAULT_CT_LEN_MAX 96
#define BW_VAULT_MAC_LEN    32

static const char *SIGNATURE_BITWARDEN_VAULT = "$bitwarden-vault$";

static char *module_jit_build_options (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  char *jit_build_options = NULL;

  // Extra treatment for Apple systems

  if (device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) return jit_build_options;

  // NVIDIA GPU

  if (device_param->opencl_device_vendor_id == VENDOR_ID_NV)
  {
    hc_asprintf (&jit_build_options, "-D _unroll");
  }

  // HIP

  if (device_param->opencl_device_vendor_id == VENDOR_ID_AMD_USE_HIP)
  {
    hc_asprintf (&jit_build_options, "-D _unroll");
  }

  // ROCM

  if ((device_param->opencl_device_vendor_id == VENDOR_ID_AMD) && (device_param->has_vperm == true))
  {
    hc_asprintf (&jit_build_options, "-D _unroll");
  }

  return jit_build_options;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (bitwarden_pin_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 7;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_BITWARDEN_VAULT;

  token.len[0]     = 17;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // the account's kdfType, 0 is PBKDF2-HMAC-SHA256

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 10;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // the PBKDF2 salt, trimmed and lowercased as the clients use it, normally the e-mail address

  token.sep[3]     = '*';
  token.len_min[3] = 4;
  token.len_max[3] = ((SALT_MAX + 2) / 3) * 4;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[4]     = '*';
  token.len[4]     = ((BW_VAULT_IV_LEN + 2) / 3) * 4;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[5]     = '*';
  token.len_min[5] = ((BW_VAULT_CT_LEN_MIN + 2) / 3) * 4;
  token.len_max[5] = ((BW_VAULT_CT_LEN_MAX + 2) / 3) * 4;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[6]     = '*';
  token.len[6]     = ((BW_VAULT_MAC_LEN + 2) / 3) * 4;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // kdf

  if (token.buf[1][0] != '0') return (PARSER_SALT_VALUE);

  // iter

  const u64 iter = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  if (iter == 0)          return (PARSER_SALT_ITERATION);
  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) (iter - 1);

  // base64_decode writes ceil (in_len / 4) * 3 bytes, which can be more than the length it returns,
  // so every buffer has room for the token's full length

  // email

  u8 email_buf[SALT_MAX + 4] = { 0 };

  const int email_len = base64_decode (base64_to_int, token.buf[3], token.len[3], email_buf);

  if (email_len <        1) return (PARSER_SALT_LENGTH);
  if (email_len > SALT_MAX) return (PARSER_SALT_LENGTH);

  memcpy (salt->salt_buf, email_buf, email_len);

  salt->salt_len = email_len;

  // iv and ct go into salt_buf_pc. The kernel reads them from there, and two blobs of the same
  // account then stay two salts, which they must, because the MAC covers them

  u8 iv_ct_buf[BW_VAULT_IV_LEN + BW_VAULT_CT_LEN_MAX + 4] = { 0 };

  const int iv_len = base64_decode (base64_to_int, token.buf[4], token.len[4], iv_ct_buf);

  if (iv_len != BW_VAULT_IV_LEN) return (PARSER_IV_LENGTH);

  u8 ct_buf[BW_VAULT_CT_LEN_MAX + 4] = { 0 };

  const int ct_len = base64_decode (base64_to_int, token.buf[5], token.len[5], ct_buf);

  if (ct_len < BW_VAULT_CT_LEN_MIN) return (PARSER_CT_LENGTH);
  if (ct_len > BW_VAULT_CT_LEN_MAX) return (PARSER_CT_LENGTH);

  if ((ct_len % 16) != 0) return (PARSER_CT_LENGTH);

  memcpy (&iv_ct_buf[BW_VAULT_IV_LEN], ct_buf, ct_len);

  memcpy (salt->salt_buf_pc, iv_ct_buf, BW_VAULT_IV_LEN + ct_len);

  salt->salt_len_pc = BW_VAULT_IV_LEN + ct_len;

  // mac

  u8 mac_buf[BW_VAULT_MAC_LEN + 4] = { 0 };

  const int mac_len = base64_decode (base64_to_int, token.buf[6], token.len[6], mac_buf);

  if (mac_len != BW_VAULT_MAC_LEN) return (PARSER_HASH_LENGTH);

  memcpy (digest, mac_buf, BW_VAULT_MAC_LEN);

  digest[0] = byte_swap_32 (digest[0]);
  digest[1] = byte_swap_32 (digest[1]);
  digest[2] = byte_swap_32 (digest[2]);
  digest[3] = byte_swap_32 (digest[3]);
  digest[4] = byte_swap_32 (digest[4]);
  digest[5] = byte_swap_32 (digest[5]);
  digest[6] = byte_swap_32 (digest[6]);
  digest[7] = byte_swap_32 (digest[7]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const u8 *iv_ct = (const u8 *) salt->salt_buf_pc;

  const u32 ct_len = salt->salt_len_pc - BW_VAULT_IV_LEN;

  u8 email_b64[((SALT_MAX + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) salt->salt_buf, salt->salt_len, email_b64);

  u8 iv_b64[((BW_VAULT_IV_LEN + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, iv_ct, BW_VAULT_IV_LEN, iv_b64);

  u8 ct_b64[((BW_VAULT_CT_LEN_MAX + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, &iv_ct[BW_VAULT_IV_LEN], ct_len, ct_b64);

  u32 mac[8];

  mac[0] = byte_swap_32 (digest[0]);
  mac[1] = byte_swap_32 (digest[1]);
  mac[2] = byte_swap_32 (digest[2]);
  mac[3] = byte_swap_32 (digest[3]);
  mac[4] = byte_swap_32 (digest[4]);
  mac[5] = byte_swap_32 (digest[5]);
  mac[6] = byte_swap_32 (digest[6]);
  mac[7] = byte_swap_32 (digest[7]);

  u8 mac_b64[((BW_VAULT_MAC_LEN + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) mac, BW_VAULT_MAC_LEN, mac_b64);

  const int line_len = snprintf (line_buf, line_size, "%s0*%u*%s*%s*%s*%s",
    SIGNATURE_BITWARDEN_VAULT,
    salt->salt_iter + 1,
    email_b64,
    iv_b64,
    ct_b64,
    mac_b64);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_jit_build_options        = module_jit_build_options;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
