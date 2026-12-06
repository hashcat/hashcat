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
#include "emu_inc_hash_sha256.h"

#include "argon2_common.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_8;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_PASSWORD_MANAGER;
static const char *HASH_NAME      = "Bitwarden PIN (Argon2id)";
static const u64   KERN_TYPE      = 23421;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_DIMY_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_MP_MULTI_DISABLE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "1234";
static const char *ST_HASH        = "$bitwarden-pin$1*3*64*4*aGFzaGNhdEBoYXNoY2F0Lm5ldA==*t1ti13XDlwv9RxVd02gAwA==*yEjOzpf4ro6WJ3kjt+DH1eJrLx2Rkzf6IMtlS0lKX/DDe0FLlTg3dej3LW5ginEhmP9cwR4LJwe92cy58u/Sl0SMHcPlTE2Cq5/qacKSkQc=*U7TUdzjL5GWeKmc7WQoql8MCxwhb+89p0B/q+3Xf3f8=";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "Use tools/bitwarden2hashcat.py --pin to extract the hashes. The line is the PIN-wrapped key of an account whose KDF is Argon2id. Use -m 23420 for PBKDF2";
}

// The PIN-wrapped key is an EncString of type 2: a 16 byte IV, the AES-CBC ciphertext of a 32 byte
// master key (48 bytes) or of a 64 byte user key (80 bytes), and an HMAC-SHA256 over iv || ct

#define BW_PIN_IV_LEN     16
#define BW_PIN_CT_LEN_MIN 16
#define BW_PIN_CT_LEN_MAX 96
#define BW_PIN_MAC_LEN    32

// Bitwarden accepts up to 1 GiB, 10 passes and 16 lanes. The limits here are looser and only keep
// the arithmetic in range

#define BW_PIN_MEM_MIB_MAX  4096
#define BW_PIN_LANES_MAX    32

// salt_buf_pc holds m and p in its first two words, as in the other Argon2 modes, and iv || ct from
// the third word on

#define BW_PIN_PC_IV_CT_POS 2

// the e-mail address is only needed to write the line back out. The kernel salts Argon2id with its
// SHA-256, which the decoder puts in salt_buf

typedef struct bitwarden_pin
{
  u32 email_buf[64];
  u32 email_len;

} bitwarden_pin_t;

// this must exist so that argon2_common.c can work with correct sizes

typedef struct merged_options
{
  argon2_options_t argon2_options;

  bitwarden_pin_t bitwarden_pin;

} merged_options_t;

static const char *SIGNATURE_BITWARDEN_PIN = "$bitwarden-pin$";

#include "argon2_common.c"

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (merged_options_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) 4;

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  merged_options_t *merged_options = (merged_options_t *) esalt_buf;

  argon2_options_t *argon2_options = &merged_options->argon2_options;

  bitwarden_pin_t *bitwarden_pin = &merged_options->bitwarden_pin;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 9;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_BITWARDEN_PIN;

  token.len[0]     = 15;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // the account's kdfType, 1 is Argon2id

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // t, m in MiB and p, as the account's kdfConfig gives them

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 10;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 4;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len_min[4] = 1;
  token.len_max[4] = 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // the e-mail address as the client stored it

  token.sep[5]     = '*';
  token.len_min[5] = 4;
  token.len_max[5] = ((SALT_MAX + 2) / 3) * 4;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[6]     = '*';
  token.len[6]     = ((BW_PIN_IV_LEN + 2) / 3) * 4;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[7]     = '*';
  token.len_min[7] = ((BW_PIN_CT_LEN_MIN + 2) / 3) * 4;
  token.len_max[7] = ((BW_PIN_CT_LEN_MAX + 2) / 3) * 4;
  token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[8]     = '*';
  token.len[8]     = ((BW_PIN_MAC_LEN + 2) / 3) * 4;
  token.attr[8]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // kdf

  if (token.buf[1][0] != '1') return (PARSER_SALT_VALUE);

  // argon2 parameters

  const u64 t     = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u32 m_mib = hc_strtoul ((const char *) token.buf[3], NULL, 10);
  const u32 p     = hc_strtoul ((const char *) token.buf[4], NULL, 10);

  if (t < 1) return (PARSER_SALT_ITERATION);

  if (m_mib < 1)                  return (PARSER_HASH_VALUE);
  if (m_mib > BW_PIN_MEM_MIB_MAX) return (PARSER_HASH_VALUE);

  if (p < 1)                return (PARSER_HASH_VALUE);
  if (p > BW_PIN_LANES_MAX) return (PARSER_HASH_VALUE);

  // t is multiplied by ARGON2_SYNC_POINTS for salt_iter below

  if (t > (0xffffffff / ARGON2_SYNC_POINTS)) return (PARSER_SALT_ITERATION);

  argon2_options->type    = 2;
  argon2_options->version = 19;

  argon2_options->iterations          = (u32) t;
  argon2_options->memory_usage_in_kib = m_mib * 1024;
  argon2_options->parallelism         = p;

  argon2_options->segment_length     = MAX (2, (argon2_options->memory_usage_in_kib / (ARGON2_SYNC_POINTS * argon2_options->parallelism)));
  argon2_options->lane_length        = argon2_options->segment_length * ARGON2_SYNC_POINTS;
  argon2_options->memory_block_count = argon2_options->lane_length * argon2_options->parallelism;
  argon2_options->digest_len         = 32;

  salt->salt_iter = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_dimy = argon2_options->parallelism;

  // sort_by_salt () never reads the esalt, so m and p go into salt_buf_pc, same as the other Argon2
  // modes

  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;
  salt->salt_buf_pc[1] = argon2_options->parallelism;

  // base64_decode writes ceil (in_len / 4) * 3 bytes, which can be more than the length it returns,
  // so every buffer has room for the token's full length

  // email, and its SHA-256 as the Argon2id salt

  u8 email_buf[SALT_MAX + 4] = { 0 };

  const int email_len = base64_decode (base64_to_int, token.buf[5], token.len[5], email_buf);

  if (email_len <        1) return (PARSER_SALT_LENGTH);
  if (email_len > SALT_MAX) return (PARSER_SALT_LENGTH);

  memcpy (bitwarden_pin->email_buf, email_buf, email_len);

  bitwarden_pin->email_len = email_len;

  sha256_ctx_t sha256_ctx;

  sha256_init        (&sha256_ctx);
  sha256_update_swap (&sha256_ctx, bitwarden_pin->email_buf, email_len);
  sha256_final       (&sha256_ctx);

  salt->salt_buf[0] = byte_swap_32 (sha256_ctx.h[0]);
  salt->salt_buf[1] = byte_swap_32 (sha256_ctx.h[1]);
  salt->salt_buf[2] = byte_swap_32 (sha256_ctx.h[2]);
  salt->salt_buf[3] = byte_swap_32 (sha256_ctx.h[3]);
  salt->salt_buf[4] = byte_swap_32 (sha256_ctx.h[4]);
  salt->salt_buf[5] = byte_swap_32 (sha256_ctx.h[5]);
  salt->salt_buf[6] = byte_swap_32 (sha256_ctx.h[6]);
  salt->salt_buf[7] = byte_swap_32 (sha256_ctx.h[7]);

  salt->salt_len = 32;

  // iv and ct go into salt_buf_pc. The kernel reads them from there, and two blobs of the same
  // account then stay two salts, which they must, because the MAC covers them

  u8 iv_ct_buf[BW_PIN_IV_LEN + BW_PIN_CT_LEN_MAX + 4] = { 0 };

  const int iv_len = base64_decode (base64_to_int, token.buf[6], token.len[6], iv_ct_buf);

  if (iv_len != BW_PIN_IV_LEN) return (PARSER_IV_LENGTH);

  u8 ct_buf[BW_PIN_CT_LEN_MAX + 4] = { 0 };

  const int ct_len = base64_decode (base64_to_int, token.buf[7], token.len[7], ct_buf);

  if (ct_len < BW_PIN_CT_LEN_MIN) return (PARSER_CT_LENGTH);
  if (ct_len > BW_PIN_CT_LEN_MAX) return (PARSER_CT_LENGTH);

  if ((ct_len % 16) != 0) return (PARSER_CT_LENGTH);

  memcpy (&iv_ct_buf[BW_PIN_IV_LEN], ct_buf, ct_len);

  memcpy (&salt->salt_buf_pc[BW_PIN_PC_IV_CT_POS], iv_ct_buf, BW_PIN_IV_LEN + ct_len);

  salt->salt_len_pc = BW_PIN_IV_LEN + ct_len;

  // mac

  u8 mac_buf[BW_PIN_MAC_LEN + 4] = { 0 };

  const int mac_len = base64_decode (base64_to_int, token.buf[8], token.len[8], mac_buf);

  if (mac_len != BW_PIN_MAC_LEN) return (PARSER_HASH_LENGTH);

  memcpy (digest, mac_buf, BW_PIN_MAC_LEN);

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

  const merged_options_t *merged_options = (const merged_options_t *) esalt_buf;

  const argon2_options_t *argon2_options = &merged_options->argon2_options;

  const bitwarden_pin_t *bitwarden_pin = &merged_options->bitwarden_pin;

  const u8 *iv_ct = (const u8 *) &salt->salt_buf_pc[BW_PIN_PC_IV_CT_POS];

  const u32 ct_len = salt->salt_len_pc - BW_PIN_IV_LEN;

  u8 email_b64[((SALT_MAX + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) bitwarden_pin->email_buf, bitwarden_pin->email_len, email_b64);

  u8 iv_b64[((BW_PIN_IV_LEN + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, iv_ct, BW_PIN_IV_LEN, iv_b64);

  u8 ct_b64[((BW_PIN_CT_LEN_MAX + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, &iv_ct[BW_PIN_IV_LEN], ct_len, ct_b64);

  u32 mac[8];

  mac[0] = byte_swap_32 (digest[0]);
  mac[1] = byte_swap_32 (digest[1]);
  mac[2] = byte_swap_32 (digest[2]);
  mac[3] = byte_swap_32 (digest[3]);
  mac[4] = byte_swap_32 (digest[4]);
  mac[5] = byte_swap_32 (digest[5]);
  mac[6] = byte_swap_32 (digest[6]);
  mac[7] = byte_swap_32 (digest[7]);

  u8 mac_b64[((BW_PIN_MAC_LEN + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) mac, BW_PIN_MAC_LEN, mac_b64);

  const int line_len = snprintf (line_buf, line_size, "%s1*%u*%u*%u*%s*%s*%s*%s",
    SIGNATURE_BITWARDEN_PIN,
    argon2_options->iterations,
    argon2_options->memory_usage_in_kib / 1024,
    argon2_options->parallelism,
    email_b64,
    iv_b64,
    ct_b64,
    mac_b64);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_benchmark_cost           = argon2_module_benchmark_cost;
  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_extra_buffer_size        = argon2_module_extra_buffer_size;
  module_ctx->module_extra_tuningdb_block     = argon2_module_extra_tuningdb_block;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_jit_build_options        = argon2_module_jit_build_options;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
