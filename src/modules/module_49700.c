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

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_8;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "Apple Encrypted Archive (scrypt, HMAC-SHA256)";
static const u64   KERN_TYPE      = 49700;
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
static const char *ST_HASH        = "$aea$*5*0**03b6bd303367dbff7a600cd7a769a3690e4fefa483e7d1092b341bb26ced529c*83ff285cf5e78df4a24f4906471d2d116be71d982e91a034cd38160f36f9dddf*91844df3e5ea2f4cb5387598cbe65de11caf66ffdc0ab34f3023fe578c095dc0292a744bf9f61d148e8463469308bf13*bb1fff5facf0959cbf93b42170f49b3ea45c0e132cc044c2dad7e4a9943883f2";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/aea2hashcat.py to extract the hash from an .aea file encrypted with a password (aea encrypt -profile 5). Every hash of one run needs the same scrypt strength.";
}

// Auth data is metadata the writer stores in plain text before the key material. Apple's aea tool
// writes none unless asked for it, and takes 9000 bytes when asked. Xcode's signed archives carry
// 3802 bytes of certificates there. The field is a u32, so the cap is a choice, not a format limit.

#define AEA_AUTH_DATA_MAX 65536

#define AEA_SALT_LEN      32
#define AEA_MAC_LEN       32
#define AEA_ROOT_LEN      48

// the root header MAC covers first cluster header MAC || auth data || encrypted root header, then
// the length of the first two as a u64

#define AEA_MAC_BUF_MAX   (AEA_MAC_LEN + AEA_AUTH_DATA_MAX + AEA_ROOT_LEN + 8)

#define AEA_PROFILE_SCRYPT 5

typedef struct aea
{
  u32 main_salt[8];
  u32 hkdf_salt[8];

  u32 header;

  u32 mac_len;
  u32 mac_buf[AEA_MAC_BUF_MAX / 4];

} aea_t;

static const char *SIGNATURE_AEA = "$aea$*";

static const u32 SCRYPT_THREADS = 32;

#include "scrypt_common.c"

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (aea_t);

  return esalt_size;
}

// key and msg in memory byte order, out as well

static void aea_hmac_sha256 (const u32 *key, const u32 key_len, const u32 *msg, const u32 msg_len, u32 *out)
{
  sha256_hmac_ctx_t ctx;

  sha256_hmac_init_swap   (&ctx, key, (int) key_len);
  sha256_hmac_update_swap (&ctx, msg, (int) msg_len);
  sha256_hmac_final       (&ctx);

  for (u32 i = 0; i < 8; i++) out[i] = byte_swap_32 (ctx.opad.h[i]);
}

// HKDF-SHA256 (main salt, empty salt, "AEA_SCRYPT", 64). It does not depend on the password: bytes
// 0 to 31 are the scrypt salt, bytes 32 to 63 the HKDF salt of the main key.

static void aea_ext_salt (const u32 *main_salt, u32 *ext_salt)
{
  u32 zero[8] = { 0 };

  u32 prk[8];

  aea_hmac_sha256 (zero, 32, main_salt, AEA_SALT_LEN, prk);

  u32 msg[16];

  u8 *msg_ptr = (u8 *) msg;

  memcpy (msg_ptr, "AEA_SCRYPT", 10);

  msg_ptr[10] = 1;

  aea_hmac_sha256 (prk, 32, msg, 11, ext_salt + 0);

  memcpy (msg_ptr + 0, ext_salt, 32);
  memcpy (msg_ptr + 32, "AEA_SCRYPT", 10);

  msg_ptr[42] = 2;

  aea_hmac_sha256 (prk, 32, msg, 43, ext_salt + 8);
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  aea_t *aea = (aea_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 8;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_AEA;

  token.len[0]     = 6;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // profile and scrypt strength, bytes 4 to 7 of the file

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len[2]     = 1;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // auth data, often empty

  token.sep[3]     = '*';
  token.len_min[3] = 0;
  token.len_max[3] = AEA_AUTH_DATA_MAX * 2;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // main salt

  token.sep[4]     = '*';
  token.len[4]     = AEA_SALT_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // root header MAC

  token.sep[5]     = '*';
  token.len[5]     = AEA_MAC_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // encrypted root header

  token.sep[6]     = '*';
  token.len[6]     = AEA_ROOT_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // first cluster header MAC

  token.len[7]     = AEA_MAC_LEN * 2;
  token.attr[7]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  const u32 profile  = token.buf[1][0] - '0';
  const u32 strength = token.buf[2][0] - '0';

  if (profile != AEA_PROFILE_SCRYPT) return (PARSER_SALT_VALUE);

  if (strength > 3) return (PARSER_SALT_VALUE);

  if ((token.len[3] % 2) != 0) return (PARSER_SALT_LENGTH);

  aea->header = (strength << 24) | profile;

  // N is 0x4000 << (2 * strength), r and p are fixed

  salt->scrypt_N = 0x4000U << (2 * strength);
  salt->scrypt_r = 8;
  salt->scrypt_p = 1;

  salt->salt_iter    = salt->scrypt_N;
  salt->salt_repeats = salt->scrypt_p - 1;

  // salts

  hex_decode (token.buf[4], token.len[4], (u8 *) aea->main_salt);

  u32 ext_salt[16];

  aea_ext_salt (aea->main_salt, ext_salt);

  memcpy (salt->salt_buf, ext_salt + 0, 32);
  memcpy (aea->hkdf_salt, ext_salt + 8, 32);

  salt->salt_len = 32;

  // MAC input

  const u32 auth_len = token.len[3] / 2;

  const u64 salt_len = AEA_MAC_LEN + auth_len;

  u8 *mac_ptr = (u8 *) aea->mac_buf;

  hex_decode (token.buf[7], token.len[7], mac_ptr);
  hex_decode (token.buf[3], token.len[3], mac_ptr + AEA_MAC_LEN);
  hex_decode (token.buf[6], token.len[6], mac_ptr + salt_len);

  for (u32 i = 0; i < 8; i++) mac_ptr[salt_len + AEA_ROOT_LEN + i] = (u8) (salt_len >> (i * 8));

  aea->mac_len = (u32) salt_len + AEA_ROOT_LEN + 8;

  // digest, as big endian words like the kernel's HMAC state

  hex_decode (token.buf[5], token.len[5], (u8 *) digest);

  for (u32 i = 0; i < 8; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const aea_t *aea = (const aea_t *) esalt_buf;

  const u32 profile  = (aea->header >>  0) & 0xffffff;
  const u32 strength = (aea->header >> 24) & 0xff;

  const u8 *mac_ptr = (const u8 *) aea->mac_buf;

  const u32 auth_len = aea->mac_len - AEA_MAC_LEN - AEA_ROOT_LEN - 8;

  char *auth_hex = (char *) hcmalloc ((AEA_AUTH_DATA_MAX * 2) + 1);

  hex_encode (mac_ptr + AEA_MAC_LEN, auth_len, (u8 *) auth_hex);

  auth_hex[auth_len * 2] = 0;

  char main_salt_hex[(AEA_SALT_LEN * 2) + 1];

  hex_encode ((const u8 *) aea->main_salt, AEA_SALT_LEN, (u8 *) main_salt_hex);

  main_salt_hex[AEA_SALT_LEN * 2] = 0;

  u32 root_mac[8];

  for (u32 i = 0; i < 8; i++) root_mac[i] = byte_swap_32 (digest[i]);

  char root_mac_hex[(AEA_MAC_LEN * 2) + 1];

  hex_encode ((const u8 *) root_mac, AEA_MAC_LEN, (u8 *) root_mac_hex);

  root_mac_hex[AEA_MAC_LEN * 2] = 0;

  char root_hex[(AEA_ROOT_LEN * 2) + 1];

  hex_encode (mac_ptr + AEA_MAC_LEN + auth_len, AEA_ROOT_LEN, (u8 *) root_hex);

  root_hex[AEA_ROOT_LEN * 2] = 0;

  char cluster_mac_hex[(AEA_MAC_LEN * 2) + 1];

  hex_encode (mac_ptr, AEA_MAC_LEN, (u8 *) cluster_mac_hex);

  cluster_mac_hex[AEA_MAC_LEN * 2] = 0;

  const int out_len = snprintf (line_buf, line_size, "%s%u*%u*%s*%s*%s*%s*%s",
    SIGNATURE_AEA,
    profile,
    strength,
    auth_hex,
    main_salt_hex,
    root_mac_hex,
    root_hex,
    cluster_mac_hex);

  hcfree (auth_hex);

  return out_len;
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
