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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_CRYPTOCURRENCY_WALLET;
static const char *HASH_NAME      = "Keplr Wallet (PBKDF2-HMAC-SHA256, SHA256)";
static const u64   KERN_TYPE      = 51700;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$keplr$pbkdf2*4000*49b5c920ca6a4c7cdb1dbc56eabf3fe0*064c3f7a1e3a61cba03219061dd5eb0c*47f04a77405821dbe70542e9f0291766587595198206cc1e0e8e6956358d9570";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/keplr2hashcat.py to extract the hash from the storage folder of the Keplr browser extension.";
}

// What the MAC covers after the second half of the key. The vault hashes the second half of
// its 32 byte ciphertext. The older keyring hashes the whole ciphertext, which is up to a few hundred
// bytes for a mnemonic or a private key. Hardware wallets store a list of public keys there.

#define KEPLR_DATA_MAX 4096

typedef struct keplr
{
  u32 data[KEPLR_DATA_MAX / 4];
  u32 data_len;

} keplr_t;

typedef struct pbkdf2_sha256_tmp
{
  u32  ipad[8];
  u32  opad[8];

  u32  dgst[8];
  u32  out[8];

} pbkdf2_sha256_tmp_t;

static const char *SIGNATURE_KEPLR = "$keplr$pbkdf2*";

// the vault has a 16 byte salt, the older keyring uses the 64 hex digits of its salt as text

#define KEPLR_SALT_LEN_VAULT   16
#define KEPLR_SALT_LEN_KEYRING 64

#define KEPLR_ITER_MAX 0x7fffffff

#define KEPLR_MAC_LEN 32

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (keplr_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha256_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  keplr_t *keplr = (keplr_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 5;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_KEPLR;

  token.len[0]     = 14;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // iterations

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 10;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // salt

  token.sep[2]     = '*';
  token.len_min[2] = KEPLR_SALT_LEN_VAULT * 2;
  token.len_max[2] = KEPLR_SALT_LEN_KEYRING * 2;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the bytes the MAC covers, then the MAC

  token.sep[3]     = '*';
  token.len_min[3] = 2;
  token.len_max[3] = KEPLR_DATA_MAX * 2;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[4]     = KEPLR_MAC_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // the numbers must print back to the same digits

  if (token.buf[1][0] == '0') return (PARSER_SALT_ITERATION);

  const u64 iter = hc_strtoull ((const char *) token.buf[1], NULL, 10);

  if (iter > KEPLR_ITER_MAX) return (PARSER_SALT_ITERATION);

  const u32 salt_len = token.len[2] / 2;

  if ((token.len[2] != (KEPLR_SALT_LEN_VAULT * 2)) && (token.len[2] != (KEPLR_SALT_LEN_KEYRING * 2))) return (PARSER_SALT_LENGTH);

  if ((token.len[3] % 2) != 0) return (PARSER_SALT_LENGTH);

  hex_decode (token.buf[2], token.len[2], (u8 *) salt->salt_buf);

  salt->salt_len  = salt_len;
  salt->salt_iter = (u32) (iter - 1);

  hex_decode (token.buf[3], token.len[3], (u8 *) keplr->data);

  keplr->data_len = token.len[3] / 2;

  const u32 data_words = (keplr->data_len + 3) / 4;

  for (u32 i = 0; i < data_words; i++) keplr->data[i] = byte_swap_32 (keplr->data[i]);

  hex_decode (token.buf[4], token.len[4], (u8 *) digest);

  for (u32 i = 0; i < 8; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const keplr_t *keplr = (const keplr_t *) esalt_buf;

  u32 data[KEPLR_DATA_MAX / 4];

  const u32 data_words = (keplr->data_len + 3) / 4;

  for (u32 i = 0; i < data_words; i++) data[i] = byte_swap_32 (keplr->data[i]);

  u32 mac[KEPLR_MAC_LEN / 4];

  for (u32 i = 0; i < 8; i++) mac[i] = byte_swap_32 (digest[i]);

  char salt_hex[(KEPLR_SALT_LEN_KEYRING * 2) + 1] = { 0 };
  char data_hex[(KEPLR_DATA_MAX * 2) + 1] = { 0 };
  char mac_hex[(KEPLR_MAC_LEN * 2) + 1]   = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len,  (u8 *) salt_hex);
  hex_encode ((const u8 *) data,           keplr->data_len, (u8 *) data_hex);
  hex_encode ((const u8 *) mac,            KEPLR_MAC_LEN,   (u8 *) mac_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%s*%s*%s",
    SIGNATURE_KEPLR,
    salt->salt_iter + 1,
    salt_hex,
    data_hex,
    mac_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
