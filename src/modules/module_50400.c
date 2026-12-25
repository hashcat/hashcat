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
static const char *HASH_NAME      = "KNX ETS keyring (PBKDF2-HMAC-SHA256, SHA256)";
static const u64   KERN_TYPE      = 50400;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$knxkeys$*a6c32850e7dbc6c38ab10e9af07d06b0b5ae45653e8ad78416381adb0c4fd893*768*02*327b4618ee2b2ec7df575afd625dfde2";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/knxkeys2hashcat.py to extract the hash from a .knxkeys keyring exported by ETS.";
}

// The keyring key is 16 bytes, so the kernel derives SHA256 block 1 only

typedef struct pbkdf2_sha256_tmp
{
  u32  ipad[8];
  u32  opad[8];

  u32  dgst[8];
  u32  out[8];

} pbkdf2_sha256_tmp_t;

// SHA256 state after the whole blocks of the signed stream, and the last 1 to 64 bytes

typedef struct knxkeys
{
  u32 midstate[8];

  u32 tail[16];
  u32 tail_len;

  u32 processed_len;

} knxkeys_t;

static const char *SIGNATURE_KNXKEYS = "$knxkeys$*";

// every keyring uses this salt and count, neither is stored in the file

static const char *KNXKEYS_SALT = "1.keyring.ets.knx.org";

#define KNXKEYS_ITER     65536
#define KNXKEYS_TAIL_MAX 64

// sha256_final () in the kernel takes the bit length from an int

#define KNXKEYS_PROCESSED_MAX (128 * 1024 * 1024)

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (knxkeys_t);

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

  knxkeys_t *knxkeys = (knxkeys_t *) esalt_buf;

  memset (knxkeys, 0, sizeof (knxkeys_t));

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 5;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_KNXKEYS;

  token.len[0]     = 10;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len[1]     = 64;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 9;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 2;
  token.len_max[3] = KNXKEYS_TAIL_MAX * 2;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[4]     = 32;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if ((token.len[3] % 2) != 0) return (PARSER_HASH_LENGTH);

  // a leading zero would not survive hash_encode ()

  if ((token.len[2] > 1) && (token.buf[2][0] == '0')) return (PARSER_SALT_VALUE);

  const u64 processed_len = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  if ((processed_len % 64) != 0) return (PARSER_SALT_VALUE);

  if (processed_len > KNXKEYS_PROCESSED_MAX) return (PARSER_SALT_VALUE);

  knxkeys->processed_len = (u32) processed_len;

  hex_decode (token.buf[1], token.len[1], (u8 *) knxkeys->midstate);

  knxkeys->tail_len = hex_decode (token.buf[3], token.len[3], (u8 *) knxkeys->tail);

  // the kernel hashes big-endian words

  for (u32 i = 0; i < 8; i++) knxkeys->midstate[i] = byte_swap_32 (knxkeys->midstate[i]);

  for (u32 i = 0; i < KNXKEYS_TAIL_MAX / 4; i++) knxkeys->tail[i] = byte_swap_32 (knxkeys->tail[i]);

  hex_decode (token.buf[4], token.len[4], (u8 *) digest);

  for (u32 i = 0; i < 4; i++) digest[i] = byte_swap_32 (digest[i]);

  const u32 salt_len = strlen (KNXKEYS_SALT);

  memcpy (salt->salt_buf, KNXKEYS_SALT, salt_len);

  salt->salt_len  = salt_len;
  salt->salt_iter = KNXKEYS_ITER - 1;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const knxkeys_t *knxkeys = (const knxkeys_t *) esalt_buf;

  u32 midstate[8];
  u32 tail[KNXKEYS_TAIL_MAX / 4];
  u32 sig[4];

  for (u32 i = 0; i < 8; i++) midstate[i] = byte_swap_32 (knxkeys->midstate[i]);

  for (u32 i = 0; i < KNXKEYS_TAIL_MAX / 4; i++) tail[i] = byte_swap_32 (knxkeys->tail[i]);

  for (u32 i = 0; i < 4; i++) sig[i] = byte_swap_32 (digest[i]);

  char midstate_hex[64 + 1];
  char tail_hex[(KNXKEYS_TAIL_MAX * 2) + 1];
  char sig_hex[32 + 1];

  const int midstate_hex_len = hex_encode ((const u8 *) midstate, 32,                (u8 *) midstate_hex);
  const int tail_hex_len     = hex_encode ((const u8 *) tail,     knxkeys->tail_len, (u8 *) tail_hex);
  const int sig_hex_len      = hex_encode ((const u8 *) sig,      16,                (u8 *) sig_hex);

  midstate_hex[midstate_hex_len] = 0;
  tail_hex[tail_hex_len]         = 0;
  sig_hex[sig_hex_len]           = 0;

  const int line_len = snprintf (line_buf, line_size, "%s%s*%u*%s*%s",
    SIGNATURE_KNXKEYS,
    midstate_hex,
    knxkeys->processed_len,
    tail_hex,
    sig_hex);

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
