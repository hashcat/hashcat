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
#include "emu_inc_hash_sha1.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_5;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_MESSAGING;
static const char *HASH_NAME      = "Signal Android / Silence Passphrase (PKCS#12 KDF SHA1)";
static const u64   KERN_TYPE      = 51300;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$signal$1$10000$5b0e63d1c84f97a26de0137bf4298c35$c2714e9a06d85fb31fa7e0649b3d52c8$3e0da625cedc3d2e1ca55dfdfddf3ec0aed8f1ae4c4b9b300426ef11b195b50cdd2ed963c8873ed8065c919f7cb80b9f75c135a61e84de8ef535b3ac4b4c0425ced0cc2a$75c135a61e84de8ef535b3ac4b4c0425ced0cc2a";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/signalprefs2hashcat.py to extract the hash from SecureSMS-Preferences.xml.";
}

// The app only ever writes one size. The master secret is a 16 byte AES key and a 20 byte MAC key,
// which CBC padding rounds up to 48 bytes, and the HMAC-SHA1 of those 48 bytes follows.

#define SIGNAL_SECRET_LEN 48
#define SIGNAL_MAC_LEN    20

// Both salts have the same length, 8 bytes up to TextSecure 2.0.8 and 16 bytes from 2.1.0 on

#define SIGNAL_SALT_LEN_OLD  8
#define SIGNAL_SALT_LEN_NEW 16

// the app keeps the iteration count in a Java int

#define SIGNAL_ITER_MAX 0x7fffffff

// Word positions in salt_buf. The MAC salt is first. The encryption salt takes no part in the check
// and is kept for the line only.

#define SIGNAL_SALT_ENC    4
#define SIGNAL_SALT_SECRET 8

typedef struct signal_tmp
{
  u32 dgst[5];
  u32 valid;

} signal_tmp_t;

static const char *SIGNATURE_SIGNAL = "$signal$";

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (signal_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 7;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_SIGNAL;

  token.len[0]     = 8;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '$';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '$';
  token.len_min[2] = 1;
  token.len_max[2] = 10;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // encryption salt

  token.sep[3]     = '$';
  token.len_min[3] = SIGNAL_SALT_LEN_OLD * 2;
  token.len_max[3] = SIGNAL_SALT_LEN_NEW * 2;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // MAC salt

  token.sep[4]     = '$';
  token.len_min[4] = SIGNAL_SALT_LEN_OLD * 2;
  token.len_max[4] = SIGNAL_SALT_LEN_NEW * 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // master secret as stored, with its MAC

  token.sep[5]     = '$';
  token.len[5]     = (SIGNAL_SECRET_LEN + SIGNAL_MAC_LEN) * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the MAC again

  token.sep[6]     = '$';
  token.len[6]     = SIGNAL_MAC_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if (token.buf[1][0] != '1') return (PARSER_SIGNATURE_UNMATCHED);

  // the count must print back to the same digits

  if (token.buf[2][0] == '0') return (PARSER_SALT_ITERATION);

  const u64 iter = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  if (iter < 1)               return (PARSER_SALT_ITERATION);
  if (iter > SIGNAL_ITER_MAX) return (PARSER_SALT_ITERATION);

  const u32 salt_len = token.len[4] / 2;

  if ((token.len[4] != (SIGNAL_SALT_LEN_OLD * 2)) && (token.len[4] != (SIGNAL_SALT_LEN_NEW * 2))) return (PARSER_SALT_LENGTH);

  if (token.len[3] != token.len[4]) return (PARSER_SALT_LENGTH);

  u32 blob[(SIGNAL_SECRET_LEN + SIGNAL_MAC_LEN) / 4];
  u32 mac[SIGNAL_MAC_LEN / 4];

  hex_decode (token.buf[5], token.len[5], (u8 *) blob);
  hex_decode (token.buf[6], token.len[6], (u8 *) mac);

  if (memcmp (&blob[SIGNAL_SECRET_LEN / 4], mac, SIGNAL_MAC_LEN) != 0) return (PARSER_HASH_VALUE);

  for (u32 i = 0; i < 5; i++) digest[i] = byte_swap_32 (mac[i]);

  hex_decode (token.buf[4], token.len[4], (u8 *) &salt->salt_buf[0]);
  hex_decode (token.buf[3], token.len[3], (u8 *) &salt->salt_buf[SIGNAL_SALT_ENC]);

  for (u32 i = 0; i < 12; i++) salt->salt_buf[SIGNAL_SALT_SECRET + i] = byte_swap_32 (blob[i]);

  salt->salt_len  = salt_len;
  salt->salt_iter = (u32) (iter - 1);

  // The first two SHA1 blocks of the PKCS#12 KDF do not depend on the password: the ID byte 64 times,
  // then the salt repeated to 64 bytes. ID 1 is right although the key is used for a MAC, because the
  // app asks for a cipher key and passes it to HMAC.

  u32 id_block[16];
  u32 salt_block[16];

  for (u32 i = 0; i < 16; i++) id_block[i] = 0x01010101;

  for (u32 i = 0; i < 16; i++) salt_block[i] = byte_swap_32 (salt->salt_buf[i % (salt_len / 4)]);

  sha1_ctx_t ctx;

  sha1_init (&ctx);

  sha1_update (&ctx, id_block,   64);
  sha1_update (&ctx, salt_block, 64);

  for (u32 i = 0; i < 5; i++) salt->salt_buf_pc[i] = ctx.h[i];

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  u32 secret[SIGNAL_SECRET_LEN / 4];
  u32 mac[SIGNAL_MAC_LEN / 4];

  for (u32 i = 0; i < 12; i++) secret[i] = byte_swap_32 (salt->salt_buf[SIGNAL_SALT_SECRET + i]);

  for (u32 i = 0; i < 5; i++) mac[i] = byte_swap_32 (digest[i]);

  char enc_salt_hex[(SIGNAL_SALT_LEN_NEW * 2) + 1] = { 0 };
  char mac_salt_hex[(SIGNAL_SALT_LEN_NEW * 2) + 1] = { 0 };

  hex_encode ((const u8 *) &salt->salt_buf[SIGNAL_SALT_ENC], salt->salt_len, (u8 *) enc_salt_hex);
  hex_encode ((const u8 *) &salt->salt_buf[0],               salt->salt_len, (u8 *) mac_salt_hex);

  char secret_hex[(SIGNAL_SECRET_LEN * 2) + 1] = { 0 };
  char mac_hex[(SIGNAL_MAC_LEN * 2) + 1] = { 0 };

  hex_encode ((const u8 *) secret, SIGNAL_SECRET_LEN, (u8 *) secret_hex);
  hex_encode ((const u8 *) mac,    SIGNAL_MAC_LEN,    (u8 *) mac_hex);

  const int line_len = snprintf (line_buf, line_size, "%s1$%u$%s$%s$%s%s$%s",
    SIGNATURE_SIGNAL,
    salt->salt_iter + 1,
    enc_salt_hex,
    mac_salt_hex,
    secret_hex,
    mac_hex,
    mac_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
