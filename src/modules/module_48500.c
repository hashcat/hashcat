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
static const char *HASH_NAME      = "andOTP Backup (PBKDF2-HMAC-SHA1, AES-256-GCM)";
static const u64   KERN_TYPE      = 48500;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$andotp$*150000*71239ea6239a59a92f54bad6*41434c188ef214488d80889b*217ca6760aa449c1cbd1a5c12ac372d85f760e22663fca03e426eb3287fe15044ec1377e620d7faf43493e32ec0e62349c410e8d87524aa8b2113c08b4a7da39b9d455f29ecf390e361bb0e267af7a1187ef58c071a73a55537d22bec3f6d37f46b2479990cbe1f389c3bc61de411c13327005b5cd304d138022daa0aed9ac2139c870cbaca3839e10747cf40691b79e853ae9d986fefcfc8045f6c68eba041c32c8f0ce02000642f14ca2051fbf8ab3d8b4f7a06d74c400e88ad8433542bdc622e4691db177e4488ade26428bedc99a50be16ec53edc54e6a72277456d0fa078d9bce4be34a040e8cab*c124543f701a817764b46997e374be5e";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/andotp2hashcat.py to extract the hash from an encrypted andOTP backup (.json.aes) written by andOTP 0.6.3 or later. The hash line holds the whole backup, so load it from a file rather than the command line.";
}

typedef struct pbkdf2_sha1_tmp
{
  u32  ipad[5];
  u32  opad[5];

  u32  dgst[10];
  u32  out[10];

} pbkdf2_sha1_tmp_t;

// The GCM tag covers the whole backup, about 230 bytes per entry. This holds more than 1000 entries.

#define CT_LEN_MAX 262144

typedef struct andotp
{
  u32 iv[4];
  u32 ct[CT_LEN_MAX / 4];
  u32 ct_len;

} andotp_t;

static const char *SIGNATURE_ANDOTP = "$andotp$*";

#define ANDOTP_SALT_LEN 12
#define ANDOTP_IV_LEN   12
#define ANDOTP_TAG_LEN  16

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (andotp_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha1_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  andotp_t *andotp = (andotp_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 6;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_ANDOTP;

  token.len[0]     = 9;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 8;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len[2]     = ANDOTP_SALT_LEN * 2;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[3]     = '*';
  token.len[3]     = ANDOTP_IV_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the backup ciphertext and its GCM tag, an empty backup is the two bytes []

  token.sep[4]     = '*';
  token.len_min[4] = 4;
  token.len_max[4] = CT_LEN_MAX * 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[5]     = ANDOTP_TAG_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if ((token.len[4] % 2) != 0) return (PARSER_HASH_LENGTH);

  // iterations

  const u32 iter = hc_strtoul ((const char *) token.buf[1], NULL, 10);

  if (iter < 1) return (PARSER_SALT_ITERATION);

  salt->salt_iter = iter - 1;

  // salt

  salt->salt_len = hex_decode (token.buf[2], token.len[2], (u8 *) salt->salt_buf);

  // nonce, ciphertext and tag, in the word order the GCM code works in

  hex_decode (token.buf[3], token.len[3], (u8 *) andotp->iv);

  andotp->ct_len = hex_decode (token.buf[4], token.len[4], (u8 *) andotp->ct);

  hex_decode (token.buf[5], token.len[5], (u8 *) digest);

  for (u32 i = 0; i < 3; i++) andotp->iv[i] = byte_swap_32 (andotp->iv[i]);

  const u32 ct_words = (andotp->ct_len + 3) / 4;

  for (u32 i = 0; i < ct_words; i++) andotp->ct[i] = byte_swap_32 (andotp->ct[i]);

  for (u32 i = 0; i < 4; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const andotp_t *andotp = (const andotp_t *) esalt_buf;

  u32 iv[3];
  u32 tag[4];

  for (u32 i = 0; i < 3; i++) iv[i] = byte_swap_32 (andotp->iv[i]);

  for (u32 i = 0; i < 4; i++) tag[i] = byte_swap_32 (digest[i]);

  char salt_hex[(ANDOTP_SALT_LEN * 2) + 1] = { 0 };
  char iv_hex[(ANDOTP_IV_LEN * 2) + 1]     = { 0 };
  char tag_hex[(ANDOTP_TAG_LEN * 2) + 1]   = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len, (u8 *) salt_hex);
  hex_encode ((const u8 *) iv,             ANDOTP_IV_LEN,  (u8 *) iv_hex);
  hex_encode ((const u8 *) tag,            ANDOTP_TAG_LEN, (u8 *) tag_hex);

  int line_len = snprintf (line_buf, line_size, "%s%u*%s*%s*",
    SIGNATURE_ANDOTP,
    salt->salt_iter + 1,
    salt_hex,
    iv_hex);

  // the ciphertext can be 256 KiB, so it goes straight into the line instead of a stack copy

  const int room = line_size - line_len - 1 - (ANDOTP_TAG_LEN * 2) - 1;

  if ((int) (andotp->ct_len * 2) > room) return line_len;

  u8 *ct_hex = (u8 *) line_buf + line_len;

  for (u32 i = 0; i < andotp->ct_len; i++)
  {
    const u32 shift = 24 - ((i % 4) * 8);

    const u8 b = (const u8) (andotp->ct[i / 4] >> shift);

    u8_to_hex (b, ct_hex + (i * 2));
  }

  line_len += andotp->ct_len * 2;

  line_len += snprintf (line_buf + line_len, line_size - line_len, "*%s", tag_hex);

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
