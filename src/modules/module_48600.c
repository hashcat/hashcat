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
static const u32   DGST_SIZE      = DGST_SIZE_4_8;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_MESSAGING;
static const char *HASH_NAME      = "Matrix Megolm Key Export (PBKDF2-HMAC-SHA512, AES-256-CTR, HMAC-SHA256)";
static const u64   KERN_TYPE      = 48600;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$megolm$*500000*f11cc275f99b897597c27902a9428c9b*863cec203b4f5c0855b169349afc7611*5273eb32c970e012295feb39544e824ef7c2f6eead3c5289c775f2839f47fb5ee50ee869d1002a0791fe2de16c21729592003fce439ca880e4e6ce2b434c19e86209c52954df76a1f486143e468d52b2410ff3905c59f1697124d53256d43a2388f03c82fb4cd7cef52bc0d8777930502e52a6b45a1dc7d84bab1ed54aaf8f9bdefbd7bc3b7d188d2ed182f1fffa899d69147646bfbbe8b6216adc1f6c27afdc03f83a7cc08b2d7d66ec453681152cab46047802ca093fd6be05820094827981fa46121667624e286632100b64b556c50afb24301608b6293a3b1c00aff5fee95aa41930bef92949fb4ba252d906028ac5bf45d8ef7e9ba4e40329c0760c1cba3b57a7ffbabb8daa9a7808636339e6a502dc14e830a1dfb45df6548c0b5f9e30e9f9d9d093cffab3e85c856b57e8fe9243b3b030f7dfa2b31de3b794c20f56059fd21d3668f0a216790d025c8b758af1ea80e48456341075622f4288ed7c10ad2eaea9bc11aebadb81715c050bc6db41c3594a4efa31389fcda4265a48d296d2a0dd3c83729ad25a0d538c0fa8f8f5d1ab6e34222c988452694918bd342ba3896a2491a948d89e92756caa4ab0f4976ad409e6e9457d422c5c2b06e1b24d7d07c673d628ab968b966cb9ab1016289a25fe983876d1b5d624bbe95246fdc9ddfdbf616a29f490cc0b5b0332aa8fe36b4794ba69d4a3ab861542ac21e230cdefef0a172d455e68a7009e72b4a0c664b1c0448e0a2e568d23e4542297026ff84e8293c0af0379c97f395b9250cd62b02966b72fd87ac04c70489e01ecb8d4d5d61b*4f538d0b0bac3f69ad65a779027b5e1ddd6e107d494e3a275963a495e0871073";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/megolm2hashcat.py to extract the hash from a Matrix room key export (MEGOLM SESSION DATA, element-keys.txt). The hash line holds the whole export, so load it from a file rather than the command line. Each hash takes 4 MiB of host memory and 4 MiB of device memory, however small the export.";
}

typedef struct pbkdf2_sha512_tmp
{
  u64 ipad[8];
  u64 opad[8];

  u64 dgst[8];
  u64 out[8];

} pbkdf2_sha512_tmp_t;

// The MAC covers the whole export, about 600 bytes per room key. This holds about 7000 keys.

#define CT_LEN_MAX 4194304

// version, salt, IV and rounds, the part of the MAC input in front of the ciphertext

#define MEGOLM_HEADER_LEN 37
#define MEGOLM_SALT_LEN   16
#define MEGOLM_IV_LEN     16
#define MEGOLM_MAC_LEN    32

#define BODY_LEN_MAX (MEGOLM_HEADER_LEN + CT_LEN_MAX)

typedef struct megolm
{
  u32 iv[4];
  u32 body[(BODY_LEN_MAX + 3) / 4];
  u32 body_len;

} megolm_t;

static const char *SIGNATURE_MEGOLM = "$megolm$*";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (megolm_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha512_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  megolm_t *megolm = (megolm_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 6;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_MEGOLM;

  token.len[0]     = 9;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 10;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len[2]     = MEGOLM_SALT_LEN * 2;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[3]     = '*';
  token.len[3]     = MEGOLM_IV_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the ciphertext of the JSON key list, an empty export is the two bytes []

  token.sep[4]     = '*';
  token.len_min[4] = 4;
  token.len_max[4] = CT_LEN_MAX * 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[5]     = MEGOLM_MAC_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if ((token.len[4] % 2) != 0) return (PARSER_HASH_LENGTH);

  // rounds

  const u64 iter = hc_strtoull ((const char *) token.buf[1], NULL, 10);

  if (iter < 1) return (PARSER_SALT_ITERATION);

  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) (iter - 1);

  // salt

  salt->salt_len = hex_decode (token.buf[2], token.len[2], (u8 *) salt->salt_buf);

  // the MAC input is the file up to the MAC: version, salt, IV, rounds and ciphertext

  u8 *body = (u8 *) megolm->body;

  body[0] = 1;

  memcpy (body + 1, salt->salt_buf, MEGOLM_SALT_LEN);

  hex_decode (token.buf[3], token.len[3], body + 1 + MEGOLM_SALT_LEN);

  memcpy (megolm->iv, body + 1 + MEGOLM_SALT_LEN, MEGOLM_IV_LEN);

  body[33] = (u8) (iter >> 24);
  body[34] = (u8) (iter >> 16);
  body[35] = (u8) (iter >>  8);
  body[36] = (u8) (iter >>  0);

  const u32 ct_len = hex_decode (token.buf[4], token.len[4], body + MEGOLM_HEADER_LEN);

  megolm->body_len = MEGOLM_HEADER_LEN + ct_len;

  hex_decode (token.buf[5], token.len[5], (u8 *) digest);

  // the kernel hashes and encrypts big-endian words

  for (u32 i = 0; i < 4; i++) megolm->iv[i] = byte_swap_32 (megolm->iv[i]);

  const u32 body_words = (megolm->body_len + 3) / 4;

  for (u32 i = 0; i < body_words; i++) megolm->body[i] = byte_swap_32 (megolm->body[i]);

  for (u32 i = 0; i < 8; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const megolm_t *megolm = (const megolm_t *) esalt_buf;

  u32 iv[4];
  u32 mac[8];

  for (u32 i = 0; i < 4; i++) iv[i] = byte_swap_32 (megolm->iv[i]);

  for (u32 i = 0; i < 8; i++) mac[i] = byte_swap_32 (digest[i]);

  char salt_hex[(MEGOLM_SALT_LEN * 2) + 1] = { 0 };
  char iv_hex[(MEGOLM_IV_LEN * 2) + 1]     = { 0 };
  char mac_hex[(MEGOLM_MAC_LEN * 2) + 1]   = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len, (u8 *) salt_hex);
  hex_encode ((const u8 *) iv,             MEGOLM_IV_LEN,  (u8 *) iv_hex);
  hex_encode ((const u8 *) mac,            MEGOLM_MAC_LEN, (u8 *) mac_hex);

  int line_len = snprintf (line_buf, line_size, "%s%u*%s*%s*",
    SIGNATURE_MEGOLM,
    salt->salt_iter + 1,
    salt_hex,
    iv_hex);

  // the ciphertext can be 4 MiB, so it goes straight into the line instead of a stack copy

  const u32 ct_len = megolm->body_len - MEGOLM_HEADER_LEN;

  const int room = line_size - line_len - 1 - (MEGOLM_MAC_LEN * 2) - 1;

  if ((int) (ct_len * 2) > room) return line_len;

  u8 *ct_hex = (u8 *) line_buf + line_len;

  for (u32 i = 0; i < ct_len; i++)
  {
    const u32 pos = MEGOLM_HEADER_LEN + i;

    const u32 shift = 24 - ((pos % 4) * 8);

    const u8 b = (const u8) (megolm->body[pos / 4] >> shift);

    u8_to_hex (b, ct_hex + (i * 2));
  }

  line_len += ct_len * 2;

  line_len += snprintf (line_buf + line_len, line_size - line_len, "*%s", mac_hex);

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
