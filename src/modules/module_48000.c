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
static const char *HASH_NAME      = "2FAS Authenticator Backup (PBKDF2-HMAC-SHA256, AES-256-GCM)";
static const u64   KERN_TYPE      = 48000;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$2fas$*10000*6b1d44a8f9b2453655f5f8dc91f0d797bce2c23c1ece7841b3036cc773e7c6b78e7d6efa15b15d4788244be9cb534af1747cb2a5762e7c7cf8057d5d7a393421b42bfa5e938a90b8a6a77e1f380211879dcca0d5d456a0f5f56baa40bb4eceb0a71ce55172621da784d05c4688ade9ca16fcb1e41022e39ad73650c5f39d5912322bc755df90f4ade2d4c9702d98db0323c7b15830828af93ae5967f85f02f74d787c7c628793d0cfdeca02c5498998ed4e3bf8bced752d8b502f76fb2fa09849b8a43b62016f5a9fbba34f29d45f18a1faa911b708c45b6b2be96f58c976643f86f0249eeb7b9deec37a48c41396d0ee7fec31e503f423626e21b20ba1c065f*7241eecf6f5f7b1784018f18*65faf7e39d73c7b2de328d4918f558bf9332fa1065f32c2c7339c1b7b1c501a214e235efc7355187ad1acbce03652ded6e301a97bc7f0fb5d9313de6d0b1dd41e5ff02f39f2f065aa228b5b765cda5c367217e9ef62ce781f3794e8e91062e48f987ac849dc511f6777073bc630c0b5a034c931a863eb05d2aa2c4bd28fef3caa54c9840c7cdaf286c37ad01f081f90cf2f2fbc34fcaf5977e005ecbcd4a83279dd5795ba0da452712722a55b61136730ab02e30dee424da55a6be6f8e195efcd21300c3d1a9d378f3b7eb3eae246e875d6f0432499ece27bcaef6deec0c9281c87c5ad100d0045c44aad286a07ecc40ee4030dfa4deffdfcd1dd0ae022c374e*21b2af024ca79c8e2b98c0d931fe63fa";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/2fas2hashcat.py to extract the hash from an encrypted 2FAS backup (.2fas).";
}

typedef struct pbkdf2_sha256_tmp
{
  u32  ipad[8];
  u32  opad[8];

  u32  dgst[8];
  u32  out[8];

} pbkdf2_sha256_tmp_t;

// The backup seals a fixed reference string next to the services. A file written by another tool
// may lack the reference, and then the services are the sealed field. The kernel takes fields up to
// this length.

#define CT_LEN_MAX 4096

typedef struct twofas
{
  u32 iv[4];
  u32 ct[CT_LEN_MAX / 4];
  u32 ct_len;

} twofas_t;

static const char *SIGNATURE_2FAS = "$2fas$*";

#define TWOFAS_SALT_LEN_MAX 256
#define TWOFAS_IV_LEN        12
#define TWOFAS_TAG_LEN       16

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (twofas_t);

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

  twofas_t *twofas = (twofas_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 6;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_2FAS;

  token.len[0]     = 7;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 7;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 2;
  token.len_max[2] = TWOFAS_SALT_LEN_MAX * 2;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[3]     = '*';
  token.len[3]     = TWOFAS_IV_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the sealed field and its GCM tag

  token.sep[4]     = '*';
  token.len_min[4] = 2;
  token.len_max[4] = CT_LEN_MAX * 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[5]     = TWOFAS_TAG_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if ((token.len[2] % 2) != 0) return (PARSER_SALT_LENGTH);
  if ((token.len[4] % 2) != 0) return (PARSER_HASH_LENGTH);

  // iterations

  const u32 iter = hc_strtoul ((const char *) token.buf[1], NULL, 10);

  if (iter < 1) return (PARSER_SALT_ITERATION);

  salt->salt_iter = iter - 1;

  // salt

  salt->salt_len = hex_decode (token.buf[2], token.len[2], (u8 *) salt->salt_buf);

  // nonce, sealed field and tag, in the word order the GCM code works in

  hex_decode (token.buf[3], token.len[3], (u8 *) twofas->iv);

  twofas->ct_len = hex_decode (token.buf[4], token.len[4], (u8 *) twofas->ct);

  hex_decode (token.buf[5], token.len[5], (u8 *) digest);

  for (u32 i = 0; i < 3; i++) twofas->iv[i] = byte_swap_32 (twofas->iv[i]);

  for (u32 i = 0; i < (CT_LEN_MAX / 4); i++) twofas->ct[i] = byte_swap_32 (twofas->ct[i]);

  for (u32 i = 0; i < 4; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const twofas_t *twofas = (const twofas_t *) esalt_buf;

  u32 iv[3];
  u32 ct[CT_LEN_MAX / 4];
  u32 tag[4];

  for (u32 i = 0; i < 3; i++) iv[i] = byte_swap_32 (twofas->iv[i]);

  for (u32 i = 0; i < (CT_LEN_MAX / 4); i++) ct[i] = byte_swap_32 (twofas->ct[i]);

  for (u32 i = 0; i < 4; i++) tag[i] = byte_swap_32 (digest[i]);

  char salt_hex[(TWOFAS_SALT_LEN_MAX * 2) + 1] = { 0 };
  char iv_hex[(TWOFAS_IV_LEN * 2) + 1]         = { 0 };
  char ct_hex[(CT_LEN_MAX * 2) + 1]            = { 0 };
  char tag_hex[(TWOFAS_TAG_LEN * 2) + 1]       = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len,  (u8 *) salt_hex);
  hex_encode ((const u8 *) iv,             TWOFAS_IV_LEN,   (u8 *) iv_hex);
  hex_encode ((const u8 *) ct,             twofas->ct_len,  (u8 *) ct_hex);
  hex_encode ((const u8 *) tag,            TWOFAS_TAG_LEN,  (u8 *) tag_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%s*%s*%s*%s",
    SIGNATURE_2FAS,
    salt->salt_iter + 1,
    salt_hex,
    iv_hex,
    ct_hex,
    tag_hex);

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
