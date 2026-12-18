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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_DOCUMENTS;
static const char *HASH_NAME      = "Joplin E2EE Master Key (PBKDF2-HMAC-SHA512, AES-256-GCM)";
static const u64   KERN_TYPE      = 48700;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$joplin$*8*220000*a6d8456287b7dedb3d294949496bc5ebfa6b89776fff636f82eb5385d1ae74f1*d7573c58d50ebce0196d2151*f3e213538bfb7fe9cb2ac28459d5b240d48db48db7c13cb2e972e2dd6a011996543af11b68d7feb795996d4ed96605309ca307527a65e28fea6ba53e056fb99b6b69856152686b40a392923d0b71976e8043f01e25f3b2ed0afa864b23af7b218c45adcced78dc12a4036fbf078bca9e95abc9204c5469e40cb72450e39abece6541ec4fe43cc8374477f14781515d3e54f9469e828b096cac48774c1cead3f73c6dd212b1ae3c8538e10d4338e0fe947b6c94a729805dd6c0f487983b6d198872df4f18bd648fe65ff2c047fd5e299335d44cf5bade9543bc431ba18ba47169800288f4b429a5695bd50723020d89755500aaff164d8f163dda513da4cf9445*e46b88967b3ef61fbb142f57bfcb8143";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/joplin2hashcat.py to extract the hash from the info.json of a Joplin sync target or from a Joplin profile database. Only master keys of encryption method 8 (KeyV1) are covered. Joplin writes them by default from 3.4 on, and from 3.2 on when Use beta encryption is enabled.";
}

typedef struct pbkdf2_sha512_tmp
{
  u64 ipad[8];
  u64 opad[8];

  u64 dgst[8];
  u64 out[8];

} pbkdf2_sha512_tmp_t;

// Joplin master keys are 256 bytes. The room above that is for a key re-encrypted from another source.

#define CT_LEN_MAX 1024

typedef struct joplin_mk
{
  u32 iv[4];
  u32 ct[CT_LEN_MAX / 4];
  u32 ct_len;

} joplin_mk_t;

static const char *SIGNATURE_JOPLIN = "$joplin$*";

#define JOPLIN_METHOD_KEYV1 8

#define JOPLIN_SALT_LEN 32
#define JOPLIN_IV_LEN   12
#define JOPLIN_TAG_LEN  16

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (joplin_mk_t);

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

  joplin_mk_t *joplin_mk = (joplin_mk_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 7;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_JOPLIN;

  token.len[0]     = 9;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // the encryption method, only KeyV1 for now

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 10;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len[3]     = JOPLIN_SALT_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[4]     = '*';
  token.len[4]     = JOPLIN_IV_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[5]     = '*';
  token.len_min[5] = 2;
  token.len_max[5] = CT_LEN_MAX * 2;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[6]     = JOPLIN_TAG_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if ((token.len[5] % 2) != 0) return (PARSER_HASH_LENGTH);

  const u32 method = hc_strtoul ((const char *) token.buf[1], NULL, 10);

  if (method != JOPLIN_METHOD_KEYV1) return (PARSER_SIGNATURE_UNMATCHED);

  // iterations, 220000 in every Joplin release so far

  const u64 iter = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  if (iter < 1) return (PARSER_SALT_ITERATION);

  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) (iter - 1);

  // salt

  salt->salt_len = hex_decode (token.buf[3], token.len[3], (u8 *) salt->salt_buf);

  // nonce, ciphertext and tag, in the word order the GCM code works in

  hex_decode (token.buf[4], token.len[4], (u8 *) joplin_mk->iv);

  joplin_mk->ct_len = hex_decode (token.buf[5], token.len[5], (u8 *) joplin_mk->ct);

  hex_decode (token.buf[6], token.len[6], (u8 *) digest);

  for (u32 i = 0; i < 3; i++) joplin_mk->iv[i] = byte_swap_32 (joplin_mk->iv[i]);

  const u32 ct_words = (joplin_mk->ct_len + 3) / 4;

  for (u32 i = 0; i < ct_words; i++) joplin_mk->ct[i] = byte_swap_32 (joplin_mk->ct[i]);

  for (u32 i = 0; i < 4; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const joplin_mk_t *joplin_mk = (const joplin_mk_t *) esalt_buf;

  u32 iv[3];
  u32 tag[4];
  u32 ct[CT_LEN_MAX / 4];

  for (u32 i = 0; i < 3; i++) iv[i] = byte_swap_32 (joplin_mk->iv[i]);

  for (u32 i = 0; i < 4; i++) tag[i] = byte_swap_32 (digest[i]);

  const u32 ct_words = (joplin_mk->ct_len + 3) / 4;

  for (u32 i = 0; i < ct_words; i++) ct[i] = byte_swap_32 (joplin_mk->ct[i]);

  // hex_encode writes no terminator, the zeroes end each string

  char salt_hex[(JOPLIN_SALT_LEN * 2) + 1] = { 0 };
  char iv_hex[(JOPLIN_IV_LEN * 2) + 1]     = { 0 };
  char ct_hex[(CT_LEN_MAX * 2) + 1]        = { 0 };
  char tag_hex[(JOPLIN_TAG_LEN * 2) + 1]   = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len,    (u8 *) salt_hex);
  hex_encode ((const u8 *) iv,             JOPLIN_IV_LEN,     (u8 *) iv_hex);
  hex_encode ((const u8 *) ct,             joplin_mk->ct_len, (u8 *) ct_hex);
  hex_encode ((const u8 *) tag,            JOPLIN_TAG_LEN,    (u8 *) tag_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%u*%s*%s*%s*%s",
    SIGNATURE_JOPLIN,
    JOPLIN_METHOD_KEYV1,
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
