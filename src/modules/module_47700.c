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
static const char *HASH_NAME      = "mRemoteNG Connections File (PBKDF2-HMAC-SHA1, AES-256-GCM)";
static const u64   KERN_TYPE      = 47700;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$mremoteng$1000$QLa5rHLK7CSIfcKiXHWiEHwN34gImlreTIJYXo3yYUCyaswLnfGKC0RpbCYRVFNrCwAbSQ9ZgCNsgV5pdFLj";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/mremoteng2hashcat.py to extract the hash from a confCons.xml file. A file saved without a master password cracks as mR3m. mRemoteNG keeps only the low byte of each UTF-16 character of the password, so a wordlist with Latin-1 passwords needs --encoding-to iso-8859-1.";
}

typedef struct pbkdf2_sha1_tmp
{
  u32  ipad[5];
  u32  opad[5];

  u32  dgst[10];
  u32  out[10];

} pbkdf2_sha1_tmp_t;

// The Protected attribute seals a short marker. The kernel takes ciphertexts up to this length.

#define CT_LEN_MAX 256

typedef struct mremoteng
{
  u32 aad[4];
  u32 nonce[4];
  u32 ct_buf[CT_LEN_MAX / 4];
  u32 ct_len;

} mremoteng_t;

static const char *SIGNATURE_MREMOTENG = "$mremoteng$";

#define BLOB_LEN_MIN (16 + 16 +          1 + 16)
#define BLOB_LEN_MAX (16 + 16 + CT_LEN_MAX + 16)

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha1_tmp_t);

  return tmp_size;
}

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (mremoteng_t);

  return esalt_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  mremoteng_t *mremoteng = (mremoteng_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 3;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_MREMOTENG;

  token.len[0]     = 11;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '$';
  token.len_min[1] = 1;
  token.len_max[1] = 10;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // salt, nonce, ciphertext and tag, base64 as mRemoteNG writes them

  token.len_min[2] = ((BLOB_LEN_MIN + 2) / 3) * 4;
  token.len_max[2] = ((BLOB_LEN_MAX + 2) / 3) * 4;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // mRemoteNG reads the count into an int

  const u64 iter = hc_strtoull ((const char *) token.buf[1], NULL, 10);

  if (iter < 1) return (PARSER_SALT_ITERATION);

  if (iter > 0x7fffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) iter - 1;

  if ((token.len[2] % 4) != 0) return (PARSER_HASH_LENGTH);

  u8 blob[((BLOB_LEN_MAX + 2) / 3) * 3] = { 0 };

  const int blob_len = base64_decode (base64_to_int, token.buf[2], token.len[2], blob);

  if (blob_len < BLOB_LEN_MIN) return (PARSER_HASH_LENGTH);
  if (blob_len > BLOB_LEN_MAX) return (PARSER_HASH_LENGTH);

  // the salt goes to PBKDF2 and is the GCM associated data

  memcpy (salt->salt_buf, blob, 16);

  salt->salt_len = 16;

  for (u32 i = 0; i < 4; i++) mremoteng->aad[i] = byte_swap_32 (salt->salt_buf[i]);

  u32 tmp[4];

  memcpy (tmp, blob + 16, 16);

  for (u32 i = 0; i < 4; i++) mremoteng->nonce[i] = byte_swap_32 (tmp[i]);

  // ciphertext, zero padded to a whole word for GHASH

  const u32 ct_len = blob_len - 16 - 16 - 16;

  memset (mremoteng->ct_buf, 0, sizeof (mremoteng->ct_buf));

  memcpy (mremoteng->ct_buf, blob + 32, ct_len);

  const u32 ct_words = (ct_len + 3) / 4;

  for (u32 i = 0; i < ct_words; i++) mremoteng->ct_buf[i] = byte_swap_32 (mremoteng->ct_buf[i]);

  mremoteng->ct_len = ct_len;

  memcpy (tmp, blob + 32 + ct_len, 16);

  for (u32 i = 0; i < 4; i++) digest[i] = byte_swap_32 (tmp[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const mremoteng_t *mremoteng = (const mremoteng_t *) esalt_buf;

  const u32 ct_len = mremoteng->ct_len;

  u32 blob[BLOB_LEN_MAX / 4] = { 0 };

  memcpy (blob, salt->salt_buf, 16);

  for (u32 i = 0; i < 4; i++) blob[4 + i] = byte_swap_32 (mremoteng->nonce[i]);

  u32 ct[CT_LEN_MAX / 4];

  for (u32 i = 0; i < (CT_LEN_MAX / 4); i++) ct[i] = byte_swap_32 (mremoteng->ct_buf[i]);

  memcpy ((u8 *) blob + 32, ct, ct_len);

  u32 tag[4];

  for (u32 i = 0; i < 4; i++) tag[i] = byte_swap_32 (digest[i]);

  memcpy ((u8 *) blob + 32 + ct_len, tag, 16);

  u8 b64[((BLOB_LEN_MAX + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) blob, 16 + 16 + ct_len + 16, b64);

  const int line_len = snprintf (line_buf, line_size, "%s%u$%s", SIGNATURE_MREMOTENG, salt->salt_iter + 1, (const char *) b64);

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
