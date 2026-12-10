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

static const u32   ATTACK_EXEC    = ATTACK_EXEC_INSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_PASSWORD_MANAGER;
static const char *HASH_NAME      = "rclone Configuration (SHA-256, XSalsa20-Poly1305)";
static const u64   KERN_TYPE      = 47500;
static const u32   OPTI_TYPE      = OPTI_TYPE_NOT_ITERATED;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$rclone$0$kWs0bHvffzNtVqIvhC2G3mRaTbFQq7iEVgYMC+7LFwz+0uvECxLhwVGGQof0M1pbmhZLSItBmnFaUjP5ibPjOpv1S4T2mWkzDK0Aql4=";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/rclone2hashcat.py to extract the hash from an encrypted rclone.conf. rclone normalises the password to Unicode NFKC, so a wordlist with non-ASCII passwords needs them in NFKC.";
}

// The longest config the kernel authenticates. rclone seals the whole config in one secretbox, so
// the hash line carries all of it.

#define CT_LEN_MAX 65536

typedef struct rclone
{
  u32 nonce[6];
  u32 ct_len;
  u32 ct[CT_LEN_MAX / 4];

} rclone_t;

static const char *SIGNATURE_RCLONE = "$rclone$0$";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (rclone_t);

  return esalt_size;
}

static i32 module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, void *digest_buf, salt_t *salt, void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, const i32 line_len)
{
  u32 *digest = (u32 *) digest_buf;

  rclone_t *rclone = (rclone_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt         = 2;
  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_RCLONE;

  token.len[0]     = 10;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // the nonce, the tag and the ciphertext, base64 as rclone writes them

  token.len_min[1] = 56;
  token.len_max[1] = ((24 + 16 + CT_LEN_MAX + 2) / 3) * 4;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  const i32 rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return rc_tokenizer;

  if ((token.len[1] % 4) != 0) return PARSER_HASH_LENGTH;

  u8 *blob = (u8 *) hcmalloc (((token.len[1] / 4) * 3) + 3);

  const i32 blob_len = base64_decode (base64_to_int, token.buf[1], token.len[1], blob);

  if ((blob_len < (24 + 16)) || (blob_len > (24 + 16 + CT_LEN_MAX)))
  {
    hcfree (blob);

    return PARSER_HASH_LENGTH;
  }

  memcpy (rclone->nonce, blob, 24);

  memcpy (salt->salt_buf, blob, 24);

  salt->salt_len = 24;

  for (u32 i = 0; i < 4; i++)
  {
    digest[i] = ((u32) blob[24 + (i * 4) + 0] <<  0)
              | ((u32) blob[24 + (i * 4) + 1] <<  8)
              | ((u32) blob[24 + (i * 4) + 2] << 16)
              | ((u32) blob[24 + (i * 4) + 3] << 24);
  }

  rclone->ct_len = blob_len - 24 - 16;

  memcpy (rclone->ct, blob + 24 + 16, rclone->ct_len);

  hcfree (blob);

  return PARSER_OK;
}

static i32 module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, const void *digest_buf, MAYBE_UNUSED const salt_t *salt, const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, const i32 line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const rclone_t *rclone = (const rclone_t *) esalt_buf;

  const u32 blob_len = 24 + 16 + rclone->ct_len;

  u8 *blob = (u8 *) hcmalloc (blob_len);

  memcpy (blob, rclone->nonce, 24);

  for (u32 i = 0; i < 4; i++)
  {
    blob[24 + (i * 4) + 0] = (u8) (digest[i] >>  0);
    blob[24 + (i * 4) + 1] = (u8) (digest[i] >>  8);
    blob[24 + (i * 4) + 2] = (u8) (digest[i] >> 16);
    blob[24 + (i * 4) + 3] = (u8) (digest[i] >> 24);
  }

  memcpy (blob + 24 + 16, rclone->ct, rclone->ct_len);

  u8 *b64 = (u8 *) hcmalloc (((blob_len + 2) / 3) * 4 + 1);

  base64_encode (int_to_base64, blob, blob_len, b64);

  const i32 line_len = snprintf (line_buf, line_size, "%s%s", SIGNATURE_RCLONE, (const char *) b64);

  hcfree (b64);
  hcfree (blob);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_usage_notice             = module_usage_notice;
}
