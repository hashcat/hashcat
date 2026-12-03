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

static const u32   ATTACK_EXEC    = ATTACK_EXEC_INSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_8;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_DATABASE_SERVER;
static const char *HASH_NAME      = "SAP SQL Anywhere 17";
static const u64   KERN_TYPE      = 47100;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_NOT_ITERATED;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "TraceKnown-Delta";
static const char *ST_HASH        = "$sqlanywhere17$*TraceUser*0196e9495fcc9febb411ce9de8df8c8a3de8bf06de039c87ae9665d2888de2d6d4f7bd7ec3";

#include "hooks_common.c"

typedef struct sqlanywhere17
{
  u32 user_buf[16];
  u32 user_raw[16];
  u32 user_len;
  u32 suffix_buf[4];
  u32 suffix_len;
  u32 raw_buf[10];

} sqlanywhere17_t;

static const char *SIGNATURE_SQLANYWHERE17 = "$sqlanywhere17$";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (sqlanywhere17_t);

  return esalt_size;
}

static i32 module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, void *digest_buf, salt_t *salt, void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, const i32 line_len)
{
  u32 *digest = (u32 *) digest_buf;

  sqlanywhere17_t *sqlanywhere17 = (sqlanywhere17_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt         = 3;
  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_SQLANYWHERE17;

  token.sep[0]     = '*';
  token.len[0]     = 15;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 64;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH;

  token.len[2]     = 74;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const i32 rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return rc_tokenizer;

  const u8 *username = token.buf[1];

  const u32 username_len = token.len[1];

  for (u32 i = 0; i < username_len; i++)
  {
    if ((username[i] < 0x20) || (username[i] > 0x7e)) return PARSER_SALT_VALUE;
  }

  u8 raw[37];

  const i32 raw_len = hex_decode (token.buf[2], token.len[2], raw);

  if (raw_len != 37) return PARSER_HASH_LENGTH;
  if (raw[0] != 1) return PARSER_HASH_VALUE;

  memcpy (sqlanywhere17->raw_buf, raw, sizeof (raw));

  const u8 *encoded = raw + 1;

  u32 step = encoded[0];

  while (((step % 5) == 0) || ((step % 7) == 0)) step++;

  u8 decoded[32];

  decoded[0] = encoded[0];

  u32 cursor = step;

  for (u32 i = 1; i < 32; i++)
  {
    decoded[i] = encoded[(cursor % 35) + 1];

    cursor += step;
  }

  u8 salt_raw[4];

  for (u32 i = 0; i < 4; i++)
  {
    salt_raw[i] = encoded[(cursor % 35) + 1];

    cursor += step;
  }

  for (u32 i = 0; i < 8; i++)
  {
    digest[i] = ((u32) decoded[(i * 4) + 0] <<  0)
              | ((u32) decoded[(i * 4) + 1] <<  8)
              | ((u32) decoded[(i * 4) + 2] << 16)
              | ((u32) decoded[(i * 4) + 3] << 24);
  }

  const u32 salt_num = ((u32) salt_raw[0] <<  0)
                     | ((u32) salt_raw[1] <<  8)
                     | ((u32) salt_raw[2] << 16)
                     | ((u32) salt_raw[3] << 24);

  u8 *user_buf = (u8 *) sqlanywhere17->user_buf;
  u8 *user_raw = (u8 *) sqlanywhere17->user_raw;

  sqlanywhere17->user_len = username_len;

  for (u32 i = 0; i < sqlanywhere17->user_len; i++)
  {
    const u8 c = username[i];

    user_buf[i] = ((c >= 'A') && (c <= 'Z')) ? c + ('a' - 'A') : c;
    user_raw[i] = c;
  }

  const i32 suffix_len = snprintf ((char *) sqlanywhere17->suffix_buf, sizeof (sqlanywhere17->suffix_buf), "%u", salt_num);

  if (suffix_len < 1) return PARSER_SALT_VALUE;

  sqlanywhere17->suffix_len = suffix_len;

  u8 *salt_buf = (u8 *) salt->salt_buf;

  memcpy (salt_buf, user_buf, sqlanywhere17->user_len);

  salt_buf[sqlanywhere17->user_len] = ':';

  memcpy (salt_buf + sqlanywhere17->user_len + 1, sqlanywhere17->suffix_buf, sqlanywhere17->suffix_len);

  salt->salt_len = sqlanywhere17->user_len + 1 + sqlanywhere17->suffix_len;

  return PARSER_OK;
}

static i32 module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, const i32 line_size)
{
  const sqlanywhere17_t *sqlanywhere17 = (const sqlanywhere17_t *) esalt_buf;

  u8 raw_hex[75];

  const i32 raw_hex_len = hex_encode ((const u8 *) sqlanywhere17->raw_buf, 37, raw_hex);

  raw_hex[raw_hex_len] = 0;

  const i32 line_len = snprintf (line_buf, line_size, "%s*%.*s*%s", SIGNATURE_SQLANYWHERE17, sqlanywhere17->user_len, (const char *) sqlanywhere17->user_raw, raw_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
}
