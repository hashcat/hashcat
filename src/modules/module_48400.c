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
static const char *HASH_NAME      = "WinSCP Master Password (PBKDF2-HMAC-SHA1, AES-256-CTR, HMAC-SHA1)";
static const u64   KERN_TYPE      = 48400;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$winscp$*86e40d3ee1daca79f53d0f75305ef3ed*e136d9e09e8fb3ef500f3106ffcef55c*aab3e59580ea974f7f42";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/winscp2hashcat.py to extract the hash from a WinSCP.ini file or a registry export.";
}

typedef struct pbkdf2_sha1_tmp
{
  u32  ipad[5];
  u32  opad[5];

  u32  dgst[20];
  u32  out[20];

} pbkdf2_sha1_tmp_t;

static const char *SIGNATURE_WINSCP = "$winscp$*";

// WinSCP always uses AES mode 3 of Gladman's fcrypt, with a fixed iteration count

#define WINSCP_ITER       1000
#define WINSCP_SALT_LEN   16
#define WINSCP_DUMMY_LEN  16
#define WINSCP_MAC_LEN    10

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha1_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 4;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_WINSCP;

  token.len[0]     = 9;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len[1]     = WINSCP_SALT_LEN * 2;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the random plaintext block that WinSCP encrypts and authenticates

  token.sep[2]     = '*';
  token.len[2]     = WINSCP_DUMMY_LEN * 2;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[3]     = WINSCP_MAC_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  salt->salt_iter = WINSCP_ITER - 1;

  salt->salt_len = hex_decode (token.buf[1], token.len[1], (u8 *) salt->salt_buf);

  // the dummy block, in the word order the AES code works in

  hex_decode (token.buf[2], token.len[2], (u8 *) salt->salt_buf_pc);

  for (u32 i = 0; i < 4; i++) salt->salt_buf_pc[i] = byte_swap_32 (salt->salt_buf_pc[i]);

  salt->salt_len_pc = WINSCP_DUMMY_LEN;

  // the stored MAC is 10 bytes, the two bytes after it have to be zero

  u32 mac[3] = { 0 };

  hex_decode (token.buf[3], token.len[3], (u8 *) mac);

  digest[0] = byte_swap_32 (mac[0]);
  digest[1] = byte_swap_32 (mac[1]);
  digest[2] = byte_swap_32 (mac[2]);
  digest[3] = 0;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  u32 dummy[4];
  u32 mac[3];

  for (u32 i = 0; i < 4; i++) dummy[i] = byte_swap_32 (salt->salt_buf_pc[i]);

  for (u32 i = 0; i < 3; i++) mac[i] = byte_swap_32 (digest[i]);

  char salt_hex[(WINSCP_SALT_LEN * 2) + 1]   = { 0 };
  char dummy_hex[(WINSCP_DUMMY_LEN * 2) + 1] = { 0 };
  char mac_hex[(WINSCP_MAC_LEN * 2) + 1]     = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, WINSCP_SALT_LEN,  (u8 *) salt_hex);
  hex_encode ((const u8 *) dummy,          WINSCP_DUMMY_LEN, (u8 *) dummy_hex);
  hex_encode ((const u8 *) mac,            WINSCP_MAC_LEN,   (u8 *) mac_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%s*%s*%s",
    SIGNATURE_WINSCP,
    salt_hex,
    dummy_hex,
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
