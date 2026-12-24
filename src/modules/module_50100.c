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

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_8;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "Huawei KoBackup v4 (PBKDF2-HMAC-SHA256, AES-256-GCM)";
static const u64   KERN_TYPE      = 50100;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_REGISTER_LIMIT
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP2;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u64   KERN_BITS      = KERN_BIT_INIT2
                                  | KERN_BIT_LOOP2;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$kobackup$*4*5000*5000*380e2addcb55d2d69b22b2de1577cec1f2c1fad2e2177cb768128824266c4951*db1e0276e298d1aeb895e8c527d076687f2a65443b439da1bda33f069248a1ce018fc589f50f8185a80ee6c07c5aafc8*8d4e41a997cf81ec4c701cff2564db14bb57a0b70c5cacab216cb09954a082a37c569ceb4fe8c2c0761f99f679c65dfaa0144a4f6b06f74bf4d7501b3eec47a3";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/kobackup2hashcat.py to extract the hash from the info.xml of a Huawei HiSuite or KoBackup backup. Backups whose info.xml has an empty checkMsg, as some newer KoBackup versions write them, carry no password check and are not supported. For a v3 backup the extractor prints a line for mode 40024. If a line from a KoBackup 12 backup does not crack, try 10000 as the first iteration count.";
}

typedef struct kobackup_tmp
{
  u32 ipad[8];
  u32 opad[8];

  u32 dgst[8];
  u32 out[8];

} kobackup_tmp_t;

static const char *SIGNATURE_KOBACKUP = "$kobackup$*";

// The first PBKDF2 derives the key that unwraps e_perbackupkey, the second checks the unwrapped
// backup key against checkMsg. Both take every part of the line except the checkMsg result, so all
// of it goes into salt_buf and two backups never share a salt.

#define KOBACKUP_PWKEY_SALT_LEN 32
#define KOBACKUP_EKEY_LEN       48
#define KOBACKUP_CHECK_LEN      64

#define KOBACKUP_SALT_LEN (KOBACKUP_PWKEY_SALT_LEN + KOBACKUP_EKEY_LEN + (KOBACKUP_CHECK_LEN / 2))

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (kobackup_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 7;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_KOBACKUP;

  token.len[0]     = 11;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 7;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 7;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len[4]     = KOBACKUP_PWKEY_SALT_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[5]     = '*';
  token.len[5]     = KOBACKUP_EKEY_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[6]     = KOBACKUP_CHECK_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if (token.buf[1][0] != '4') return (PARSER_SIGNATURE_UNMATCHED);

  // kobackupdec uses 5000 for both, later readers report 10000 for the first

  const u32 iter1 = hc_strtoul ((const char *) token.buf[2], NULL, 10);
  const u32 iter2 = hc_strtoul ((const char *) token.buf[3], NULL, 10);

  if (iter1 < 1) return (PARSER_SALT_ITERATION);
  if (iter2 < 1) return (PARSER_SALT_ITERATION);

  salt->salt_iter  = iter1 - 1;
  salt->salt_iter2 = iter2 - 1;

  // salt_buf: pwkey_salt, e_perbackupkey, checkMsg[32:64], see m50100-pure.cl

  u8 *salt_ptr = (u8 *) salt->salt_buf;

  hex_decode (&token.buf[4][0],                  KOBACKUP_PWKEY_SALT_LEN * 2, &salt_ptr[0]);
  hex_decode (&token.buf[5][0],                  KOBACKUP_EKEY_LEN * 2,       &salt_ptr[KOBACKUP_PWKEY_SALT_LEN]);
  hex_decode (&token.buf[6][KOBACKUP_CHECK_LEN], KOBACKUP_CHECK_LEN,          &salt_ptr[KOBACKUP_PWKEY_SALT_LEN + KOBACKUP_EKEY_LEN]);

  salt->salt_len = KOBACKUP_SALT_LEN;

  for (u32 i = 0; i < (KOBACKUP_SALT_LEN / 4); i++) salt->salt_buf[i] = byte_swap_32 (salt->salt_buf[i]);

  // checkMsg[0:32], the second PBKDF2 output

  hex_decode (token.buf[6], KOBACKUP_CHECK_LEN, (u8 *) digest);

  for (u32 i = 0; i < 8; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  u32 salt_le[KOBACKUP_SALT_LEN / 4];

  for (u32 i = 0; i < (KOBACKUP_SALT_LEN / 4); i++) salt_le[i] = byte_swap_32 (salt->salt_buf[i]);

  u32 check[8];

  for (u32 i = 0; i < 8; i++) check[i] = byte_swap_32 (digest[i]);

  const u8 *salt_ptr = (const u8 *) salt_le;

  char pwkey_salt_hex[(KOBACKUP_PWKEY_SALT_LEN * 2) + 1] = { 0 };
  char ekey_hex[(KOBACKUP_EKEY_LEN * 2) + 1]             = { 0 };
  char check_hex[(KOBACKUP_CHECK_LEN * 2) + 1]           = { 0 };

  hex_encode (&salt_ptr[0],                                           KOBACKUP_PWKEY_SALT_LEN, (u8 *) &pwkey_salt_hex[0]);
  hex_encode (&salt_ptr[KOBACKUP_PWKEY_SALT_LEN],                     KOBACKUP_EKEY_LEN,       (u8 *) &ekey_hex[0]);
  hex_encode ((const u8 *) check,                                     32,                      (u8 *) &check_hex[0]);
  hex_encode (&salt_ptr[KOBACKUP_PWKEY_SALT_LEN + KOBACKUP_EKEY_LEN], 32,                      (u8 *) &check_hex[64]);

  const int line_len = snprintf (line_buf, line_size, "%s4*%u*%u*%s*%s*%s",
    SIGNATURE_KOBACKUP,
    salt->salt_iter  + 1,
    salt->salt_iter2 + 1,
    pwkey_salt_hex,
    ekey_hex,
    check_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
