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
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_MESSAGING;
static const char *HASH_NAME      = "Signal Android Backup (SHA512, HMAC-SHA256)";
static const u64   KERN_TYPE      = 49400;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_USES_BITS_64
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$signalbackup$*1*250000*75bb7867d2a462be7043c75dc16c0a60ea9dd97f50d9006386545df8ddad07c9*2f230c7fd4cdebffed*856a0e560c25383d4f46";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/signalbackup2hashcat.py to extract the hash from a Signal Android .backup file, the local backup that is protected by a passphrase. Since Signal Android 8.5 local backups that are turned on anew use a newer format, which is protected by the recovery key and not supported. The passphrase is 30 digits, shown in six groups of five. Enter it without spaces, for example with -a 3 and ?d for the digits that are not known. Passwords longer than 47 bytes are not supported.";
}

typedef struct signal_backup_tmp
{
  u64  dgst[8];

  u32  pwblk[16];

} signal_backup_tmp_t;

static const char *SIGNATURE_SIGNAL_BACKUP = "$signalbackup$*";

#define SIGNAL_SALT_LEN   32
#define SIGNAL_DATA_MAX  128
#define SIGNAL_MAC_LEN    10

// the loop hashes the previous 64 byte digest and the password in one 128 byte SHA-512 block

#define SIGNAL_PW_MAX     47

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (signal_backup_tmp_t);

  return tmp_size;
}

static u32 module_pw_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 pw_max = SIGNAL_PW_MAX;

  return pw_max;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 6;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_SIGNAL_BACKUP;

  token.len[0]     = 15;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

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
  token.len[3]     = SIGNAL_SALT_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the bytes the MAC of the first frame covers

  token.sep[4]     = '*';
  token.len_min[4] = 2;
  token.len_max[4] = SIGNAL_DATA_MAX * 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[5]     = SIGNAL_MAC_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if ((token.len[4] & 1) == 1) return (PARSER_HASH_LENGTH);

  // version 1 writes the frame length encrypted and puts it under the MAC

  const u32 version = token.buf[1][0] - '0';

  if (version > 1) return (PARSER_HASH_VALUE);

  const u32 data_len = token.len[4] / 2;

  if ((version == 1) && (data_len < 5)) return (PARSER_HASH_LENGTH);

  // Signal uses 250000. The count is in the line so that a test can use fewer.

  const u64 iter = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  if (iter < 1)          return (PARSER_SALT_ITERATION);
  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) (iter - 1);

  salt->salt_len = hex_decode (token.buf[3], token.len[3], (u8 *) salt->salt_buf);

  // the MAC input goes into salt_buf_pc, so two backups never share a salt

  salt->salt_len_pc = hex_decode (token.buf[4], token.len[4], (u8 *) salt->salt_buf_pc);

  // only the encoder reads the version. sort_by_salt skips salt_sign, so a v0 and a v1 line with
  // the same salt and MAC input would become one hash, printed with the first line's version.

  salt->salt_sign[0] = version;

  // Signal keeps the first 10 bytes of the MAC, the module zeroes the rest of the digest

  u32 mac[3] = { 0 };

  hex_decode (token.buf[5], token.len[5], (u8 *) mac);

  digest[0] = byte_swap_32 (mac[0]);
  digest[1] = byte_swap_32 (mac[1]);
  digest[2] = byte_swap_32 (mac[2]);
  digest[3] = 0;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  u32 mac[3];

  for (u32 i = 0; i < 3; i++) mac[i] = byte_swap_32 (digest[i]);

  char salt_hex[(SIGNAL_SALT_LEN * 2) + 1];
  char data_hex[(SIGNAL_DATA_MAX * 2) + 1];
  char mac_hex[(SIGNAL_MAC_LEN * 2) + 1];

  const int salt_hex_len = hex_encode ((const u8 *) salt->salt_buf,    SIGNAL_SALT_LEN,  (u8 *) salt_hex);
  const int data_hex_len = hex_encode ((const u8 *) salt->salt_buf_pc, salt->salt_len_pc, (u8 *) data_hex);
  const int mac_hex_len  = hex_encode ((const u8 *) mac,               SIGNAL_MAC_LEN,   (u8 *) mac_hex);

  salt_hex[salt_hex_len] = 0;
  data_hex[data_hex_len] = 0;
  mac_hex[mac_hex_len]   = 0;

  const int line_len = snprintf (line_buf, line_size, "%s%u*%u*%s*%s*%s",
    SIGNATURE_SIGNAL_BACKUP,
    salt->salt_sign[0],
    salt->salt_iter + 1,
    salt_hex,
    data_hex,
    mac_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_pw_max                   = module_pw_max;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
