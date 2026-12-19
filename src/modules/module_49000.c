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
static const char *HASH_NAME      = "Threema ID Backup (PBKDF2-HMAC-SHA256, XSalsa20)";
static const u64   KERN_TYPE      = 49000;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_SUGGEST_KG;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$threema$*100000*ff086f312307c908*bea2d7285ad0d47d28a4ca1f131dfcf3bf82f6fec25dab49358690c2d5713f95085f4483c49a453d3f11";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/threema2hashcat.py to extract the hash from a Threema ID backup, the 80 character string of groups of four that Threema shows as text and QR code. Threema asks for a password of at least 8 characters, very old ID backups can have shorter ones. The backup is checked by the identity format and a 16-bit hash, so about one wrong candidate in 2^38 also matches. Use --keep-guessing to continue after a hit, and confirm a recovered password before relying on it.";
}

typedef struct pbkdf2_sha256_tmp
{
  u32  ipad[8];
  u32  opad[8];

  u32  dgst[8];
  u32  out[8];

} pbkdf2_sha256_tmp_t;

static const char *SIGNATURE_THREEMA = "$threema$*";

#define THREEMA_SALT_LEN  8
#define THREEMA_DATA_LEN 42

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha256_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 4;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_THREEMA;

  token.len[0]     = 10;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 10;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len[2]     = THREEMA_SALT_LEN * 2;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[3]     = THREEMA_DATA_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // Threema uses 100000. The count is in the line so that a test can use fewer.

  const u64 iter = hc_strtoull ((const char *) token.buf[1], NULL, 10);

  if (iter < 1)          return (PARSER_SALT_ITERATION);
  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) (iter - 1);

  salt->salt_len = hex_decode (token.buf[2], token.len[2], (u8 *) salt->salt_buf);

  // the encrypted identity, private key and hash go into salt_buf_pc, so two backups never share
  // a salt. The kernel reads them as little-endian words, as XSalsa20 produces its keystream.

  salt->salt_len_pc = hex_decode (token.buf[3], token.len[3], (u8 *) salt->salt_buf_pc);

  // the encrypted 16-bit hash, bytes 40 and 41, as a little-endian word

  const u8 *data = (const u8 *) salt->salt_buf_pc;

  digest[0] = ((u32) data[40] << 0)
            | ((u32) data[41] << 8);
  digest[1] = 0;
  digest[2] = 0;
  digest[3] = 0;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  char salt_hex[(THREEMA_SALT_LEN * 2) + 1];
  char data_hex[(THREEMA_DATA_LEN * 2) + 1];

  const int salt_hex_len = hex_encode ((const u8 *) salt->salt_buf,    THREEMA_SALT_LEN, (u8 *) salt_hex);
  const int data_hex_len = hex_encode ((const u8 *) salt->salt_buf_pc, THREEMA_DATA_LEN, (u8 *) data_hex);

  salt_hex[salt_hex_len] = 0;
  data_hex[data_hex_len] = 0;

  const int line_len = snprintf (line_buf, line_size, "%s%u*%s*%s",
    SIGNATURE_THREEMA,
    salt->salt_iter + 1,
    salt_hex,
    data_hex);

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
