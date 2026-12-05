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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_FBE;
static const char *HASH_NAME      = "OpenSSL enc (AES-CBC, EVP_BytesToKey)";
static const u64   KERN_TYPE      = 2300;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_COMBI_PURE_SWAP;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$openssl$0$2$8$104b209a894f6f85$b0fd3c6fa26babf573a66d28d887c3763d8486dc95789d108e681e8c1943d5ef$0$64$b02c988ebdb3ab5fd68a946d97e5e13bc451abfcc9af6a383398c499ca894175b0fd3c6fa26babf573a66d28d887c3763d8486dc95789d108e681e8c1943d5ef$1$hashcat";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "Use tools/openssl2hashcat.py to extract the hash. A line that checks only the padding is refused, because the padding alone lets one wrong password in 255 through: pass -p with at least 5 bytes of text the file is known to contain, or -a with a minimum share of printable ASCII. The share a line needs falls as it carries more data, from 85 percent at 48 bytes to 55 percent at 256, and a line carrying less than 48 bytes cannot use -a at all. Files written with -pbkdf2 or -iter take hash-mode 2310 instead";
}

// The esalt, the end of the line and the false positive limits are shared with mode 2310 through
// openssl_enc_common.c.

#include "openssl_enc_common.c"

static const char *SIGNATURE_OPENSSL_ENC = "$openssl$";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (openssl_enc_t);

  return esalt_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  openssl_enc_t *openssl_enc = (openssl_enc_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 8;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_OPENSSL_ENC;

  // signature
  token.len[0]     = 9;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // cipher
  token.sep[1]     = '$';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // md
  token.sep[2]     = '$';
  token.len[2]     = 1;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // salt length
  token.sep[3]     = '$';
  token.len_min[3] = 1;
  token.len_max[3] = 2;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // salt
  token.sep[4]     = '$';
  token.len[4]     = 16;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // LAST$I$[DLEN$DATA$]KPA[$KPT]
  openssl_enc_token_tail (&token, 5);

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  const u32 cipher = hc_strtoul ((const char *) token.buf[1], NULL, 10);

  if (cipher > OPENSSL_ENC_CIPHER_AES128) return (PARSER_CIPHER);

  const u32 md = hc_strtoul ((const char *) token.buf[2], NULL, 10);

  if (md > OPENSSL_ENC_MD_SHA256) return (PARSER_HASH_VALUE);

  // EVP_BytesToKey always reads 8 salt bytes

  const u32 salt_len = hc_strtoul ((const char *) token.buf[3], NULL, 10);

  if (salt_len != 8) return (PARSER_SALT_LENGTH);

  const int rc_tail = openssl_enc_decode_tail (openssl_enc, cipher, md, &token, 5);

  if (rc_tail != PARSER_OK) return (rc_tail);

  hex_decode (token.buf[4], 16, (u8 *) openssl_enc->salt);

  memcpy (salt->salt_buf, openssl_enc->salt, 8);

  salt->salt_len = 8;

  openssl_enc_salt_tail (salt, openssl_enc);

  openssl_enc_digest (digest, openssl_enc);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const openssl_enc_t *openssl_enc = (const openssl_enc_t *) esalt_buf;

  int line_len = 0;

  line_len += snprintf (line_buf + line_len, line_size - line_len, "%s%u$%u$8$", SIGNATURE_OPENSSL_ENC, openssl_enc->cipher, openssl_enc->md);

  line_len += hex_encode ((const u8 *) openssl_enc->salt, 8, (u8 *) line_buf + line_len);

  line_buf[line_len++] = '$';

  line_len = openssl_enc_encode_tail (openssl_enc, line_buf, line_len, line_size);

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
