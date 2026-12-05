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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_FBE;
static const char *HASH_NAME      = "OpenSSL enc (AES-CBC, PBKDF2-HMAC-SHA256)";
static const u64   KERN_TYPE      = 2310;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$openssl-pbkdf2$0$2$10000$8$8f27a82e7c38f7cb$b758cd41fa1284ba819440c50a992e926546806569fac48b8de674da4e983164$0$48$5f60d1695bb0f9f4619a2eff919fb350b758cd41fa1284ba819440c50a992e926546806569fac48b8de674da4e983164$1$hashcat";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "Use tools/openssl2hashcat.py with --pbkdf2 or --iter to extract the hash, and tools/samourai2hashcat.py for a Samourai Wallet or Ashigaru backup. The file does not record the iteration count, the digest or the salt length, so give the ones it was written with: openssl enc -pbkdf2 alone means 10000 iterations of SHA-256 and an 8 byte salt. As with hash-mode 2300, a line that checks only the padding is refused: pass -p with at least 5 bytes of text the file is known to contain, or -a with a minimum share of printable ASCII";
}

// The esalt, the end of the line and the false positive limits are shared with mode 2300 through
// openssl_enc_common.c.

#include "openssl_enc_common.c"

// OpenSSL 3.2 and later write a salt of up to 16 bytes with -saltlen, and -nosalt leaves an empty salt

#define OPENSSL_ENC_PBKDF2_SALT_MAX 16

// must stay identical to openssl_enc_pbkdf2_t in OpenCL/inc_openssl_enc.h

typedef struct openssl_enc_pbkdf2
{
  openssl_enc_t enc;

  u32 salt_len;
  u32 salt[OPENSSL_ENC_PBKDF2_SALT_MAX / 4];

} openssl_enc_pbkdf2_t;

// must stay identical to pbkdf2_sha256_state_t in OpenCL/inc_pbkdf2.h

typedef struct pbkdf2_sha256_state
{
  u32 ipad[8];
  u32 opad[8];

  u32 dgst[2 * 8];
  u32 out[2 * 8];

} pbkdf2_sha256_state_t;

static const char *SIGNATURE_OPENSSL_ENC_PBKDF2 = "$openssl-pbkdf2$";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (openssl_enc_pbkdf2_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha256_state_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  openssl_enc_pbkdf2_t *openssl_enc_pbkdf2 = (openssl_enc_pbkdf2_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  /**
   * $openssl-pbkdf2$C$M$ITER$SALTLEN$SALT$LAST$I$[DLEN$DATA$]KPA[$KPT]
   *
   * The fields of hash-mode 2300 with the iteration count added and a salt of any length openssl
   * enc writes. The file stores none of C, M, ITER and SALTLEN. SALTLEN is 0 for a file written
   * with -nosalt, which has no Salted__ header. A salted file has 8 bytes unless it was written with
   * -saltlen, and of the lengths 1 to 16 only one leaves its ciphertext a whole number of AES blocks.
   */

  token.token_cnt  = 9;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_OPENSSL_ENC_PBKDF2;

  // signature
  token.len[0]     = 16;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // cipher
  token.sep[1]     = '$';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // md, the PBKDF2 PRF
  token.sep[2]     = '$';
  token.len[2]     = 1;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // iterations
  token.sep[3]     = '$';
  token.len_min[3] = 1;
  token.len_max[3] = 10;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // salt length
  token.sep[4]     = '$';
  token.len_min[4] = 1;
  token.len_max[4] = 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // salt, empty for a file written with -nosalt
  token.sep[5]     = '$';
  token.len_min[5] = 0;
  token.len_max[5] = OPENSSL_ENC_PBKDF2_SALT_MAX * 2;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // LAST$I$[DLEN$DATA$]KPA[$KPT]
  openssl_enc_token_tail (&token, 6);

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  const u32 cipher = hc_strtoul ((const char *) token.buf[1], NULL, 10);

  if (cipher > OPENSSL_ENC_CIPHER_AES128) return (PARSER_CIPHER);

  // the md codes are those of 2300, and only SHA-256, the default of openssl enc, is implemented

  const u32 md = hc_strtoul ((const char *) token.buf[2], NULL, 10);

  if (md != OPENSSL_ENC_MD_SHA256) return (PARSER_HASH_VALUE);

  // A count of 0 is refused here. What openssl enc makes of -iter 0 depends on its version and on
  // where -pbkdf2 stands, so tools/openssl2hashcat.py asks for the count that ran instead.
  // hc_strtoul () casts to u32, so a ten digit count is read as 64 bit to keep it from wrapping
  // into one the bound accepts.

  const u64 iterations = hc_strtoull ((const char *) token.buf[3], NULL, 10);

  if (iterations == 0)         return (PARSER_SALT_ITERATION);
  if (iterations > UINT32_MAX) return (PARSER_SALT_ITERATION);

  const u32 salt_len = hc_strtoul ((const char *) token.buf[4], NULL, 10);

  if (salt_len > OPENSSL_ENC_PBKDF2_SALT_MAX) return (PARSER_SALT_LENGTH);

  if (token.len[5] != (int) (salt_len * 2)) return (PARSER_SALT_LENGTH);

  const int rc_tail = openssl_enc_decode_tail (&openssl_enc_pbkdf2->enc, cipher, md, &token, 6);

  if (rc_tail != PARSER_OK) return (rc_tail);

  // the salt goes to PBKDF2, and the 8 byte salt of 2300 in the shared part stays unused

  openssl_enc_pbkdf2->salt_len = salt_len;

  memset (openssl_enc_pbkdf2->salt, 0, sizeof (openssl_enc_pbkdf2->salt));

  hex_decode (token.buf[5], salt_len * 2, (u8 *) openssl_enc_pbkdf2->salt);

  // the first PBKDF2 iteration is the init kernel's

  salt->salt_iter = (u32) (iterations - 1);

  // The salt length goes in at the end as well, so that two guesses at the -saltlen of one file stay
  // apart. The iteration count keeps two guesses at -iter apart through salt_iter.

  memcpy (salt->salt_buf, openssl_enc_pbkdf2->salt, salt_len);

  salt->salt_len = salt_len;

  openssl_enc_salt_tail (salt, &openssl_enc_pbkdf2->enc);

  u8 *salt_ptr = (u8 *) salt->salt_buf;

  salt_ptr[salt->salt_len] = (u8) salt_len;

  salt->salt_len += 1;

  openssl_enc_digest (digest, &openssl_enc_pbkdf2->enc);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const openssl_enc_pbkdf2_t *openssl_enc_pbkdf2 = (const openssl_enc_pbkdf2_t *) esalt_buf;

  const openssl_enc_t *openssl_enc = &openssl_enc_pbkdf2->enc;

  int line_len = 0;

  line_len += snprintf (line_buf + line_len, line_size - line_len, "%s%u$%u$%u$%u$", SIGNATURE_OPENSSL_ENC_PBKDF2, openssl_enc->cipher, openssl_enc->md, salt->salt_iter + 1, openssl_enc_pbkdf2->salt_len);

  line_len += hex_encode ((const u8 *) openssl_enc_pbkdf2->salt, openssl_enc_pbkdf2->salt_len, (u8 *) line_buf + line_len);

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
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
