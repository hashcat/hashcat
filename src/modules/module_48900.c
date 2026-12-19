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
static const u32   DGST_SIZE      = DGST_SIZE_4_8;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_DOCUMENTS;
static const char *HASH_NAME      = "Evernote Encrypted Note Text (PBKDF2-HMAC-SHA256, AES-128-CBC, HMAC-SHA256)";
static const u64   KERN_TYPE      = 48900;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$evernote$*0*50000*638c0c2b8d11c19ce980d8f07ee1ba7f*def0ba76ec8a7207d0f9ad8203e2047b*89fb0a635c8117fa710f35126cac9c72*0746c507fabae444ec6d1dbfbfb832f887c9aa2abbf12e913e45f10f15e1efb6*29bc2fbd94ad949397e62df684a5804eb00e283c66617d78e48d413ba0418cc8";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/evernote2hashcat.py to extract the hashes from an Evernote export (.enex) or a note body. It takes the AES format Evernote writes, not the older RC2 format. A long encrypted selection gives a long hash line, so load the hashes from a file rather than the command line. Each hash takes 256 KiB of host memory and 256 KiB of device memory, however short the text, so a list of thousands of hashes may have to be split into several runs.";
}

typedef struct pbkdf2_sha256_tmp
{
  u32  ipad[8];
  u32  opad[8];

  u32  dgst[8];
  u32  out[8];

} pbkdf2_sha256_tmp_t;

// Every candidate hashes the whole body in the comp kernel, in one launch. At 256 KiB that is about
// 4100 SHA-256 blocks, two loop launches at 1024 loops. A note can hold up to about 3.75 MiB.

#define CT_LEN_MAX 262144

// ENC0, salt, HMAC salt and IV, the part of the HMAC input in front of the ciphertext

#define EVERNOTE_HEADER_LEN 52
#define EVERNOTE_SALT_LEN   16
#define EVERNOTE_IV_LEN     16
#define EVERNOTE_MAC_LEN    32

#define BODY_LEN_MAX (EVERNOTE_HEADER_LEN + CT_LEN_MAX)

// hash_encode () is called with HCBUFSIZ_LARGE, which holds the longest line

#if ((BODY_LEN_MAX * 2) + 256) > HCBUFSIZ_LARGE
#error "CT_LEN_MAX is too large for a hash line in HCBUFSIZ_LARGE"
#endif

typedef struct evernote
{
  u32 body[(BODY_LEN_MAX + 3) / 4];
  u32 body_len;

} evernote_t;

static const char *SIGNATURE_EVERNOTE = "$evernote$*";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (evernote_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha256_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  evernote_t *evernote = (evernote_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 8;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_EVERNOTE;

  token.len[0]     = 11;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // the digit of the ENC0 header, the only AES format there is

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
  token.len[3]     = EVERNOTE_SALT_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[4]     = '*';
  token.len[4]     = EVERNOTE_SALT_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[5]     = '*';
  token.len[5]     = EVERNOTE_IV_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // AES-128-CBC with PKCS#7 padding, so whole blocks and at least one

  token.sep[6]     = '*';
  token.len_min[6] = 32;
  token.len_max[6] = CT_LEN_MAX * 2;
  token.attr[6]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[7]     = EVERNOTE_MAC_LEN * 2;
  token.attr[7]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if ((token.len[6] % 32) != 0) return (PARSER_HASH_LENGTH);

  if (token.buf[1][0] != '0') return (PARSER_SIGNATURE_UNMATCHED);

  // a leading zero would not survive hash_encode ()

  if ((token.len[2] > 1) && (token.buf[2][0] == '0')) return (PARSER_SALT_ITERATION);

  // iterations, 50000 in every writer

  const u64 iter = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  if (iter < 1) return (PARSER_SALT_ITERATION);

  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) (iter - 1);

  // only the HMAC key is derived, so its salt is the PBKDF2 salt

  salt->salt_len = hex_decode (token.buf[4], token.len[4], (u8 *) salt->salt_buf);

  // the HMAC input is the blob up to the HMAC: ENC0, salt, HMAC salt, IV and ciphertext

  u8 *body = (u8 *) evernote->body;

  body[0] = 'E';
  body[1] = 'N';
  body[2] = 'C';
  body[3] = '0';

  hex_decode (token.buf[3], token.len[3], body + 4);

  memcpy (body + 4 + EVERNOTE_SALT_LEN, salt->salt_buf, EVERNOTE_SALT_LEN);

  hex_decode (token.buf[5], token.len[5], body + 4 + (EVERNOTE_SALT_LEN * 2));

  const u32 ct_len = hex_decode (token.buf[6], token.len[6], body + EVERNOTE_HEADER_LEN);

  evernote->body_len = EVERNOTE_HEADER_LEN + ct_len;

  hex_decode (token.buf[7], token.len[7], (u8 *) digest);

  // the kernel hashes big-endian words

  const u32 body_words = (evernote->body_len + 3) / 4;

  for (u32 i = 0; i < body_words; i++) evernote->body[i] = byte_swap_32 (evernote->body[i]);

  for (u32 i = 0; i < 8; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const evernote_t *evernote = (const evernote_t *) esalt_buf;

  u32 head[EVERNOTE_HEADER_LEN / 4];
  u32 mac[8];

  for (u32 i = 0; i < (EVERNOTE_HEADER_LEN / 4); i++) head[i] = byte_swap_32 (evernote->body[i]);

  for (u32 i = 0; i < 8; i++) mac[i] = byte_swap_32 (digest[i]);

  const u8 *head_ptr = (const u8 *) head;

  char salt_hex[(EVERNOTE_SALT_LEN * 2) + 1]  = { 0 };
  char hsalt_hex[(EVERNOTE_SALT_LEN * 2) + 1] = { 0 };
  char iv_hex[(EVERNOTE_IV_LEN * 2) + 1]      = { 0 };
  char mac_hex[(EVERNOTE_MAC_LEN * 2) + 1]    = { 0 };

  hex_encode (head_ptr + 4 + (EVERNOTE_SALT_LEN * 0), EVERNOTE_SALT_LEN, (u8 *) salt_hex);
  hex_encode (head_ptr + 4 + (EVERNOTE_SALT_LEN * 1), EVERNOTE_SALT_LEN, (u8 *) hsalt_hex);
  hex_encode (head_ptr + 4 + (EVERNOTE_SALT_LEN * 2), EVERNOTE_IV_LEN,   (u8 *) iv_hex);
  hex_encode ((const u8 *) mac,                       EVERNOTE_MAC_LEN,  (u8 *) mac_hex);

  int line_len = snprintf (line_buf, line_size, "%s0*%u*%s*%s*%s*",
    SIGNATURE_EVERNOTE,
    salt->salt_iter + 1,
    salt_hex,
    hsalt_hex,
    iv_hex);

  // the ciphertext can be 256 KiB, so it goes straight into the line instead of a stack copy

  const u32 ct_len = evernote->body_len - EVERNOTE_HEADER_LEN;

  const int room = line_size - line_len - 1 - (EVERNOTE_MAC_LEN * 2) - 1;

  // no partial line, which would reach the potfile as a different hash

  if ((int) (ct_len * 2) > room)
  {
    line_buf[0] = 0;

    return 0;
  }

  u8 *ct_hex = (u8 *) line_buf + line_len;

  for (u32 i = 0; i < ct_len; i++)
  {
    const u32 pos = EVERNOTE_HEADER_LEN + i;

    const u32 shift = 24 - ((pos % 4) * 8);

    const u8 b = (const u8) (evernote->body[pos / 4] >> shift);

    u8_to_hex (b, ct_hex + (i * 2));
  }

  line_len += ct_len * 2;

  line_len += snprintf (line_buf + line_len, line_size - line_len, "*%s", mac_hex);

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
