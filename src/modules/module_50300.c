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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "Arq Backup 7 (PBKDF2-HMAC-SHA256, AES-256-CBC, HMAC-SHA256)";
static const u64   KERN_TYPE      = 50300;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$arq$*2*200000*918d67ec5ee1aac8*4e1e0cd10e5065a29490b4fb5905b803*4c46182653ee36d6b8ce2ec1eefb91057d8e4fa86cf76c69e256f11e83c2b62f767c8586718c513f73bdcf28d17e13f3c211db143092ce163122a51d811deabea0f51d9bd0a72b8ec12c24bf79cc06ef05e91ae4df98edbd8e43141e12388080df0b92b89dd61482ecbe217f84e596b7079d8f36006c72d08cbc4a87cfb61f7a*ac2e675e53edffab7a2622fcd3f8b567d8287ef7f3dc41e03e89f65a21aa9dd6";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/arq2hashcat.py to extract the hash from the encryptedkeyset.dat of an Arq 7 backup set, in the folder named by the UUID of the backup set. The encryptionv3.dat of Arq 5 and the encrypted_master_keys.dat of Arq Cloud Backup are mode 50200.";
}

// The HMAC key is bytes 32 to 63 of PBKDF2, so the kernel derives SHA256 block 2 only

typedef struct pbkdf2_sha256_tmp
{
  u32  ipad[8];
  u32  opad[8];

  u32  dgst[8];
  u32  out[8];

} pbkdf2_sha256_tmp_t;

// Arq 7 encrypts a version and three length prefixed 32 byte keys, 128 bytes with the padding, or
// 96 when the HMAC key is empty. The format documentation shows 64 byte keys, which would give 224.
// The cap leaves room for any of them.

#define ARQ_CT_LEN_MAX 1024

#define ARQ_SALT_LEN 8
#define ARQ_IV_LEN   16
#define ARQ_MAC_LEN  32

#define ARQ_PRF_SHA256 2

// the HMAC input, IV || ciphertext

typedef struct arq
{
  u32 data[(ARQ_IV_LEN + ARQ_CT_LEN_MAX) / 4];
  u32 data_len;

} arq_t;

static const char *SIGNATURE_ARQ = "$arq$*";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (arq_t);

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

  arq_t *arq = (arq_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 7;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_ARQ;

  token.len[0]     = 6;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // the PBKDF2 PRF, 1 for HMAC-SHA1 (mode 50200) and 2 for HMAC-SHA256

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
  token.len[3]     = ARQ_SALT_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[4]     = '*';
  token.len[4]     = ARQ_IV_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // AES-256-CBC with PKCS#7 padding, so whole blocks and at least one

  token.sep[5]     = '*';
  token.len_min[5] = 32;
  token.len_max[5] = ARQ_CT_LEN_MAX * 2;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[6]     = ARQ_MAC_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if ((token.len[5] % 32) != 0) return (PARSER_HASH_LENGTH);

  if ((token.buf[1][0] - '0') != ARQ_PRF_SHA256) return (PARSER_SIGNATURE_UNMATCHED);

  // a leading zero would not survive hash_encode ()

  if ((token.len[2] > 1) && (token.buf[2][0] == '0')) return (PARSER_SALT_ITERATION);

  // iterations, 200000 in every writer

  const u64 iter = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  if (iter < 1) return (PARSER_SALT_ITERATION);

  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) (iter - 1);

  salt->salt_len = hex_decode (token.buf[3], token.len[3], (u8 *) salt->salt_buf);

  u8 *data = (u8 *) arq->data;

  hex_decode (token.buf[4], token.len[4], data);

  const u32 ct_len = hex_decode (token.buf[5], token.len[5], data + ARQ_IV_LEN);

  arq->data_len = ARQ_IV_LEN + ct_len;

  hex_decode (token.buf[6], token.len[6], (u8 *) digest);

  // the kernel hashes big-endian words

  const u32 data_words = arq->data_len / 4;

  for (u32 i = 0; i < data_words; i++) arq->data[i] = byte_swap_32 (arq->data[i]);

  for (u32 i = 0; i < 8; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const arq_t *arq = (const arq_t *) esalt_buf;

  u32 data[(ARQ_IV_LEN + ARQ_CT_LEN_MAX) / 4];
  u32 mac[8];

  const u32 data_words = arq->data_len / 4;

  for (u32 i = 0; i < data_words; i++) data[i] = byte_swap_32 (arq->data[i]);

  for (u32 i = 0; i < 8; i++) mac[i] = byte_swap_32 (digest[i]);

  const u8 *data_ptr = (const u8 *) data;

  const u32 ct_len = arq->data_len - ARQ_IV_LEN;

  char salt_hex[(ARQ_SALT_LEN * 2) + 1];
  char iv_hex[(ARQ_IV_LEN * 2) + 1];
  char ct_hex[(ARQ_CT_LEN_MAX * 2) + 1];
  char mac_hex[(ARQ_MAC_LEN * 2) + 1];

  const int salt_hex_len = hex_encode ((const u8 *) salt->salt_buf, salt->salt_len, (u8 *) salt_hex);
  const int iv_hex_len   = hex_encode (data_ptr,                    ARQ_IV_LEN,     (u8 *) iv_hex);
  const int ct_hex_len   = hex_encode (data_ptr + ARQ_IV_LEN,       ct_len,         (u8 *) ct_hex);
  const int mac_hex_len  = hex_encode ((const u8 *) mac,            ARQ_MAC_LEN,    (u8 *) mac_hex);

  salt_hex[salt_hex_len] = 0;
  iv_hex[iv_hex_len]     = 0;
  ct_hex[ct_hex_len]     = 0;
  mac_hex[mac_hex_len]   = 0;

  const int line_len = snprintf (line_buf, line_size, "%s%u*%u*%s*%s*%s*%s",
    SIGNATURE_ARQ,
    ARQ_PRF_SHA256,
    salt->salt_iter + 1,
    salt_hex,
    iv_hex,
    ct_hex,
    mac_hex);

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
