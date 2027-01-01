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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_CRYPTOCURRENCY_WALLET;
static const char *HASH_NAME      = "Keplr Wallet (scrypt, SHA256)";
static const u64   KERN_TYPE      = 51600;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MP_MULTI_DISABLE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_LOOP_PREPARE_CHUNKED
                                  | OPTS_TYPE_NATIVE_THREADS
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u64   KERN_BITS      = KERN_BIT_LOOP_PREPARE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$keplr$scrypt*131072*8*1*5486739556e48531d8f4adc90a4655540a899dc7bbd0994c5686d8d2d404f507*0582d5dfe0445317344cb8f41f63ef8ef332862507ca96393b37a4c8265c12335a8c5a0321fa5188180c8b5efea620fa9f351db4e55f1b7973e0e1ee4b958644794dc121082ffc818f2f8c6fc7*9814d50387190ec368f39a3e7b471e9e7a3134dc5d4ec5ab0948d43b08de54f3";

#include "hooks_common.c"

static u64 module_kern_bits (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return KERN_BITS;
}

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/keplr2hashcat.py to extract the hash from the storage folder of the Keplr browser extension. Every hash of one run needs the same scrypt settings. A wallet that also gives a hash for mode 51700 is attacked much faster there.";
}

// What the MAC covers after the second half of the key. In a wallet with keys this is the encrypted
// mnemonic or private key, up to a few hundred bytes. Hardware wallets store a list of public keys.

#define KEPLR_DATA_MAX 4096

typedef struct keplr
{
  u32 data[KEPLR_DATA_MAX / 4];
  u32 data_len;

} keplr_t;

static const char *SIGNATURE_KEPLR = "$keplr$scrypt*";

static const u32 SCRYPT_THREADS = 32;

#include "scrypt_common.c"

#define KEPLR_SALT_LEN 32
#define KEPLR_MAC_LEN  32

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (keplr_t);

  return esalt_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  keplr_t *keplr = (keplr_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 7;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_KEPLR;

  token.len[0]     = 14;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // scrypt N, r and p

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 10;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 6;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 6;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len[4]     = KEPLR_SALT_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the bytes the MAC covers, then the MAC

  token.sep[5]     = '*';
  token.len_min[5] = 2;
  token.len_max[5] = KEPLR_DATA_MAX * 2;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[6]     = KEPLR_MAC_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // the numbers must print back to the same digits

  if (token.buf[1][0] == '0') return (PARSER_SALT_VALUE);
  if (token.buf[2][0] == '0') return (PARSER_SALT_VALUE);
  if (token.buf[3][0] == '0') return (PARSER_SALT_VALUE);

  const u64 scrypt_N = hc_strtoull ((const char *) token.buf[1], NULL, 10);
  const u64 scrypt_r = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u64 scrypt_p = hc_strtoull ((const char *) token.buf[3], NULL, 10);

  // the kernel picks a V element with N - 1 as a mask, so N has to be a power of two

  if (scrypt_N < 2) return (PARSER_SALT_VALUE);

  if (scrypt_N > 0x80000000) return (PARSER_SALT_VALUE);

  if ((scrypt_N & (scrypt_N - 1)) != 0) return (PARSER_SALT_VALUE);

  if ((token.len[5] % 2) != 0) return (PARSER_SALT_LENGTH);

  salt->scrypt_N = (u32) scrypt_N;
  salt->scrypt_r = (u32) scrypt_r;
  salt->scrypt_p = (u32) scrypt_p;

  salt->salt_iter    = salt->scrypt_N;
  salt->salt_repeats = salt->scrypt_p - 1;

  hex_decode (token.buf[4], token.len[4], (u8 *) salt->salt_buf);

  salt->salt_len = KEPLR_SALT_LEN;

  hex_decode (token.buf[5], token.len[5], (u8 *) keplr->data);

  keplr->data_len = token.len[5] / 2;

  const u32 data_words = (keplr->data_len + 3) / 4;

  for (u32 i = 0; i < data_words; i++) keplr->data[i] = byte_swap_32 (keplr->data[i]);

  hex_decode (token.buf[6], token.len[6], (u8 *) digest);

  for (u32 i = 0; i < 8; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const keplr_t *keplr = (const keplr_t *) esalt_buf;

  u32 data[KEPLR_DATA_MAX / 4];

  const u32 data_words = (keplr->data_len + 3) / 4;

  for (u32 i = 0; i < data_words; i++) data[i] = byte_swap_32 (keplr->data[i]);

  u32 mac[KEPLR_MAC_LEN / 4];

  for (u32 i = 0; i < 8; i++) mac[i] = byte_swap_32 (digest[i]);

  char salt_hex[(KEPLR_SALT_LEN * 2) + 1] = { 0 };
  char data_hex[(KEPLR_DATA_MAX * 2) + 1] = { 0 };
  char mac_hex[(KEPLR_MAC_LEN * 2) + 1]   = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len,  (u8 *) salt_hex);
  hex_encode ((const u8 *) data,           keplr->data_len, (u8 *) data_hex);
  hex_encode ((const u8 *) mac,            KEPLR_MAC_LEN,   (u8 *) mac_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%u*%u*%s*%s*%s",
    SIGNATURE_KEPLR,
    salt->scrypt_N,
    salt->scrypt_r,
    salt->scrypt_p,
    salt_hex,
    data_hex,
    mac_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_benchmark_cost           = scrypt_module_benchmark_cost;
  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_extra_buffer_size        = scrypt_module_extra_buffer_size;
  module_ctx->module_extra_tmp_size           = scrypt_module_extra_tmp_size;
  module_ctx->module_extra_tuningdb_block     = scrypt_module_extra_tuningdb_block;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_jit_build_options        = scrypt_module_jit_build_options;
  module_ctx->module_kernel_accel_max         = scrypt_module_kernel_accel_max;
  module_ctx->module_kernel_loops_max         = scrypt_module_kernel_loops_max;
  module_ctx->module_kernel_loops_min         = scrypt_module_kernel_loops_min;
  module_ctx->module_kernel_threads_max       = scrypt_module_kernel_threads_max;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_register_options         = scrypt_module_register_options;
  module_ctx->module_tmp_size                 = scrypt_module_tmp_size;
  module_ctx->module_tune_variants            = scrypt_module_tune_variants;
  module_ctx->module_usage_notice             = module_usage_notice;
}
