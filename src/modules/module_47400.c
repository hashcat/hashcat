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
static const char *HASH_NAME      = "BorgBackup 1.x (PBKDF2-HMAC-SHA256, AES-256-CTR, HMAC-SHA256)";
static const u64   KERN_TYPE      = 47400;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$borg$*100000*e1018984d37b043be9390398db987a5194bb0b4ecd8b34b9fc8ebc92d4767ab7*3e63300e26761b22fa2567d493fcc6049978107139f1fba0a09b0da53d6e97c6*2d5cf843d8be1e419f93982a11916175a98c789661b3f4d61c25f9134570b0b8d3bab3f6a78fd8a30e70f2d6417f7aca754236748d63e0a6559207f2186df16d213802faa0a8f14fc9216a2d603d01c70266e43f2d6e8b99baddb326af7a2776806af93ee301a484a3a0909f590ca70ebb031cc587d2dc4ef397a4b9c71bfd976c990b292c1da75a3577d3381b7b0aefeb3a390d0e8dace5c0986e4bf904b3e31729d03271a9018fad3eb4ff96da666fdf3154b9f87698e1deef0afa41a6720cf8d0d2a07a499f66caf6d52c9642e037c297c8c84baa868d6179e21bd542";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/borg2hashcat.py to extract the hash from a borg keyfile or a repository config file";
}

// The encrypted data is a msgpack Key map. Borg 1.x writes at most 414 bytes of it (BLAKE2b keys,
// whose id_key and enc_hmac_key are 128 bytes each, plus tam_required). 512 leaves headroom and
// keeps every counter block inside the buffer the kernel walks.

#define BORG_SALT_LEN  32
#define BORG_HASH_LEN  32
#define BORG_DATA_MAX 512

typedef struct pbkdf2_sha256_tmp
{
  u32 ipad[8];
  u32 opad[8];

  u32 dgst[8];
  u32 out[8];

} pbkdf2_sha256_tmp_t;

typedef struct borg
{
  u32 data_buf[BORG_DATA_MAX / 4];
  u32 data_len;

} borg_t;

static const char *SIGNATURE_BORG = "$borg$";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (borg_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha256_tmp_t);

  return tmp_size;
}

static i32 module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, const i32 line_len)
{
  u32 *digest = (u32 *) digest_buf;

  borg_t *borg = (borg_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 5;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_BORG;

  token.sep[0]     = '*';
  token.len[0]     = 6;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 10;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len[2]     = BORG_SALT_LEN * 2;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[3]     = '*';
  token.len[3]     = BORG_HASH_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len_min[4] = 2;
  token.len_max[4] = BORG_DATA_MAX * 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const i32 rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // iterations

  const u64 iter = hc_strtoull ((const char *) token.buf[1], NULL, 10);

  if (iter < 1)          return (PARSER_SALT_ITERATION);
  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) iter - 1;

  // The PBKDF2 salt fills salt_buf[0..7], in byte order for sha256_hmac_update_global_swap, and
  // salt_len covers only those 32 bytes. The hash and the data length go in after it, so two
  // lines that differ in either never share a salt_t. The kernel reads the esalt of the first
  // digest of a salt only.

  const u8 *salt_pos = token.buf[2];

  for (u32 i = 0; i < BORG_SALT_LEN / 4; i++)
  {
    salt->salt_buf[i] = hex_to_u32 (salt_pos + (i * 8));
  }

  salt->salt_len = BORG_SALT_LEN;

  // hash: big-endian words, the order the kernel's SHA-256 state is in

  const u8 *hash_pos = token.buf[3];

  for (u32 i = 0; i < BORG_HASH_LEN / 4; i++)
  {
    digest[i] = byte_swap_32 (hex_to_u32 (hash_pos + (i * 8)));

    salt->salt_buf[(BORG_SALT_LEN / 4) + i] = digest[i];
  }

  // data: kept in byte order, the kernel swaps each word when it decrypts it

  const u8 *data_pos = token.buf[4];

  const i32 data_hex_len = token.len[4];

  if ((data_hex_len % 2) == 1) return (PARSER_HASH_LENGTH);

  memset (borg->data_buf, 0, sizeof (borg->data_buf));

  const i32 data_len = hex_decode (data_pos, data_hex_len, (u8 *) borg->data_buf);

  if (data_len < 1)             return (PARSER_HASH_LENGTH);
  if (data_len > BORG_DATA_MAX) return (PARSER_HASH_LENGTH);

  borg->data_len = (u32) data_len;

  salt->salt_buf[(BORG_SALT_LEN / 4) + (BORG_HASH_LEN / 4)] = borg->data_len;

  return (PARSER_OK);
}

static i32 module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, const i32 line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const borg_t *borg = (const borg_t *) esalt_buf;

  u8 salt_hex[(BORG_SALT_LEN * 2) + 1];

  for (u32 i = 0; i < BORG_SALT_LEN / 4; i++)
  {
    u32_to_hex (salt->salt_buf[i], salt_hex + (i * 8));
  }

  salt_hex[BORG_SALT_LEN * 2] = 0;

  u8 hash_hex[(BORG_HASH_LEN * 2) + 1];

  for (u32 i = 0; i < BORG_HASH_LEN / 4; i++)
  {
    u32_to_hex (byte_swap_32 (digest[i]), hash_hex + (i * 8));
  }

  hash_hex[BORG_HASH_LEN * 2] = 0;

  u8 data_hex[(BORG_DATA_MAX * 2) + 1];

  const i32 data_hex_len = hex_encode ((const u8 *) borg->data_buf, (const i32) borg->data_len, data_hex);

  data_hex[data_hex_len] = 0;

  const i32 line_len = snprintf (line_buf, line_size, "%s*%u*%s*%s*%s",
    SIGNATURE_BORG,
    salt->salt_iter + 1,
    (const char *) salt_hex,
    (const char *) hash_hex,
    (const char *) data_hex);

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
