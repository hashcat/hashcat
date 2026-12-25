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
#include "argon2_common.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_8;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "Home Assistant backup (SecureTar v3, Argon2id, BLAKE2b)";
static const u64   KERN_TYPE      = 50600;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_DIMY_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_MP_MULTI_DISABLE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$securetar$*3*8*16384*1*1570a84c12584b6498a533cced7f7152*8066078ec33fe42d114f26a049c2b70d*5541642620d8b601132a8796a7a4b0df5281a1ca177d5e6a48f177508c44129a";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/securetar2hashcat.py to extract the hash from a password-protected Home Assistant backup (.tar) written with SecureTar v3. Since Home Assistant 2025.1 the encryption key is by default a random key of 28 letters and digits, which is out of reach. Only a backup protected with a password the user chose is worth attacking.";
}

#define SECURETAR_SALT_LEN    16
#define SECURETAR_KEY_LEN     32

#define SECURETAR_ARGON2_T_MAX 0xffff
#define SECURETAR_ARGON2_M_MAX 4194304
#define SECURETAR_ARGON2_P_MAX 32

// this must exist so that argon2_common.c can work with correct sizes

typedef struct merged_options
{
  argon2_options_t argon2_options;

} merged_options_t;

#include "argon2_common.c"

static const char *SIGNATURE_SECURETAR = "$securetar$";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (merged_options_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) 4;

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  merged_options_t *merged_options = (merged_options_t *) esalt_buf;

  argon2_options_t *argon2_options = &merged_options->argon2_options;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 8;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_SECURETAR;

  token.sep[0]     = '*';
  token.len[0]     = 11;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // the SecureTar version, only 3 has a password verifier

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // argon2id t, m in KiB, p

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 5;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 7;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len_min[4] = 1;
  token.len_max[4] = 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // root salt, validation salt, validation key

  token.sep[5]     = '*';
  token.len[5]     = SECURETAR_SALT_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[6]     = '*';
  token.len[6]     = SECURETAR_SALT_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[7]     = SECURETAR_KEY_LEN * 2;
  token.attr[7]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if (token.buf[1][0] != '3') return (PARSER_SIGNATURE_UNMATCHED);

  // a leading zero would not survive hash_encode ()

  if ((token.len[2] > 1) && (token.buf[2][0] == '0')) return (PARSER_SALT_ITERATION);
  if ((token.len[3] > 1) && (token.buf[3][0] == '0')) return (PARSER_SALT_VALUE);
  if ((token.len[4] > 1) && (token.buf[4][0] == '0')) return (PARSER_SALT_VALUE);

  // securetar calls libsodium crypto_pwhash with opslimit 8 and memlimit 16 MiB, which is t 8,
  // 16384 KiB and one lane. The file does not store them, the hash line carries them anyway.

  const u64 t_cost = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u64 m_cost = hc_strtoull ((const char *) token.buf[3], NULL, 10);
  const u64 p_cost = hc_strtoull ((const char *) token.buf[4], NULL, 10);

  if (t_cost < 1)                      return (PARSER_SALT_ITERATION);
  if (t_cost > SECURETAR_ARGON2_T_MAX) return (PARSER_SALT_ITERATION);

  if (p_cost < 1)                      return (PARSER_SALT_VALUE);
  if (p_cost > SECURETAR_ARGON2_P_MAX) return (PARSER_SALT_VALUE);

  if (m_cost < (8 * p_cost))           return (PARSER_SALT_VALUE);
  if (m_cost > SECURETAR_ARGON2_M_MAX) return (PARSER_SALT_VALUE);

  // Argon2id, version 0x13, 32 bytes

  argon2_options->type                = 2;
  argon2_options->version             = 19;
  argon2_options->memory_usage_in_kib = (u32) m_cost;
  argon2_options->iterations          = (u32) t_cost;
  argon2_options->parallelism         = (u32) p_cost;
  argon2_options->digest_len          = 32;

  argon2_options->segment_length     = MAX (2, (argon2_options->memory_usage_in_kib / (ARGON2_SYNC_POINTS * argon2_options->parallelism)));
  argon2_options->lane_length        = argon2_options->segment_length * ARGON2_SYNC_POINTS;
  argon2_options->memory_block_count = argon2_options->lane_length * argon2_options->parallelism;

  salt->salt_len = hex_decode (token.buf[5], token.len[5], (u8 *) salt->salt_buf);

  salt->salt_iter = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_dimy = argon2_options->parallelism;

  // sort_by_salt () never reads the esalt, so m and p go into salt_buf_pc, same as the other Argon2
  // modes. The validation salt goes there too, so that two lines that differ only in it are never
  // merged into one salt.

  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;
  salt->salt_buf_pc[1] = argon2_options->parallelism;

  hex_decode (token.buf[6], token.len[6], (u8 *) &salt->salt_buf_pc[2]);

  hex_decode (token.buf[7], token.len[7], (u8 *) digest);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const merged_options_t *merged_options = (const merged_options_t *) esalt_buf;

  const argon2_options_t *argon2_options = &merged_options->argon2_options;

  // hex_encode writes no terminator, the zeroes end each string

  char root_salt_hex[(SECURETAR_SALT_LEN * 2) + 1] = { 0 };
  char val_salt_hex[(SECURETAR_SALT_LEN * 2) + 1]  = { 0 };
  char val_key_hex[(SECURETAR_KEY_LEN * 2) + 1]    = { 0 };

  hex_encode ((const u8 *) salt->salt_buf,        SECURETAR_SALT_LEN, (u8 *) root_salt_hex);
  hex_encode ((const u8 *) &salt->salt_buf_pc[2], SECURETAR_SALT_LEN, (u8 *) val_salt_hex);
  hex_encode ((const u8 *) digest_buf,            SECURETAR_KEY_LEN,  (u8 *) val_key_hex);

  const int line_len = snprintf (line_buf, line_size, "%s*3*%u*%u*%u*%s*%s*%s",
    SIGNATURE_SECURETAR,
    argon2_options->iterations,
    argon2_options->memory_usage_in_kib,
    argon2_options->parallelism,
    root_salt_hex,
    val_salt_hex,
    val_key_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_benchmark_cost          = argon2_module_benchmark_cost;
  module_ctx->module_esalt_size              = module_esalt_size;
  module_ctx->module_extra_buffer_size       = argon2_module_extra_buffer_size;
  module_ctx->module_extra_tuningdb_block    = argon2_module_extra_tuningdb_block;
  module_ctx->module_hash_decode             = module_hash_decode;
  module_ctx->module_hash_encode             = module_hash_encode;
  module_ctx->module_jit_build_options       = argon2_module_jit_build_options;
  module_ctx->module_tmp_size                = module_tmp_size;
  module_ctx->module_usage_notice            = module_usage_notice;
}
