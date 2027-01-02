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
#include "emu_inc_hash_md5.h"
#include "argon2_common.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_MESSAGING;
static const char *HASH_NAME      = "Telegram Desktop >= v7.3.0 (Argon2id)";
static const u64   KERN_TYPE      = 51900;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_DIMY_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_MP_MULTI_DISABLE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$telegram$3*8*65536*1*1c54b2020398ec8597e1c7677c468d1c7def85c86a56cd048c0990042d51e16b*0a24293d98b38f789d294c02481833cd9d0471eb8cfdca17c681acf647451af465b5bfde1eb1dc913b896ac09bec66316ac551281c48fcdb5eed053d92ef2bcbcfac19b29fd19cf37b924cfd8feff464d033158f956e8d44fbc406de64a5da69198f96cc2f9c780eb4e7ac3023310d59aff9f5f9bb124cf294de7aca8edb056446d86e0c918b9bdb0ed877802212a0ff545e5282febf240c284ad612bf93b2a805a2a29676383d77dec247856868deea315a04d8d21c7afed06c46ba6c262aa693f2345fe40fc749fa9ef066d6b1dd8a4165149a5d0c5a83d230455289adc7b9a8c08cd374692f0a52af5907c17d62e356437ed5878b983c980b8adb04aac38bc4d71ba3198c72fa24d46ca290a0a2c5c05dc6f612c2541572bb63ee981b5fb1";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/telegram2hashcat.py to extract the hash of the local passcode from the file key_datas in the folder tdata of Telegram Desktop. The tool prints a hash for mode 24500 if a version before 7.3.0 wrote the file.";
}

#define TELEGRAM_SALT_LEN 32
#define TELEGRAM_DATA_LEN 288

#define TELEGRAM_ARGON2_T_MAX 0xffff
#define TELEGRAM_ARGON2_M_MAX 4194304
#define TELEGRAM_ARGON2_P_MAX 32

typedef struct telegram
{
  u32 data[TELEGRAM_DATA_LEN / 4];

} telegram_t;

// this must exist so that argon2_common.c can work with correct sizes

typedef struct merged_options
{
  argon2_options_t argon2_options;

  telegram_t telegram;

} merged_options_t;

#include "argon2_common.c"

static const char *SIGNATURE_TELEGRAM = "$telegram$3";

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

  telegram_t *telegram = &merged_options->telegram;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 6;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_TELEGRAM;

  token.sep[0]     = '*';
  token.len[0]     = 11;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // argon2id t, m in KiB, p

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 5;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 7;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 2;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // salt, message key and encrypted local key

  token.sep[4]     = '*';
  token.len[4]     = TELEGRAM_SALT_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[5]     = TELEGRAM_DATA_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // a leading zero would not survive hash_encode ()

  if ((token.len[1] > 1) && (token.buf[1][0] == '0')) return (PARSER_SALT_ITERATION);
  if ((token.len[2] > 1) && (token.buf[2][0] == '0')) return (PARSER_SALT_VALUE);
  if ((token.len[3] > 1) && (token.buf[3][0] == '0')) return (PARSER_SALT_VALUE);

  // Telegram Desktop writes t 8, 65536 KiB and one lane, or t 4 in the 32 bit build for Windows

  const u64 t_cost = hc_strtoull ((const char *) token.buf[1], NULL, 10);
  const u64 m_cost = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u64 p_cost = hc_strtoull ((const char *) token.buf[3], NULL, 10);

  if (t_cost < 1)                     return (PARSER_SALT_ITERATION);
  if (t_cost > TELEGRAM_ARGON2_T_MAX) return (PARSER_SALT_ITERATION);

  if (p_cost < 1)                     return (PARSER_SALT_VALUE);
  if (p_cost > TELEGRAM_ARGON2_P_MAX) return (PARSER_SALT_VALUE);

  if (m_cost < (8 * p_cost))          return (PARSER_SALT_VALUE);
  if (m_cost > TELEGRAM_ARGON2_M_MAX) return (PARSER_SALT_VALUE);

  // Argon2id, version 0x13, 256 bytes

  argon2_options->type                = 2;
  argon2_options->version             = 19;
  argon2_options->memory_usage_in_kib = (u32) m_cost;
  argon2_options->iterations          = (u32) t_cost;
  argon2_options->parallelism         = (u32) p_cost;
  argon2_options->digest_len          = 256;

  argon2_options->segment_length     = MAX (2, (argon2_options->memory_usage_in_kib / (ARGON2_SYNC_POINTS * argon2_options->parallelism)));
  argon2_options->lane_length        = argon2_options->segment_length * ARGON2_SYNC_POINTS;
  argon2_options->memory_block_count = argon2_options->lane_length * argon2_options->parallelism;

  salt->salt_len = hex_decode (token.buf[4], token.len[4], (u8 *) salt->salt_buf);

  salt->salt_iter = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_dimy = argon2_options->parallelism;

  hex_decode (token.buf[5], token.len[5], (u8 *) telegram->data);

  // sort_by_salt () never reads the esalt, so m and p go into salt_buf_pc, same as the other Argon2
  // modes. So does the MD5 of the data. The digest is only the message key, and of a hash and a damaged
  // copy of it, one would otherwise be dropped as a duplicate.

  md5_ctx_t md5_ctx;

  md5_init (&md5_ctx);

  md5_update (&md5_ctx, telegram->data, TELEGRAM_DATA_LEN);

  md5_final (&md5_ctx);

  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;
  salt->salt_buf_pc[1] = argon2_options->parallelism;
  salt->salt_buf_pc[2] = md5_ctx.h[0];
  salt->salt_buf_pc[3] = md5_ctx.h[1];
  salt->salt_buf_pc[4] = md5_ctx.h[2];
  salt->salt_buf_pc[5] = md5_ctx.h[3];

  // the message key in the first 16 bytes is part of the SHA1 of the plaintext

  for (u32 i = 0; i < TELEGRAM_DATA_LEN / 4; i++) telegram->data[i] = byte_swap_32 (telegram->data[i]);

  digest[0] = telegram->data[0];
  digest[1] = telegram->data[1];
  digest[2] = telegram->data[2];
  digest[3] = telegram->data[3];

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const merged_options_t *merged_options = (const merged_options_t *) esalt_buf;

  const argon2_options_t *argon2_options = &merged_options->argon2_options;

  const telegram_t *telegram = &merged_options->telegram;

  u32 data[TELEGRAM_DATA_LEN / 4];

  for (u32 i = 0; i < TELEGRAM_DATA_LEN / 4; i++) data[i] = byte_swap_32 (telegram->data[i]);

  // hex_encode writes no terminator, the zeroes end each string

  char salt_hex[(TELEGRAM_SALT_LEN * 2) + 1] = { 0 };
  char data_hex[(TELEGRAM_DATA_LEN * 2) + 1] = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, TELEGRAM_SALT_LEN, (u8 *) salt_hex);
  hex_encode ((const u8 *) data,           TELEGRAM_DATA_LEN, (u8 *) data_hex);

  const int line_len = snprintf (line_buf, line_size, "%s*%u*%u*%u*%s*%s",
    SIGNATURE_TELEGRAM,
    argon2_options->iterations,
    argon2_options->memory_usage_in_kib,
    argon2_options->parallelism,
    salt_hex,
    data_hex);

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
