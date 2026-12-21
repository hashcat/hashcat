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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_PASSWORD_MANAGER;
static const char *HASH_NAME      = "Dashlane (Argon2d, AES-256-CBC, HMAC-SHA256)";
static const u64   KERN_TYPE      = 49500;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_DIMY_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_MP_MULTI_DISABLE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$dashlane-argon2d$*3*32768*2*4829b60b1bd10a0433a1dd99711cc81e*2522f659d127d83d929933f1b90ed312*d1d5966bcb2df6473ea70aeb00f063fc505ec39c33d06c22f60a7c9164a03dce*ba572b408ddf121e2439fe58778e58781dac34a32928277594b550806b805802aa4f24d4b31a09cc153a59f71cbe0a5f";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/dashlane-argon2d2hashcat.py to extract the hash from a Dashlane payload, the dashlane-cli database or the browser extension storage. For an account with two-factor authentication at every login (OTP2), the key is derived from the server key followed by the master password, so a candidate has to start with that server key. Mode 34900 covers the legacy KWC3 files.";
}

// Dashlane encrypts every vault item with its own payload, and a whole transaction can reach a few
// KiB. The extractor picks the smallest payload of each user, a local key or a small transaction
// of 16 to 592 bytes in the files seen, so the limit only matters for a payload given by hand.

#define DASHLANE_SALT_MIN 8
#define DASHLANE_SALT_MAX 64
#define DASHLANE_IV_LEN   16
#define DASHLANE_MAC_LEN  32
#define DASHLANE_CT_MAX   16384

#define DASHLANE_ARGON2_P_MAX 32

typedef struct dashlane
{
  u32 data[((DASHLANE_IV_LEN + DASHLANE_CT_MAX) / 4) + 16];
  u32 data_len;

} dashlane_t;

// this must exist so that argon2_common.c can work with correct sizes

typedef struct merged_options
{
  argon2_options_t argon2_options;
  dashlane_t       dashlane;

} merged_options_t;

#include "argon2_common.c"

static const char *SIGNATURE_DASHLANE_ARGON2D = "$dashlane-argon2d$";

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
  dashlane_t       *dashlane       = &merged_options->dashlane;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 8;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_DASHLANE_ARGON2D;

  token.sep[0]     = '*';
  token.len[0]     = 18;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // argon2d t, m in KiB, p

  token.sep[1]     = '*';
  token.len_min[1] = 1;
  token.len_max[1] = 5;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 10;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 2;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len_min[4] = DASHLANE_SALT_MIN * 2;
  token.len_max[4] = DASHLANE_SALT_MAX * 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[5]     = '*';
  token.len[5]     = DASHLANE_IV_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[6]     = '*';
  token.len[6]     = DASHLANE_MAC_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // AES-256-CBC with PKCS#7 padding, so whole blocks and at least one

  token.len_min[7] = 32;
  token.len_max[7] = DASHLANE_CT_MAX * 2;
  token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if ((token.len[4] % 2) != 0) return (PARSER_SALT_LENGTH);

  if ((token.len[7] % 32) != 0) return (PARSER_HASH_LENGTH);

  // a leading zero would not survive hash_encode ()

  if ((token.len[1] > 1) && (token.buf[1][0] == '0')) return (PARSER_SALT_ITERATION);
  if ((token.len[2] > 1) && (token.buf[2][0] == '0')) return (PARSER_SALT_VALUE);
  if ((token.len[3] > 1) && (token.buf[3][0] == '0')) return (PARSER_SALT_VALUE);

  // Dashlane writes t 3, 32768 KiB and 2 lanes, which the hash line carries anyway

  const u64 t_cost = hc_strtoull ((const char *) token.buf[1], NULL, 10);
  const u64 m_cost = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u64 p_cost = hc_strtoull ((const char *) token.buf[3], NULL, 10);

  if (t_cost < 1) return (PARSER_SALT_ITERATION);

  if (p_cost < 1) return (PARSER_SALT_VALUE);

  if (p_cost > DASHLANE_ARGON2_P_MAX) return (PARSER_SALT_VALUE);

  if (m_cost < (8 * p_cost)) return (PARSER_SALT_VALUE);
  if (m_cost > 0xffffffff)   return (PARSER_SALT_VALUE);

  // Argon2d, version 0x13, 32 bytes

  argon2_options->type                = 0;
  argon2_options->version             = 19;
  argon2_options->memory_usage_in_kib = (u32) m_cost;
  argon2_options->iterations          = (u32) t_cost;
  argon2_options->parallelism         = (u32) p_cost;
  argon2_options->digest_len          = 32;

  argon2_options->segment_length     = MAX (2, (argon2_options->memory_usage_in_kib / (ARGON2_SYNC_POINTS * argon2_options->parallelism)));
  argon2_options->lane_length        = argon2_options->segment_length * ARGON2_SYNC_POINTS;
  argon2_options->memory_block_count = argon2_options->lane_length * argon2_options->parallelism;

  salt->salt_len = hex_decode (token.buf[4], token.len[4], (u8 *) salt->salt_buf);

  salt->salt_iter = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_dimy = argon2_options->parallelism;

  // sort_by_salt () never reads the esalt, so m and p go into salt_buf_pc, same as the other Argon2
  // modes

  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;
  salt->salt_buf_pc[1] = argon2_options->parallelism;

  // the HMAC input: the IV followed by the ciphertext

  u8 *data = (u8 *) dashlane->data;

  hex_decode (token.buf[5], token.len[5], data);

  const u32 ct_len = hex_decode (token.buf[7], token.len[7], data + DASHLANE_IV_LEN);

  dashlane->data_len = DASHLANE_IV_LEN + ct_len;

  hex_decode (token.buf[6], token.len[6], (u8 *) digest);

  // the kernel hashes big-endian words

  const u32 data_words = dashlane->data_len / 4;

  for (u32 i = 0; i < data_words; i++) dashlane->data[i] = byte_swap_32 (dashlane->data[i]);

  for (u32 i = 0; i < 8; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const merged_options_t *merged_options = (const merged_options_t *) esalt_buf;

  const argon2_options_t *argon2_options = &merged_options->argon2_options;
  const dashlane_t       *dashlane       = &merged_options->dashlane;

  u32 iv[DASHLANE_IV_LEN / 4];
  u32 mac[DASHLANE_MAC_LEN / 4];

  for (u32 i = 0; i < (DASHLANE_IV_LEN / 4); i++) iv[i] = byte_swap_32 (dashlane->data[i]);

  for (u32 i = 0; i < (DASHLANE_MAC_LEN / 4); i++) mac[i] = byte_swap_32 (digest[i]);

  // hex_encode writes no terminator, the zeroes end each string

  char salt_hex[(DASHLANE_SALT_MAX * 2) + 1] = { 0 };
  char iv_hex[(DASHLANE_IV_LEN * 2) + 1]     = { 0 };
  char mac_hex[(DASHLANE_MAC_LEN * 2) + 1]   = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len,  (u8 *) salt_hex);
  hex_encode ((const u8 *) iv,             DASHLANE_IV_LEN,  (u8 *) iv_hex);
  hex_encode ((const u8 *) mac,            DASHLANE_MAC_LEN, (u8 *) mac_hex);

  int line_len = snprintf (line_buf, line_size, "%s*%u*%u*%u*%s*%s*%s*",
    SIGNATURE_DASHLANE_ARGON2D,
    argon2_options->iterations,
    argon2_options->memory_usage_in_kib,
    argon2_options->parallelism,
    salt_hex,
    iv_hex,
    mac_hex);

  // the ciphertext can be 16 KiB, so it goes straight into the line instead of a stack copy

  const u32 ct_len = dashlane->data_len - DASHLANE_IV_LEN;

  // no partial line, which would reach the potfile as a different hash

  if ((line_len < 0) || ((int) (ct_len * 2) > (line_size - line_len - 1)))
  {
    line_buf[0] = 0;

    return 0;
  }

  u8 *ct_hex = (u8 *) line_buf + line_len;

  for (u32 i = 0; i < ct_len; i++)
  {
    const u32 pos = DASHLANE_IV_LEN + i;

    const u32 shift = 24 - ((pos % 4) * 8);

    const u8 b = (const u8) (dashlane->data[pos / 4] >> shift);

    u8_to_hex (b, ct_hex + (i * 2));
  }

  line_len += ct_len * 2;

  line_buf[line_len] = 0;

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
