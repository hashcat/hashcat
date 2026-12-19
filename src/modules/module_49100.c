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
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_DOCUMENTS;
static const char *HASH_NAME      = "Standard Notes 004 Root Key (Argon2id, XChaCha20-Poly1305)";
static const u64   KERN_TYPE      = 49100;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_DIMY_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_MP_MULTI_DISABLE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$standardnotes$*004*5*65536*1*c790ac5e6fbe257eafce5d6c6a72cd6b*3c2bcb3a51decb079885ba103378241b4f53f5f117b7037e*eyJrcCI6eyJpZGVudGlmaWVyIjoiOTk4NDcyODRAZXhhbXBsZS5vcmciLCJwd19ub25jZSI6ImZmNjRmMWIyYjUzYjkwNWUyOGIxNTY1YTYxZTg0ZDhmNDA2ZWQ1MWJiMDliYmY1NjQ5YjEyMzVmZmMyNjY4NTMiLCJ2ZXJzaW9uIjoiMDA0Iiwib3JpZ2luYXRpb24iOiJyZWdpc3RyYXRpb24iLCJjcmVhdGVkIjoiMTc2NTQzMjEwOTg3NiJ9LCJ1IjoiZjM0YzE2ZWEtNTRkMS00YjRjLWE4ZmYtMmQyMDhjZmNjZDkxIiwidiI6IjAwNCJ9*042b8ccd774e070f3750eff71cd6005f40f7e5777e7deefefbee1b5cdfaa8351d1664781b87fd3ac57ad37b9778f118d4ba7b11583a6403130e9581fde8829f3*8fc303d76740b056de4af5ea5885b1b1";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/standardnotes2hashcat.py to extract the hash from an encrypted Standard Notes backup file. Only protocol version 004 is covered.";
}

// The authenticated data is the base64 of a JSON object that holds the key params, and the key
// params hold the account email. Standard Notes writes about 330 bytes. The limit leaves room for a
// long identifier.

#define SN_AD_MAX     2048
#define SN_SALT_LEN   16
#define SN_NONCE_LEN  24
#define SN_CT_LEN     64
#define SN_TAG_LEN    16

#define SN_ARGON2_T_MAX 0xffff
#define SN_ARGON2_P_MAX 255

typedef struct standardnotes
{
  u32 nonce[SN_NONCE_LEN / 4];
  u32 ct[SN_CT_LEN / 4];
  u32 ad[SN_AD_MAX / 4];
  u32 ad_len;

} standardnotes_t;

// this must exist so that argon2_common.c can work with correct sizes

typedef struct merged_options
{
  argon2_options_t argon2_options;
  standardnotes_t  sn;

} merged_options_t;

#include "argon2_common.c"

static const char *SIGNATURE_STANDARDNOTES = "$standardnotes$";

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
  standardnotes_t  *sn             = &merged_options->sn;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 10;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_STANDARDNOTES;

  token.sep[0]     = '*';
  token.len[0]     = 15;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // protocol version

  token.sep[1]     = '*';
  token.len[1]     = 3;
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
  token.len_max[3] = 10;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len_min[4] = 1;
  token.len_max[4] = 3;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[5]     = '*';
  token.len[5]     = SN_SALT_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[6]     = '*';
  token.len[6]     = SN_NONCE_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // the authenticated data as stored, a base64 string whose characters are the bytes sealed

  token.sep[7]     = '*';
  token.len_min[7] = 4;
  token.len_max[7] = SN_AD_MAX;
  token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[8]     = '*';
  token.len[8]     = SN_CT_LEN * 2;
  token.attr[8]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[9]     = SN_TAG_LEN * 2;
  token.attr[9]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if (memcmp (token.buf[1], "004", 3) != 0) return (PARSER_SIGNATURE_UNMATCHED);

  // Standard Notes always uses t 5, 64 MiB and one lane, which the hash line carries anyway

  const u64 t_cost = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u64 m_cost = hc_strtoull ((const char *) token.buf[3], NULL, 10);
  const u64 p_cost = hc_strtoull ((const char *) token.buf[4], NULL, 10);

  if (t_cost < 1)               return (PARSER_SALT_ITERATION);
  if (t_cost > SN_ARGON2_T_MAX) return (PARSER_SALT_ITERATION);

  if (p_cost < 1)               return (PARSER_SALT_VALUE);
  if (p_cost > SN_ARGON2_P_MAX) return (PARSER_SALT_VALUE);

  if (m_cost < (8 * p_cost))    return (PARSER_SALT_VALUE);
  if (m_cost > 0xffffffff)      return (PARSER_SALT_VALUE);

  // Argon2id, version 0x13. The key is the first half of a 64 byte output, and the output length
  // goes into the initial hash, so a 32 byte run would give a different key.

  argon2_options->type                = 2;
  argon2_options->version             = 19;
  argon2_options->memory_usage_in_kib = (u32) m_cost;
  argon2_options->iterations          = (u32) t_cost;
  argon2_options->parallelism         = (u32) p_cost;
  argon2_options->digest_len          = 64;

  argon2_options->segment_length     = MAX (2, (argon2_options->memory_usage_in_kib / (ARGON2_SYNC_POINTS * argon2_options->parallelism)));
  argon2_options->lane_length        = argon2_options->segment_length * ARGON2_SYNC_POINTS;
  argon2_options->memory_block_count = argon2_options->lane_length * argon2_options->parallelism;

  // the salt is the first 16 bytes of SHA-256 over identifier:seed, which the extractor computes

  salt->salt_len = hex_decode (token.buf[5], token.len[5], (u8 *) salt->salt_buf);

  salt->salt_iter = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_dimy = argon2_options->parallelism;

  // sort_by_salt () never reads the esalt, so m and p go into salt_buf_pc, same as the other Argon2
  // modes

  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;
  salt->salt_buf_pc[1] = argon2_options->parallelism;

  hex_decode (token.buf[6], token.len[6], (u8 *) sn->nonce);
  hex_decode (token.buf[8], token.len[8], (u8 *) sn->ct);

  memcpy (sn->ad, token.buf[7], token.len[7]);

  sn->ad_len = token.len[7];

  // the Poly1305 tag, in the little-endian words poly1305_final () gives

  hex_decode (token.buf[9], token.len[9], (u8 *) digest);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const merged_options_t *merged_options = (const merged_options_t *) esalt_buf;

  const argon2_options_t *argon2_options = &merged_options->argon2_options;
  const standardnotes_t  *sn             = &merged_options->sn;

  // hex_encode writes no terminator, the zeroes end each string

  char salt_hex[(SN_SALT_LEN * 2) + 1]   = { 0 };
  char nonce_hex[(SN_NONCE_LEN * 2) + 1] = { 0 };
  char ct_hex[(SN_CT_LEN * 2) + 1]       = { 0 };
  char tag_hex[(SN_TAG_LEN * 2) + 1]     = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, salt->salt_len, (u8 *) salt_hex);
  hex_encode ((const u8 *) sn->nonce,      SN_NONCE_LEN,   (u8 *) nonce_hex);
  hex_encode ((const u8 *) sn->ct,         SN_CT_LEN,      (u8 *) ct_hex);
  hex_encode ((const u8 *) digest_buf,     SN_TAG_LEN,     (u8 *) tag_hex);

  const int line_len = snprintf (line_buf, line_size, "%s*004*%u*%u*%u*%s*%s*%.*s*%s*%s",
    SIGNATURE_STANDARDNOTES,
    argon2_options->iterations,
    argon2_options->memory_usage_in_kib,
    argon2_options->parallelism,
    salt_hex,
    nonce_hex,
    (int) sn->ad_len,
    (const char *) sn->ad,
    ct_hex,
    tag_hex);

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
