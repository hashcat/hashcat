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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_FDE;
static const char *HASH_NAME      = "VeraCrypt Argon2id + XTS 512/1024/1536 bit";
static const u64   KERN_TYPE      = 29400;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_DIMY_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_MP_MULTI_DISABLE
                                  | OPTS_TYPE_ITERATION_OVERRIDE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$veracrypt$5cacfcfa44c793ba8b2e0e1246fcd2e9fe034e579edb4627cf84d9c0163697bcc7875432be5bf639d1d6f91af8760b312564465cf817b63b98240a72311a0ccb$73d94780e4ec54e44200ddb6693f990faa7c204a30b447a870b064d6f58492abf4d5389b80fc6f55028e66703acbec1e44e5b5c0f80c8edd4f3835cbd310c8553d23d62758cdbe549db24097b431db69ad4e8ee072b7de475d924da74b1d37bd345b8a4e891a346bdfce84548c819f4055d5fcf45f36cd43d7fef1ffa17b49fa1c3e2379390697d9b5c0350d0af93ecb6bfde9ec1a33eee984397ba5fddc5b66f1770ee8bf5674b019acf8a5e51e23e8d993dbacb986e504014922548d2d6fe144df9b10880dcaeac1a969a2b81ee830b0f7f0baa832509e2a62ce8f851f0eba4c1176753297c34710cc27c3ae7e29f1d2d3adcb856958664c5bdb6b3b78d382936e0cc16124e208abaf76f8d3084959382531834d43902fde6098ce8ec51c0693ce370c3432f8cf019f801dd3bbbc7ae6934479c7ac136fea28e96272703263857ce95eb49127ce0375417e75b24e04dbece537312a17f00368b03e54a7d195a3df76952ea1b8a32ed869eefd8f9e23da8056ca653a48c450d5d8763d845e6dab4b435103a72c6da3da3af95f1b63203158c2db84fcdbbd12266b53132fabf8f30e53daa5aae9e2ca5428c02045f114b6a22cd4b567b734971e76a9e5d11e3e";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/veracrypt2hashcat.py to extract the hashes. Add --pim to it for a volume created with a PIM, one line per PIM to try. Volumes with keyfiles are not supported.";
}

#define VC_SALT_LEN     (             64)
#define VC_SALT_HEX_LEN (VC_SALT_LEN * 2)

#define VC_DATA_LEN     (            448)
#define VC_DATA_HEX_LEN (VC_DATA_LEN * 2)

// VeraCrypt reads a PIM of 0 as its default of 12, which is 416 MiB and six passes

#define VC_PIM_DEFAULT  12
#define VC_PIM_MAX      2147468

typedef struct vc_argon2
{
  u32 data_buf[VC_DATA_LEN / 4];
  u32 signature;
  u32 pim;
  u32 pim_given;

} vc_argon2_t;

// this must exist so that argon2_common.c can work with correct sizes

typedef struct merged_options
{
  argon2_options_t argon2_options;
  vc_argon2_t      vc;

} merged_options_t;

#include "argon2_common.c"

static const float MIN_SUFFICIENT_ENTROPY_FILE = 7.0f;
static const char *SIGNATURE_VERACRYPT         = "$veracrypt$";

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

static u32 module_pw_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 pw_max = 128;

  return pw_max;
}

// Read the optional limit in Argon2 slices. Zero keeps the original cost.

static int module_test_iteration_limit (u32 *iterations)
{
  const char *iteration_override = getenv ("HASHCAT_ITER_OVERRIDE");

  *iterations = 0;

  if (iteration_override == NULL) return (PARSER_OK);

  if (iteration_override[0] == 0) return (PARSER_SALT_ITERATION);

  u64 limit = 0;

  for (u32 i = 0; iteration_override[i] != 0; i++)
  {
    if ((iteration_override[i] < '0') || (iteration_override[i] > '9')) return (PARSER_SALT_ITERATION);

    limit = limit * 10 + (iteration_override[i] - '0');

    if (limit > 0xffffffffULL) return (PARSER_SALT_ITERATION);
  }

  // Argon2 loops advance in four slices per pass.

  if ((limit != 0) && ((limit < ARGON2_SYNC_POINTS) || ((limit % ARGON2_SYNC_POINTS) != 0))) return (PARSER_SALT_ITERATION);

  *iterations = (u32) limit;

  return (PARSER_OK);
}

static void vc_argon2_set_layout (argon2_options_t *argon2_options)
{
  argon2_options->segment_length     = MAX (2, (argon2_options->memory_usage_in_kib / (ARGON2_SYNC_POINTS * argon2_options->parallelism)));
  argon2_options->lane_length        = argon2_options->segment_length * ARGON2_SYNC_POINTS;
  argon2_options->memory_block_count = argon2_options->lane_length * argon2_options->parallelism;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  merged_options_t *merged_options = (merged_options_t *) esalt_buf;

  argon2_options_t *argon2_options = &merged_options->argon2_options;
  vc_argon2_t      *vc             = &merged_options->vc;

  // The line veracrypt2hashcat.py writes, optionally followed by the PIM the volume was made with

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 4;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_VERACRYPT;

  token.len[0]     = 11;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '$';
  token.len[1]     = VC_SALT_HEX_LEN;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[2]     = '$';
  token.len[2]     = VC_DATA_HEX_LEN;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[3]     = '$';
  token.len_min[3] = 1;
  token.len_max[3] = 7;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  bool pim_given = true;

  if (rc_tokenizer != PARSER_OK)
  {
    token.token_cnt = 3;

    rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

    if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

    pim_given = false;
  }

  // pim, and the Argon2id cost VeraCrypt derives from it (get_argon2_params () in Pkcs5.c)

  u32 pim = 0;

  if (pim_given == true)
  {
    pim = hc_strtoul ((const char *) token.buf[3], NULL, 10);

    if (pim > VC_PIM_MAX) return (PARSER_SALT_ITERATION);
  }

  vc->pim       = pim;
  vc->pim_given = (pim_given == true) ? 1 : 0;

  const u32 pim_eff = (pim == 0) ? VC_PIM_DEFAULT : pim;

  const u32 m_mib = MIN (64 + ((pim_eff - 1) * 32), 1024);

  const u32 t_cost = (pim_eff <= 31) ? (3 + ((pim_eff - 1) / 3)) : (13 + (pim_eff - 31));

  // Argon2id, version 0x13

  argon2_options->type                = 2;
  argon2_options->version             = 19;
  argon2_options->memory_usage_in_kib = m_mib * 1024;
  argon2_options->iterations          = t_cost;
  argon2_options->parallelism         = 1;
  argon2_options->digest_len          = 192;

  u32 test_limit = 0;

  const int rc_limit = module_test_iteration_limit (&test_limit);

  if (rc_limit != PARSER_OK) return (rc_limit);

  vc_argon2_set_layout (argon2_options);

  // salt

  salt->salt_len = hex_decode (token.buf[1], VC_SALT_HEX_LEN, (u8 *) salt->salt_buf);

  salt->salt_iter = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_dimy = argon2_options->parallelism;

  // sort_by_salt () never reads the esalt, so m and p go into salt_buf_pc, same as the other Argon2
  // modes. It also keeps two lines of one volume with different PIMs apart.

  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;
  salt->salt_buf_pc[1] = argon2_options->parallelism;

  // data

  hex_decode (token.buf[2], VC_DATA_HEX_LEN, (u8 *) vc->data_buf);

  const float entropy = get_entropy ((const u8 *) vc->data_buf, VC_DATA_LEN);

  if (entropy < MIN_SUFFICIENT_ENTROPY_FILE) return (PARSER_INSUFFICIENT_ENTROPY);

  // "VERA"

  vc->signature = 0x41524556;

  // fake digest

  digest[0] = vc->data_buf[0];
  digest[1] = vc->data_buf[1];
  digest[2] = vc->data_buf[2];
  digest[3] = vc->data_buf[3];

  return (PARSER_OK);
}

// Cap loaded test hashes here so the startup self-test keeps its full cost.

static int module_hash_decode_postprocess (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, salt_t *salt, void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  u32 limit = 0;

  const int rc_limit = module_test_iteration_limit (&limit);

  if (rc_limit != PARSER_OK) return (rc_limit);

  if (limit == 0) return (PARSER_OK);

  merged_options_t *merged_options = (merged_options_t *) esalt_buf;

  argon2_options_t *argon2_options = &merged_options->argon2_options;

  argon2_options->iterations          = MIN (argon2_options->iterations, limit / ARGON2_SYNC_POINTS);
  argon2_options->memory_usage_in_kib = MIN (argon2_options->memory_usage_in_kib, 4096);

  vc_argon2_set_layout (argon2_options);

  salt->salt_iter      = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const merged_options_t *merged_options = (const merged_options_t *) esalt_buf;

  const vc_argon2_t *vc = &merged_options->vc;

  char salt_hex[VC_SALT_HEX_LEN + 1] = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, VC_SALT_LEN, (u8 *) salt_hex);

  char data_hex[VC_DATA_HEX_LEN + 1] = { 0 };

  hex_encode ((const u8 *) vc->data_buf, VC_DATA_LEN, (u8 *) data_hex);

  if (vc->pim_given == 0)
  {
    const int line_len = snprintf (line_buf, line_size, "%s%s$%s", SIGNATURE_VERACRYPT, salt_hex, data_hex);

    return line_len;
  }

  const int line_len = snprintf (line_buf, line_size, "%s%s$%s$%u", SIGNATURE_VERACRYPT, salt_hex, data_hex, vc->pim);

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
  module_ctx->module_hash_decode_postprocess = module_hash_decode_postprocess;
  module_ctx->module_hash_encode             = module_hash_encode;
  module_ctx->module_jit_build_options       = argon2_module_jit_build_options;
  module_ctx->module_pw_max                  = module_pw_max;
  module_ctx->module_tmp_size                = module_tmp_size;
  module_ctx->module_usage_notice            = module_usage_notice;
}
