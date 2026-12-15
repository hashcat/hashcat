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
static const char *HASH_NAME      = "Open Document Format (ODF) wholesome encryption (SHA-256, Argon2id, AES-256-GCM)";
static const u64   KERN_TYPE      = 18410;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_DIMY_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_MP_MULTI_DISABLE
                                  | OPTS_TYPE_ITERATION_OVERRIDE
                                  | OPTS_TYPE_HASH_COPY;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$odf$*2*3*65536*4*12dd485f9c07259f7a5a6d355bb5a23a*36a3b740e7e7d8d3cf8cc5db*539ba3586c94feaf97090df2acda3c8564643e3f83470750538f7c46609b8189591d4db36937adfd932e57649f509d5f0ddd7c2b48b2d5a1272871787433df1e06a2294fe823a5ee7ba11b3b4a697e0fd5ece1b017c146a2464ffbfd0208476545607fb6b6ab52e7a1841b3776bdfed2397cd8240674e4e77b12e6d85f89b5336a21400d530096865ce392f2b7386224b3b31ff605e3b6c41ed8d84f4fd0b51e9bbd576864d8967a6d9ecbf5f37a93324125345347880259dd936b7a947257401a9146efb44f4696bbee048462d95e111dd4f7941cbb7c60084f03acdcc66aeb021b63bab494a77f33f10eeee4ba1a8a00a89426848bce975ddfbc18a3078ac432d290e36eabb6125898541301c81d250dafb38d83a3ff1121ca4f2d5299e38939cd26293c422df04bc88365f237e11246be74494aed7b358ce1b474b944b3cbeb6d922ef220952cb42952d243025e6cc096f5dc60c79b258406afbbf5e79ee3655ec1293648f0f066e9a55e92a8728bcd90537f9055721e6c974445a24f2c040d7a926c67ae4363f6a13a0c40e82c25b3508328d55aca86ced4287608b6526099f97ebb9d6c78d2f3c6a8d14ae1928d5ba2cce91f5b59f90dbc7b653f8153277508300d1ca2b9a9a5c04ed77216cbf5dbee0373f26eae4a28a33fff23960f43e713a65306f4819c1217ac87bdf9931f63f303e42f7e2c0dc147c4ef8ce9b8bd";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/odf2hashcat.py to extract the hashes";
}

#define ODF_SALT_LEN    16
#define ODF_IV_LEN      12
#define ODF_CT_MIN      16
#define ODF_CT_MAX      512

#define ODF_ARGON2_T_MAX 0xffff
#define ODF_ARGON2_P_MAX 255

typedef struct odf_wholesome
{
  u32 iv[3];
  u32 ct[ODF_CT_MAX / 4];
  u32 ct_len;

} odf_wholesome_t;

// this must exist so that argon2_common.c can work with correct sizes

typedef struct merged_options
{
  argon2_options_t argon2_options;
  odf_wholesome_t  odf;

} merged_options_t;

#include "argon2_common.c"

static const char *SIGNATURE_ODF = "$odf$";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (merged_options_t);

  return esalt_size;
}

// m18410_comp inflates the decrypted package prefix to look for the stored mimetype, and
// TINFL_FLAG_FLUSH_WINDOW makes its output buffer the decoder's window, so that buffer is one
// deflate dictionary wide. CUDA reports 45336 bytes of private memory per work item for the kernel,
// where an argon2 comp kernel that only compares a digest holds 272. The runtime reserves that for
// every resident thread at the first launch of the kernel, so the argon2 blocks cannot be given the
// whole card. 48 KiB covers the window, the decoder state, the 512 byte plaintext and the key
// schedule.

#define ODF_SPILL_BYTES_PER_ITEM 49152

static char *module_extra_tuningdb_block (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, const backend_ctx_t *backend_ctx, MAYBE_UNUSED const hashes_t *hashes, const u32 device_id, const u32 kernel_accel_user)
{
  return argon2_module_extra_tuningdb_block_spill (hashconfig, user_options, user_options_extra, backend_ctx, hashes, device_id, kernel_accel_user, ODF_SPILL_BYTES_PER_ITEM);
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) 4;

  return tmp_size;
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

static void odf_argon2_set_layout (argon2_options_t *argon2_options)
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
  odf_wholesome_t  *odf            = &merged_options->odf;

  // $odf$*2*t*m*p*salt*iv*ct, where 2 is the wholesome scheme beside the $odf$*0 and $odf$*1 lines
  // of the older modes

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 8;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_ODF;

  token.sep[0]     = '*';
  token.len[0]     = 5;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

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
  token.len[5]     = ODF_SALT_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[6]     = '*';
  token.len[6]     = ODF_IV_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[7]     = '*';
  token.len_min[7] = ODF_CT_MIN * 2;
  token.len_max[7] = ODF_CT_MAX * 2;
  token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if (token.buf[1][0] != '2') return (PARSER_SIGNATURE_UNMATCHED);

  // argon2id parameters from the manifest: iterations, memory in KiB, lanes

  const u64 t_cost = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u64 m_cost = hc_strtoull ((const char *) token.buf[3], NULL, 10);
  const u64 p_cost = hc_strtoull ((const char *) token.buf[4], NULL, 10);

  if (t_cost < 1)                return (PARSER_SALT_ITERATION);
  if (t_cost > ODF_ARGON2_T_MAX) return (PARSER_SALT_ITERATION);

  if (p_cost < 1)                return (PARSER_SALT_VALUE);
  if (p_cost > ODF_ARGON2_P_MAX) return (PARSER_SALT_VALUE);

  if (m_cost < (8 * p_cost))     return (PARSER_SALT_VALUE);
  if (m_cost > 0xffffffff)       return (PARSER_SALT_VALUE);

  // Argon2id, version 0x13

  argon2_options->type                = 2;
  argon2_options->version             = 19;
  argon2_options->memory_usage_in_kib = (u32) m_cost;
  argon2_options->iterations          = (u32) t_cost;
  argon2_options->parallelism         = (u32) p_cost;
  argon2_options->digest_len          = 32;

  u32 test_limit = 0;

  const int rc_limit = module_test_iteration_limit (&test_limit);

  if (rc_limit != PARSER_OK) return (rc_limit);

  odf_argon2_set_layout (argon2_options);

  // salt

  salt->salt_len = hex_decode (token.buf[5], token.len[5], (u8 *) salt->salt_buf);

  salt->salt_iter = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_dimy = argon2_options->parallelism;

  // sort_by_salt () never reads the esalt, so m and p go into salt_buf_pc, same as the other Argon2
  // modes

  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;
  salt->salt_buf_pc[1] = argon2_options->parallelism;

  // iv and the start of the ciphertext

  hex_decode (token.buf[6], token.len[6], (u8 *) odf->iv);

  odf->ct_len = hex_decode (token.buf[7], token.len[7], (u8 *) odf->ct);

  // fake digest

  digest[0] = odf->ct[0];
  digest[1] = odf->ct[1];
  digest[2] = odf->ct[2];
  digest[3] = odf->ct[3];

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
  argon2_options->memory_usage_in_kib = MIN (argon2_options->memory_usage_in_kib, MAX (4096, 8 * argon2_options->parallelism));

  odf_argon2_set_layout (argon2_options);

  salt->salt_iter      = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  // the line as given, so a test run with reduced costs still prints the hash it read

  const int line_len = snprintf (line_buf, line_size, "%s", hash_info->orighash);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_benchmark_cost          = argon2_module_benchmark_cost;
  module_ctx->module_esalt_size              = module_esalt_size;
  module_ctx->module_extra_buffer_size       = argon2_module_extra_buffer_size;
  module_ctx->module_extra_tuningdb_block    = module_extra_tuningdb_block;
  module_ctx->module_hash_decode             = module_hash_decode;
  module_ctx->module_hash_decode_postprocess = module_hash_decode_postprocess;
  module_ctx->module_hash_encode             = module_hash_encode;
  module_ctx->module_jit_build_options       = argon2_module_jit_build_options;
  module_ctx->module_tmp_size                = module_tmp_size;
  module_ctx->module_usage_notice            = module_usage_notice;
}
