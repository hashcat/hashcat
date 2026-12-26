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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_MESSAGING;
static const char *HASH_NAME      = "Threema Safe (scrypt)";
static const u64   KERN_TYPE      = 49200;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MP_MULTI_DISABLE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_LOOP_PREPARE_CHUNKED
                                  | OPTS_TYPE_NATIVE_THREADS;
static const u64   KERN_BITS      = KERN_BIT_LOOP_PREPARE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$threemasafe$*65536*8*1*YK5OICNM*b24bd912db6470eb11523c8733694dac586c06664de1729f1b24d9a5f0bb9ef7";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/threemasafe2hashcat.py to build the hash from a Threema ID and the backup ID, the 64 hex characters after backups/ in the Threema Safe URL. Threema asks for a Threema Safe password of at least 8 characters. Every hash of one run needs the same scrypt N, r and p.";
}

static const char *SIGNATURE_THREEMASAFE = "$threemasafe$*";

static const u32 SCRYPT_THREADS = 32;

#include "scrypt_common.c"

#define THREEMA_ID_LEN  8
#define BACKUP_ID_LEN  32

// an app holds a Threema ID of digits and upper case letters. A Gateway ID starts with '*' and has no
// Threema Safe, and a '*' would also end the field early.

static bool is_threema_id_char (const u8 c)
{
  if ((c >= '0') && (c <= '9')) return true;
  if ((c >= 'A') && (c <= 'Z')) return true;

  return false;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 6;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_THREEMASAFE;

  token.len[0]     = 14;
  token.sep[0]     = 0;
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

  // the Threema ID, which is the scrypt salt

  token.sep[4]     = '*';
  token.len[4]     = THREEMA_ID_LEN;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH;

  // the backup ID, bytes 0 to 31 of the master key

  token.len[5]     = BACKUP_ID_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // scrypt settings

  const u64 scrypt_N = hc_strtoull ((const char *) token.buf[1], NULL, 10);
  const u64 scrypt_r = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u64 scrypt_p = hc_strtoull ((const char *) token.buf[3], NULL, 10);

  // the kernel picks a V element with N - 1 as a mask, so N has to be a power of two

  if (scrypt_N < 2) return (PARSER_SALT_VALUE);

  if (scrypt_N > 0x80000000) return (PARSER_SALT_VALUE);

  if ((scrypt_N & (scrypt_N - 1)) != 0) return (PARSER_SALT_VALUE);

  if (scrypt_r < 1) return (PARSER_SALT_VALUE);
  if (scrypt_p < 1) return (PARSER_SALT_VALUE);

  salt->scrypt_N = (u32) scrypt_N;
  salt->scrypt_r = (u32) scrypt_r;
  salt->scrypt_p = (u32) scrypt_p;

  salt->salt_iter    = salt->scrypt_N;
  salt->salt_repeats = salt->scrypt_p - 1;

  // salt

  const u8 *id_pos = token.buf[4];

  for (u32 i = 0; i < THREEMA_ID_LEN; i++)
  {
    if (is_threema_id_char (id_pos[i]) == false) return (PARSER_SALT_VALUE);
  }

  memcpy (salt->salt_buf, id_pos, THREEMA_ID_LEN);

  salt->salt_len = THREEMA_ID_LEN;

  // digest, in the byte order the kernel leaves the PBKDF2 output in

  hex_decode (token.buf[5], token.len[5], (u8 *) digest);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  char id[THREEMA_ID_LEN + 1];

  memcpy (id, salt->salt_buf, THREEMA_ID_LEN);

  id[THREEMA_ID_LEN] = 0;

  char backup_id_hex[(BACKUP_ID_LEN * 2) + 1];

  hex_encode ((const u8 *) digest_buf, BACKUP_ID_LEN, (u8 *) backup_id_hex);

  backup_id_hex[BACKUP_ID_LEN * 2] = 0;

  const int line_len = snprintf (line_buf, line_size, "%s%u*%u*%u*%s*%s",
    SIGNATURE_THREEMASAFE,
    salt->scrypt_N,
    salt->scrypt_r,
    salt->scrypt_p,
    id,
    backup_id_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_benchmark_cost           = scrypt_module_benchmark_cost;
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
