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

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_FDE;
static const char *HASH_NAME      = "PGP Virtual Disk (SHA1, AES/Twofish/CAST5)";
static const u64   KERN_TYPE      = 51800;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP2;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u64   KERN_BITS      = KERN_BIT_INIT2
                                  | KERN_BIT_LOOP2;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$pgpdisk$0*5*16000*a30f5aee7b7751d4c8bb394496fdc1a4*b031d07b8c14754c5cf11264039f1557";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/pgpdisk2hashcat.py to extract the hash from a .pgd file.";
}

// The cipher of the disk. 5 is AES-256 and 6 and 7 are its wide block modes EME and EME2, which
// check the password in the same way.

#define PGPDISK_ALG_CAST5 3
#define PGPDISK_ALG_EME2  7

// the disk stores the count in 16 bits

#define PGPDISK_ITER_MAX 65535

// word position in salt_buf, behind the salt

#define PGPDISK_SALT_ALG 4

typedef struct pgpdisk_tmp
{
  u32 h[5];
  u32 s[16];

  u32 key1[5];

} pgpdisk_tmp_t;

static const char *SIGNATURE_PGPDISK = "$pgpdisk$";

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pgpdisk_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 6;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_PGPDISK;

  token.len[0]     = 9;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // format version

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // algorithm

  token.sep[2]     = '*';
  token.len[2]     = 1;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // iterations

  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 5;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // salt

  token.sep[4]     = '*';
  token.len[4]     = 32;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // check bytes

  token.sep[5]     = '*';
  token.len[5]     = 32;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if (token.buf[1][0] != '0') return (PARSER_SIGNATURE_UNMATCHED);

  const u32 alg = token.buf[2][0] - '0';

  if (alg < PGPDISK_ALG_CAST5) return (PARSER_CIPHER);
  if (alg > PGPDISK_ALG_EME2)  return (PARSER_CIPHER);

  // the count must print back to the same digits, so a leading zero is refused, and with it a count
  // of zero

  if (token.buf[3][0] == '0') return (PARSER_SALT_ITERATION);

  const u32 iter = hc_strtoul ((const char *) token.buf[3], NULL, 10);

  if (iter > PGPDISK_ITER_MAX) return (PARSER_SALT_ITERATION);

  for (u32 i = 0; i < 4; i++)
  {
    salt->salt_buf[i] = byte_swap_32 (hex_to_u32 (&token.buf[4][i * 8]));

    digest[i] = byte_swap_32 (hex_to_u32 (&token.buf[5][i * 8]));
  }

  // CAST5 has a block of 8 bytes, so its check has 64 bits and the other two digest words are zero

  if (alg == PGPDISK_ALG_CAST5)
  {
    if ((digest[2] != 0) || (digest[3] != 0)) return (PARSER_HASH_VALUE);
  }

  salt->salt_buf[PGPDISK_SALT_ALG] = alg;

  salt->salt_len = 16;

  // the 16 byte key of CAST5 takes one chain, the 32 byte key of the others takes two

  salt->salt_iter  = iter;
  salt->salt_iter2 = (alg == PGPDISK_ALG_CAST5) ? 0 : iter;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const int line_len = snprintf (line_buf, line_size, "%s0*%u*%u*%08x%08x%08x%08x*%08x%08x%08x%08x",
    SIGNATURE_PGPDISK,
    salt->salt_buf[PGPDISK_SALT_ALG],
    salt->salt_iter,
    salt->salt_buf[0],
    salt->salt_buf[1],
    salt->salt_buf[2],
    salt->salt_buf[3],
    digest[0],
    digest[1],
    digest[2],
    digest[3]);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
