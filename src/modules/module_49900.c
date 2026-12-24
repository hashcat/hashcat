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

#include <inttypes.h>

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_FDE;
static const char *HASH_NAME      = "OpenZFS native encryption, passphrase (PBKDF2-HMAC-SHA1, AES-GCM/AES-CCM)";
static const u64   KERN_TYPE      = 49900;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$zfs$*1*8*350000*7752646118822145100*2572426688489501352*91c99ac09b1766fd9ffd7890*377acb1bceb1729fce1c96154f86466d709bfa03842189e9ad6c731936a0311dc32c032c72b0acecc76d5720d66ef3138bf6cb66df1756b4d38b9e563ad283df1b0820462753462f66182e0766e000d5a79e3d91ba3aa8ed24600f8b9728e5bb*4dd69cbeb93452c4e591f841681af06b";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/openzfs2hashcat.py to extract the hash from a raw send stream (zfs send -w) or from zdb output of an encrypted dataset with keyformat=passphrase.";
}

typedef struct pbkdf2_sha1_tmp
{
  u32  ipad[5];
  u32  opad[5];

  u32  dgst[10];
  u32  out[10];

} pbkdf2_sha1_tmp_t;

// The wrapped keys are the master key (16, 24 or 32 bytes for the suite) and the 64 byte HMAC key.
// The AAD is the key guid, then for key version 1 the suite and the version, each a u64le. Both are
// big-endian words for the AES code, zero padded, with room for the 16 bit shift CCM applies to
// the AAD.

typedef struct openzfs
{
  u32 suite;
  u32 version;

  u32 aad[8];
  u32 aad_len;

  u32 iv[4];

  u32 ct[24];
  u32 ct_len;

} openzfs_t;

static const char *SIGNATURE_OPENZFS = "$zfs$*";

#define OPENZFS_IV_LEN    12
#define OPENZFS_MAC_LEN   16
#define OPENZFS_HMAC_LEN  64

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (openzfs_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (pbkdf2_sha1_tmp_t);

  return tmp_size;
}

// the master key length of a zio_crypt suite id, 0 for an id that is not an AES-CCM or AES-GCM suite

static u32 openzfs_key_len (const u32 suite)
{
  switch (suite)
  {
    case 3: return 16;
    case 4: return 24;
    case 5: return 32;
    case 6: return 16;
    case 7: return 24;
    case 8: return 32;
  }

  return 0;
}

// decimal u64 fields: the value must print back to the same digits, so leading zeros and values
// above 2^64 - 1 are refused

static bool openzfs_parse_u64 (const u8 *buf, const int len, u64 *out)
{
  const u64 v = hc_strtoull ((const char *) buf, NULL, 10);

  char tmp[32];

  const int tmp_len = snprintf (tmp, sizeof (tmp), "%" PRIu64, v);

  if (tmp_len != len) return false;

  if (memcmp (tmp, buf, len) != 0) return false;

  *out = v;

  return true;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  openzfs_t *openzfs = (openzfs_t *) esalt_buf;

  memset (openzfs, 0, sizeof (openzfs_t));

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 9;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_OPENZFS;

  token.len[0]     = 6;
  token.sep[0]     = 0;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // key version

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // suite

  token.sep[2]     = '*';
  token.len[2]     = 1;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // pbkdf2iters

  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 10;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // pbkdf2salt

  token.sep[4]     = '*';
  token.len_min[4] = 1;
  token.len_max[4] = 20;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // key guid

  token.sep[5]     = '*';
  token.len_min[5] = 1;
  token.len_max[5] = 20;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[6]     = '*';
  token.len[6]     = OPENZFS_IV_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[7]     = '*';
  token.len_min[7] = (16 + OPENZFS_HMAC_LEN) * 2;
  token.len_max[7] = (32 + OPENZFS_HMAC_LEN) * 2;
  token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[8]     = OPENZFS_MAC_LEN * 2;
  token.attr[8]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  const u32 version = token.buf[1][0] - '0';
  const u32 suite   = token.buf[2][0] - '0';

  if (version > 1) return (PARSER_SALT_VALUE);

  const u32 key_len = openzfs_key_len (suite);

  if (key_len == 0) return (PARSER_CIPHER);

  if (token.len[7] != (int) ((key_len + OPENZFS_HMAC_LEN) * 2)) return (PARSER_CT_LENGTH);

  u64 iter = 0;
  u64 salt_v = 0;
  u64 guid = 0;

  if (openzfs_parse_u64 (token.buf[3], token.len[3], &iter)   == false) return (PARSER_SALT_ITERATION);
  if (openzfs_parse_u64 (token.buf[4], token.len[4], &salt_v) == false) return (PARSER_SALT_VALUE);
  if (openzfs_parse_u64 (token.buf[5], token.len[5], &guid)   == false) return (PARSER_SALT_VALUE);

  if (iter < 1)          return (PARSER_SALT_ITERATION);
  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) (iter - 1);

  // PBKDF2 takes the u64 salt as 8 little-endian bytes

  salt->salt_buf[0] = (u32) (salt_v >>  0);
  salt->salt_buf[1] = (u32) (salt_v >> 32);

  salt->salt_len = 8;

  openzfs->suite   = suite;
  openzfs->version = version;

  // AAD: u64le guid, then for version 1 u64le suite and u64le version

  u32 aad[6];

  aad[0] = (u32) (guid >>  0);
  aad[1] = (u32) (guid >> 32);
  aad[2] = suite;
  aad[3] = 0;
  aad[4] = version;
  aad[5] = 0;

  openzfs->aad_len = (version == 0) ? 8 : 24;

  for (u32 i = 0; i < (openzfs->aad_len / 4); i++) openzfs->aad[i] = byte_swap_32 (aad[i]);

  // IV, wrapped keys and MAC, in the word order the AES code works in

  hex_decode (token.buf[6], token.len[6], (u8 *) openzfs->iv);

  openzfs->ct_len = hex_decode (token.buf[7], token.len[7], (u8 *) openzfs->ct);

  hex_decode (token.buf[8], token.len[8], (u8 *) digest);

  for (u32 i = 0; i < 3; i++) openzfs->iv[i] = byte_swap_32 (openzfs->iv[i]);

  for (u32 i = 0; i < (openzfs->ct_len / 4); i++) openzfs->ct[i] = byte_swap_32 (openzfs->ct[i]);

  for (u32 i = 0; i < 4; i++) digest[i] = byte_swap_32 (digest[i]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const openzfs_t *openzfs = (const openzfs_t *) esalt_buf;

  const u64 salt_v = ((u64) salt->salt_buf[1] << 32) | ((u64) salt->salt_buf[0] << 0);

  const u64 guid = ((u64) byte_swap_32 (openzfs->aad[1]) << 32) | ((u64) byte_swap_32 (openzfs->aad[0]) << 0);

  u32 iv[3];
  u32 ct[24];
  u32 mac[4];

  for (u32 i = 0; i < 3; i++) iv[i] = byte_swap_32 (openzfs->iv[i]);

  for (u32 i = 0; i < 24; i++) ct[i] = byte_swap_32 (openzfs->ct[i]);

  for (u32 i = 0; i < 4; i++) mac[i] = byte_swap_32 (digest[i]);

  char iv_hex[(OPENZFS_IV_LEN * 2) + 1];
  char ct_hex[(96 * 2) + 1];
  char mac_hex[(OPENZFS_MAC_LEN * 2) + 1];

  hex_encode ((const u8 *) iv,  OPENZFS_IV_LEN,  (u8 *) iv_hex);
  hex_encode ((const u8 *) ct,  openzfs->ct_len, (u8 *) ct_hex);
  hex_encode ((const u8 *) mac, OPENZFS_MAC_LEN, (u8 *) mac_hex);

  iv_hex[OPENZFS_IV_LEN * 2]   = 0;
  ct_hex[openzfs->ct_len * 2]  = 0;
  mac_hex[OPENZFS_MAC_LEN * 2] = 0;

  const int line_len = snprintf (line_buf, line_size, "%s%u*%u*%u*%" PRIu64 "*%" PRIu64 "*%s*%s*%s",
    SIGNATURE_OPENZFS,
    openzfs->version,
    openzfs->suite,
    salt->salt_iter + 1,
    salt_v,
    guid,
    iv_hex,
    ct_hex,
    mac_hex);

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
