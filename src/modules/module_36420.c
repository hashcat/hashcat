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
#include "emu_inc_hash_md5.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_PASSWORD_MANAGER;
static const char *HASH_NAME      = "GNOME Keyring (SHA-256 iterated, AES-128-CBC)";
static const u64   KERN_TYPE      = 36420;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$keyring$8a6b1c4e2f3d5a79*1891*384*0*285f8e83a47844e4b0e00dc7154cca26c8be10de91cdd855981d83ccbef4d0cd446cd47239e3126c31247f88d987d1b2e4b7765c5606bbcb0bb7f50bf26bd3ae228e58ab206b62eb75e055be5ebe7fab1d6ec4b2ab761ce5d0012580897832b0fd6561f4c79f82e5bbb0d3617d9ec39794f73d494562daf70822e1de1797f4280236276451d835449ffbad1f2ebfafd0b98bb77867aaacc3164a7d5ccfeb5360a8f91c1918c5b9b58cb7b4156d6be6d012b85b101080252e9f3076847af1ed4ae417993f5bfc12cb27615a30ac850f5b137606a05e380892b8e9d8f189dd59b2593cf77440535185dcecb6d49bf6c5864350cd22786ff454896fcb08b7ce58b3a07e0dbf0756690f9b0c3e4820db8a6bcb149042c4d0d1529b72b6a88a6162968c79b1eeff720a55b93871b99c36cbaccd8b48c9be483765097f6ef6795e531302c36331c68a127d21844679da6b6e89d8fcf464bc2e69fb2852d838f78d6e213c0d9d64903e29e5898e3854a1b5d3f42e34b2792439852f6669a338c27a3386";

#include "hooks_common.c"

// the whole encrypted block is kept, because the MD5 at its start covers all of it. A keyring item
// takes a few hundred bytes, so this holds hundreds of them. tools/keyring2hashcat.py refuses
// anything larger.

#define KEYRING_CT_MAX 65536

typedef struct gnome_keyring_tmp
{
  u32 dgst[8];

} gnome_keyring_tmp_t;

typedef struct gnome_keyring
{
  u32 ct_buf[KEYRING_CT_MAX / 4];
  u32 ct_len;

} gnome_keyring_t;

static const char *SIGNATURE_GNOME_KEYRING = "$keyring$";

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/keyring2hashcat.py to extract the hash from a binary keyring file such as ~/.local/share/keyrings/login.keyring";
}

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (gnome_keyring_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (gnome_keyring_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  gnome_keyring_t *keyring = (gnome_keyring_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt = 6;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_GNOME_KEYRING;

  token.len[0]     = 9;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len[1]     = 16;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 10;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 2;
  token.len_max[3] = 5;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len[4]     = 1;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[5]     = '*';
  token.len_min[5] = 32;
  token.len_max[5] = KEYRING_CT_MAX * 2;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // iteration count, gnome-keyring refuses 0

  const u64 iter = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  if (iter < 1) return (PARSER_SALT_ITERATION);
  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  // size of the encrypted block, whole AES blocks and at least the one holding the MD5

  const u32 ct_len = hc_strtoul ((const char *) token.buf[3], NULL, 10);

  if (ct_len < 16) return (PARSER_CT_LENGTH);
  if (ct_len > KEYRING_CT_MAX) return (PARSER_CT_LENGTH);
  if ((ct_len % 16) != 0) return (PARSER_CT_LENGTH);

  if (token.len[5] != (int) (ct_len * 2)) return (PARSER_CT_LENGTH);

  // JtR's line has a field it always writes as 0 and never reads

  if (token.buf[4][0] != '0') return (PARSER_HASH_VALUE);

  /**
   * store
   */

  hex_decode (token.buf[5], token.len[5], (u8 *) keyring->ct_buf);

  keyring->ct_len = ct_len;

  hex_decode (token.buf[1], token.len[1], (u8 *) salt->salt_buf);

  salt->salt_len  = 8;
  salt->salt_iter = (u32) (iter - 1);

  // two keyrings with the same salt and count would otherwise become one salt, and the kernel reads
  // the esalt of the first hash of a salt only. The kernel stops reading the salt after 8 bytes.

  md5_ctx_t md5_ctx;

  md5_init (&md5_ctx);

  md5_update (&md5_ctx, keyring->ct_buf, ct_len);

  md5_final (&md5_ctx);

  salt->salt_buf[2] = md5_ctx.h[0];
  salt->salt_buf[3] = md5_ctx.h[1];
  salt->salt_buf[4] = md5_ctx.h[2];
  salt->salt_buf[5] = md5_ctx.h[3];

  // the kernel decides on the decrypted block and reports through mark_hash (), the digest only
  // has to keep hashes apart on the host

  digest[0] = keyring->ct_buf[0];
  digest[1] = keyring->ct_buf[1];
  digest[2] = keyring->ct_buf[2];
  digest[3] = keyring->ct_buf[3];

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const gnome_keyring_t *keyring = (const gnome_keyring_t *) esalt_buf;

  u8 salt_hex[(8 * 2) + 1];

  hex_encode ((const u8 *) salt->salt_buf, 8, salt_hex);

  salt_hex[8 * 2] = 0;

  int out_len = snprintf (line_buf, line_size, "%s%s*%u*%u*0*",
    SIGNATURE_GNOME_KEYRING,
    (char *) salt_hex,
    salt->salt_iter + 1,
    keyring->ct_len);

  if (out_len >= line_size) out_len = line_size - 1;

  // a buffer too short for the whole block gets as much of it as fits, the way snprintf truncates

  const u32 ct_room = (u32) (line_size - 1 - out_len) / 2;

  const u32 ct_len = MIN (keyring->ct_len, ct_room);

  hex_encode ((const u8 *) keyring->ct_buf, ct_len, (u8 *) &line_buf[out_len]);

  out_len += ct_len * 2;

  line_buf[out_len] = 0;

  return out_len;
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
