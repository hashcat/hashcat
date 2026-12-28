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
#include "emu_inc_hash_sha1.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_INSIDE_KERNEL;
static const u32   DGST_POS0      = 3;
static const u32   DGST_POS1      = 4;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 1;
static const u32   DGST_SIZE      = DGST_SIZE_4_5;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_PRIVATE_KEY;
static const char *HASH_NAME      = "Java KeyStore store password (JKS, JCEKS)";
static const u64   KERN_TYPE      = 51000;
static const u32   OPTI_TYPE      = OPTI_TYPE_NOT_ITERATED;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$jksstore$*262*feedfeed0000000200000001000000020007686173686361740000018bcfe568000005582e353039000000da3081d730818aa0030201020208564ed2798f7bf028300506032b657030123110300e06035504030c0768617368636174301e170d3234303130313030303030305a170d3334303130313030303030305a30123110300e06035504030c0768617368636174302a300506032b6570032100ebf05aae0fe9bf976a05ecd4842621858ec90cbe449c443ea2078e24f87ab8c7300506032b65700341009ce13ae6e74fa40c593b2eed71a6f8808ff8dbcc9760a96b54a9ae6c54d97c71d95ea1494edf918fa15f59e073a9f37f27e836ecb604f99164a6f9b4bee6ec00*261ffc79514cecf0777ae066ca6844e1bd039818";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/jksstore2hashcat.py to extract the hash from a JKS or JCEKS keystore. This is the password of the store. For the password of a private key entry in a JKS store use hash-mode 15500.";
}

// The longest store the kernel hashes, without the 20 byte digest at its end

#define JKSSTORE_BODY_MAX 262144

// The magic, the version and the entry count of a store without entries

#define JKSSTORE_BODY_MIN 12

typedef struct jksstore
{
  u32 body_len;
  u32 body[JKSSTORE_BODY_MAX / 4];

} jksstore_t;

static const char *SIGNATURE_JKSSTORE = "$jksstore$*";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (jksstore_t);

  return esalt_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  jksstore_t *jksstore = (jksstore_t *) esalt_buf;

  memset (jksstore, 0, sizeof (jksstore_t));

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 4;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_JKSSTORE;

  token.len[0]     = 11;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len_min[1] = 2;
  token.len_max[1] = 6;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = JKSSTORE_BODY_MIN * 2;
  token.len_max[2] = JKSSTORE_BODY_MAX * 2;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len[3]     = 40;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // the length field must print back to the same digits

  if (token.buf[1][0] == '0') return (PARSER_SALT_VALUE);

  const u32 body_len = hc_strtoul ((const char *) token.buf[1], NULL, 10);

  if (body_len < JKSSTORE_BODY_MIN) return (PARSER_SALT_LENGTH);
  if (body_len > JKSSTORE_BODY_MAX) return (PARSER_SALT_LENGTH);

  if ((u32) token.len[2] != (body_len * 2)) return (PARSER_SALT_LENGTH);

  jksstore->body_len = body_len;

  hex_decode (token.buf[2], token.len[2], (u8 *) jksstore->body);

  // The kernels take the esalt of the first digest of a salt, so the salt has to stand for the whole
  // body. Autotune times its launches with the first salt. The word in front sorts the longest body
  // there, so that no other store gives a longer launch. An association attack keeps the salts in the
  // order of the hash list instead.

  sha1_ctx_t ctx;

  sha1_init (&ctx);

  sha1_update_swap (&ctx, jksstore->body, body_len);

  sha1_final (&ctx);

  salt->salt_buf[0] = JKSSTORE_BODY_MAX - body_len;

  for (u32 i = 0; i < 5; i++) salt->salt_buf[1 + i] = ctx.h[i];

  salt->salt_len = 24;

  const u8 *digest_pos = token.buf[3];

  digest[0] = byte_swap_32 (hex_to_u32 (&digest_pos[ 0]));
  digest[1] = byte_swap_32 (hex_to_u32 (&digest_pos[ 8]));
  digest[2] = byte_swap_32 (hex_to_u32 (&digest_pos[16]));
  digest[3] = byte_swap_32 (hex_to_u32 (&digest_pos[24]));
  digest[4] = byte_swap_32 (hex_to_u32 (&digest_pos[32]));

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const jksstore_t *jksstore = (const jksstore_t *) esalt_buf;

  const u32 body_len = jksstore->body_len;

  char *body_hex = (char *) hccalloc (1, (body_len * 2) + 1);

  hex_encode ((const u8 *) jksstore->body, body_len, (u8 *) body_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u*%s*%08x%08x%08x%08x%08x",
    SIGNATURE_JKSSTORE,
    body_len,
    body_hex,
    digest[0],
    digest[1],
    digest[2],
    digest[3],
    digest[4]);

  hcfree (body_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_usage_notice             = module_usage_notice;
}
