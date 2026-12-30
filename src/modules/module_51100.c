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

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_5;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_PRIVATE_KEY;
static const char *HASH_NAME      = "Bouncy Castle UBER keystore (PKCS#12 KDF SHA1, Twofish)";
static const u64   KERN_TYPE      = 51100;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP2;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u64   KERN_BITS      = KERN_BIT_INIT2
                                  | KERN_BIT_LOOP2;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$bks$1$1$20$1536$20$9d3a5cf17e0b42886fd1c4a93b5e7206d8f14ac7$d958470805f882538816068d654f13a98abdc69acbdd2b06adf6b9ddd1dfec3cedabda04d4359c428d7a95597c558a902fbd39b1233fba8973b04fb194dfdf1b3b6dba60185f4c821ef19c491b8de08fe66118f7dbb3c94bbbbcb6bd7d692ba45f7a2adc365a1ae1db188770cabc1231159ac611acde45ebe232d7970cdcea18ff2716018446beb66762e4f1a80e3d824de78e9261c0839aa0f52ff157babc1868c0670c76691967c29bb3920ea9edddb571e45446a1f5609ed8da79a66c7bec6bd8b10a279ac4528fe036f5fe345558f6b785ce72e32c32a6f4017b84dbf8ca8dff352868cecdcf08539859ef6eb90db2c118cd88aea7f44d93f4a728113d3be85f4f33e2f2a4bf49b029329c506689535d681f566704c28217189fae4266a9$0000000000000000000000000000000000000000";

#include "hooks_common.c"

static u64         module_kern_bits      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;       }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/bks2hashcat.py to extract the hash from an UBER keystore. For a BKS keystore of version 2 the same tool prints a line for hash-mode 24430.";
}

// The longest encrypted store. It has to be decrypted and hashed as a whole, and it holds every
// certificate of a truststore.

#define UBER_CT_MAX 262144

// a store without entries: the end marker and the SHA1, padded

#define UBER_CT_MIN 32

// Bouncy Castle writes 20 bytes and refuses any other length

#define UBER_SALT_LEN 20

// The limit of Bouncy Castle, which writes 1024 to 2047. The comp kernel derives the IV in one go,
// so the limit also bounds the time of that launch.

#define UBER_ITER_MAX 65536

// word position in salt_buf, behind the salt repeated to 64 bytes

#define UBER_SALT_VERSION 16

typedef struct uber_tmp
{
  u32 key1[5];
  u32 key2[5];

} uber_tmp_t;

typedef struct uber
{
  u32 ct_len;

  u32 ct[UBER_CT_MAX / 4];

} uber_t;

// The line of bks2john.py. The 1 is its number for UBER. The MAC key size and the MAC have no meaning
// for UBER and are always the same.

static const char *SIGNATURE_UBER = "$bks$1$";

static const char *UBER_NO_MAC = "0000000000000000000000000000000000000000";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (uber_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (uber_tmp_t);

  return tmp_size;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  uber_t *uber = (uber_t *) esalt_buf;

  memset (uber, 0, sizeof (uber_t));

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 8;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_UBER;

  token.len[0]     = 7;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // version

  token.sep[1]     = '$';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // MAC key size

  token.sep[2]     = '$';
  token.len[2]     = 2;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // iterations

  token.sep[3]     = '$';
  token.len_min[3] = 1;
  token.len_max[3] = 5;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // salt

  token.sep[4]     = '$';
  token.len[4]     = 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[5]     = '$';
  token.len[5]     = UBER_SALT_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // encrypted store

  token.sep[6]     = '$';
  token.len_min[6] = UBER_CT_MIN * 2;
  token.len_max[6] = UBER_CT_MAX * 2;
  token.attr[6]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // MAC

  token.sep[7]     = '$';
  token.len[7]     = 40;
  token.attr[7]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // versions 1 and 2 are the same, version 0 has another key derivation

  const u32 version = token.buf[1][0] - '0';

  if ((version != 1) && (version != 2)) return (PARSER_SIGNATURE_UNMATCHED);

  if (memcmp (token.buf[2], "20", 2) != 0) return (PARSER_SALT_VALUE);
  if (memcmp (token.buf[4], "20", 2) != 0) return (PARSER_SALT_LENGTH);

  if (memcmp (token.buf[7], UBER_NO_MAC, 40) != 0) return (PARSER_HASH_VALUE);

  // the iteration count must print back to the same digits, so a leading zero is refused

  if (token.buf[3][0] == '0') return (PARSER_SALT_ITERATION);

  const u32 iter = hc_strtoul ((const char *) token.buf[3], NULL, 10);

  if (iter < 1)             return (PARSER_SALT_ITERATION);
  if (iter > UBER_ITER_MAX) return (PARSER_SALT_ITERATION);

  if ((token.len[6] % 32) != 0) return (PARSER_CT_LENGTH);

  uber->ct_len = hex_decode (token.buf[6], token.len[6], (u8 *) uber->ct);

  // the S part of the KDF, the salt repeated to one SHA1 block, as big-endian words

  u8 salt_raw[UBER_SALT_LEN];

  hex_decode (token.buf[5], token.len[5], salt_raw);

  u8 *salt_ptr = (u8 *) salt->salt_buf;

  for (u32 i = 0; i < 64; i++) salt_ptr[i] = salt_raw[i % UBER_SALT_LEN];

  for (u32 i = 0; i < 16; i++) salt->salt_buf[i] = byte_swap_32 (salt->salt_buf[i]);

  salt->salt_buf[UBER_SALT_VERSION] = version;

  salt->salt_len = UBER_SALT_LEN;

  salt->salt_iter  = iter - 1;
  salt->salt_iter2 = iter - 1;

  // The stored SHA1 is inside the encrypted store, so there is no digest to compare with. Hashes with
  // the same salt and digest are taken for duplicates, so the digest stands for the encrypted store.

  sha1_ctx_t ctx;

  sha1_init (&ctx);

  sha1_update_swap (&ctx, uber->ct, uber->ct_len);

  sha1_final (&ctx);

  for (u32 i = 0; i < 5; i++) digest[i] = ctx.h[i];

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const uber_t *uber = (const uber_t *) esalt_buf;

  u32 salt_le[UBER_SALT_LEN / 4];

  for (u32 i = 0; i < UBER_SALT_LEN / 4; i++) salt_le[i] = byte_swap_32 (salt->salt_buf[i]);

  char salt_hex[(UBER_SALT_LEN * 2) + 1] = { 0 };

  hex_encode ((const u8 *) salt_le, UBER_SALT_LEN, (u8 *) salt_hex);

  char *ct_hex = (char *) hccalloc (1, (uber->ct_len * 2) + 1);

  hex_encode ((const u8 *) uber->ct, uber->ct_len, (u8 *) ct_hex);

  const int line_len = snprintf (line_buf, line_size, "%s%u$20$%u$%u$%s$%s$%s",
    SIGNATURE_UBER,
    salt->salt_buf[UBER_SALT_VERSION],
    salt->salt_iter + 1,
    UBER_SALT_LEN,
    salt_hex,
    ct_hex,
    UBER_NO_MAC);

  hcfree (ct_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
