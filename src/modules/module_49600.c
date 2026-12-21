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
static const u32   DGST_SIZE      = DGST_SIZE_4_16;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_FBE;
static const char *HASH_NAME      = "Picocrypt (Argon2id, SHA3-512)";
static const u64   KERN_TYPE      = 49600;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_DIMY_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_MP_MULTI_DISABLE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$picocrypt$1*v1.19*4*131072*4*c21e5997bae1d713fdeaff7dd52db87f*9388a736b60c74bc8b3e41162879839b5ab5c87f740c198c7b9b8facb94fda66c85ac284b0a14254ee45cb7e6f2f0b39507a03d58234d870b5e5cb337f1ab2ec";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/picocrypt2hashcat.py to extract the hash from a volume (.pcv) of Picocrypt 1.14 to 1.49 or of Picocrypt-NG with a v2 header, and with --deniable from a deniable volume. The PCV3 format of Picocrypt-NG 3.0 and later is not supported. Picocrypt-NG converts a non-ASCII password to Unicode NFC before Argon2id, so give such candidates in NFC form.";
}

// Form 1 is a Picocrypt v1.14 to v1.49 volume, whose header keeps SHA3-512 of the Argon2id key.
// Form 2 is a Picocrypt-NG v2 volume, whose header keeps HMAC-SHA3-512 over the header fields, keyed
// by HKDF-SHA3 output from the Argon2id key. Form 3 is a deniable volume, XChaCha20 over a whole
// volume, checked against the Reed-Solomon encoded version string at its start.

#define PICOCRYPT_FORM_V1        1
#define PICOCRYPT_FORM_V2        2
#define PICOCRYPT_FORM_DENIABLE  3

#define PICOCRYPT_SALT_LEN       16
#define PICOCRYPT_HKDF_SALT_LEN  32
#define PICOCRYPT_NONCE_LEN      24
#define PICOCRYPT_KEY_HASH_LEN   64
#define PICOCRYPT_DENIABLE_LEN   15

// The v2 header MAC covers version, comment length, comments, flags, both salts, the Serpent IV,
// the nonce and the keyfile hash: 135 bytes and the comments. The comment length is 5 digits, so
// there are at most 99999 comment bytes, and the message is rounded up to whole words.

#define PICOCRYPT_MSG_FIXED      135
#define PICOCRYPT_COMMENTS_MAX   99999
#define PICOCRYPT_MSG_MAX        100136

#define PICOCRYPT_T_MAX          0xffff
#define PICOCRYPT_M_MAX          4194304
#define PICOCRYPT_P_MAX          32

typedef struct picocrypt
{
  u32 form;
  u32 version[2];
  u32 hkdf_sha3_512;
  u32 hkdf_salt[8];
  u32 nonce[6];
  u32 ct[4];
  u32 msg_len;
  u32 msg[PICOCRYPT_MSG_MAX / 4];

} picocrypt_t;

// this must exist so that argon2_common.c can work with correct sizes

typedef struct merged_options
{
  argon2_options_t argon2_options;
  picocrypt_t      picocrypt;

} merged_options_t;

#include "argon2_common.c"

static const char *SIGNATURE_PICOCRYPT_V1       = "$picocrypt$1";
static const char *SIGNATURE_PICOCRYPT_V2       = "$picocrypt$2";
static const char *SIGNATURE_PICOCRYPT_DENIABLE = "$picocrypt$d";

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

// m49600_comp keeps two SHA3-512 HMAC contexts and the HKDF state for the v2 header MAC. CUDA
// reports a 2152 byte stack per work item for it on sm_89, above the 2048 an argon2 comp kernel is
// budgeted, so the argon2 blocks get that much less of the card. HIP reports 560 on gfx1100.

#define PICOCRYPT_SPILL_BYTES_PER_ITEM 3072

static char *module_extra_tuningdb_block (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, const backend_ctx_t *backend_ctx, MAYBE_UNUSED const hashes_t *hashes, const u32 device_id, const u32 kernel_accel_user)
{
  return argon2_module_extra_tuningdb_block_spill (hashconfig, user_options, user_options_extra, backend_ctx, hashes, device_id, kernel_accel_user, PICOCRYPT_SPILL_BYTES_PER_ITEM);
}

static bool is_digit (const u8 c)
{
  const bool rc = ((c >= '0') && (c <= '9'));

  return rc;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  merged_options_t *merged_options = (merged_options_t *) esalt_buf;

  argon2_options_t *argon2_options = &merged_options->argon2_options;
  picocrypt_t      *picocrypt      = &merged_options->picocrypt;

  if (line_len < 13) return (PARSER_SIGNATURE_UNMATCHED);

  u32 form;

  if      (strncmp (line_buf, SIGNATURE_PICOCRYPT_V1,       12) == 0) form = PICOCRYPT_FORM_V1;
  else if (strncmp (line_buf, SIGNATURE_PICOCRYPT_V2,       12) == 0) form = PICOCRYPT_FORM_V2;
  else if (strncmp (line_buf, SIGNATURE_PICOCRYPT_DENIABLE, 12) == 0) form = PICOCRYPT_FORM_DENIABLE;
  else return (PARSER_SIGNATURE_UNMATCHED);

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.signatures_cnt    = 3;
  token.signatures_buf[0] = SIGNATURE_PICOCRYPT_V1;
  token.signatures_buf[1] = SIGNATURE_PICOCRYPT_V2;
  token.signatures_buf[2] = SIGNATURE_PICOCRYPT_DENIABLE;

  token.sep[0]     = '*';
  token.len[0]     = 12;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // form 1 carries the version string before the Argon2id cost

  u32 pos = 1;

  if (form == PICOCRYPT_FORM_V1)
  {
    token.sep[pos]  = '*';
    token.len[pos]  = 5;
    token.attr[pos] = TOKEN_ATTR_FIXED_LENGTH;

    pos++;
  }

  const u32 pos_cost = pos;

  token.sep[pos]     = '*';
  token.len_min[pos] = 1;
  token.len_max[pos] = 5;
  token.attr[pos]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_DIGIT;

  pos++;

  token.sep[pos]     = '*';
  token.len_min[pos] = 1;
  token.len_max[pos] = 7;
  token.attr[pos]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_DIGIT;

  pos++;

  token.sep[pos]     = '*';
  token.len_min[pos] = 1;
  token.len_max[pos] = 2;
  token.attr[pos]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_DIGIT;

  pos++;

  const u32 pos_data = pos;

  if (form == PICOCRYPT_FORM_V1)
  {
    token.sep[pos]  = '*';
    token.len[pos]  = PICOCRYPT_SALT_LEN * 2;
    token.attr[pos] = TOKEN_ATTR_FIXED_LENGTH
                    | TOKEN_ATTR_VERIFY_HEX;

    pos++;

    token.sep[pos]  = '*';
    token.len[pos]  = PICOCRYPT_KEY_HASH_LEN * 2;
    token.attr[pos] = TOKEN_ATTR_FIXED_LENGTH
                    | TOKEN_ATTR_VERIFY_HEX;

    pos++;
  }
  else if (form == PICOCRYPT_FORM_V2)
  {
    token.sep[pos]  = '*';
    token.len[pos]  = PICOCRYPT_KEY_HASH_LEN * 2;
    token.attr[pos] = TOKEN_ATTR_FIXED_LENGTH
                    | TOKEN_ATTR_VERIFY_HEX;

    pos++;

    token.sep[pos]     = '*';
    token.len_min[pos] = PICOCRYPT_MSG_FIXED * 2;
    token.len_max[pos] = (PICOCRYPT_MSG_FIXED + PICOCRYPT_COMMENTS_MAX) * 2;
    token.attr[pos]    = TOKEN_ATTR_VERIFY_LENGTH
                       | TOKEN_ATTR_VERIFY_HEX;

    pos++;
  }
  else
  {
    token.sep[pos]  = '*';
    token.len[pos]  = PICOCRYPT_SALT_LEN * 2;
    token.attr[pos] = TOKEN_ATTR_FIXED_LENGTH
                    | TOKEN_ATTR_VERIFY_HEX;

    pos++;

    token.sep[pos]  = '*';
    token.len[pos]  = PICOCRYPT_NONCE_LEN * 2;
    token.attr[pos] = TOKEN_ATTR_FIXED_LENGTH
                    | TOKEN_ATTR_VERIFY_HEX;

    pos++;

    token.sep[pos]  = '*';
    token.len[pos]  = PICOCRYPT_DENIABLE_LEN * 2;
    token.attr[pos] = TOKEN_ATTR_FIXED_LENGTH
                    | TOKEN_ATTR_VERIFY_HEX;

    pos++;
  }

  token.token_cnt = pos;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // Picocrypt derives the key with Argon2id t 4, m 1048576 KiB, p 4, and t 8, p 8 in paranoid mode.
  // Releases 1.14 to 1.21 had a fast mode with m 131072 KiB. The line carries the cost, so any
  // value Argon2 accepts is taken.

  const u64 t = hc_strtoull ((const char *) token.buf[pos_cost + 0], NULL, 10);
  const u64 m = hc_strtoull ((const char *) token.buf[pos_cost + 1], NULL, 10);
  const u64 p = hc_strtoull ((const char *) token.buf[pos_cost + 2], NULL, 10);

  if (t < 1)                return (PARSER_SALT_ITERATION);
  if (t > PICOCRYPT_T_MAX)  return (PARSER_SALT_ITERATION);

  if (p < 1)                return (PARSER_HASH_VALUE);
  if (p > PICOCRYPT_P_MAX)  return (PARSER_HASH_VALUE);

  if (m < (8 * p))          return (PARSER_HASH_VALUE);
  if (m > PICOCRYPT_M_MAX)  return (PARSER_HASH_VALUE);

  argon2_options->type                = 2;
  argon2_options->version             = 19;
  argon2_options->memory_usage_in_kib = (u32) m;
  argon2_options->iterations          = (u32) t;
  argon2_options->parallelism         = (u32) p;
  argon2_options->digest_len          = 32;

  argon2_options->segment_length     = MAX (2, (argon2_options->memory_usage_in_kib / (ARGON2_SYNC_POINTS * argon2_options->parallelism)));
  argon2_options->lane_length        = argon2_options->segment_length * ARGON2_SYNC_POINTS;
  argon2_options->memory_block_count = argon2_options->lane_length * argon2_options->parallelism;

  picocrypt->form = form;

  u8 *version = (u8 *) picocrypt->version;

  if (form == PICOCRYPT_FORM_V1)
  {
    const u8 *v = token.buf[1];

    if (v[0] != 'v') return (PARSER_SIGNATURE_UNMATCHED);
    if (v[1] != '1') return (PARSER_SIGNATURE_UNMATCHED);
    if (v[2] != '.') return (PARSER_SIGNATURE_UNMATCHED);

    if (is_digit (v[3]) == false) return (PARSER_SIGNATURE_UNMATCHED);
    if (is_digit (v[4]) == false) return (PARSER_SIGNATURE_UNMATCHED);

    memcpy (version, v, 5);

    salt->salt_len = hex_decode (token.buf[pos_data + 0], token.len[pos_data + 0], (u8 *) salt->salt_buf);

    hex_decode (token.buf[pos_data + 1], token.len[pos_data + 1], (u8 *) digest);
  }
  else if (form == PICOCRYPT_FORM_V2)
  {
    hex_decode (token.buf[pos_data + 0], token.len[pos_data + 0], (u8 *) digest);

    u8 *msg = (u8 *) picocrypt->msg;

    const u32 msg_len = hex_decode (token.buf[pos_data + 1], token.len[pos_data + 1], msg);

    if (msg[0] != 'v') return (PARSER_SIGNATURE_UNMATCHED);
    if (msg[1] != '2') return (PARSER_SIGNATURE_UNMATCHED);
    if (msg[2] != '.') return (PARSER_SIGNATURE_UNMATCHED);

    if (is_digit (msg[3]) == false) return (PARSER_SIGNATURE_UNMATCHED);
    if (is_digit (msg[4]) == false) return (PARSER_SIGNATURE_UNMATCHED);

    u32 comments_len = 0;

    for (u32 i = 5; i < 10; i++)
    {
      if (is_digit (msg[i]) == false) return (PARSER_SALT_VALUE);

      comments_len = (comments_len * 10) + (msg[i] - '0');
    }

    if (msg_len != (PICOCRYPT_MSG_FIXED + comments_len)) return (PARSER_HASH_LENGTH);

    memcpy (version, msg, 5);

    // the Argon2 salt and the HKDF salt follow the comments and the 5 flag bytes

    const u32 salt_pos = 15 + comments_len;

    memcpy (salt->salt_buf, &msg[salt_pos], PICOCRYPT_SALT_LEN);

    salt->salt_len = PICOCRYPT_SALT_LEN;

    memcpy (picocrypt->hkdf_salt, &msg[salt_pos + PICOCRYPT_SALT_LEN], PICOCRYPT_HKDF_SALT_LEN);

    picocrypt->msg_len = msg_len;

    // Picocrypt-NG 2.00 and also 2.01 and 2.02 write "v2.00", with different HKDF hashes

    picocrypt->hkdf_sha3_512 = (memcmp (version, "v2.00", 5) == 0) ? 1 : 0;
  }
  else
  {
    salt->salt_len = hex_decode (token.buf[pos_data + 0], token.len[pos_data + 0], (u8 *) salt->salt_buf);

    hex_decode (token.buf[pos_data + 1], token.len[pos_data + 1], (u8 *) picocrypt->nonce);
    hex_decode (token.buf[pos_data + 2], token.len[pos_data + 2], (u8 *) picocrypt->ct);

    // No tag to compare. The kernel checks known plaintext, and the digest only has to tell hashes
    // apart.

    digest[0] = picocrypt->nonce[0];
    digest[1] = picocrypt->nonce[1];
    digest[2] = picocrypt->nonce[2];
    digest[3] = picocrypt->nonce[3];
  }

  salt->salt_iter = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_dimy = argon2_options->parallelism;

  // sort_by_salt () never reads the esalt, so m and p go into salt_buf_pc, same as the other Argon2
  // modes

  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;
  salt->salt_buf_pc[1] = argon2_options->parallelism;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const merged_options_t *merged_options = (const merged_options_t *) esalt_buf;

  const argon2_options_t *argon2_options = &merged_options->argon2_options;
  const picocrypt_t      *picocrypt      = &merged_options->picocrypt;

  const u32 t = argon2_options->iterations;
  const u32 m = argon2_options->memory_usage_in_kib;
  const u32 p = argon2_options->parallelism;

  // hex_encode writes no terminator, the zeroes end each string

  char salt_hex[(PICOCRYPT_SALT_LEN * 2) + 1]     = { 0 };
  char hash_hex[(PICOCRYPT_KEY_HASH_LEN * 2) + 1] = { 0 };

  if (picocrypt->form == PICOCRYPT_FORM_V1)
  {
    hex_encode ((const u8 *) salt->salt_buf, PICOCRYPT_SALT_LEN,     (u8 *) salt_hex);
    hex_encode ((const u8 *) digest_buf,     PICOCRYPT_KEY_HASH_LEN, (u8 *) hash_hex);

    const char *version = (const char *) picocrypt->version;

    const int line_len = snprintf (line_buf, line_size, "%s*%.5s*%u*%u*%u*%s*%s", SIGNATURE_PICOCRYPT_V1, version, t, m, p, salt_hex, hash_hex);

    return line_len;
  }

  if (picocrypt->form == PICOCRYPT_FORM_V2)
  {
    hex_encode ((const u8 *) digest_buf, PICOCRYPT_KEY_HASH_LEN, (u8 *) hash_hex);

    // the message is up to 200 KB of hex, written straight into the line rather than onto the stack

    const int head_len = snprintf (line_buf, line_size, "%s*%u*%u*%u*%s*", SIGNATURE_PICOCRYPT_V2, t, m, p, hash_hex);

    const int line_len = head_len + (int) (picocrypt->msg_len * 2);

    // as snprintf () does, the length the whole line needs when it does not fit

    if (line_len >= line_size) return line_len;

    hex_encode ((const u8 *) picocrypt->msg, picocrypt->msg_len, (u8 *) line_buf + head_len);

    line_buf[line_len] = 0;

    return line_len;
  }

  char nonce_hex[(PICOCRYPT_NONCE_LEN * 2) + 1] = { 0 };
  char ct_hex[(PICOCRYPT_DENIABLE_LEN * 2) + 1] = { 0 };

  hex_encode ((const u8 *) salt->salt_buf,  PICOCRYPT_SALT_LEN,     (u8 *) salt_hex);
  hex_encode ((const u8 *) picocrypt->nonce, PICOCRYPT_NONCE_LEN,    (u8 *) nonce_hex);
  hex_encode ((const u8 *) picocrypt->ct,    PICOCRYPT_DENIABLE_LEN, (u8 *) ct_hex);

  const int line_len = snprintf (line_buf, line_size, "%s*%u*%u*%u*%s*%s*%s", SIGNATURE_PICOCRYPT_DENIABLE, t, m, p, salt_hex, nonce_hex, ct_hex);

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
  module_ctx->module_hash_encode             = module_hash_encode;
  module_ctx->module_jit_build_options       = argon2_module_jit_build_options;
  module_ctx->module_tmp_size                = module_tmp_size;
  module_ctx->module_usage_notice            = module_usage_notice;
}
