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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_MESSAGING;
static const char *HASH_NAME      = "Wire Backup (Argon2id, XChaCha20-Poly1305)";
static const u64   KERN_TYPE      = 49300;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_DIMY_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_MP_MULTI_DISABLE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$wire$*4*4*33554432*8f5fb806981ed0a58f1fb5f72c8ac077*dc5213c041c83a0c03894ac6254a635a01067335d8d7ba6c61df25fdf8b51e99*dc36a852eeeb0a3d1cfbd1d1414c29c30b8180d73d87056c*28851ac3e5443f25d855fd03eadf6d77ade3e48f20bc18bb697ed8fa64a5c446848301ff658061f8931f8223c3f3a3d62cce090b4f7c902e9cc53e8829975a7586ebec707959790a771b9e4fd3c339fa2136c8adc6edfd4cd9ac195dd8c8b344dc6063f2acc9335e3e8bba247a77f0998df542f0dcee01d731cb5a32e9c6c36ee0e950409bfff3a140eaae9f0dfcfbef20947663fba7349c0039976a33ba2d3cef0c51";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/wire2hashcat.py to extract the hash from a password protected Wire backup (.wbu, .desktop_wbu, or the Android .zip with user-backup.cc20).";
}

// Layout 1 is the web and desktop legacy backup (.desktop_wbu): a 63 byte header with version "03",
// then one secretstream message over the whole ZIP, no AD. Layout 2 is the Android legacy backup
// (user-backup.cc20): the same header, then 4096 byte messages with the AD "03". Layout 4 is the
// cross-platform backup (.wbu): a 1024 byte header with version 4, then 4096 byte messages with the
// whole header as AD.

#define WIRE_LAYOUT_WEB_LEGACY      1
#define WIRE_LAYOUT_ANDROID_LEGACY  2
#define WIRE_LAYOUT_CROSS_PLATFORM  4

#define WIRE_CHUNK_MAX      4096
#define WIRE_ABYTES         17
#define WIRE_SALT_LEN       16
#define WIRE_USERID_LEN     32
#define WIRE_SS_HEADER_LEN  24
#define WIRE_TAG_LEN        16

// layout 1 carries the encrypted tag byte and the first 32 bytes of the ZIP

#define WIRE_LEGACY_DATA_LEN  33

#define WIRE_HEADER_LEN       1024
#define WIRE_HEADER_FIELDS    64

#define WIRE_OPS_MAX          0xffff
#define WIRE_MEM_MIN          8192

typedef struct wire
{
  u32 layout;
  u32 mem_limit;
  u32 hashed_user_id[8];
  u32 ss_header[6];
  u32 ad[16];
  u32 ad_len;
  u32 ad_total;
  u32 ct_tag;
  u32 ct[WIRE_CHUNK_MAX / 4];
  u32 ct_len;

} wire_t;

// this must exist so that argon2_common.c can work with correct sizes

typedef struct merged_options
{
  argon2_options_t argon2_options;
  wire_t           wire;

} merged_options_t;

#include "argon2_common.c"

static const char *SIGNATURE_WIRE = "$wire$";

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
  wire_t           *wire           = &merged_options->wire;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 8;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_WIRE;

  token.sep[0]     = '*';
  token.len[0]     = 6;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // the libsodium opslimit and memlimit (in bytes) from the backup header

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 5;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 4;
  token.len_max[3] = 10;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len[4]     = WIRE_SALT_LEN * 2;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[5]     = '*';
  token.len[5]     = WIRE_USERID_LEN * 2;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[6]     = '*';
  token.len[6]     = WIRE_SS_HEADER_LEN * 2;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.len_min[7] = (1 + WIRE_TAG_LEN + 1) * 2;
  token.len_max[7] = (WIRE_CHUNK_MAX + WIRE_ABYTES) * 2;
  token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  const u32 layout = token.buf[1][0] - '0';

  if ((layout != WIRE_LAYOUT_WEB_LEGACY) && (layout != WIRE_LAYOUT_ANDROID_LEGACY) && (layout != WIRE_LAYOUT_CROSS_PLATFORM)) return (PARSER_SIGNATURE_UNMATCHED);

  if ((token.len[7] % 2) != 0) return (PARSER_HASH_LENGTH);

  const u32 data_len = token.len[7] / 2;

  if ((layout == WIRE_LAYOUT_WEB_LEGACY) && (data_len != WIRE_LEGACY_DATA_LEN)) return (PARSER_HASH_LENGTH);

  // Every writer stores opslimit 4 and memlimit 33554432. libsodium takes memlimit in bytes and
  // gives Argon2 memlimit / 1024 KiB, rounded down, with one lane.

  const u64 ops = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u64 mem = hc_strtoull ((const char *) token.buf[3], NULL, 10);

  if (ops < 1)             return (PARSER_SALT_ITERATION);
  if (ops > WIRE_OPS_MAX)  return (PARSER_SALT_ITERATION);

  if (mem < WIRE_MEM_MIN)  return (PARSER_SALT_VALUE);
  if (mem > 0xffffffff)    return (PARSER_SALT_VALUE);

  argon2_options->type                = 2;
  argon2_options->version             = 19;
  argon2_options->memory_usage_in_kib = (u32) (mem / 1024);
  argon2_options->iterations          = (u32) ops;
  argon2_options->parallelism         = 1;
  argon2_options->digest_len          = 32;

  argon2_options->segment_length     = MAX (2, (argon2_options->memory_usage_in_kib / (ARGON2_SYNC_POINTS * argon2_options->parallelism)));
  argon2_options->lane_length        = argon2_options->segment_length * ARGON2_SYNC_POINTS;
  argon2_options->memory_block_count = argon2_options->lane_length * argon2_options->parallelism;

  salt->salt_len = hex_decode (token.buf[4], token.len[4], (u8 *) salt->salt_buf);

  salt->salt_iter = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_dimy = argon2_options->parallelism;

  // sort_by_salt () never reads the esalt, so m and p go into salt_buf_pc, same as the other Argon2
  // modes

  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;
  salt->salt_buf_pc[1] = argon2_options->parallelism;

  wire->layout    = layout;
  wire->mem_limit = (u32) mem;

  hex_decode (token.buf[5], token.len[5], (u8 *) wire->hashed_user_id);
  hex_decode (token.buf[6], token.len[6], (u8 *) wire->ss_header);

  u8 data[WIRE_CHUNK_MAX + WIRE_ABYTES];

  hex_decode (token.buf[7], token.len[7], data);

  wire->ct_tag = data[0];

  if (layout == WIRE_LAYOUT_WEB_LEGACY)
  {
    // No tag to compare. The kernel checks known plaintext, and the digest only has to tell hashes
    // apart.

    wire->ct_len = WIRE_LEGACY_DATA_LEN - 1;

    memcpy (wire->ct, &data[1], wire->ct_len);

    digest[0] = wire->ct[0];
    digest[1] = wire->ct[1];
    digest[2] = wire->ct[2];
    digest[3] = wire->ct[3];

    wire->ad_len   = 0;
    wire->ad_total = 0;

    return (PARSER_OK);
  }

  wire->ct_len = data_len - WIRE_ABYTES;

  memcpy (wire->ct, &data[1], wire->ct_len);

  // the Poly1305 tag, in the little-endian words poly1305_final () gives

  memcpy (digest, &data[1 + wire->ct_len], WIRE_TAG_LEN);

  u8 *ad = (u8 *) wire->ad;

  if (layout == WIRE_LAYOUT_ANDROID_LEGACY)
  {
    ad[0] = '0';
    ad[1] = '3';

    wire->ad_len   = 2;
    wire->ad_total = 2;

    return (PARSER_OK);
  }

  // The importer rebuilds the header from its fields to get the AD, so the reserved space after the
  // fields is zero in any backup it accepts. The kernel adds the zero bytes.

  const u32 ops32 = byte_swap_32 ((u32) ops);
  const u32 mem32 = byte_swap_32 ((u32) mem);

  memcpy (&ad[0], "WBUX", 4);

  ad[4] = 0;
  ad[5] = 0;
  ad[6] = WIRE_LAYOUT_CROSS_PLATFORM;

  memcpy (&ad[ 7], salt->salt_buf, WIRE_SALT_LEN);
  memcpy (&ad[23], wire->hashed_user_id, WIRE_USERID_LEN);
  memcpy (&ad[55], &ops32, 4);
  memcpy (&ad[59], &mem32, 4);

  ad[63] = 1;

  wire->ad_len   = WIRE_HEADER_FIELDS;
  wire->ad_total = WIRE_HEADER_LEN;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const merged_options_t *merged_options = (const merged_options_t *) esalt_buf;

  const argon2_options_t *argon2_options = &merged_options->argon2_options;
  const wire_t           *wire           = &merged_options->wire;

  u8 data[WIRE_CHUNK_MAX + WIRE_ABYTES];

  data[0] = (u8) wire->ct_tag;

  memcpy (&data[1], wire->ct, wire->ct_len);

  u32 data_len = 1 + wire->ct_len;

  if (wire->layout != WIRE_LAYOUT_WEB_LEGACY)
  {
    memcpy (&data[data_len], digest_buf, WIRE_TAG_LEN);

    data_len += WIRE_TAG_LEN;
  }

  // hex_encode writes no terminator, the zeroes end each string

  char salt_hex[(WIRE_SALT_LEN * 2) + 1]                  = { 0 };
  char userid_hex[(WIRE_USERID_LEN * 2) + 1]              = { 0 };
  char header_hex[(WIRE_SS_HEADER_LEN * 2) + 1]           = { 0 };
  char data_hex[((WIRE_CHUNK_MAX + WIRE_ABYTES) * 2) + 1] = { 0 };

  hex_encode ((const u8 *) salt->salt_buf,       salt->salt_len,     (u8 *) salt_hex);
  hex_encode ((const u8 *) wire->hashed_user_id, WIRE_USERID_LEN,    (u8 *) userid_hex);
  hex_encode ((const u8 *) wire->ss_header,      WIRE_SS_HEADER_LEN, (u8 *) header_hex);
  hex_encode ((const u8 *) data,                 data_len,           (u8 *) data_hex);

  const int line_len = snprintf (line_buf, line_size, "%s*%u*%u*%u*%s*%s*%s*%s",
    SIGNATURE_WIRE,
    wire->layout,
    argon2_options->iterations,
    wire->mem_limit,
    salt_hex,
    userid_hex,
    header_hex,
    data_hex);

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
