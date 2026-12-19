/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include <inttypes.h>
#include "common.h"
#include "types.h"
#include "modules.h"
#include "bitops.h"
#include "convert.h"
#include "shared.h"
#include "parser.h"
#include "memory.h"
#include "filehandling.h"
#include "event.h"
#include "system.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "RAR 5.0";
static const u64   KERN_TYPE      = 46800;
static const u64   KERN_BITS      = KERN_BIT_HOOK23;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
// Files of one archive share their salt. The salt of a type 0 hash is those 16 bytes and nothing
// else, so such hashes form one salt group and PBKDF2 runs once for all of them. The comp kernel is
// then called once per hash of the group, the way the Kerberos AES modes do it.

static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_DEEP_COMP_KERNEL;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$rar$50$*0*38466361001011015181344360681307*15*00000000000000000000000000000000*cc7a30583e62676a*0*****$/rar$";

// 'hashcat rocks' packed by rar 6.12 (-ma5 -m3), its check value cleared, for a run with lines for
// the host hook, see module_st_hash ().

static const char *ST_HASH_HOST   = "$rar$50$*1*7819d8a9500084657214be73a9893109*15*2483044bbb3c1f2f12538314b70fda4f**1*9622d59d*20*d*3*a169ad583717104f35761fd11894905ee8ebb55462ab72a48963f4e142b72b71$/rar$";

#define MODULE_OWN_OPTS_TYPE
#define MODULE_OWN_ST_HASH

#include "hooks_common.c"

// The RAR 5.0 decompressor and the checksums an entry without a password check value is verified
// with, and what the RAR modules share.

#include "rar_50_unpack.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "Use tools/rar2hashcat.py to get the hash. The old $rar5$ hash format is still accepted.";
}

typedef struct pbkdf2_sha256_tmp
{
  u32  ipad[8];
  u32  opad[8];

  u32  dgst[32];

  // out[0..7] is the running PBKDF2 output. out[8..15] keeps it as it was after 2^lg2 iterations,
  // which is the AES key, and out[16..23] as it was 16 iterations later, which is the hash key.

  u32  out[32];

} pbkdf2_sha256_tmp_t;

// One per hash. The kernel reads the first 7 words. The rest is what a line is written back from:
// hashcat hands a hook salt over by the position of its salt, so only an esalt is certain to
// belong to the hash being written. The entry data of a type 1 hash is the exception. It is in the
// hook salt, and such a hash has a salt of its own.

typedef struct rar50
{
  u32 iv[4];

  // type is 0 for a hash with a password check value, which is in psw_check, and 1 for one that
  // is decrypted and compared with its checksum.

  u32 type;
  u32 psw_check[2];

  // old_format is 1 when the line was a $rar5$ one, so that it is written back as one. The
  // rest describes a type 1 entry: the kind of checksum (RAR50_CHECK_*), the method (0 stored, 1 to
  // 5 compressed), the sizes and the checksum (a CRC32 as 4 bytes, most significant first, or the
  // 32 byte BLAKE2sp digest).

  u32 old_format;
  u32 check_type;
  u32 method;
  u32 data_len;
  u32 reserved;

  u64 pack_size;
  u64 unpack_size;

  u8  check[32];

} rar50_t;

// What the kernel hands the host for a type 1 hash, as SHA-256 state words.

typedef struct rar50_hook
{
  u32 key[8];
  u32 hash_key[8];

  u32 hook_success;

} rar50_hook_t;

// The most encrypted data one hash line may carry. tools/rar2hashcat.py writes an entry whole up to
// this size and nothing above it, because a cut stream cannot be checked against the file checksum.

#define RAR50_DATA_MAX (4 * 1024 * 1024)

// The entry data is part of the hook salt, so that it lives and dies with the slot hashcat keeps
// for the hash and nothing is left to free: a hash is parsed and dropped in more places than a
// module is told about. How many bytes of it a slot has is decided for the run, by
// rar_data_room ().

typedef struct rar50_hook_salt
{
  // The same fields as in rar50_t, and the encrypted entry itself, of which data_len bytes are used.

  u32 type;
  u32 old_format;
  u32 check_type;
  u32 method;
  u32 data_len;
  u32 reserved;

  u64 pack_size;
  u64 unpack_size;

  u8  iv[16];
  u8  check[32];

  u8  data[];

} rar50_hook_salt_t;

// The buffers one hook thread keeps between candidates, allocated on first use.

typedef struct rar50_work
{
  rar_work_t work;

  // The window buffers track their own failure inside rar50_buffers_ready.

  rar50_buffers_t buffers;

} rar50_work_t;

// Hook thread i of every device is handed the same one of these, and the devices run at the same
// time, so each device has a set of buffers of its own.

typedef struct rar50_hook_extra
{
  rar50_work_t work[DEVICES_MAX];

  // the size of one hook salt in this run, for the hook, which is not handed the hashconfig

  u64 hook_salt_size;

} rar50_hook_extra_t;


static const char *SIGNATURE_RAR5       = "$rar5$";
static const char *SIGNATURE_RAR50      = "$rar$50$";
static const char *SIGNATURE_RAR50_HOST = "$rar$50$*1*";

// Only a type 1 line is verified on the host. A run without one has the launches the former mode
// 13000 had, see rar_lines_have ().

static u64 module_kern_bits (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const char *marks[1] = { SIGNATURE_RAR50_HOST };

  const u64 kern_bits = (rar_lines_have (user_options_extra, marks, 1) == true) ? KERN_BITS : 0;

  return kern_bits;
}

// A run with the host hook self-tests it, and so the key the kernel hands it, with a type 1 line.
// Every other run self-tests the password check value.

static const char *module_st_hash (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const char *marks[1] = { SIGNATURE_RAR50_HOST };

  const char *st_hash = (rar_lines_have (user_options_extra, marks, 1) == true) ? ST_HASH_HOST : ST_HASH;

  return st_hash;
}

// A type 1 line is confirmed by a CRC32, of the file or of the first header, unless the archive
// keeps BLAKE2sp sums. A stored entry has nothing else, and the decoder lets some wrong keys through
// to the CRC32, so a wrong password can pass and --keep-guessing is suggested. A type 0 line has the
// 64 bit password check value.

static u64 module_opts_type (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const char *marks[1] = { SIGNATURE_RAR50_HOST };

  const u64 suggest_kg = (rar_lines_have (user_options_extra, marks, 1) == true) ? OPTS_TYPE_SUGGEST_KG : 0;

  return OPTS_TYPE | suggest_kg;
}

static bool module_unstable_warning (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  if ((device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) && (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU))
  {
    if (device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_SDK)
    {
      // Intel Iris
      return true;
    }
  }

  return false;
}

static char *module_jit_build_options (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  char *jit_build_options = NULL;

  // Extra treatment for Apple systems
  if (device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE)
  {
    return jit_build_options;
  }

  // NVIDIA GPU
  if (device_param->opencl_device_vendor_id == VENDOR_ID_NV)
  {
    hc_asprintf (&jit_build_options, "-D _unroll");
  }

  // HIP
  if (device_param->opencl_device_vendor_id == VENDOR_ID_AMD_USE_HIP)
  {
    hc_asprintf (&jit_build_options, "-D _unroll");
  }

  // ROCM
  if ((device_param->opencl_device_vendor_id == VENDOR_ID_AMD) && (device_param->has_vperm == true))
  {
    hc_asprintf (&jit_build_options, "-D _unroll");
  }

  return jit_build_options;
}

// The kernel declares the same struct with its host-only part as plain words, so the two have to
// agree on the size or every hash after the first reads the wrong esalt.

_Static_assert (sizeof (rar50_t) == 96, "rar50_t is 96 bytes in OpenCL/m46800-pure.cl");

static u32 module_deep_comp_kernel (MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const u32 salt_pos, MAYBE_UNUSED const u32 digest_pos)
{
  return KERN_RUN_3;
}

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return (u64) sizeof (rar50_t);
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return (u64) sizeof (pbkdf2_sha256_tmp_t);
}

static u64 module_hook_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  // A run without the hook stage hands nothing to the host. One word per candidate is what hashcat
  // sets aside for a mode without hooks.

  if ((hashconfig->kern_bits & KERN_BIT_HOOK23) == 0) return (u64) sizeof (u32);

  return (u64) sizeof (rar50_hook_t);
}

static u64 module_hook_salt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  // The lines of a run without the hook stage were looked at, and none of them carries an entry.
  // So a hash of such a run has no room for one, and that is what makes the parser refuse a type 1
  // line that turns up there all the same, from a potfile for one: nothing in the run could verify
  // it. Without a hash to go by nothing was looked at, and the room is the whole of it.

  if ((user_options_extra->hc_hash != NULL) && ((hashconfig->kern_bits & KERN_BIT_HOOK23) == 0)) return (u64) sizeof (rar50_hook_salt_t);

  return (u64) sizeof (rar50_hook_salt_t) + rar_data_room (user_options_extra, RAR50_DATA_MAX);
}

static u64 module_hook_extra_param_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return (u64) sizeof (rar50_hook_extra_t);
}

static bool module_hook_extra_param_init (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const folder_config_t *folder_config, MAYBE_UNUSED const backend_ctx_t *backend_ctx, void *hook_extra_param)
{
  memset (hook_extra_param, 0, sizeof (rar50_hook_extra_t));

  rar50_hook_extra_t *extra = (rar50_hook_extra_t *) hook_extra_param;

  extra->hook_salt_size = hashconfig->hook_salt_size;

  return true;
}

static bool module_hook_extra_param_term (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const folder_config_t *folder_config, MAYBE_UNUSED const backend_ctx_t *backend_ctx, void *hook_extra_param)
{
  rar50_hook_extra_t *extra = (rar50_hook_extra_t *) hook_extra_param;

  for (u32 d = 0; d < DEVICES_MAX; d++)
  {
    rar50_work_t *work = &extra->work[d];

    rar_work_term (&work->work);

    rar50_buffers_free (&work->buffers);
  }

  rar_work_report (hashcat_ctx, user_options, "RAR 5.0");

  return true;
}

// Hook23: CPU-side verification of a type 1 hash. The kernel exported the AES key and the hash key.
// The entry is decrypted, unpacked if it is compressed, and its checksum compared with the one in
// the hash line. Nothing else counts as a match.

static void module_hook23 (hc_device_param_t *device_param, const void *hook_extra_param, const void *hook_salts_buf, const u32 salt_pos, const u64 pw_pos)
{
  rar50_hook_t *hook_items = (rar50_hook_t *) device_param->hooks_buf;
  rar50_hook_t *hook_item  = &hook_items[pw_pos];

  // The interface hands this over as const, but it belongs to this module and this hook thread.

  rar50_hook_extra_t *shared = (rar50_hook_extra_t *) hook_extra_param;

  const rar50_hook_salt_t *rar50 = (const rar50_hook_salt_t *) ((const u8 *) hook_salts_buf + ((u64) salt_pos * shared->hook_salt_size));

  hook_item->hook_success = 0;

  if (rar50->type != 1) return;

  const u32 data_len = rar50->data_len;

  if ((data_len < 16) || (data_len > RAR50_DATA_MAX)) return;

  rar50_work_t *extra = &shared->work[device_param->device_id];

  u8 *plain = rar_work_plain (&extra->work, RAR50_DATA_MAX + 16);

  if (plain == NULL) return;

  // The kernel hands over SHA-256 state words. The key bytes are those words most significant byte
  // first, and the host AES takes its key as words read least significant byte first.

  u32 key[8];
  u8  hash_key[32];

  for (u32 i = 0; i < 8; i++)
  {
    key[i] = byte_swap_32 (hook_item->key[i]);

    hash_key[i * 4 + 0] = (u8) (hook_item->hash_key[i] >> 24);
    hash_key[i * 4 + 1] = (u8) (hook_item->hash_key[i] >> 16);
    hash_key[i * 4 + 2] = (u8) (hook_item->hash_key[i] >>  8);
    hash_key[i * 4 + 3] = (u8) (hook_item->hash_key[i] >>  0);
  }

  rar_aes_t aes;

  rar_aes_init (&aes, (const u8 *) key, 32);

  u32 chain[4];

  memcpy (chain, rar50->iv, 16);

  if (rar50->check_type == RAR50_CHECK_HEADER)
  {
    // The first block says how long the header is, and only that much is decrypted. A wrong key
    // nearly always asks for more than the line carries.

    rar_cbc_decrypt (&aes, chain, rar50->data, plain, 16);

    u32 type_pos = 0;

    const u64 end = rar50_header_end (plain, data_len, &type_pos);

    if (end == 0) return;

    const u32 need = (u32) ((end + 15) & ~15ull);

    if (need > 16) rar_cbc_decrypt (&aes, chain, &rar50->data[16], &plain[16], need - 16);

    if (rar50_header_matches (plain, need) == true) hook_item->hook_success = 1;

    return;
  }

  rar50_sum_t sum;

  if (rar50->method == 0)
  {
    if (rar50->unpack_size > data_len) return;

    rar50_sum_init (&sum, rar50->check_type);

    // Piece by piece into the front of the buffer, as rar_cbc_crc32 () does it and for its reason.

    u64 left = rar50->unpack_size;

    for (u32 off = 0; (off < data_len) && (left > 0); off += RAR_STORED_PIECE)
    {
      const u32 len = MIN ((u32) RAR_STORED_PIECE, data_len - off);

      rar_cbc_decrypt (&aes, chain, &rar50->data[off], plain, len);

      const u64 take = MIN (left, (u64) len);

      rar50_sum_update (&sum, plain, (size_t) take);

      left -= take;
    }

    if (rar50_sum_matches (&sum, rar50->check_type, hash_key, rar50->check) == true) hook_item->hook_success = 1;

    return;
  }

  // Compressed. The head of the first block decides all but 3 of 2048 candidates before anything
  // else is decrypted.

  rar_cbc_decrypt (&aes, chain, rar50->data, plain, 16);

  if (rar50_block_header_ok (plain) == false) return;

  // The window and filter buffers. rar50_buffers_ready does not retry a window size that already
  // failed, so this does not reprint for every candidate.

  if (rar50_buffers_ready (&extra->buffers, rar50->unpack_size) == false)
  {
    extra->work.no_memory_cnt++;

    return;
  }

  // The decoder gets the first block and has the rest decrypted as it reads on. The second layout
  // reads what the first one decrypted already.

  rar_cbc_source_t source;
  rar_input_t      input;

  rar_cbc_input (&input, &source, &aes, rar50->data, plain, data_len);

  // The hash line does not say whether rar 5.x or rar 7.x wrote the entry, and the two differ in
  // the size of the distance table. The rar 5.x layout is tried first.

  bool unsupported_any = false;

  for (u32 layout = 0; layout < 2; layout++)
  {
    bool header_ok   = false;
    bool unsupported = false;

    rar50_sum_init (&sum, rar50->check_type);

    const bool ok = rar50_unpack (&extra->buffers, &input, rar50->unpack_size, (layout == 1), &sum, &header_ok, &unsupported);

    if (ok == true)
    {
      if (rar50_sum_matches (&sum, rar50->check_type, hash_key, rar50->check) == true)
      {
        hook_item->hook_success = 1;

        return;
      }
    }

    if (unsupported == true) unsupported_any = true;

    if (header_ok == false) break;
  }

  if (unsupported_any == true) extra->work.unsupported_cnt++;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  rar50_t *rar50 = (rar50_t *) esalt_buf;

  rar50_hook_salt_t *hook_salt = (rar50_hook_salt_t *) hook_salt_buf;

  // Only what is in front of the data: data_len says how much of the data counts.

  memset (hook_salt, 0, sizeof (rar50_hook_salt_t));

  const u64 room = hashconfig->hook_salt_size - sizeof (rar50_hook_salt_t);

  if ((line_len > 8) && (strncmp (line_buf, SIGNATURE_RAR50, 8) == 0))
  {
    // $rar$50$*type*salt*lg2*iv*pswcheck*checktype*checksum*ps*us*method*data$/rar$, numbers in hex
    // but lg2. Type 0 fills pswcheck and leaves the 5 fields after checktype empty. Type 1 leaves
    // pswcheck empty and fills the rest, except that checktype 4 has no checksum.

    if ((line_len < 14) || (memcmp (&line_buf[line_len - 6], SIGNATURE_RAR_STOP, 6) != 0)) return (PARSER_SIGNATURE_UNMATCHED);

    hc_token_t token;

    memset (&token, 0, sizeof (hc_token_t));

    token.token_cnt = 12;

    token.signatures_cnt    = 1;
    token.signatures_buf[0] = SIGNATURE_RAR50;

    token.sep[0]      = '*';
    token.len[0]      = 8;
    token.attr[0]     = TOKEN_ATTR_FIXED_LENGTH
                      | TOKEN_ATTR_VERIFY_SIGNATURE;

    // type
    token.sep[1]      = '*';
    token.len[1]      = 1;
    token.attr[1]     = TOKEN_ATTR_FIXED_LENGTH
                      | TOKEN_ATTR_VERIFY_DIGIT;

    // salt
    token.sep[2]      = '*';
    token.len[2]      = 32;
    token.attr[2]     = TOKEN_ATTR_FIXED_LENGTH
                      | TOKEN_ATTR_VERIFY_HEX;

    // lg2, the log2 of the iteration count
    token.sep[3]      = '*';
    token.len_min[3]  = 1;
    token.len_max[3]  = 2;
    token.attr[3]     = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_DIGIT;

    // iv
    token.sep[4]      = '*';
    token.len[4]      = 32;
    token.attr[4]     = TOKEN_ATTR_FIXED_LENGTH
                      | TOKEN_ATTR_VERIFY_HEX;

    // pswcheck
    token.sep[5]      = '*';
    token.len_min[5]  = 0;
    token.len_max[5]  = 16;
    token.attr[5]     = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_HEX;

    // checktype
    token.sep[6]      = '*';
    token.len[6]      = 1;
    token.attr[6]     = TOKEN_ATTR_FIXED_LENGTH
                      | TOKEN_ATTR_VERIFY_DIGIT;

    // checksum
    token.sep[7]      = '*';
    token.len_min[7]  = 0;
    token.len_max[7]  = 64;
    token.attr[7]     = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_HEX;

    // ps
    token.sep[8]      = '*';
    token.len_min[8]  = 0;
    token.len_max[8]  = 16;
    token.attr[8]     = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_BASE16;

    // us
    token.sep[9]      = '*';
    token.len_min[9]  = 0;
    token.len_max[9]  = 16;
    token.attr[9]     = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_BASE16;

    // method
    token.sep[10]     = '*';
    token.len_min[10] = 0;
    token.len_max[10] = 16;
    token.attr[10]    = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_BASE16;

    // data
    token.len_min[11] = 0;
    token.len_max[11] = RAR50_DATA_MAX * 2;
    token.attr[11]    = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_HEX;

    const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len - 6, &token);

    if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

    const u32 type = (u32) (token.buf[1][0] - '0');

    if (type > 1) return (PARSER_SALT_VALUE);

    // salt_iter is a u32 and the kernel dispatch loop is bound by it, so nothing above 31 fits.

    const u32 iterations = (u32) hc_strtoul ((const char *) token.buf[3], NULL, 10);

    if (iterations == 0) return (PARSER_SALT_VALUE);
    if (iterations > 31) return (PARSER_SALT_ITERATION);

    salt->salt_iter    = ((1u << iterations) + 32) - 1;
    salt->salt_sign[0] = (u8) iterations;

    const u8 *salt_pos = token.buf[2];

    salt->salt_buf[0] = byte_swap_32 (hex_to_u32 (&salt_pos[ 0]));
    salt->salt_buf[1] = byte_swap_32 (hex_to_u32 (&salt_pos[ 8]));
    salt->salt_buf[2] = byte_swap_32 (hex_to_u32 (&salt_pos[16]));
    salt->salt_buf[3] = byte_swap_32 (hex_to_u32 (&salt_pos[24]));

    salt->salt_len = 16;

    const u8 *iv_pos = token.buf[4];

    rar50->iv[0] = byte_swap_32 (hex_to_u32 (&iv_pos[ 0]));
    rar50->iv[1] = byte_swap_32 (hex_to_u32 (&iv_pos[ 8]));
    rar50->iv[2] = byte_swap_32 (hex_to_u32 (&iv_pos[16]));
    rar50->iv[3] = byte_swap_32 (hex_to_u32 (&iv_pos[24]));

    for (u32 i = 0; i < 16; i++) hook_salt->iv[i] = hex_to_u8 (&iv_pos[i * 2]);

    hook_salt->type = type;

    rar50->type = type;

    const u32 check_type = (u32) (token.buf[6][0] - '0');

    if (check_type > RAR50_CHECK_HEADER) return (PARSER_SALT_VALUE);

    hook_salt->check_type = check_type;

    rar50->check_type = check_type;

    if (type == 0)
    {
      if (token.len[5] != 16) return (PARSER_HASH_LENGTH);

      for (u32 i = 7; i <= 11; i++)
      {
        if (token.len[i] != 0) return (PARSER_TOKEN_LENGTH);
      }

      // A type 0 line decrypts nothing and sums nothing, so its vector is zeros and its check
      // type 0. Anything else in them is not a line the converters write.

      if (check_type != RAR50_CHECK_CRC32) return (PARSER_SALT_VALUE);

      if ((rar50->iv[0] | rar50->iv[1] | rar50->iv[2] | rar50->iv[3]) != 0) return (PARSER_SALT_VALUE);

      digest[0] = byte_swap_32 (hex_to_u32 (&token.buf[5][0]));
      digest[1] = byte_swap_32 (hex_to_u32 (&token.buf[5][8]));
      digest[2] = 0;
      digest[3] = 0;

      rar50->psw_check[0] = digest[0];
      rar50->psw_check[1] = digest[1];

      // The word after the 16 salt bytes tells the kernel which kind of hash this is. Nothing else
      // goes into the salt, so the type 0 hashes of one archive share a salt group.

      salt->salt_buf[4] = 0;

      return (PARSER_OK);
    }

    // type 1

    if (token.len[5] != 0) return (PARSER_HASH_LENGTH);

    u32 check_hex = 8;

    if (check_type >= RAR50_CHECK_BLAKE2SP) check_hex = 64;
    if (check_type == RAR50_CHECK_HEADER)   check_hex = 0;

    if ((u32) token.len[7] != check_hex) return (PARSER_HASH_LENGTH);

    for (u32 i = 0; i < check_hex / 2; i++) hook_salt->check[i] = hex_to_u8 (&token.buf[7][i * 2]);

    for (u32 i = 8; i <= 10; i++)
    {
      if (token.len[i] == 0) return (PARSER_SALT_VALUE);
    }

    const u64 pack_size   = hc_strtoull ((const char *) token.buf[8], NULL, 16);
    const u64 unpack_size = hc_strtoull ((const char *) token.buf[9], NULL, 16);
    const u32 method      = (u32) hc_strtoull ((const char *) token.buf[10], NULL, 16);

    if (method > 5) return (PARSER_SALT_VALUE);

    const u32 data_bytes = (u32) token.len[11] / 2;

    // AES-256-CBC works on whole blocks, and the hash has to carry the whole entry: the checksum
    // covers every byte of it, so a shorter line could never confirm a password.

    if ((data_bytes < 16) || ((data_bytes % 16) != 0)) return (PARSER_SALT_LENGTH);

    // More than a hook salt of this run holds, so not one of the hashes this run is about.

    if (data_bytes > room) return (PARSER_SALT_LENGTH);
    if (pack_size != data_bytes) return (PARSER_SALT_LENGTH);

    if (check_type != RAR50_CHECK_HEADER)
    {
      // An empty file has nothing to check a password against.

      if (unpack_size == 0) return (PARSER_SALT_VALUE);

      if ((method == 0) && (unpack_size > data_bytes)) return (PARSER_SALT_VALUE);
    }

    hook_salt->method      = method;
    hook_salt->pack_size   = pack_size;
    hook_salt->unpack_size = unpack_size;
    hook_salt->data_len    = data_bytes;

    for (u32 i = 0; i < data_bytes; i++) hook_salt->data[i] = hex_to_u8 (&token.buf[11][i * 2]);

    for (u32 i = 0; i < 32; i++) rar50->check[i] = hook_salt->check[i];

    rar50->method      = method;
    rar50->pack_size   = pack_size;
    rar50->unpack_size = unpack_size;
    rar50->data_len    = data_bytes;

    // The word after the 16 salt bytes tells the kernel which kind of hash this is. The next one
    // gives every type 1 hash a salt group of its own: its entry is verified by the host hook, which
    // is handed one hook salt per salt group.

    salt->salt_buf[4] = 1;
    salt->salt_buf[5] = cpu_crc32_buffer (hook_salt->data, data_bytes);

    // A type 1 hash has no value of its own to compare, so its digest only has to tell it apart.

    digest[0] = 1;
    digest[1] = salt->salt_buf[5];
    digest[2] = 0;
    digest[3] = 0;

    return (PARSER_OK);
  }

  hook_salt->old_format = 1;

  rar50->old_format = 1;

  // fall back to old $rar5$ format

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 7;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_RAR5;

  token.len[0]     = 6;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '$';
  token.len[1]     = 2;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '$';
  token.len[2]     = 32;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[3]     = '$';
  token.len[3]     = 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '$';
  token.len[4]     = 32;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[5]     = '$';
  token.len[5]     = 1;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[6]     = '$';
  token.len[6]     = 16;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // iter

  const u8 *iter_pos = token.buf[3];

  const u32 iterations = hc_strtoul ((const char *) iter_pos, NULL, 10);

  if (iterations == 0) return (PARSER_SALT_VALUE);

  // RAR 5.0 log2 iteration count has no hard spec cap, but salt_iter is u32
  // and the kernel dispatch loop is u32-bound, so we cannot support > 31.

  if (iterations > 31) return (PARSER_SALT_ITERATION);

  salt->salt_iter = ((1u << iterations) + 32) - 1;

  salt->salt_sign[0] = iterations;

  // salt

  const u8 *salt_buf = token.buf[2];

  salt->salt_buf[0] = hex_to_u32 (salt_buf +  0);
  salt->salt_buf[1] = hex_to_u32 (salt_buf +  8);
  salt->salt_buf[2] = hex_to_u32 (salt_buf + 16);
  salt->salt_buf[3] = hex_to_u32 (salt_buf + 24);

  salt->salt_buf[0] = byte_swap_32 (salt->salt_buf[0]);
  salt->salt_buf[1] = byte_swap_32 (salt->salt_buf[1]);
  salt->salt_buf[2] = byte_swap_32 (salt->salt_buf[2]);
  salt->salt_buf[3] = byte_swap_32 (salt->salt_buf[3]);

  // iv

  const u8 *iv = token.buf[4];

  rar50->iv[0] = hex_to_u32 (iv +  0);
  rar50->iv[1] = hex_to_u32 (iv +  8);
  rar50->iv[2] = hex_to_u32 (iv + 16);
  rar50->iv[3] = hex_to_u32 (iv + 24);

  rar50->iv[0] = byte_swap_32 (rar50->iv[0]);
  rar50->iv[1] = byte_swap_32 (rar50->iv[1]);
  rar50->iv[2] = byte_swap_32 (rar50->iv[2]);
  rar50->iv[3] = byte_swap_32 (rar50->iv[3]);

  salt->salt_len = 16;

  // hash

  const u8 *pswcheck = token.buf[6];

  digest[0] = hex_to_u32 (pswcheck + 0);
  digest[1] = hex_to_u32 (pswcheck + 8);
  digest[2] = 0;
  digest[3] = 0;

  digest[0] = byte_swap_32 (digest[0]);
  digest[1] = byte_swap_32 (digest[1]);
  digest[2] = 0;
  digest[3] = 0;

  rar50->type = 0;

  rar50->psw_check[0] = digest[0];
  rar50->psw_check[1] = digest[1];

  salt->salt_buf[4] = 0;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  // Everything but the entry data comes from the esalt, which belongs to this hash. The hook salt
  // belongs to the salt group, and a type 1 hash is the only one in its group.

  const rar50_t *rar50 = (const rar50_t *) esalt_buf;

  const rar50_hook_salt_t *hook_salt = (const rar50_hook_salt_t *) hook_salt_buf;

  if (rar50->old_format == 1)
  {
    // The count has two digits in this form, 09 for 9, and is read only with two.

    return snprintf (line_buf, line_size, "%s16$%08x%08x%08x%08x$%02u$%08x%08x%08x%08x$8$%08x%08x",
      SIGNATURE_RAR5,
      salt->salt_buf[0], salt->salt_buf[1], salt->salt_buf[2], salt->salt_buf[3],
      salt->salt_sign[0],
      rar50->iv[0], rar50->iv[1], rar50->iv[2], rar50->iv[3],
      rar50->psw_check[0], rar50->psw_check[1]);
  }

  int line_len = snprintf (line_buf, line_size, "%s*%u*%08x%08x%08x%08x*%u*%08x%08x%08x%08x*",
    SIGNATURE_RAR50,
    rar50->type,
    salt->salt_buf[0], salt->salt_buf[1], salt->salt_buf[2], salt->salt_buf[3],
    salt->salt_sign[0],
    rar50->iv[0], rar50->iv[1], rar50->iv[2], rar50->iv[3]);

  if (rar50->type == 0)
  {
    line_len += snprintf (&line_buf[line_len], line_size - line_len, "%08x%08x*%u*****%s", rar50->psw_check[0], rar50->psw_check[1], rar50->check_type, SIGNATURE_RAR_STOP);

    return line_len;
  }

  line_len += snprintf (&line_buf[line_len], line_size - line_len, "*%u*", rar50->check_type);

  int check_len = 4;

  if (rar50->check_type >= RAR50_CHECK_BLAKE2SP) check_len = 32;
  if (rar50->check_type == RAR50_CHECK_HEADER)   check_len = 0;

  line_len += hex_encode (rar50->check, check_len, (u8 *) &line_buf[line_len]);

  line_len += snprintf (&line_buf[line_len], line_size - line_len, "*%" PRIx64 "*%" PRIx64 "*%x*", rar50->pack_size, rar50->unpack_size, rar50->method);

  if ((u64) line_len + ((u64) rar50->data_len * 2) + 8 >= (u64) line_size) return 0;

  line_len += hex_encode (hook_salt->data, (int) rar50->data_len, (u8 *) &line_buf[line_len]);

  line_len += snprintf (&line_buf[line_len], line_size - line_len, "%s", SIGNATURE_RAR_STOP);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  // The tables and what the processor has are shared by the parser threads and the hook threads,
  // so they are set up here, once, before any of those runs.

  rar_crc32_init ();
  rar_cpu_init ();

  module_ctx->module_deep_comp_kernel         = module_deep_comp_kernel;
  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_hook23                   = module_hook23;
  module_ctx->module_hook_extra_param_size    = module_hook_extra_param_size;
  module_ctx->module_hook_extra_param_init    = module_hook_extra_param_init;
  module_ctx->module_hook_extra_param_term    = module_hook_extra_param_term;
  module_ctx->module_hook_salt_size           = module_hook_salt_size;
  module_ctx->module_hook_size                = module_hook_size;
  module_ctx->module_jit_build_options        = module_jit_build_options;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_unstable_warning         = module_unstable_warning;
  module_ctx->module_usage_notice             = module_usage_notice;
}
