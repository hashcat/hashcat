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
#include "cpu_crc32.h"

// The RAR 3.0 decompressor a compressed entry is verified with, and what the RAR modules share.

#include "rar_30_unpack.c"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "RAR 3.0";
static const u64   KERN_TYPE      = 46700;
static const u64   KERN_BITS      = KERN_BIT_HOOK23;
static const bool  LENGTH_SORT    = true;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_REGISTER_LIMIT;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_POST_AMP_UTF16LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$rar$30$*0*45109af8ab5f297a*c43d7b00*10*10*0*adbf6c5385d7a40373e8f77d7b89d317$/rar$";

// A stored entry of 241 bytes in 256 encrypted ones, with padding that is not zero, for a run whose
// stored entries are verified on the device, see module_st_hash ().

static const char *ST_HASH_KERNEL = "$rar$30$*1*5ad0be53f1c3a7e9*45b3570e*100*f1*30*dc99523ac6c059e31dd217c5abc69d60cf0faedef7900086b9d1c808976afa782966cf32dd7e09be39b84e73acb70a10907565881f2de83e461f23044bafa5938407b2ba35832f21407e04e660c281fd4e5daabd87a7ee3a99c636ef4c68057200f46766ef16741fb0a2e7f9ad51b0846feb691b5b3750f5cca3720d3cab4bb94996a5543c5de9a7676e740af22bafaf2de9f583a041513648e1aec51a45cfb15d03e61f564d545a60e9f686425172f845d604d54477204ccbfe5824917880241b81f15367d60a12cb48f53a6141abfe8b2e7ff10613db0be7cff414ded53f4f4168e96442ef981b8cb8540a41b2e9cca721acdf2c0f8c8083570cbba91f2893$/rar$";

#define MODULE_OWN_OPTS_TYPE
#define MODULE_OWN_ST_HASH

#include "hooks_common.c"

// The most encrypted data one hash line may carry. ArchiveWolf emits an entry whole up to this size
// and emits nothing above it, because a cut stream cannot be checked against the file CRC32.

#define RAR30_DATA_MAX (4 * 1024 * 1024)

// The most encrypted data a stored entry may carry for the kernel to verify it, what the former
// hash-mode 23700 took and what tools/rar2hashcat.py prefers a line to carry.

#define RAR30_KERNEL_DATA_MAX 327680

// What the esalts of one run may take together. hashcat keeps them in one buffer on every device and
// skips a device that cannot allocate that buffer at once, which the module cannot check, because it
// decides this before any device is known. CUDA and HIP allow the whole device memory in one
// allocation, but OpenCL 3.0 lets a device with less than 512 MiB of memory allow as little as
// 32 MiB, and such a device is skipped for a hash file with many stored entries. The host holds two
// such arrays while it loads the lines.

#define RAR30_KERNEL_BUDGET (128 * 1024 * 1024)

// salt_len of a stored line the kernel verifies. Type 1 lines the host verifies have 8, type 0 lines
// 24 and 40.

#define RAR30_SALT_LEN_KERNEL 16

// A stored entry the kernel verifies: the CRC32 of the file, its size, and the encrypted entry as it
// is in the line. How many bytes data has is decided for the run, see rar30_kernel_room ().

typedef struct rar30
{
  u32 crc32;
  u32 unpack_size;

  u32 data[];

} rar30_t;

// What the lines of a run need, for the decisions hashcat asks for before it loads them.

typedef struct rar30_scan
{
  u64  lines;
  u64  stored_min;
  u64  stored_max;
  bool host;
  u64  host_max;

} rar30_scan_t;

// What the tokenizer reads from a line, see rar30_line_fields ().

typedef struct rar30_line
{
  u32  type;
  u32  crc32;
  u64  pack_size;
  u64  unpack_size;
  u32  method;
  bool old_format;

  const u8 *salt_pos;
  const u8 *data_pos;

  u32 data_hex_len;

} rar30_line_t;

static const char *SIGNATURE_RAR3  = "$RAR3$";
static const char *SIGNATURE_RAR30 = "$rar$30$";

static int rar30_line_fields (const char *line_buf, const int line_len, rar30_line_t *line);

// One place on a line where a RAR 3.0 signature starts. hashcat hands its parser a part of a line
// that starts at a signature, so every such place is read, and a line counts for the host when any
// of them does. A wrong "host" costs a hook stage. A wrong "device" would load a line nothing in the
// run verifies.

static void rar30_scan_line (rar30_scan_t *scan, const char *buf, const size_t len)
{
  for (size_t i = 0; i < len; i++)
  {
    if (buf[i] != '$') continue;

    const size_t rest = len - i;

    const bool is_rar30 = (rest >= 8) && (memcmp (&buf[i], SIGNATURE_RAR30, 8) == 0);
    const bool is_rar3  = (rest >= 6) && (memcmp (&buf[i], SIGNATURE_RAR3,  6) == 0);

    if ((is_rar30 == false) && (is_rar3 == false)) continue;

    rar30_line_t line;

    if (rar30_line_fields (&buf[i], (int) rest, &line) != PARSER_OK)
    {
      scan->host     = true;
      scan->host_max = MAX (scan->host_max, (u64) rest / 2);

      continue;
    }

    if (line.type == 0) continue;

    const u64 data_bytes = line.data_hex_len / 2;

    if ((line.method != 0x30) || (data_bytes > RAR30_KERNEL_DATA_MAX))
    {
      scan->host     = true;
      scan->host_max = MAX (scan->host_max, data_bytes);

      continue;
    }

    scan->stored_min = (scan->stored_min == 0) ? data_bytes : MIN (scan->stored_min, data_bytes);
    scan->stored_max = MAX (scan->stored_max, data_bytes);
  }
}

// One line of the file, held in place in the read buffer, without its line ending and closed with a
// 0 the way fgetl () hands it over, because the parser reads its last number up to the first byte
// that is not a digit.

static void rar30_scan_held (rar30_scan_t *scan, char *line, size_t len)
{
  while ((len > 0) && (line[len - 1] == '\r')) len--;

  line[len] = 0;

  rar30_scan_line (scan, line, len);
}

// The lines of a hash file, counted the way count_lines () counts them, because hashcat sets a slot
// aside for every one of them, empty ones included. The file is read in blocks, as count_lines ()
// reads it, and a line longer than the buffer is cut where fgetl () cuts it.

static void rar30_lines_read (rar30_scan_t *scan, HCFILE *fp, char *buf)
{
  size_t fill = 0;
  bool   cut  = false;
  bool   any  = false;
  char   last = '\n';

  while (hc_feof (fp) == false)
  {
    const size_t nread = hc_fread (buf + fill, 1, HCBUFSIZ_LARGE - fill, fp);

    if ((nread == (size_t) -1) || (nread == 0)) break;

    any  = true;
    last = buf[fill + nread - 1];

    size_t from = 0;
    size_t look = fill;

    fill += nread;

    char *end;

    while ((end = (char *) memchr (buf + look, '\n', fill - look)) != NULL)
    {
      const size_t to = (size_t) (end - buf);

      if (cut == false) rar30_scan_held (scan, buf + from, to - from);

      scan->lines++;

      cut  = false;
      from = to + 1;
      look = from;
    }

    if ((from == 0) && (fill == HCBUFSIZ_LARGE))
    {
      if (cut == false)
      {
        buf[HCBUFSIZ_LARGE - 1] = 0;

        rar30_scan_line (scan, buf, HCBUFSIZ_LARGE - 1);
      }

      cut  = true;
      fill = 0;
    }
    else
    {
      memmove (buf, buf + from, fill - from);

      fill -= from;
    }
  }

  if ((any == false) || (last == '\n')) return;

  if (cut == false) rar30_scan_held (scan, buf, fill);

  scan->lines++;
}

// The lines of the run, the way rar_lines_have () finds them: the file hc_hash names, or the hash
// itself. Returns false without a hash, for a benchmark or a list of the hash-modes.

static bool rar30_lines_scan (const user_options_extra_t *user_options_extra, rar30_scan_t *scan)
{
  memset (scan, 0, sizeof (rar30_scan_t));

  const char *hc_hash = user_options_extra->hc_hash;

  if (hc_hash == NULL) return false;

  HCFILE fp;

  if (hc_fopen (&fp, hc_hash, "rb") == false)
  {
    scan->lines = 1;

    rar30_scan_line (scan, hc_hash, strlen (hc_hash));

    return true;
  }

  char *buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

  if (buf == NULL)
  {
    scan->host     = true;
    scan->host_max = RAR30_DATA_MAX;
  }
  else
  {
    rar30_lines_read (scan, &fp, buf);

    hcfree (buf);
  }

  hc_fclose (&fp);

  scan->lines = MAX (scan->lines, 1);

  return true;
}

// The rooms the esalt comes in: 256, 512, ..., 262144 and then RAR30_KERNEL_DATA_MAX, so that a few
// kernel builds serve every run.

static u64 rar30_room_step (const u64 bytes)
{
  u64 room = RAR_ROOM_MIN;

  while ((room < bytes) && (room < 262144)) room *= 2;

  if (room < bytes) room = RAR30_KERNEL_DATA_MAX;

  return room;
}

// The step below a room, never below RAR_ROOM_MIN.

static u64 rar30_room_down (const u64 room)
{
  u64 down = RAR_ROOM_MIN;

  while ((down * 2) < room) down *= 2;

  return down;
}

// The room of the esalt for a stored entry the kernel verifies. It is a function of the hash file
// alone, without the free memory, because module_kern_bits (), module_st_hash (), module_esalt_size ()
// and the parser all have to see the same room. Entries that do not fit go to the host. 0 when no
// stored entry fits, and the run then has no esalt and today's kernels.

static u64 rar30_kernel_room (const rar30_scan_t *scan)
{
  if (scan->stored_max == 0) return 0;

  u64 room = rar30_room_step (scan->stored_max);

  while ((room > RAR_ROOM_MIN) && ((scan->lines * (sizeof (rar30_t) + room)) > RAR30_KERNEL_BUDGET)) room = rar30_room_down (room);

  if ((scan->lines * (sizeof (rar30_t) + room)) > RAR30_KERNEL_BUDGET) return 0;

  if (scan->stored_min > room) return 0;

  return room;
}

static u64 module_kern_bits (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  rar30_scan_t scan;

  if (rar30_lines_scan (user_options_extra, &scan) == false) return 0;

  const u64 room = rar30_kernel_room (&scan);

  // A line the kernel does not verify needs the host hook. A run with none has no hook stage at all,
  // and the launches the former hash-mode 12500 had.

  const bool host = (scan.host == true) || (scan.stored_max > room);

  const u64 kern_bits = (host == true) ? KERN_BITS : 0;

  return kern_bits;
}

// A run with a stored entry the kernel verifies self-tests that path, on the device that runs it, with
// an entry of 16 blocks whose padding is not zero. Every other run self-tests the header encryption.

static const char *module_st_hash (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  rar30_scan_t scan;

  if (rar30_lines_scan (user_options_extra, &scan) == false) return ST_HASH;

  if (rar30_kernel_room (&scan) == 0) return ST_HASH;

  return ST_HASH_KERNEL;
}

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  rar30_scan_t scan;

  if (rar30_lines_scan (user_options_extra, &scan) == false) return 0;

  const u64 room = rar30_kernel_room (&scan);

  const u64 esalt_size = (room > 0) ? (u64) sizeof (rar30_t) + room : 0;

  return esalt_size;
}

// A type 1 line is confirmed by the CRC32 of the file. A stored entry has nothing else, and on
// incompressible data the decoder lets as many as one wrong key in a hundred through to the CRC32,
// so a wrong password can pass and --keep-guessing is suggested.

static const char *RAR30_TYPE1_MARKS[2] = { "$rar$30$*1*", "$RAR3$*1*" };

static u64 module_opts_type (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 suggest_kg = (rar_lines_have (user_options_extra, RAR30_TYPE1_MARKS, 2) == true) ? OPTS_TYPE_SUGGEST_KG : 0;

  return OPTS_TYPE | suggest_kg;
}

static bool        module_length_sort    (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return LENGTH_SORT;     }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/rar2hashcat.py or ArchiveWolf to extract $rar$30$ hashes. The $RAR3$ lines of the former modes 12500, 23700 and 23800 are read as well. A type 1 line carries the whole encrypted entry, up to 4 MiB. A stored entry of up to 320 KiB is verified on the device, and a compressed entry or a larger stored one on the host. The device keeps a buffer that holds the largest of those entries for every line of the hash file, 128 MiB in all at most, so in a hash file of more than 409 lines that size can be lowered and the larger stored entries are then verified on the host: split such a hash file to keep them on the device. A device that cannot allocate that buffer in one piece is skipped: split such a hash file as well. The entries verified on the host get the room of the longest of them, and where that room for every line would take more than half of the free host memory, it is cut to fit and the lines that need more are refused when they are loaded: split such a hash file.";
}

typedef struct rar30_tmp
{
  u32 dgst[5];

  u32 w[66]; // 256 byte pass + 8 byte salt

  u32 iv[4];

} rar30_tmp_t;

typedef struct rar30_tmp_optimized
{
  u32 dgst[17][5];

} rar30_tmp_optimized_t;

// Hook buffer: the kernel writes the derived AES key+IV here for type=1
typedef struct rar30_hook
{
  u32 ukey[4];
  u32 iv[4];
  u32 hook_success;

} rar30_hook_t;

// Hook salt: what a type=1 hash is verified against on the host. The entry data is part of it, so
// that it lives and dies with the slot hashcat keeps for the hash and nothing is left to free: a hash
// is parsed and dropped in more places than a module is told about. How many bytes of it a slot has
// is decided for the run, by module_hook_salt_size ().

typedef struct rar30_hook_salt
{
  // type is 0 for header encryption and 1 for file encryption. old_format is 1 when the line
  // was a $RAR3$ one, so that it is written back as one. The rest describes a type 1 entry: the
  // CRC32 of the unpacked file, the encrypted size (a multiple of 16), the unpacked size, the
  // method (0x30 stored, 0x31 to 0x35 compressed) and the encrypted entry itself, of which
  // data_len bytes are used. in_kernel is 1 for a stored entry the kernel verifies, which is kept
  // in the esalt instead.

  u32 type;
  u32 old_format;
  u32 crc32;
  u32 pack_size;
  u32 unpack_size;
  u32 method;
  u32 data_len;
  u32 in_kernel;

  u8  data[];

} rar30_hook_salt_t;

// The buffers one hook thread keeps between candidates, allocated on the first candidate that
// needs them, so a run over header-encrypted hashes never pays for them.

typedef struct rar30_work
{
  rar_work_t work;

  // The decoder state, tried once like the entry buffer. A candidate that never reaches it still
  // runs.

  rar30_buffers_t buffers;
  bool            buffers_tried;

} rar30_work_t;

// Hook thread i of every device is handed the same one of these, and the devices run at the same
// time, so each device has a set of buffers of its own.

typedef struct rar30_hook_extra
{
  rar30_work_t work[DEVICES_MAX];

  // the size of one hook salt in this run, for the hook, which is not handed the hashconfig

  u64 hook_salt_size;

} rar30_hook_extra_t;

static const u32   RAR30_ROUNDS    = 262144;

static bool module_unstable_warning (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  if ((device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) && (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU))
  {
    if (device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_SDK)
    {
      return true;
    }
  }

  return false;
}

static u64 module_hook_salt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  // Without a hash to go by nothing was looked at, and the room is the whole of it.

  if (user_options_extra->hc_hash == NULL) return (u64) sizeof (rar30_hook_salt_t) + rar_data_room (user_options_extra, RAR30_DATA_MAX);

  // The lines of a run without the hook stage were looked at, and the kernel verifies all of them. So
  // a hash of such a run has no room for an entry, and that is what makes the parser refuse a type 1
  // line that turns up there all the same, from a potfile for one: nothing in the run could verify it.

  if ((hashconfig->kern_bits & KERN_BIT_HOOK23) == 0) return (u64) sizeof (rar30_hook_salt_t);

  // Room for the lines the host verifies. A stored entry the kernel verifies is kept in the esalt.

  rar30_scan_t scan;

  rar30_lines_scan (user_options_extra, &scan);

  const u64 room = rar30_kernel_room (&scan);

  u64 host_bytes = scan.host_max;

  if (scan.stored_max > room) host_bytes = MAX (host_bytes, scan.stored_max);

  u64 host_room = (host_bytes + 15) & ~15ull;

  host_room = MAX (host_room, RAR_ROOM_MIN);
  host_room = MIN (host_room, RAR30_DATA_MAX);

  // Half of the free memory for the hook salts, as rar_data_room () has it.

  host_room = rar_room_cap (host_room, scan.lines, 2);

  const u64 hook_salt_size = (u64) sizeof (rar30_hook_salt_t) + host_room;

  return hook_salt_size;
}

static u64 module_hook_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  // A run without the hook stage hands nothing to the host. One word per candidate is what hashcat
  // sets aside for a mode without hooks.

  if ((hashconfig->kern_bits & KERN_BIT_HOOK23) == 0) return (u64) sizeof (u32);

  return (u64) sizeof (rar30_hook_t);
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const bool optimized_kernel = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL);

  u64 tmp_size = (u64) sizeof (rar30_tmp_t);

  if (optimized_kernel == true)
  {
    tmp_size = (u64) sizeof (rar30_tmp_optimized_t);
  }

  // A run with an esalt builds its kernels with RAR30_KERNEL_DATA, whose tmps end in rounds_done.

  if (hashconfig->esalt_size > 0) tmp_size += sizeof (u32);

  return tmp_size;
}

// A run with a compressed entry takes the thread count of the former hash-mode 23800, which is set
// from the device rather than tuned: one launch is 16384 SHA-1 rounds however many threads run it,
// so autotune settles below the knee. A run of header lines and stored entries keeps the tuned count,
// which is what the former hash-modes 12500 and 23700 had.

#define RAR30_THREADS_GPU 512
#define RAR30_THREADS_CPU 1

static char *module_jit_build_options (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  // The room of the esalt, which has to reach the kernel with -T as well: its rar30_t must have the
  // size the module gave the esalt, or every digest after the first is read at the wrong place.

  const u64 kernel_room = (hashconfig->esalt_size > 0) ? hashconfig->esalt_size - sizeof (rar30_t) : 0;

  // FORCED_THREAD_COUNT sets the minimum and maximum together, so leaving it out is what lets -T through.

  bool packed = false;

  if (user_options->kernel_threads_chgd == false)
  {
    for (u32 i = 0; i < hashes->salts_cnt; i++)
    {
      const rar30_hook_salt_t *rar30 = (const rar30_hook_salt_t *) ((const u8 *) hashes->hook_salts_buf + ((u64) i * hashconfig->hook_salt_size));

      if ((rar30->type == 1) && (rar30->method != 0x30)) packed = true;
    }
  }

  const u32 threads = (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU) ? RAR30_THREADS_CPU : RAR30_THREADS_GPU;

  // hashcat reads the forced count only at the start of the options

  char *jit_build_options = NULL;

  if ((packed == true) && (kernel_room > 0))
  {
    hc_asprintf (&jit_build_options, "-D FORCED_THREAD_COUNT=%u -D RAR30_KERNEL_DATA=%" PRIu64, threads, kernel_room);
  }
  else if (packed == true)
  {
    hc_asprintf (&jit_build_options, "-D FORCED_THREAD_COUNT=%u", threads);
  }
  else if (kernel_room > 0)
  {
    hc_asprintf (&jit_build_options, "-D RAR30_KERNEL_DATA=%" PRIu64, kernel_room);
  }

  return jit_build_options;
}

static u32 module_kernel_loops_min (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 kernel_loops_min = RAR30_ROUNDS / 16;

  return kernel_loops_min;
}

static u32 module_kernel_loops_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 kernel_loops_max = RAR30_ROUNDS / 16;

  return kernel_loops_max;
}

static u32 module_pw_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const bool optimized_kernel = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL);

  u32 pw_max = 128;

  if (optimized_kernel == true)
  {
    pw_max = 20;
  }

  return pw_max;
}

static const char *module_benchmark_mask (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const char *mask = "?l?l?l?l?l";

  return mask;
}

static u64 module_hook_extra_param_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return (u64) sizeof (rar30_hook_extra_t);
}

static bool module_hook_extra_param_init (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const folder_config_t *folder_config, MAYBE_UNUSED const backend_ctx_t *backend_ctx, void *hook_extra_param)
{
  memset (hook_extra_param, 0, sizeof (rar30_hook_extra_t));

  rar30_hook_extra_t *extra = (rar30_hook_extra_t *) hook_extra_param;

  extra->hook_salt_size = hashconfig->hook_salt_size;

  return true;
}

static bool module_hook_extra_param_term (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const folder_config_t *folder_config, MAYBE_UNUSED const backend_ctx_t *backend_ctx, void *hook_extra_param)
{
  rar30_hook_extra_t *extra = (rar30_hook_extra_t *) hook_extra_param;

  for (u32 d = 0; d < DEVICES_MAX; d++)
  {
    rar30_work_t *work = &extra->work[d];

    rar_work_term (&work->work);

    rar30_buffers_free (&work->buffers);

    work->buffers_tried = false;
  }

  rar_work_report (hashcat_ctx, user_options, "RAR 3.0");

  return true;
}

// Hook23: CPU-side verification of a type=1 hash the kernel does not verify itself. The kernel
// exported the AES key and IV. A stored entry is decrypted and its CRC32 compared. A compressed
// entry is decrypted as far as the RAR 3.0 decoder reads it, unpacked, and the CRC32 of the unpacked
// data compared. Nothing else counts as a match.

static void module_hook23 (hc_device_param_t *device_param, const void *hook_extra_param, const void *hook_salts_buf, const u32 salt_pos, const u64 pw_pos)
{
  rar30_hook_t *hook_items = (rar30_hook_t *) device_param->hooks_buf;
  rar30_hook_t *hook_item = &hook_items[pw_pos];

  // The interface hands this over as const, but it belongs to this module and this hook thread.

  rar30_hook_extra_t *shared = (rar30_hook_extra_t *) hook_extra_param;

  const rar30_hook_salt_t *rar30 = (const rar30_hook_salt_t *) ((const u8 *) hook_salts_buf + ((u64) salt_pos * shared->hook_salt_size));

  hook_item->hook_success = 0;

  if (rar30->type != 1) return;

  // The kernel verified this one itself, and the hook kernel handed nothing over.

  if (rar30->in_kernel == 1) return;

  const u32 data_len = rar30->data_len;

  if ((data_len < 16) || (data_len > RAR30_DATA_MAX)) return;

  rar30_work_t *extra = &shared->work[device_param->device_id];

  u8 *stream = rar_work_plain (&extra->work, RAR30_DATA_MAX + 16);

  if (stream == NULL) return;

  // The kernel exports the key byte-swapped for its own AES. The host AES wants the SHA-1 words as
  // they are.

  u32 key[4];

  key[0] = byte_swap_32 (hook_item->ukey[0]);
  key[1] = byte_swap_32 (hook_item->ukey[1]);
  key[2] = byte_swap_32 (hook_item->ukey[2]);
  key[3] = byte_swap_32 (hook_item->ukey[3]);

  rar_aes_t aes;

  rar_aes_init (&aes, (const u8 *) key, 16);

  u32 chain[4];

  chain[0] = hook_item->iv[0];
  chain[1] = hook_item->iv[1];
  chain[2] = hook_item->iv[2];
  chain[3] = hook_item->iv[3];

  if (rar30->method == 0x30)
  {
    if (rar30->unpack_size > data_len) return;

    const u32 stored_crc32 = rar_cbc_crc32 (&aes, chain, rar30->data, data_len, rar30->unpack_size, stream);

    if (stored_crc32 == rar30->crc32) hook_item->hook_success = 1;

    return;
  }

  // Compressed. The first block decides nearly every candidate before anything else is decrypted.

  rar_cbc_decrypt (&aes, chain, rar30->data, stream, 16);

  if (rar30_first_block_ok (stream) == false) return;

  // The decoder state buffers, all a fixed size. Try them once. A candidate that comes this far
  // without them cannot be tested.

  if ((extra->buffers.ready == false) && (extra->buffers_tried == false))
  {
    extra->buffers_tried = true;

    rar30_buffers_ready (&extra->buffers);
  }

  if (extra->buffers.ready == false)
  {
    extra->work.no_memory_cnt++;

    return;
  }

  // The decoder gets the first block and has the rest decrypted as it reads on, which for nearly
  // every candidate that comes this far ends within a few hundred bytes.

  rar_cbc_source_t source;
  rar_input_t      input;

  rar_cbc_input (&input, &source, &aes, rar30->data, stream, data_len);

  u32 crc32 = 0;

  const bool ok = rar30_unpack (&extra->buffers, &input, rar30->unpack_size, &crc32);

  if ((ok == true) && (crc32 == rar30->crc32)) hook_item->hook_success = 1;

  // The PPM model memory, which only a stream whose first block is PPM reaches. Its allocator does
  // not retry a size that already failed, so an LZ candidate, which never asks for it, is unaffected.

  if (extra->buffers.ppm_heap.no_memory == true) extra->work.no_memory_cnt++;
}

// $rar$30$*type*salt*crc*ps*us*method*data$/rar$, numbers in hex, or a $RAR3$ line of the former
// modes: $RAR3$*0*salt*data from 12500, $RAR3$*1*salt*crc*ps*us*1*data*method from 23700 and 23800,
// with the sizes and the method (30 to 35) in decimal and the CRC32 as the four bytes of the file
// header in their order. Both forms carry the same values and are checked and stored alike. This
// reads nothing of the run, so the scan of the lines takes the same reading before any is loaded.

static int rar30_line_fields (const char *line_buf, const int line_len, rar30_line_t *line)
{
  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  u32 type        = 0;
  u32 crc32       = 0;
  u64 pack_size   = 0;
  u64 unpack_size = 0;
  u32 method      = 0;

  bool old_format = false;

  const u8 *salt_pos = NULL;
  const u8 *data_pos = NULL;

  u32 data_hex_len = 0;

  if ((line_len > 8) && (strncmp (line_buf, SIGNATURE_RAR30, 8) == 0))
  {
    if ((line_len < 14) || (memcmp (&line_buf[line_len - 6], SIGNATURE_RAR_STOP, 6) != 0)) return (PARSER_SIGNATURE_UNMATCHED);

    token.token_cnt = 8;

    token.signatures_cnt    = 1;
    token.signatures_buf[0] = SIGNATURE_RAR30;

    token.sep[0]     = '*';
    token.len[0]     = 8;
    token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_SIGNATURE;

    // type
    token.sep[1]     = '*';
    token.len[1]     = 1;
    token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_DIGIT;

    // salt
    token.sep[2]     = '*';
    token.len[2]     = 16;
    token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_HEX;

    // crc
    token.sep[3]     = '*';
    token.len[3]     = 8;
    token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_BASE16;

    // ps
    token.sep[4]     = '*';
    token.len_min[4] = 1;
    token.len_max[4] = 8;
    token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_BASE16;

    // us
    token.sep[5]     = '*';
    token.len_min[5] = 1;
    token.len_max[5] = 8;
    token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_BASE16;

    // method, 0 on a type 0 line and 30 to 35 on a type 1 line
    token.sep[6]     = '*';
    token.len_min[6] = 1;
    token.len_max[6] = 2;
    token.attr[6]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_BASE16;

    // data
    token.len_min[7] = 32;
    token.len_max[7] = RAR30_DATA_MAX * 2;
    token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_HEX;

    const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len - 6, &token);

    if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

    type        = (u32) (token.buf[1][0] - '0');
    crc32       = (u32) hc_strtoull ((const char *) token.buf[3], NULL, 16);
    pack_size   = hc_strtoull ((const char *) token.buf[4], NULL, 16);
    unpack_size = hc_strtoull ((const char *) token.buf[5], NULL, 16);
    method      = (u32) hc_strtoull ((const char *) token.buf[6], NULL, 16);

    salt_pos     = token.buf[2];
    data_pos     = token.buf[7];
    data_hex_len = (u32) token.len[7];
  }
  else
  {
    // rar2john and the tools made from it end a $RAR3$ line with fields of their own behind a
    // colon, :type::::archive_name or :type::file_name, which the hash stops in front of. Nothing in
    // the hash itself is a colon.

    int old_len = line_len;

    for (int i = 0; i < line_len; i++)
    {
      if (line_buf[i] != ':') continue;

      old_len = i;

      break;
    }

    if ((old_len < 9) || (strncmp (line_buf, SIGNATURE_RAR3, 6) != 0)) return (PARSER_SIGNATURE_UNMATCHED);

    old_format = true;

    token.signatures_cnt    = 1;
    token.signatures_buf[0] = SIGNATURE_RAR3;

    token.sep[0]     = '*';
    token.len[0]     = 6;
    token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_SIGNATURE;

    // type
    token.sep[1]     = '*';
    token.len[1]     = 1;
    token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_DIGIT;

    // salt
    token.sep[2]     = '*';
    token.len[2]     = 16;
    token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_HEX;

    if (line_buf[7] == '0')
    {
      token.token_cnt = 4;

      // data, one or two encrypted blocks of the archive header
      token.len_min[3] = 32;
      token.len_max[3] = 64;
      token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                       | TOKEN_ATTR_VERIFY_HEX;

      const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, old_len, &token);

      if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

      type         = 0;
      salt_pos     = token.buf[2];
      data_pos     = token.buf[3];
      data_hex_len = (u32) token.len[3];
    }
    else if (line_buf[7] == '1')
    {
      token.token_cnt = 9;

      // crc, the file header bytes in their order
      token.sep[3]     = '*';
      token.len[3]     = 8;
      token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                       | TOKEN_ATTR_VERIFY_HEX;

      // ps
      token.sep[4]     = '*';
      token.len_min[4] = 1;
      token.len_max[4] = 7;
      token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                       | TOKEN_ATTR_VERIFY_DIGIT;

      // us
      token.sep[5]     = '*';
      token.len_min[5] = 1;
      token.len_max[5] = 10;
      token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                       | TOKEN_ATTR_VERIFY_DIGIT;

      // 1: the data is in the line
      token.sep[6]     = '*';
      token.len[6]     = 1;
      token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                       | TOKEN_ATTR_VERIFY_DIGIT;

      // data
      token.sep[7]     = '*';
      token.len_min[7] = 32;
      token.len_max[7] = RAR30_DATA_MAX * 2;
      token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                       | TOKEN_ATTR_VERIFY_HEX;

      // method
      token.len[8]     = 2;
      token.attr[8]    = TOKEN_ATTR_FIXED_LENGTH
                       | TOKEN_ATTR_VERIFY_DIGIT;

      const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, old_len, &token);

      if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

      if (token.buf[6][0] != '1') return (PARSER_SALT_VALUE);

      const u32 method_dec = (u32) hc_strtoul ((const char *) token.buf[8], NULL, 10);

      if ((method_dec < 30) || (method_dec > 35)) return (PARSER_SALT_VALUE);

      type        = 1;
      crc32       = hex_to_u32 (token.buf[3]);
      pack_size   = hc_strtoull ((const char *) token.buf[4], NULL, 10);
      unpack_size = hc_strtoull ((const char *) token.buf[5], NULL, 10);
      method      = 0x30 + (method_dec - 30);

      salt_pos     = token.buf[2];
      data_pos     = token.buf[7];
      data_hex_len = (u32) token.len[7];
    }
    else
    {
      return (PARSER_SIGNATURE_UNMATCHED);
    }
  }

  if (type > 1) return (PARSER_SALT_VALUE);

  line->type         = type;
  line->crc32        = crc32;
  line->pack_size    = pack_size;
  line->unpack_size  = unpack_size;
  line->method       = method;
  line->old_format   = old_format;
  line->salt_pos     = salt_pos;
  line->data_pos     = data_pos;
  line->data_hex_len = data_hex_len;

  return (PARSER_OK);
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  rar30_hook_salt_t *hook_salt = (rar30_hook_salt_t *) hook_salt_buf;

  // Only what is in front of the data: data_len says how much of the data counts.

  memset (hook_salt, 0, sizeof (rar30_hook_salt_t));

  const u64 room = hashconfig->hook_salt_size - sizeof (rar30_hook_salt_t);

  // The esalt exists only in a run with a stored entry the kernel verifies.

  rar30_t *esalt = (rar30_t *) esalt_buf;

  if (hashconfig->esalt_size > 0) memset (esalt, 0, sizeof (rar30_t));

  rar30_line_t line;

  const int rc_fields = rar30_line_fields (line_buf, line_len, &line);

  if (rc_fields != PARSER_OK) return (rc_fields);

  const u32   type         = line.type;
  const u32   crc32        = line.crc32;
  const u64   pack_size    = line.pack_size;
  const u64   unpack_size  = line.unpack_size;
  const u32   method       = line.method;
  const bool  old_format   = line.old_format;
  const u8   *salt_pos     = line.salt_pos;
  const u8   *data_pos     = line.data_pos;
  const u32   data_hex_len = line.data_hex_len;

  salt->salt_buf[0] = hex_to_u32 (salt_pos + 0);
  salt->salt_buf[1] = hex_to_u32 (salt_pos + 8);

  salt->salt_iter = RAR30_ROUNDS;

  hook_salt->type       = type;
  hook_salt->old_format = (old_format == true) ? 1 : 0;

  if (type == 0)
  {
    // Header encryption: one or two encrypted blocks to check, in the kernel.

    if ((data_hex_len != 32) && (data_hex_len != 64)) return (PARSER_CT_LENGTH);

    // A $rar$30$ line has the fields of a type 1 line here, for its shape alone: the start of what
    // the block decrypts to, the size of the data twice, and no method. Anything else in them is
    // not a line the converters write.

    if (old_format == false)
    {
      if (crc32       != 0xc43d7b00)       return (PARSER_SALT_VALUE);
      if (pack_size   != data_hex_len / 2) return (PARSER_SALT_VALUE);
      if (unpack_size != pack_size)        return (PARSER_SALT_VALUE);
      if (method      != 0)                return (PARSER_SALT_VALUE);
    }

    for (u32 i = 0, j = 0; j < data_hex_len; i += 1, j += 8)
    {
      salt->salt_buf[2 + i] = byte_swap_32 (hex_to_u32 (&data_pos[j]));
    }

    salt->salt_len = 8 + (data_hex_len / 2);

    digest[0] = 0xc43d7b00;
    digest[1] = 0x40070000;
    digest[2] = 0;
    digest[3] = 0;

    if (data_hex_len == 64)
    {
      digest[0] = 0;
      digest[1] = 0;
    }

    return (PARSER_OK);
  }

  // File encryption: a stored entry that fits the esalt of the run is verified by the kernel, every
  // other entry on the host.

  const u32 data_bytes = data_hex_len / 2;

  if ((method < 0x30) || (method > 0x35)) return (PARSER_SALT_VALUE);

  // AES-128-CBC works on whole blocks, and the hash has to carry the whole entry: the CRC32 covers
  // every byte of it, so a shorter line could never confirm a password.

  if ((data_bytes < 16) || ((data_bytes % 16) != 0)) return (PARSER_SALT_LENGTH);
  if (data_bytes > RAR30_DATA_MAX) return (PARSER_SALT_LENGTH);

  if (pack_size != data_bytes) return (PARSER_SALT_LENGTH);

  // An empty file has nothing to check a password against.

  if (unpack_size == 0) return (PARSER_SALT_VALUE);
  if (unpack_size > 0xffffffff) return (PARSER_SALT_VALUE);

  if ((method == 0x30) && (unpack_size > data_bytes)) return (PARSER_SALT_VALUE);

  const u64 kernel_room = (hashconfig->esalt_size > 0) ? hashconfig->esalt_size - sizeof (rar30_t) : 0;

  const bool in_kernel = ((method == 0x30) && (data_bytes <= kernel_room));

  if (in_kernel == false)
  {
    // Nothing in a run without the hook stage could verify it.

    if ((hashconfig->kern_bits & KERN_BIT_HOOK23) == 0) return (PARSER_SALT_LENGTH);

    // More than a hook salt of this run holds, so not one of the hashes this run is about.

    if (data_bytes > room) return (PARSER_SALT_LENGTH);
  }

  u8 *data = (in_kernel == true) ? (u8 *) esalt->data : hook_salt->data;

  hook_salt->crc32       = crc32;
  hook_salt->pack_size   = (u32) pack_size;
  hook_salt->unpack_size = (u32) unpack_size;
  hook_salt->method      = method;
  hook_salt->data_len    = data_bytes;
  hook_salt->in_kernel   = (in_kernel == true) ? 1 : 0;

  for (u32 i = 0; i < data_bytes; i++) data[i] = hex_to_u8 (&data_pos[i * 2]);

  if (in_kernel == true)
  {
    esalt->crc32       = crc32;
    esalt->unpack_size = (u32) unpack_size;
  }

  // The 8 salt bytes go to the key derivation. Files of one archive can share them, and each hash
  // is verified against its own entry, so two words past the salt keep such hashes apart instead of
  // merging them into one. salt_len tells the kernels which of them verifies the entry.

  salt->salt_len = (in_kernel == true) ? RAR30_SALT_LEN_KERNEL : 8;

  salt->salt_buf[14] = crc32;
  salt->salt_buf[15] = cpu_crc32_buffer (data, data_bytes);

  // The kernel reports this fixed digest for a candidate that passed, whichever side verified it.

  digest[0] = 1;
  digest[1] = 0;
  digest[2] = 0;
  digest[3] = 0;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const rar30_hook_salt_t *hook_salt = (const rar30_hook_salt_t *) hook_salt_buf;

  // A stored entry the kernel verified is kept in the esalt, every other one in the hook salt.

  const u8 *data = NULL;

  if ((hook_salt != NULL) && (hook_salt->type == 1)) data = (hook_salt->in_kernel == 1) ? (const u8 *) ((const rar30_t *) esalt_buf)->data : hook_salt->data;

  // A line that came in the form of the former modes 23700 and 23800 goes out in it.

  if ((hook_salt != NULL) && (hook_salt->type == 1) && (hook_salt->old_format == 1))
  {
    int line_len = snprintf (line_buf, line_size, "%s*1*%08x%08x*%08x*%u*%u*1*",
        SIGNATURE_RAR3,
        byte_swap_32 (salt->salt_buf[0]),
        byte_swap_32 (salt->salt_buf[1]),
        byte_swap_32 (hook_salt->crc32),
        hook_salt->pack_size,
        hook_salt->unpack_size);

    if ((u64) line_len + ((u64) hook_salt->data_len * 2) + 8 >= (u64) line_size) return 0;

    line_len += hex_encode (data, (int) hook_salt->data_len, (u8 *) &line_buf[line_len]);

    line_len += snprintf (&line_buf[line_len], line_size - line_len, "*%u", 30 + (hook_salt->method - 0x30));

    return line_len;
  }

  if ((hook_salt != NULL) && (hook_salt->type == 1))
  {
    int line_len = snprintf (line_buf, line_size, "%s*1*%08x%08x*%08x*%x*%x*%x*",
        SIGNATURE_RAR30,
        byte_swap_32 (salt->salt_buf[0]),
        byte_swap_32 (salt->salt_buf[1]),
        hook_salt->crc32,
        hook_salt->pack_size,
        hook_salt->unpack_size,
        hook_salt->method);

    if ((u64) line_len + ((u64) hook_salt->data_len * 2) + 8 >= (u64) line_size) return 0;

    line_len += hex_encode (data, (int) hook_salt->data_len, (u8 *) &line_buf[line_len]);

    line_len += snprintf (&line_buf[line_len], line_size - line_len, "%s", SIGNATURE_RAR_STOP);

    return line_len;
  }

  const u32 crypted_words = (salt->salt_len - 8) / 4;

  const bool old_format = ((hook_salt != NULL) && (hook_salt->old_format == 1));

  int line_len = 0;

  if (old_format == true)
  {
    line_len = snprintf (line_buf, line_size, "%s*0*%08x%08x*",
        SIGNATURE_RAR3,
        byte_swap_32 (salt->salt_buf[0]),
        byte_swap_32 (salt->salt_buf[1]));
  }
  else
  {
    line_len = snprintf (line_buf, line_size, "%s*0*%08x%08x*c43d7b00*%x*%x*0*",
        SIGNATURE_RAR30,
        byte_swap_32 (salt->salt_buf[0]),
        byte_swap_32 (salt->salt_buf[1]),
        crypted_words * 4,
        crypted_words * 4);
  }

  for (u32 i = 0; i < crypted_words; i++)
  {
    line_len += snprintf (&line_buf[line_len], line_size - line_len, "%08x", salt->salt_buf[2 + i]);
  }

  if (old_format == false)
  {
    line_len += snprintf (&line_buf[line_len], line_size - line_len, "%s", SIGNATURE_RAR_STOP);
  }

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  // The tables and what the processor has are shared by the hook threads, so they are set up here,
  // once, before any of those runs.

  rar_crc32_init ();
  rar_cpu_init ();

  module_ctx->module_benchmark_mask           = module_benchmark_mask;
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
  module_ctx->module_kernel_loops_max         = module_kernel_loops_max;
  module_ctx->module_kernel_loops_min         = module_kernel_loops_min;
  module_ctx->module_length_sort              = module_length_sort;
  module_ctx->module_pw_max                   = module_pw_max;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_unstable_warning         = module_unstable_warning;
  module_ctx->module_usage_notice             = module_usage_notice;
}
