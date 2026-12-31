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
#include "backend.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_5;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_CRYPTOCURRENCY_WALLET;
static const char *HASH_NAME      = "Armory Bitcoin wallet (up to 0.96.x, ROMix-SHA512, AES-256-CFB)";
static const u64   KERN_TYPE      = 51400;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MP_MULTI_DISABLE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_LOOP_PREPARE_CHUNKED
                                  | OPTS_TYPE_NATIVE_THREADS
                                  | OPTS_TYPE_MULTIHASH_DESPITE_ESALT;
static const u64   KERN_BITS      = KERN_BIT_LOOP_PREPARE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$armory$1*65536*3*a89f0aea06f2dfebc1235d51b95f6b5bd0b6b25f3da325388a5af034cc6cadde*500aad208c658afa8359f7e2f2523ea3*add3f829ec5106d1a5b3c1caf53a943102ec7789173e282a365a5a5679b8d547*29db107b9093907847973c73616293e9733df178";

#include "hooks_common.c"

static u64 module_kern_bits (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS; }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/armory2hashcat.py to extract the hash from an Armory .wallet file.";
}

typedef struct armory_tmp
{
  u64 x[8];

} armory_tmp_t;

// both as big-endian words for the AES code

typedef struct armory
{
  u32 iv[4];
  u32 ct[8];

} armory_t;

static const char *SIGNATURE_ARMORY = "$armory$";

#define ARMORY_ENTRY_LEN 64

// Armory writes a power of two from 1 KiB up. Its settings dialog takes a maximum of 2 GiB.

#define ARMORY_MEMORY_MIN (1u << 10)
#define ARMORY_MEMORY_MAX (1u << 31)

// Lookups in one launch, fixed as in scrypt. A lookup takes 1 to 32.5 SHA-512 on average, depending on
// the time-memory trade-off.

#define ARMORY_LOOPS 1024

// Above 6 only 1 in 64 entries is stored, and more candidates no longer pay for the extra hashes.

#define ARMORY_TMTO_MAX 6

// A device that holds every candidate without the trade-off still tries it up to here, because a
// smaller table means fewer writes.

#define ARMORY_TMTO_REACH 2

// Memory the runtime can take for the registers one candidate spills, mostly in the curve code.

#define ARMORY_SPILL_LEN 4096

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (armory_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (armory_tmp_t);

  return tmp_size;
}

static u32 module_kernel_loops_min (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 kernel_loops_min = ARMORY_LOOPS;

  return kernel_loops_min;
}

static u32 module_kernel_loops_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 kernel_loops_max = ARMORY_LOOPS;

  return kernel_loops_max;
}

// kernel_accel counts candidates here

static u32 module_kernel_accel_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 kernel_accel_max = KERNEL_ACCEL_MAX_CANDIDATES;

  return kernel_accel_max;
}

// Bytes one candidate keeps of a table with this many entries. The kernel stores at least one entry.

static u64 armory_table_size (const u32 entries, const u32 tmto)
{
  const u64 table_size = (u64) MAX (entries >> tmto, 1) * ARMORY_ENTRY_LEN;

  return table_size;
}

// The hashes of a list can differ in memory. The buffers are sized once, for the largest table.

static u32 armory_entries_max (const hashes_t *hashes)
{
  u32 entries = ARMORY_MEMORY_MIN / ARMORY_ENTRY_LEN;

  for (u32 i = 0; i < hashes->salts_cnt; i++) entries = MAX (entries, hashes->salts_buf[i].salt_iter * 2);

  return entries;
}

// The missing entries a lookup hashes again on average. A table can have fewer entries than the
// stride of the trade-off, and the kernel then lowers the trade-off, see armory_tmto () there.

static double armory_missing (const u32 entries, const u32 tmto)
{
  u32 tmto_table = tmto;

  while ((tmto_table > 0) && ((entries >> tmto_table) == 0)) tmto_table--;

  const double missing = (double) ((1u << tmto_table) - 1) / 2;

  return missing;
}

// The ways a device can run the KDF, at least one. A GPU gets every trade-off from the lowest that fits
// a candidate up to the one where the memory holds as many candidates as a launch may take, each with
// all the candidates the memory holds and with half of them. autotune times one loop launch of each
// and keeps the fastest. scrypt_tune_variants () in scrypt_common.c does the same for scrypt.
//
// clamp_to_device keeps the counts within the kernel_accel_max the buffers were sized for, which is
// only set after the tuning-db block below has been read. Everything else is the same in both cases,
// so the list the count was taken from is the list the buffers are sized for.

static u32 armory_tune_variants (const hashconfig_t *hashconfig, const user_options_t *user_options, const hashes_t *hashes, const hc_device_param_t *device_param, const bool clamp_to_device, tune_variant_t *variants, const u32 variants_size)
{
  const u32 entries = armory_entries_max (hashes);

  // autotune runs on the first salt, which can have a smaller table

  const u32 entries_timed = MAX (hashes->salts_buf[0].salt_iter * 2, 1);

  const bool is_gpu = (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) != 0;

  const u32 threads = (is_gpu == true) ? MAX (device_param->device_preferred_wgs_multiple, 1) : 1;

  const u32 accel_user = (user_options->kernel_accel_chgd == true) ? user_options->kernel_accel : 0;

  const bool search = (is_gpu == true) && (accel_user == 0);

  // A CPU runs one work item per core. An APU shares its memory with the host. Neither gets more
  // candidates than one work group per processor.

  u32 accel_cap = hashconfig->kernel_accel_max;

  if ((is_gpu == false) || (device_param->device_host_unified_memory == true)) accel_cap = MIN (accel_cap, device_param->device_processors * threads);

  if (accel_user > 0) accel_cap = accel_user;

  const u32 tmto_reach = (search == true) ? ARMORY_TMTO_REACH : 0;

  // Room for the buffers hashcat sizes itself and for the runtime, as in scrypt_available_mem (). The
  // tuning-db block runs before size_fixed is set, so this reads size_fixed_pre in both cases.

  const u64 runtime_mem = MAX ((u64) 256 * 1024 * 1024, device_param->device_global_mem / 48);

  const u64 host_mem = (device_param->device_host_unified_memory == true) ? BACKEND_HOST_MEM_RESERVE : 0;

  const u64 reserve_mem = ((u64) 128 * 1024 * 1024) + runtime_mem + host_mem + device_param->size_fixed_pre;

  const u64 usable_mem = MIN (device_param->device_available_mem, (device_param->device_maxmem_alloc * 4));

  const u64 available_mem = (usable_mem > reserve_mem) ? usable_mem - reserve_mem : 0;

  const u64 size_host = sizeof (armory_tmp_t) + sizeof (pw_t) + ARMORY_SPILL_LEN;

  double rate_best = 0;

  u32 variants_cnt = 0;

  bool last = false;

  for (u32 tmto = 0; last == false; tmto++)
  {
    const u64 table_size = armory_table_size (entries, tmto);

    // each of the four buffers is one allocation

    const u64 fit_total = available_mem / (table_size + size_host);
    const u64 fit_alloc = (device_param->device_maxmem_alloc / table_size) * 4;

    const u64 fit = MIN (fit_total, fit_alloc);

    // no variant with a smaller table follows

    const bool full = (fit >= accel_cap) && (tmto >= tmto_reach);

    last = (full == true) || (tmto == ARMORY_TMTO_MAX) || ((entries >> (tmto + 1)) == 0);

    u32 accel = (u32) MIN (fit, (u64) accel_cap);

    if (accel_user > 0)
    {
      // at the highest trade-off a count from -n is taken as given, and the memory check of the
      // backend then refuses it

      if (last == false) continue;

      accel = accel_user;
    }

    if (search == true)
    {
      if (accel > threads) accel -= accel % threads;

      // The four buffers are the same size once a variant with more candidates is listed, so a count
      // that does not fill them evenly would need more than was counted.

      if ((accel >= 4) || (last == false)) accel -= accel % 4;
    }

    // Where nothing fits, one candidate with the smallest table is left for the backend to check. An
    // empty list would run the count of the tuning-db block in buffers sized for none.

    if ((variants_cnt == 0) && (last == true)) accel = MAX (accel, 1);

    if (accel == 0) continue;

    // Filling the table takes 2 SHA-512 for each lookup, and a lookup takes 1 plus the missing entries

    const double hashes_run = 3.0 + armory_missing (entries, tmto);

    // The loop launches of one candidate, up to a factor that is the same for all variants

    const double loop_launches = hashes_run / (1.0 + armory_missing (entries_timed, tmto));

    // A CPU runs at most one candidate per core, so the trade-off only pays while the memory holds
    // fewer than that. A core does the same hashes per second in every variant, so counting them finds
    // the fastest, and only that one is listed.

    if (search == false)
    {
      const double rate = accel / hashes_run;

      if (rate <= rate_best) continue;

      rate_best = rate;

      variants_cnt = 0;
    }

    const u32 counts = ((search == true) && (accel >= (threads * 2))) ? 2 : 1;

    for (u32 i = 0; i < counts; i++)
    {
      if (variants_cnt == variants_size) break;

      u32 accel_try = accel >> i;

      if ((search == true) && (accel_try > threads)) accel_try -= accel_try % threads;

      variants[variants_cnt].module_tune   = tmto;
      variants[variants_cnt].kernel_accel  = accel_try;
      variants[variants_cnt].loop_phases   = 1u << 0;
      variants[variants_cnt].loop_lanes    = 1;
      variants[variants_cnt].loop_launches = loop_launches;

      variants_cnt++;
    }
  }

  // The variant with the most candidates goes first, and the one with the smallest table of those.
  // The self-test runs in it, and so does a launch of the tuning-db count if autotune fails to time.

  u32 most = 0;

  for (u32 i = 1; i < variants_cnt; i++)
  {
    if (variants[i].kernel_accel >= variants[most].kernel_accel) most = i;
  }

  const tune_variant_t first = variants[most];

  variants[most] = variants[0];
  variants[0]    = first;

  if ((clamp_to_device == true) && (device_param->kernel_accel_max > 0))
  {
    for (u32 i = 0; i < variants_cnt; i++) variants[i].kernel_accel = MIN (variants[i].kernel_accel, device_param->kernel_accel_max);
  }

  return variants_cnt;
}

static u32 module_tune_variants (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const hc_device_param_t *device_param, tune_variant_t *variants, const u32 variants_size)
{
  const u32 variants_cnt = armory_tune_variants (hashconfig, user_options, hashes, device_param, true, variants, variants_size);

  return variants_cnt;
}

static char *module_extra_tuningdb_block (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, const backend_ctx_t *backend_ctx, MAYBE_UNUSED const hashes_t *hashes, const u32 device_id, MAYBE_UNUSED const u32 kernel_accel_user)
{
  const hc_device_param_t *device_param = &backend_ctx->devices_param[device_id];

  tune_variant_t variants[TUNE_VARIANTS_MAX];

  armory_tune_variants (hashconfig, user_options, hashes, device_param, false, variants, TUNE_VARIANTS_MAX);

  // the first variant takes the most candidates

  const u32 kernel_accel = variants[0].kernel_accel;

  char *device_name = hcstrdup (device_param->device_name);

  const size_t device_name_len = strlen (device_name);

  for (size_t i = 0; i < device_name_len; i++)
  {
    if (device_name[i] == ' ') device_name[i] = '_';
  }

  char *line_buf = NULL;

  hc_asprintf (&line_buf, "%s * %u 1 %u A\n", device_name, user_options->hash_mode, kernel_accel);

  hcfree (device_name);

  return line_buf;
}

// The backend cuts this into kernel_accel_max shares and gives every fourth share to the same buffer,
// the first buffers one more where the count does not divide by four. The kernel puts candidate c in
// buffer c & 3. So buffer p has to hold every fourth candidate of a variant from p on, and the share
// is the smallest that does for every variant.

static u64 module_extra_buffer_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  const u32 entries = armory_entries_max (hashes);

  tune_variant_t variants[TUNE_VARIANTS_MAX];

  const u32 variants_cnt = armory_tune_variants (hashconfig, user_options, hashes, device_param, true, variants, TUNE_VARIANTS_MAX);

  const u32 accel_max = MAX (device_param->kernel_accel_max, 1);

  // the self-test runs one candidate, in the first buffer

  const u64 selftest_size = (hashes->st_salts_buf == NULL) ? 0 : armory_table_size (hashes->st_salts_buf[0].salt_iter * 2, 0);

  u64 share_size = CEILDIV (selftest_size, CEILDIV (accel_max, 4));

  for (u32 i = 0; i < variants_cnt; i++)
  {
    const u64 table_size = armory_table_size (entries, variants[i].module_tune);

    for (u32 p = 0; p < 4; p++)
    {
      if (variants[i].kernel_accel <= p) break;

      const u32 candidates = CEILDIV (variants[i].kernel_accel - p, 4);
      const u32 shares     = CEILDIV (accel_max                - p, 4);

      share_size = MAX (share_size, CEILDIV (candidates * table_size, shares));
    }
  }

  const u64 extra_buffer_size = accel_max * share_size;

  return extra_buffer_size;
}

static int module_benchmark_cost (MAYBE_UNUSED const hashconfig_t *hashconfig, const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, char *line_buf, const int line_size)
{
  const u32 memory     = salt->salt_iter * 2 * ARMORY_ENTRY_LEN;
  const u32 iterations = salt->salt_repeats + 1;

  const int line_len = snprintf (line_buf, line_size, "Memory=%u, Iterations=%u", memory, iterations);

  return line_len;
}

// The self-test hash is a small one. The cost in a wallet depends on the computer that made it. The
// benchmark takes 8 MiB and 2 iterations, between the 2 and the 32 MiB seen in wallets.

static salt_t *module_benchmark_salt (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  salt_t *salt = (salt_t *) hcmalloc (sizeof (salt_t));

  salt->salt_buf[0]  = 1;
  salt->salt_len     = 32;
  salt->salt_iter    = (8 * 1024 * 1024) / ARMORY_ENTRY_LEN / 2;
  salt->salt_repeats = 2 - 1;

  return salt;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  armory_t *armory = (armory_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 8;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_ARMORY;

  token.len[0]     = 8;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // format version

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // memory

  token.sep[2]     = '*';
  token.len_min[2] = 4;
  token.len_max[2] = 10;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // iterations

  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 10;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // KDF seed

  token.sep[4]     = '*';
  token.len[4]     = 64;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // IV

  token.sep[5]     = '*';
  token.len[5]     = 32;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // encrypted private key

  token.sep[6]     = '*';
  token.len[6]     = 64;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // hash160 of the public key

  token.sep[7]     = '*';
  token.len[7]     = 40;
  token.attr[7]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  if (token.buf[1][0] != '1') return (PARSER_SIGNATURE_UNMATCHED);

  if (token.buf[2][0] == '0') return (PARSER_SALT_VALUE);
  if (token.buf[3][0] == '0') return (PARSER_SALT_ITERATION);

  const u64 memory = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  if (memory < ARMORY_MEMORY_MIN) return (PARSER_SALT_VALUE);
  if (memory > ARMORY_MEMORY_MAX) return (PARSER_SALT_VALUE);

  if ((memory & (memory - 1)) != 0) return (PARSER_SALT_VALUE);

  const u64 iterations = hc_strtoull ((const char *) token.buf[3], NULL, 10);

  if (iterations > 0xffffffff) return (PARSER_SALT_ITERATION);

  // salt_iter counts the lookups of one pass, which is half the table entries

  salt->salt_iter    = (u32) (memory / ARMORY_ENTRY_LEN / 2);
  salt->salt_repeats = (u32) (iterations - 1);

  salt->salt_len = hex_decode (token.buf[4], token.len[4], (u8 *) salt->salt_buf);

  hex_decode (token.buf[5], token.len[5], (u8 *) armory->iv);
  hex_decode (token.buf[6], token.len[6], (u8 *) armory->ct);
  hex_decode (token.buf[7], token.len[7], (u8 *) digest);

  for (u32 i = 0; i < 4; i++) armory->iv[i] = byte_swap_32 (armory->iv[i]);
  for (u32 i = 0; i < 8; i++) armory->ct[i] = byte_swap_32 (armory->ct[i]);

  // A wallet and the backup Armory keeps of it can have different passwords and still share the KDF
  // seed and the address. Two such hashes differ only in the esalt, and hashcat would drop one of them
  // as a duplicate. So the digest carries a part of the encrypted key.

  for (u32 i = 0; i < 4; i++) digest[i] ^= armory->ct[i];

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const armory_t *armory = (const armory_t *) esalt_buf;

  u32 hash160[5];

  for (u32 i = 0; i < 5; i++) hash160[i] = digest[i];
  for (u32 i = 0; i < 4; i++) hash160[i] ^= armory->ct[i];

  u32 iv[4];
  u32 ct[8];

  for (u32 i = 0; i < 4; i++) iv[i] = byte_swap_32 (armory->iv[i]);
  for (u32 i = 0; i < 8; i++) ct[i] = byte_swap_32 (armory->ct[i]);

  char seed_hex[64 + 1]    = { 0 };
  char iv_hex[32 + 1]      = { 0 };
  char ct_hex[64 + 1]      = { 0 };
  char hash160_hex[40 + 1] = { 0 };

  hex_encode ((const u8 *) salt->salt_buf, 32, (u8 *) seed_hex);
  hex_encode ((const u8 *) iv,             16, (u8 *) iv_hex);
  hex_encode ((const u8 *) ct,             32, (u8 *) ct_hex);
  hex_encode ((const u8 *) hash160,        20, (u8 *) hash160_hex);

  const int line_len = snprintf (line_buf, line_size, "%s1*%u*%u*%s*%s*%s*%s",
    SIGNATURE_ARMORY,
    salt->salt_iter * 2 * ARMORY_ENTRY_LEN,
    salt->salt_repeats + 1,
    seed_hex,
    iv_hex,
    ct_hex,
    hash160_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_benchmark_cost           = module_benchmark_cost;
  module_ctx->module_benchmark_salt           = module_benchmark_salt;
  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_extra_buffer_size        = module_extra_buffer_size;
  module_ctx->module_extra_tuningdb_block     = module_extra_tuningdb_block;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_kernel_accel_max         = module_kernel_accel_max;
  module_ctx->module_kernel_loops_max         = module_kernel_loops_max;
  module_ctx->module_kernel_loops_min         = module_kernel_loops_min;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_tune_variants            = module_tune_variants;
  module_ctx->module_usage_notice             = module_usage_notice;
}
