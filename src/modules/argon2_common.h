/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifndef HC_ARGON2_COMMON_H
#define HC_ARGON2_COMMON_H

#define ARGON2_SYNC_POINTS  4
#define ARGON2_BLOCK_SIZE   1024

typedef struct argon2_options
{
  u32 type;
  u32 version;

  u32 iterations;
  u32 parallelism;
  u32 memory_usage_in_kib;

  u32 segment_length;
  u32 lane_length;
  u32 memory_block_count;

  u32 digest_len;

} argon2_options_t;

// The private memory a work item of a plain argon2 mode holds, which is what the launch sizing
// keeps back for the runtime's spill scratch. A mode whose own kernels hold more passes its own
// figure to argon2_module_extra_tuningdb_block_spill ().

#define ARGON2_SPILL_BYTES_PER_ITEM 2048

u64 get_largest_memory_block_count  (const hashconfig_t *hashconfig, const hashes_t *hashes);
u64 get_selftest_memory_block_count (const hashconfig_t *hashconfig, const hashes_t *hashes);

char *argon2_module_extra_tuningdb_block_spill (const hashconfig_t *hashconfig, const user_options_t *user_options, const user_options_extra_t *user_options_extra, const backend_ctx_t *backend_ctx, const hashes_t *hashes, const u32 device_id, const u32 kernel_accel_user, const u64 spill_bytes_per_item);

#endif //  HC_ARGON2_COMMON_H
