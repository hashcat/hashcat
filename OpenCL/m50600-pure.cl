/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_blake2b.cl)
#include M2S(INCLUDE_PATH/inc_hash_argon2.cl)
#endif

// "SecureTarv3" zero padded to the 16 byte BLAKE2b personalization, as little-endian words

#define SECURETAR_PERSONAL_0 0x6154657275636553UL
#define SECURETAR_PERSONAL_1 0x0000000000337672UL

typedef struct argon2_tmp
{
  u32 state[4];

} argon2_tmp_t;

typedef struct merged_options
{
  argon2_options_t argon2_options;

} merged_options_t;

KERNEL_FQ KERNEL_FA void m50600_init (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 gd4 = gid / 4;
  const u32 gm4 = gid % 4;

  GLOBAL_AS void *V;

  switch (gm4)
  {
    case 0: V = d_extra0_buf; break;
    case 1: V = d_extra1_buf; break;
    case 2: V = d_extra2_buf; break;
    case 3: V = d_extra3_buf; break;
  }

  const argon2_options_t argon2_options = esalt_bufs[DIGESTS_OFFSET_HOST].argon2_options;

  GLOBAL_AS argon2_block_t *argon2_block = get_argon2_block (&argon2_options, V, gd4);

  argon2_init_gg (&pws[gid], &salt_bufs[SALT_POS_HOST], &argon2_options, argon2_block);
}

KERNEL_FQ KERNEL_FA void m50600_loop (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
{
  const u64 gid = get_global_id (0);
  const u64 bid = get_group_id (0);
  const u64 lid = get_local_id (1);
  const u64 lsz = get_local_size (1);

  if (bid >= GID_CNT) return;

  const u32 argon2_thread = get_local_id (0);
  const u32 argon2_lsz = get_local_size (0);

  #ifdef ARGON2_PARALLELISM
  LOCAL_VK u64 shuffle_bufs[ARGON2_PARALLELISM][32];
  #else
  LOCAL_VK u64 shuffle_bufs[32][32];
  #endif

  LOCAL_AS u64 *shuffle_buf = shuffle_bufs[lid];

  SYNC_THREADS ();

  const u32 bd4 = bid / 4;
  const u32 bm4 = bid % 4;

  GLOBAL_AS void *V;

  switch (bm4)
  {
    case 0: V = d_extra0_buf; break;
    case 1: V = d_extra1_buf; break;
    case 2: V = d_extra2_buf; break;
    case 3: V = d_extra3_buf; break;
  }

  argon2_options_t argon2_options = esalt_bufs[DIGESTS_OFFSET_HOST_BID].argon2_options;

  #ifdef IS_APPLE
  // it doesn't work on Apple, so we won't set it up
  #else
  #ifdef ARGON2_PARALLELISM
  argon2_options.parallelism = ARGON2_PARALLELISM;
  #endif
  #endif

  GLOBAL_AS argon2_block_t *argon2_block = get_argon2_block (&argon2_options, V, bd4);

  argon2_pos_t pos;

  pos.pass  = (LOOP_POS / ARGON2_SYNC_POINTS);
  pos.slice = (LOOP_POS % ARGON2_SYNC_POINTS);

  const u32 lanes = argon2_lane_limit (argon2_options.parallelism, lsz);

  for (u32 i = 0; i < LOOP_CNT; i++)
  {
    for (pos.lane = lid; pos.lane < lanes; pos.lane += lsz)
    {
      argon2_fill_segment (argon2_block, &argon2_options, &pos, shuffle_buf, argon2_thread, argon2_lsz);
    }

    SYNC_THREADS ();

    pos.slice++;

    if (pos.slice == ARGON2_SYNC_POINTS)
    {
      pos.slice = 0;
      pos.pass++;
    }
  }
}

KERNEL_FQ KERNEL_FA void m50600_comp (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 gd4 = gid / 4;
  const u32 gm4 = gid % 4;

  GLOBAL_AS void *V;

  switch (gm4)
  {
    case 0: V = d_extra0_buf; break;
    case 1: V = d_extra1_buf; break;
    case 2: V = d_extra2_buf; break;
    case 3: V = d_extra3_buf; break;
  }

  const argon2_options_t argon2_options = esalt_bufs[DIGESTS_OFFSET_HOST].argon2_options;

  GLOBAL_AS argon2_block_t *argon2_block = get_argon2_block (&argon2_options, V, gd4);

  // the 32 byte root key in memory byte order

  u32 key[8];

  argon2_final (argon2_block, &argon2_options, key);

  // validation key = BLAKE2b-256 keyed with the root key, with the validation salt and the
  // personalization in the parameter block and no message. The key padded to 128 bytes is the only
  // block, and the final one.

  GLOBAL_AS const u32 *vsalt = &salt_bufs[SALT_POS_HOST].salt_buf_pc[2];

  u64 h[8];

  h[0] = BLAKE2B_IV_00 ^ 0x01012020;
  h[1] = BLAKE2B_IV_01;
  h[2] = BLAKE2B_IV_02;
  h[3] = BLAKE2B_IV_03;
  h[4] = BLAKE2B_IV_04 ^ hl32_to_64_S (vsalt[1], vsalt[0]);
  h[5] = BLAKE2B_IV_05 ^ hl32_to_64_S (vsalt[3], vsalt[2]);
  h[6] = BLAKE2B_IV_06 ^ SECURETAR_PERSONAL_0;
  h[7] = BLAKE2B_IV_07 ^ SECURETAR_PERSONAL_1;

  u64 m[16];

  m[ 0] = hl32_to_64_S (key[1], key[0]);
  m[ 1] = hl32_to_64_S (key[3], key[2]);
  m[ 2] = hl32_to_64_S (key[5], key[4]);
  m[ 3] = hl32_to_64_S (key[7], key[6]);
  m[ 4] = 0;
  m[ 5] = 0;
  m[ 6] = 0;
  m[ 7] = 0;
  m[ 8] = 0;
  m[ 9] = 0;
  m[10] = 0;
  m[11] = 0;
  m[12] = 0;
  m[13] = 0;
  m[14] = 0;
  m[15] = 0;

  blake2b_transform (h, m, 128, (u64) BLAKE2B_FINAL);

  u32 out[8];

  out[0] = l32_from_64_S (h[0]);
  out[1] = h32_from_64_S (h[0]);
  out[2] = l32_from_64_S (h[1]);
  out[3] = h32_from_64_S (h[1]);
  out[4] = l32_from_64_S (h[2]);
  out[5] = h32_from_64_S (h[2]);
  out[6] = l32_from_64_S (h[3]);
  out[7] = h32_from_64_S (h[3]);

  // All eight words are compared, because hashcat sorts and merges digests by the first four only.

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    GLOBAL_AS const u32 *d = digests_buf[final_hash_pos].digest_buf;

    if (out[0] != d[0]) continue;
    if (out[1] != d[1]) continue;
    if (out[2] != d[2]) continue;
    if (out[3] != d[3]) continue;
    if (out[4] != d[4]) continue;
    if (out[5] != d[5]) continue;
    if (out[6] != d[6]) continue;
    if (out[7] != d[7]) continue;

    if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
    }
  }
}
