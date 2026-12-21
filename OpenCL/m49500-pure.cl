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
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha512.cl)
#endif

#define DASHLANE_IV_LEN 16
#define DASHLANE_CT_MAX 16384

typedef struct argon2_tmp
{
  u32 state[4];

} argon2_tmp_t;

typedef struct dashlane
{
  u32 data[((DASHLANE_IV_LEN + DASHLANE_CT_MAX) / 4) + 16];
  u32 data_len;

} dashlane_t;

typedef struct merged_options
{
  argon2_options_t argon2_options;
  dashlane_t       dashlane;

} merged_options_t;

KERNEL_FQ KERNEL_FA void m49500_init (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

KERNEL_FQ KERNEL_FA void m49500_loop (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

KERNEL_FQ KERNEL_FA void m49500_comp (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

  GLOBAL_AS const dashlane_t *dashlane = &esalt_bufs[DIGESTS_OFFSET_HOST].dashlane;

  // the 32 byte Argon2d output in memory byte order

  u32 key[8];

  argon2_final (argon2_block, &argon2_options, key);

  // SHA-512 of the key gives the AES key in its first half and the HMAC key in its second. Only
  // the HMAC key is needed, the check never decrypts.

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];
  u32 w4[4];
  u32 w5[4];
  u32 w6[4];
  u32 w7[4];

  w0[0] = hc_swap32_S (key[0]);
  w0[1] = hc_swap32_S (key[1]);
  w0[2] = hc_swap32_S (key[2]);
  w0[3] = hc_swap32_S (key[3]);
  w1[0] = hc_swap32_S (key[4]);
  w1[1] = hc_swap32_S (key[5]);
  w1[2] = hc_swap32_S (key[6]);
  w1[3] = hc_swap32_S (key[7]);
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;
  w4[0] = 0;
  w4[1] = 0;
  w4[2] = 0;
  w4[3] = 0;
  w5[0] = 0;
  w5[1] = 0;
  w5[2] = 0;
  w5[3] = 0;
  w6[0] = 0;
  w6[1] = 0;
  w6[2] = 0;
  w6[3] = 0;
  w7[0] = 0;
  w7[1] = 0;
  w7[2] = 0;
  w7[3] = 0;

  sha512_ctx_t sha512_ctx;

  sha512_init (&sha512_ctx);

  sha512_update_128 (&sha512_ctx, w0, w1, w2, w3, w4, w5, w6, w7, 32);

  sha512_final (&sha512_ctx);

  w0[0] = h32_from_64_S (sha512_ctx.h[4]);
  w0[1] = l32_from_64_S (sha512_ctx.h[4]);
  w0[2] = h32_from_64_S (sha512_ctx.h[5]);
  w0[3] = l32_from_64_S (sha512_ctx.h[5]);
  w1[0] = h32_from_64_S (sha512_ctx.h[6]);
  w1[1] = l32_from_64_S (sha512_ctx.h[6]);
  w1[2] = h32_from_64_S (sha512_ctx.h[7]);
  w1[3] = l32_from_64_S (sha512_ctx.h[7]);

  // the HMAC covers the IV followed by the ciphertext

  sha256_hmac_ctx_t ctx;

  sha256_hmac_init_64 (&ctx, w0, w1, w2, w3);

  sha256_hmac_update_global (&ctx, dashlane->data, dashlane->data_len);

  sha256_hmac_final (&ctx);

  if (ctx.opad.h[0] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R0]) return;
  if (ctx.opad.h[1] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R1]) return;
  if (ctx.opad.h[2] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R2]) return;
  if (ctx.opad.h[3] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R3]) return;

  if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
  {
    mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
  }
}
