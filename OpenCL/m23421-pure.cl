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
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

typedef struct argon2_tmp
{
  u32 state[4];

} argon2_tmp_t;

// MUST match module_23421.c field for field

typedef struct bitwarden_pin
{
  u32 email_buf[64];
  u32 email_len;

} bitwarden_pin_t;

typedef struct merged_options
{
  argon2_options_t argon2_options;

  bitwarden_pin_t bitwarden_pin;

} merged_options_t;

// iv || ct starts at this word of salt_buf_pc, after m and p

#define BW_PIN_PC_IV_CT_POS 2

KERNEL_FQ KERNEL_FA void m23421_init (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

KERNEL_FQ KERNEL_FA void m23421_loop (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

  SYNC_THREADS();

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

  pos.pass   = (LOOP_POS / ARGON2_SYNC_POINTS);
  pos.slice  = (LOOP_POS % ARGON2_SYNC_POINTS);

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

KERNEL_FQ KERNEL_FA void m23421_comp (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

  u32 out[8];

  argon2_final (argon2_block, &argon2_options, out);

  // the PIN key k is the Argon2id output. Bitwarden stretches it with HKDF-Expand and no extract
  // step, so the MAC key is the single block HMAC-SHA256 (k, "mac" || 0x01)

  u32 k[16] = { 0 };

  k[0] = hc_swap32_S (out[0]);
  k[1] = hc_swap32_S (out[1]);
  k[2] = hc_swap32_S (out[2]);
  k[3] = hc_swap32_S (out[3]);
  k[4] = hc_swap32_S (out[4]);
  k[5] = hc_swap32_S (out[5]);
  k[6] = hc_swap32_S (out[6]);
  k[7] = hc_swap32_S (out[7]);

  sha256_hmac_ctx_t sha256_hmac_ctx;

  sha256_hmac_init (&sha256_hmac_ctx, k, 32);

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = 0x6d616301;
  w0[1] = 0;
  w0[2] = 0;
  w0[3] = 0;
  w1[0] = 0;
  w1[1] = 0;
  w1[2] = 0;
  w1[3] = 0;
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  sha256_hmac_update_64 (&sha256_hmac_ctx, w0, w1, w2, w3, 4);

  sha256_hmac_final (&sha256_hmac_ctx);

  u32 mac_key[16] = { 0 };

  mac_key[0] = sha256_hmac_ctx.opad.h[0];
  mac_key[1] = sha256_hmac_ctx.opad.h[1];
  mac_key[2] = sha256_hmac_ctx.opad.h[2];
  mac_key[3] = sha256_hmac_ctx.opad.h[3];
  mac_key[4] = sha256_hmac_ctx.opad.h[4];
  mac_key[5] = sha256_hmac_ctx.opad.h[5];
  mac_key[6] = sha256_hmac_ctx.opad.h[6];
  mac_key[7] = sha256_hmac_ctx.opad.h[7];

  // the EncString MAC over iv || ct, which the module keeps in salt_buf_pc

  sha256_hmac_init (&sha256_hmac_ctx, mac_key, 32);

  sha256_hmac_update_global_swap (&sha256_hmac_ctx, &salt_bufs[SALT_POS_HOST].salt_buf_pc[BW_PIN_PC_IV_CT_POS], salt_bufs[SALT_POS_HOST].salt_len_pc);

  sha256_hmac_final (&sha256_hmac_ctx);

  const u32 r0 = sha256_hmac_ctx.opad.h[0];
  const u32 r1 = sha256_hmac_ctx.opad.h[1];
  const u32 r2 = sha256_hmac_ctx.opad.h[2];
  const u32 r3 = sha256_hmac_ctx.opad.h[3];

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
