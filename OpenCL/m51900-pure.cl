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
#include M2S(INCLUDE_PATH/inc_hash_sha1.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#endif

typedef struct argon2_tmp
{
  u32 state[4];

} argon2_tmp_t;

typedef struct telegram
{
  u32 data[72];

} telegram_t;

typedef struct merged_options
{
  argon2_options_t argon2_options;

  telegram_t telegram;

} merged_options_t;

// SHA1 over 48 bytes, given as three parts of 16 bytes

DECLSPEC void telegram_sha1 (PRIVATE_AS const u32 *w0, PRIVATE_AS const u32 *w1, PRIVATE_AS const u32 *w2, PRIVATE_AS u32 *digest)
{
  u32 w3[4];

  w3[0] = 0x80000000;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 48 * 8;

  digest[0] = SHA1M_A;
  digest[1] = SHA1M_B;
  digest[2] = SHA1M_C;
  digest[3] = SHA1M_D;
  digest[4] = SHA1M_E;

  sha1_transform (w0, w1, w2, w3, digest);
}

KERNEL_FQ KERNEL_FA void m51900_init (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

KERNEL_FQ KERNEL_FA void m51900_loop (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

KERNEL_FQ KERNEL_FA void m51900_comp (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  // AES tables, shared by the work group

  #ifdef REAL_SHM

  LOCAL_VK u32 s_td0[256];
  LOCAL_VK u32 s_td1[256];
  LOCAL_VK u32 s_td2[256];
  LOCAL_VK u32 s_td3[256];
  LOCAL_VK u32 s_td4[256];

  LOCAL_VK u32 s_te0[256];
  LOCAL_VK u32 s_te1[256];
  LOCAL_VK u32 s_te2[256];
  LOCAL_VK u32 s_te3[256];

  for (u32 i = lid; i < 256; i += lsz)
  {
    s_td0[i] = td0[i];
    s_td1[i] = td1[i];
    s_td2[i] = td2[i];
    s_td3[i] = td3[i];
    s_td4[i] = td4[i];

    s_te0[i] = te0[i];
    s_te1[i] = te1[i];
    s_te2[i] = te2[i];
    s_te3[i] = te3[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_td0 = td0;
  CONSTANT_AS u32a *s_td1 = td1;
  CONSTANT_AS u32a *s_td2 = td2;
  CONSTANT_AS u32a *s_td3 = td3;
  CONSTANT_AS u32a *s_td4 = td4;

  CONSTANT_AS u32a *s_te0 = te0;
  CONSTANT_AS u32a *s_te1 = te1;
  CONSTANT_AS u32a *s_te2 = te2;
  CONSTANT_AS u32a *s_te3 = te3;

  #endif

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

  GLOBAL_AS const u32 *data = esalt_bufs[DIGESTS_OFFSET_HOST].telegram.data;

  // the 256 byte auth key, of which the check uses the bytes 8 to 135

  u32 auth_key[64];

  argon2_final (argon2_block, &argon2_options, auth_key);

  for (u32 i = 2; i < 34; i++) auth_key[i] = hc_swap32_S (auth_key[i]);

  u32 msg_key[4];

  msg_key[0] = data[0];
  msg_key[1] = data[1];
  msg_key[2] = data[2];
  msg_key[3] = data[3];

  // the AES key and IV, derived from the auth key and the message key as in MTProto 1.0

  u32 a[5];
  u32 b[5];
  u32 c[5];
  u32 d[5];

  telegram_sha1 (msg_key,       &auth_key[ 2], &auth_key[ 6], a);
  telegram_sha1 (&auth_key[10], msg_key,       &auth_key[14], b);
  telegram_sha1 (&auth_key[18], &auth_key[22], msg_key,       c);
  telegram_sha1 (msg_key,       &auth_key[26], &auth_key[30], d);

  u32 aes_key[8];

  aes_key[0] = a[0];
  aes_key[1] = a[1];
  aes_key[2] = b[2];
  aes_key[3] = b[3];
  aes_key[4] = b[4];
  aes_key[5] = c[1];
  aes_key[6] = c[2];
  aes_key[7] = c[3];

  u32 ks[60];

  AES256_set_decrypt_key (ks, aes_key, s_te0, s_te1, s_te2, s_te3, s_td0, s_td1, s_td2, s_td3);

  // AES-256-IGE. The IV holds the ciphertext block and the plaintext block before the first one.

  u32 ct_prev[4];

  ct_prev[0] = a[2];
  ct_prev[1] = a[3];
  ct_prev[2] = a[4];
  ct_prev[3] = b[0];

  u32 pt_prev[4];

  pt_prev[0] = b[1];
  pt_prev[1] = c[4];
  pt_prev[2] = d[0];
  pt_prev[3] = d[1];

  sha1_ctx_t ctx;

  sha1_init (&ctx);

  for (u32 i = 4; i < 72; i += 4)
  {
    u32 ct[4];

    ct[0] = data[i + 0];
    ct[1] = data[i + 1];
    ct[2] = data[i + 2];
    ct[3] = data[i + 3];

    u32 in[4];

    in[0] = ct[0] ^ pt_prev[0];
    in[1] = ct[1] ^ pt_prev[1];
    in[2] = ct[2] ^ pt_prev[2];
    in[3] = ct[3] ^ pt_prev[3];

    u32 out[4];

    AES256_decrypt (ks, in, out, s_td0, s_td1, s_td2, s_td3, s_td4);

    pt_prev[0] = out[0] ^ ct_prev[0];
    pt_prev[1] = out[1] ^ ct_prev[1];
    pt_prev[2] = out[2] ^ ct_prev[2];
    pt_prev[3] = out[3] ^ ct_prev[3];

    ct_prev[0] = ct[0];
    ct_prev[1] = ct[1];
    ct_prev[2] = ct[2];
    ct_prev[3] = ct[3];

    u32 w0[4];
    u32 w1[4];
    u32 w2[4];
    u32 w3[4];

    w0[0] = pt_prev[0];
    w0[1] = pt_prev[1];
    w0[2] = pt_prev[2];
    w0[3] = pt_prev[3];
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

    sha1_update_64 (&ctx, w0, w1, w2, w3, 16);
  }

  sha1_final (&ctx);

  // the message key is the first 16 bytes of the SHA1 of the plaintext

  if (ctx.h[0] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R0]) return;
  if (ctx.h[1] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R1]) return;
  if (ctx.h[2] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R2]) return;
  if (ctx.h[3] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R3]) return;

  if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
  {
    mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
  }
}
