/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#define NEW_SIMD_CODE

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_simd.cl)
#include M2S(INCLUDE_PATH/inc_hash_md5.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#endif

#define KEYRING_CT_MAX 65536

typedef struct gnome_keyring_tmp
{
  u32 dgst[8];

} gnome_keyring_tmp_t;

typedef struct gnome_keyring
{
  u32 ct_buf[KEYRING_CT_MAX / 4];
  u32 ct_len;

} gnome_keyring_t;

KERNEL_FQ KERNEL_FA void m36420_init (KERN_ATTR_TMPS_ESALT (gnome_keyring_tmp_t, gnome_keyring_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  sha256_ctx_t ctx;

  sha256_init (&ctx);

  sha256_update_global_swap (&ctx, pws[gid].i, pws[gid].pw_len);

  sha256_update_global_swap (&ctx, salt_bufs[SALT_POS_HOST].salt_buf, 8);

  sha256_final (&ctx);

  for (u32 i = 0; i < 8; i++) tmps[gid].dgst[i] = ctx.h[i];
}

KERNEL_FQ KERNEL_FA void m36420_loop (KERN_ATTR_TMPS_ESALT (gnome_keyring_tmp_t, gnome_keyring_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x dgst[8];

  dgst[0] = packv (tmps, dgst, gid, 0);
  dgst[1] = packv (tmps, dgst, gid, 1);
  dgst[2] = packv (tmps, dgst, gid, 2);
  dgst[3] = packv (tmps, dgst, gid, 3);
  dgst[4] = packv (tmps, dgst, gid, 4);
  dgst[5] = packv (tmps, dgst, gid, 5);
  dgst[6] = packv (tmps, dgst, gid, 6);
  dgst[7] = packv (tmps, dgst, gid, 7);

  // the rounds after the first hash the 32 byte digest alone, which pads into a single block

  for (u32 j = 0; j < LOOP_CNT; j++)
  {
    u32x w0[4];
    u32x w1[4];
    u32x w2[4];
    u32x w3[4];

    w0[0] = dgst[0];
    w0[1] = dgst[1];
    w0[2] = dgst[2];
    w0[3] = dgst[3];
    w1[0] = dgst[4];
    w1[1] = dgst[5];
    w1[2] = dgst[6];
    w1[3] = dgst[7];
    w2[0] = 0x80000000;
    w2[1] = 0;
    w2[2] = 0;
    w2[3] = 0;
    w3[0] = 0;
    w3[1] = 0;
    w3[2] = 0;
    w3[3] = 32 * 8;

    dgst[0] = SHA256M_A;
    dgst[1] = SHA256M_B;
    dgst[2] = SHA256M_C;
    dgst[3] = SHA256M_D;
    dgst[4] = SHA256M_E;
    dgst[5] = SHA256M_F;
    dgst[6] = SHA256M_G;
    dgst[7] = SHA256M_H;

    sha256_transform_vector (w0, w1, w2, w3, dgst);
  }

  unpackv (tmps, dgst, gid, 0, dgst[0]);
  unpackv (tmps, dgst, gid, 1, dgst[1]);
  unpackv (tmps, dgst, gid, 2, dgst[2]);
  unpackv (tmps, dgst, gid, 3, dgst[3]);
  unpackv (tmps, dgst, gid, 4, dgst[4]);
  unpackv (tmps, dgst, gid, 5, dgst[5]);
  unpackv (tmps, dgst, gid, 6, dgst[6]);
  unpackv (tmps, dgst, gid, 7, dgst[7]);
}

KERNEL_FQ KERNEL_FA void m36420_comp (KERN_ATTR_TMPS_ESALT (gnome_keyring_tmp_t, gnome_keyring_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * aes shared
   */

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
  LOCAL_VK u32 s_te4[256];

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
    s_te4[i] = te4[i];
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
  CONSTANT_AS u32a *s_te4 = te4;

  #endif

  if (gid >= GID_CNT) return;

  GLOBAL_AS const gnome_keyring_t *keyring = &esalt_bufs[DIGESTS_OFFSET_HOST];

  const u32 ct_len = keyring->ct_len;

  // the digest is big endian and its first half is the AES key, its second half the IV. The AES
  // helpers take words in byte order, so every word turns around.

  u32 ukey[4];

  ukey[0] = hc_swap32_S (tmps[gid].dgst[0]);
  ukey[1] = hc_swap32_S (tmps[gid].dgst[1]);
  ukey[2] = hc_swap32_S (tmps[gid].dgst[2]);
  ukey[3] = hc_swap32_S (tmps[gid].dgst[3]);

  u32 prev[4];

  prev[0] = hc_swap32_S (tmps[gid].dgst[4]);
  prev[1] = hc_swap32_S (tmps[gid].dgst[5]);
  prev[2] = hc_swap32_S (tmps[gid].dgst[6]);
  prev[3] = hc_swap32_S (tmps[gid].dgst[7]);

  u32 ks[44];

  aes128_set_decrypt_key (ks, ukey, s_te0, s_te1, s_te2, s_te3, s_td0, s_td1, s_td2, s_td3);

  // the first block of plaintext is the MD5 of all the blocks after it

  u32 ct[4];

  ct[0] = keyring->ct_buf[0];
  ct[1] = keyring->ct_buf[1];
  ct[2] = keyring->ct_buf[2];
  ct[3] = keyring->ct_buf[3];

  u32 chk[4];

  aes128_decrypt (ks, ct, chk, s_td0, s_td1, s_td2, s_td3, s_td4);

  chk[0] ^= prev[0];
  chk[1] ^= prev[1];
  chk[2] ^= prev[2];
  chk[3] ^= prev[3];

  prev[0] = ct[0];
  prev[1] = ct[1];
  prev[2] = ct[2];
  prev[3] = ct[3];

  md5_ctx_t ctx;

  md5_init (&ctx);

  u32 w[16];

  u32 w_len = 0;

  for (u32 off = 16; off < ct_len; off += 16)
  {
    const u32 idx = off / 4;

    ct[0] = keyring->ct_buf[idx + 0];
    ct[1] = keyring->ct_buf[idx + 1];
    ct[2] = keyring->ct_buf[idx + 2];
    ct[3] = keyring->ct_buf[idx + 3];

    u32 pt[4];

    aes128_decrypt (ks, ct, pt, s_td0, s_td1, s_td2, s_td3, s_td4);

    pt[0] ^= prev[0];
    pt[1] ^= prev[1];
    pt[2] ^= prev[2];
    pt[3] ^= prev[3];

    prev[0] = ct[0];
    prev[1] = ct[1];
    prev[2] = ct[2];
    prev[3] = ct[3];

    // a block past the checksum means the keyring has items, and the first field of the first one
    // is the big endian length of its display name, or all ones for none. A length that runs past
    // the block rejects almost every wrong key here, before the MD5 has to run over all of it.

    if (off == 16)
    {
      const u32 name_len = hc_swap32_S (pt[0]);

      if ((name_len != 0xffffffff) && (name_len > (ct_len - 20))) return;
    }

    const u32 w_idx = w_len / 4;

    w[w_idx + 0] = pt[0];
    w[w_idx + 1] = pt[1];
    w[w_idx + 2] = pt[2];
    w[w_idx + 3] = pt[3];

    w_len += 16;

    if (w_len < 64) continue;

    md5_update_64 (&ctx, &w[0], &w[4], &w[8], &w[12], 64);

    w_len = 0;
  }

  // a partial block goes in with its unused words zero, md5_final () pads behind them

  if (w_len > 0)
  {
    for (u32 i = w_len / 4; i < 16; i++) w[i] = 0;

    md5_update_64 (&ctx, &w[0], &w[4], &w[8], &w[12], (int) w_len);
  }

  md5_final (&ctx);

  if (ctx.h[0] != chk[0]) return;
  if (ctx.h[1] != chk[1]) return;
  if (ctx.h[2] != chk[2]) return;
  if (ctx.h[3] != chk[3]) return;

  if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
  {
    mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
  }
}
