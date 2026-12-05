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
#include M2S(INCLUDE_PATH/inc_hash_sha1.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha512.cl)
#include M2S(INCLUDE_PATH/inc_pbkdf2.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#include M2S(INCLUDE_PATH/inc_openssl_enc.cl)
#endif

// openssl enc -pbkdf2 takes the key and the IV from one PBKDF2 output: 48 bytes for AES-256, which
// is two SHA-256 blocks, and 32 bytes for AES-128, which is one. An AES-128 file therefore runs half
// the HMACs of an AES-256 one.

DECLSPEC u32 openssl_enc_pbkdf2_blocks (GLOBAL_AS const openssl_enc_pbkdf2_t *esalt)
{
  const u32 blocks = (esalt->enc.cipher == OPENSSL_ENC_CIPHER_AES256) ? 2 : 1;

  return blocks;
}

KERNEL_FQ KERNEL_FA void m02310_init (KERN_ATTR_TMPS_ESALT (pbkdf2_sha256_state_t, openssl_enc_pbkdf2_t))
{
  /**
   * base
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 pw_len = pws[gid].pw_len;

  u32 w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = pws[gid].i[idx];
  }

  u32 s[16] = { 0 };

  for (u32 i = 0; i < OPENSSL_ENC_PBKDF2_SALT_MAX / 4; i++)
  {
    s[i] = esalt_bufs[DIGESTS_OFFSET_HOST].salt[i];
  }

  const u32 salt_len = esalt_bufs[DIGESTS_OFFSET_HOST].salt_len;

  const u32 blocks = openssl_enc_pbkdf2_blocks (&esalt_bufs[DIGESTS_OFFSET_HOST]);

  pbkdf2_sha256_state_t st;

  pbkdf2_sha256_init (&st, w, pw_len, s, salt_len, 0, blocks);

  tmps[gid] = st;
}

KERNEL_FQ KERNEL_FA void m02310_loop (KERN_ATTR_TMPS_ESALT (pbkdf2_sha256_state_t, openssl_enc_pbkdf2_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x ipad[8];
  u32x opad[8];

  for (u32 i = 0; i < 8; i++) ipad[i] = packv (tmps, ipad, gid, i);
  for (u32 i = 0; i < 8; i++) opad[i] = packv (tmps, opad, gid, i);

  const u32 blocks = openssl_enc_pbkdf2_blocks (&esalt_bufs[DIGESTS_OFFSET_HOST]);

  for (u32 b = 0; b < blocks; b++)
  {
    u32x dgst[8];
    u32x out[8];

    for (u32 i = 0; i < 8; i++) dgst[i] = packv (tmps, dgst, gid, (b * 8) + i);
    for (u32 i = 0; i < 8; i++) out[i]  = packv (tmps, out,  gid, (b * 8) + i);

    for (u32 j = 0; j < LOOP_CNT; j++)
    {
      pbkdf2_sha256_run_V (ipad, opad, dgst);

      for (u32 i = 0; i < 8; i++) out[i] ^= dgst[i];
    }

    for (u32 i = 0; i < 8; i++)
    {
      unpackv (tmps, dgst, gid, (b * 8) + i, dgst[i]);
      unpackv (tmps, out,  gid, (b * 8) + i, out[i]);
    }
  }
}

KERNEL_FQ KERNEL_FA void m02310_comp (KERN_ATTR_TMPS_ESALT (pbkdf2_sha256_state_t, openssl_enc_pbkdf2_t))
{
  /**
   * base
   */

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

  LOCAL_VK u32 s_inv0[256];
  LOCAL_VK u32 s_inv1[256];
  LOCAL_VK u32 s_inv2[256];
  LOCAL_VK u32 s_inv3[256];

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

    s_inv0[i] = td_inv0[i];
    s_inv1[i] = td_inv1[i];
    s_inv2[i] = td_inv2[i];
    s_inv3[i] = td_inv3[i];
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

  CONSTANT_AS u32a *s_inv0 = td_inv0;
  CONSTANT_AS u32a *s_inv1 = td_inv1;
  CONSTANT_AS u32a *s_inv2 = td_inv2;
  CONSTANT_AS u32a *s_inv3 = td_inv3;

  #endif

  if (gid >= GID_CNT) return;

  // T1 . T2 as SHA-256 leaves them, big endian words, which is the order the check takes the key
  // and the IV in. AES-128 has only T1, and the check reads no further.

  const u32 kd_words = (esalt_bufs[DIGESTS_OFFSET_HOST].enc.cipher == OPENSSL_ENC_CIPHER_AES256) ? 12 : 8;

  u32 kd[12];

  for (u32 i = 0; i < kd_words; i++) kd[i] = tmps[gid].out[i];

  const bool ok = openssl_enc_check_kd (kd, &esalt_bufs[DIGESTS_OFFSET_HOST].enc, s_te0, s_te1, s_te2, s_te3, s_te4, s_td0, s_td1, s_td2, s_td3, s_td4, s_inv0, s_inv1, s_inv2, s_inv3);

  if (ok == false) return;

  if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
  {
    mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
  }
}
