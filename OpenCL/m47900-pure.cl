/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_scrypt.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes-gcm.cl)
#endif

// the GCM nonce and the wrapped 32 byte master key, the tag is the digest

typedef struct aegis
{
  u32 iv[4];
  u32 ct[8];

} aegis_t;

KERNEL_FQ KERNEL_FA void m47900_init (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, aegis_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  scrypt_pbkdf2_ggg (pws[gid].i, pws[gid].pw_len, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len, tmps[gid].in, SCRYPT_SZ);

  scrypt_blockmix_in (tmps[gid].in, tmps[gid].out, SCRYPT_SZ);
}

KERNEL_FQ KERNEL_FA void m47900_loop_prepare (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, aegis_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_init_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE);
}

KERNEL_FQ KERNEL_FA void m47900_loop (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, aegis_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_loop_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE, LOOP_CNT);
}

KERNEL_FQ KERNEL_FA void m47900_comp (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, aegis_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  // AES tables, shared by the work group

  #ifdef REAL_SHM

  LOCAL_VK u32 s_te0[256];
  LOCAL_VK u32 s_te1[256];
  LOCAL_VK u32 s_te2[256];
  LOCAL_VK u32 s_te3[256];
  LOCAL_VK u32 s_te4[256];

  for (u32 i = lid; i < 256; i += lsz)
  {
    s_te0[i] = te0[i];
    s_te1[i] = te1[i];
    s_te2[i] = te2[i];
    s_te3[i] = te3[i];
    s_te4[i] = te4[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_te0 = te0;
  CONSTANT_AS u32a *s_te1 = te1;
  CONSTANT_AS u32a *s_te2 = te2;
  CONSTANT_AS u32a *s_te3 = te3;
  CONSTANT_AS u32a *s_te4 = te4;

  #endif

  if (gid >= GID_CNT) return;

  scrypt_blockmix_out (tmps[gid].out, tmps[gid].in, SCRYPT_SZ);

  u32 out[8];

  scrypt_pbkdf2_ggp (pws[gid].i, pws[gid].pw_len, tmps[gid].in, SCRYPT_SZ, out, 32);

  u32 ukey[8];

  ukey[0] = hc_swap32_S (out[0]);
  ukey[1] = hc_swap32_S (out[1]);
  ukey[2] = hc_swap32_S (out[2]);
  ukey[3] = hc_swap32_S (out[3]);
  ukey[4] = hc_swap32_S (out[4]);
  ukey[5] = hc_swap32_S (out[5]);
  ukey[6] = hc_swap32_S (out[6]);
  ukey[7] = hc_swap32_S (out[7]);

  const u32 key_len = 32 * 8;

  u32 key[60] = { 0 };
  u32 subKey[4] = { 0 };

  AES_GCM_Init (ukey, key_len, key, subKey, s_te0, s_te1, s_te2, s_te3, s_te4);

  // a slot has no associated data

  u32 aad[4] = { 0 };

  // hashes that share a salt each carry their own nonce, wrapped key and tag

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    GLOBAL_AS const aegis_t *aegis = &esalt_bufs[final_hash_pos];

    u32 iv[4];

    iv[0] = aegis->iv[0];
    iv[1] = aegis->iv[1];
    iv[2] = aegis->iv[2];
    iv[3] = 0;

    u32 J0[4] = { 0 };

    AES_GCM_Prepare_J0 (iv, 12, subKey, J0);

    u32 S[4] = { 0 };

    AES_GCM_GHASH_GLOBAL (subKey, aad, 0, aegis->ct, 32, S);

    u32 T[4] = { 0 };

    AES_GCM_GCTR (key, key_len, J0, S, 16, T, s_te0, s_te1, s_te2, s_te3, s_te4);

    if (T[0] != digests_buf[final_hash_pos].digest_buf[DGST_R0]) continue;
    if (T[1] != digests_buf[final_hash_pos].digest_buf[DGST_R1]) continue;
    if (T[2] != digests_buf[final_hash_pos].digest_buf[DGST_R2]) continue;
    if (T[3] != digests_buf[final_hash_pos].digest_buf[DGST_R3]) continue;

    if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
    }
  }
}
