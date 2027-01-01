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

// the plaintext starts with a 4 byte size, then "cryfs.config.inner;0". The digest is the ciphertext
// of the first 16 bytes of that text, so it spans the first two CTR blocks.

#define CRYFS_INNER_0 0x63727966
#define CRYFS_INNER_1 0x732e636f
#define CRYFS_INNER_2 0x6e666967
#define CRYFS_INNER_3 0x2e696e6e

typedef struct cryfs
{
  u32 iv[4];

} cryfs_t;

KERNEL_FQ KERNEL_FA void m51500_init (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, cryfs_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  scrypt_pbkdf2_ggg (pws[gid].i, pws[gid].pw_len, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len, tmps[gid].in, SCRYPT_SZ);

  scrypt_blockmix_in (tmps[gid].in, tmps[gid].out, SCRYPT_SZ);
}

KERNEL_FQ KERNEL_FA void m51500_loop_prepare (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, cryfs_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_init_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE);
}

KERNEL_FQ KERNEL_FA void m51500_loop (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, cryfs_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_loop_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE, LOOP_CNT);
}

KERNEL_FQ KERNEL_FA void m51500_comp (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, cryfs_t))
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

  const u32 zero[8] = { 0 };

  // hashes that share a salt each carry their own nonce

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    GLOBAL_AS const cryfs_t *cryfs = &esalt_bufs[final_hash_pos];

    u32 iv[4];

    iv[0] = cryfs->iv[0];
    iv[1] = cryfs->iv[1];
    iv[2] = cryfs->iv[2];
    iv[3] = cryfs->iv[3];

    // a 16 byte nonce goes through GHASH, so the 32 bit counter starts anywhere and can wrap here

    u32 J0[4] = { 0 };

    AES_GCM_Prepare_J0 (iv, 16, subKey, J0);

    u32 ks[8] = { 0 };

    AES_GCM_decrypt (key, key_len, J0, zero, 32, ks, s_te0, s_te1, s_te2, s_te3, s_te4);

    if ((ks[1] ^ CRYFS_INNER_0) != digests_buf[final_hash_pos].digest_buf[DGST_R0]) continue;
    if ((ks[2] ^ CRYFS_INNER_1) != digests_buf[final_hash_pos].digest_buf[DGST_R1]) continue;
    if ((ks[3] ^ CRYFS_INNER_2) != digests_buf[final_hash_pos].digest_buf[DGST_R2]) continue;
    if ((ks[4] ^ CRYFS_INNER_3) != digests_buf[final_hash_pos].digest_buf[DGST_R3]) continue;

    if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
    }
  }
}
