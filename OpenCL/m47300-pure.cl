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
#include M2S(INCLUDE_PATH/inc_auth_poly1305.cl)
#endif

typedef struct restic
{
  u32 iv[4];
  u32 ct[128];
  u32 ct_len;

} restic_t;

KERNEL_FQ KERNEL_FA void m47300_init (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, restic_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  scrypt_pbkdf2_ggg (pws[gid].i, pws[gid].pw_len, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len, tmps[gid].in, SCRYPT_SZ);

  scrypt_blockmix_in (tmps[gid].in, tmps[gid].out, SCRYPT_SZ);
}

KERNEL_FQ KERNEL_FA void m47300_loop_prepare (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, restic_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_init_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE);
}

KERNEL_FQ KERNEL_FA void m47300_loop (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, restic_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_loop_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE, LOOP_CNT);
}

KERNEL_FQ KERNEL_FA void m47300_comp (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, restic_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * aes shared
   */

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

  // restic asks scrypt for 64 bytes: the AES-256-CTR key, then K and R of the Poly1305-AES MAC.
  // The words come out in memory byte order, which is the order the AES and Poly1305 helpers take.

  u32 out[16];

  scrypt_pbkdf2_ggp (pws[gid].i, pws[gid].pw_len, tmps[gid].in, SCRYPT_SZ, out, 64);

  u32 ukey[4];

  ukey[0] = out[ 8];
  ukey[1] = out[ 9];
  ukey[2] = out[10];
  ukey[3] = out[11];

  u32 ks[44];

  aes128_set_encrypt_key (ks, ukey, s_te0, s_te1, s_te2, s_te3);

  // The MAC covers the ciphertext alone and does not need the CTR key. Every hash of the salt is
  // checked with its own IV and ciphertext, because the salt does not hold them.

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    GLOBAL_AS const restic_t *restic = &esalt_bufs[final_hash_pos];

    u32 iv[4];

    iv[0] = restic->iv[0];
    iv[1] = restic->iv[1];
    iv[2] = restic->iv[2];
    iv[3] = restic->iv[3];

    u32 s[4];

    aes128_encrypt (ks, iv, s, s_te0, s_te1, s_te2, s_te3, s_te4);

    u32 poly_key[8];

    poly_key[0] = out[12];
    poly_key[1] = out[13];
    poly_key[2] = out[14];
    poly_key[3] = out[15];
    poly_key[4] = s[0];
    poly_key[5] = s[1];
    poly_key[6] = s[2];
    poly_key[7] = s[3];

    poly1305_ctx_t poly1305_ctx;

    poly1305_init (&poly1305_ctx, poly_key);

    poly1305_update_global (&poly1305_ctx, restic->ct, restic->ct_len);

    u32 tag[4];

    poly1305_final (&poly1305_ctx, tag);

    if (tag[0] != digests_buf[final_hash_pos].digest_buf[0]) continue;
    if (tag[1] != digests_buf[final_hash_pos].digest_buf[1]) continue;
    if (tag[2] != digests_buf[final_hash_pos].digest_buf[2]) continue;
    if (tag[3] != digests_buf[final_hash_pos].digest_buf[3]) continue;

    if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
    }
  }
}
