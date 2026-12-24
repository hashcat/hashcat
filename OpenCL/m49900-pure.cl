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
#include M2S(INCLUDE_PATH/inc_hash_sha1.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes-gcm.cl)
#endif

typedef struct pbkdf2_sha1_tmp
{
  u32  ipad[5];
  u32  opad[5];

  u32  dgst[10];
  u32  out[10];

} pbkdf2_sha1_tmp_t;

// the suite, the AAD, the IV and the wrapped master and HMAC keys, the MAC is the digest

typedef struct openzfs
{
  u32 suite;
  u32 version;

  u32 aad[8];
  u32 aad_len;

  u32 iv[4];

  u32 ct[24];
  u32 ct_len;

} openzfs_t;

DECLSPEC void hmac_sha1_run_V (PRIVATE_AS u32x *w0, PRIVATE_AS u32x *w1, PRIVATE_AS u32x *w2, PRIVATE_AS u32x *w3, PRIVATE_AS u32x *ipad, PRIVATE_AS u32x *opad, PRIVATE_AS u32x *digest)
{
  digest[0] = ipad[0];
  digest[1] = ipad[1];
  digest[2] = ipad[2];
  digest[3] = ipad[3];
  digest[4] = ipad[4];

  sha1_transform_vector (w0, w1, w2, w3, digest);

  w0[0] = digest[0];
  w0[1] = digest[1];
  w0[2] = digest[2];
  w0[3] = digest[3];
  w1[0] = digest[4];
  w1[1] = 0x80000000;
  w1[2] = 0;
  w1[3] = 0;
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = (64 + 20) * 8;

  digest[0] = opad[0];
  digest[1] = opad[1];
  digest[2] = opad[2];
  digest[3] = opad[3];
  digest[4] = opad[4];

  sha1_transform_vector (w0, w1, w2, w3, digest);
}

// CCM with a 12 byte nonce leaves 3 bytes for the length or counter, so B0 has the flags 0x7a (AAD
// present, 16 byte tag, 3 byte length) and the counter blocks have the flags 0x02

DECLSPEC void openzfs_ccm_block (PRIVATE_AS const u32 *iv, const u32 flags, const u32 last, PRIVATE_AS u32 *out)
{
  out[0] = (flags << 24) | (iv[0] >> 8);
  out[1] = (iv[0] << 24) | (iv[1] >> 8);
  out[2] = (iv[1] << 24) | (iv[2] >> 8);
  out[3] = (iv[2] << 24) | last;
}

DECLSPEC void openzfs_ccm_tag (PRIVATE_AS const u32 *key, PRIVATE_AS const u32 *iv, PRIVATE_AS const u32 *aad, const u32 aad_len, GLOBAL_AS const u32 *ct, const u32 ct_len, PRIVATE_AS u32 *tag, SHM_TYPE u32 *s_te0, SHM_TYPE u32 *s_te1, SHM_TYPE u32 *s_te2, SHM_TYPE u32 *s_te3, SHM_TYPE u32 *s_te4)
{
  u32 blk[4];

  openzfs_ccm_block (iv, 0x7a, ct_len, blk);

  u32 x[4];

  AES256_encrypt (key, blk, x, s_te0, s_te1, s_te2, s_te3, s_te4);

  // the AAD with its 16 bit length in front

  u32 a[8];

  a[0] = (aad_len << 16) | (aad[0] >> 16);
  a[1] = (aad[0]  << 16) | (aad[1] >> 16);
  a[2] = (aad[1]  << 16) | (aad[2] >> 16);
  a[3] = (aad[2]  << 16) | (aad[3] >> 16);
  a[4] = (aad[3]  << 16) | (aad[4] >> 16);
  a[5] = (aad[4]  << 16) | (aad[5] >> 16);
  a[6] = (aad[5]  << 16) | (aad[6] >> 16);
  a[7] = (aad[6]  << 16) | (aad[7] >> 16);

  const u32 aad_blocks = (2 + aad_len + 15) / 16;

  for (u32 b = 0; b < aad_blocks; b++)
  {
    blk[0] = x[0] ^ a[(b * 4) + 0];
    blk[1] = x[1] ^ a[(b * 4) + 1];
    blk[2] = x[2] ^ a[(b * 4) + 2];
    blk[3] = x[3] ^ a[(b * 4) + 3];

    AES256_encrypt (key, blk, x, s_te0, s_te1, s_te2, s_te3, s_te4);
  }

  // CTR decrypt, then CBC-MAC over the plaintext, zero padded

  const u32 ct_words  = ct_len / 4;
  const u32 ct_blocks = (ct_len + 15) / 16;

  for (u32 b = 0; b < ct_blocks; b++)
  {
    u32 ctr[4];

    openzfs_ccm_block (iv, 0x02, b + 1, ctr);

    u32 ks[4];

    AES256_encrypt (key, ctr, ks, s_te0, s_te1, s_te2, s_te3, s_te4);

    for (u32 i = 0; i < 4; i++)
    {
      const u32 idx = (b * 4) + i;

      const u32 pt = (idx < ct_words) ? (ct[idx] ^ ks[i]) : 0;

      blk[i] = x[i] ^ pt;
    }

    AES256_encrypt (key, blk, x, s_te0, s_te1, s_te2, s_te3, s_te4);
  }

  u32 ctr0[4];

  openzfs_ccm_block (iv, 0x02, 0, ctr0);

  u32 s0[4];

  AES256_encrypt (key, ctr0, s0, s_te0, s_te1, s_te2, s_te3, s_te4);

  tag[0] = x[0] ^ s0[0];
  tag[1] = x[1] ^ s0[1];
  tag[2] = x[2] ^ s0[2];
  tag[3] = x[3] ^ s0[3];
}

KERNEL_FQ KERNEL_FA void m49900_init (KERN_ATTR_TMPS_ESALT (pbkdf2_sha1_tmp_t, openzfs_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  sha1_hmac_ctx_t sha1_hmac_ctx;

  sha1_hmac_init_global_swap (&sha1_hmac_ctx, pws[gid].i, pws[gid].pw_len);

  tmps[gid].ipad[0] = sha1_hmac_ctx.ipad.h[0];
  tmps[gid].ipad[1] = sha1_hmac_ctx.ipad.h[1];
  tmps[gid].ipad[2] = sha1_hmac_ctx.ipad.h[2];
  tmps[gid].ipad[3] = sha1_hmac_ctx.ipad.h[3];
  tmps[gid].ipad[4] = sha1_hmac_ctx.ipad.h[4];

  tmps[gid].opad[0] = sha1_hmac_ctx.opad.h[0];
  tmps[gid].opad[1] = sha1_hmac_ctx.opad.h[1];
  tmps[gid].opad[2] = sha1_hmac_ctx.opad.h[2];
  tmps[gid].opad[3] = sha1_hmac_ctx.opad.h[3];
  tmps[gid].opad[4] = sha1_hmac_ctx.opad.h[4];

  sha1_hmac_update_global_swap (&sha1_hmac_ctx, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len);

  for (u32 i = 0, j = 1; i < 10; i += 5, j += 1)
  {
    sha1_hmac_ctx_t sha1_hmac_ctx2 = sha1_hmac_ctx;

    u32 w0[4];
    u32 w1[4];
    u32 w2[4];
    u32 w3[4];

    w0[0] = j;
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

    sha1_hmac_update_64 (&sha1_hmac_ctx2, w0, w1, w2, w3, 4);

    sha1_hmac_final (&sha1_hmac_ctx2);

    tmps[gid].dgst[i + 0] = sha1_hmac_ctx2.opad.h[0];
    tmps[gid].dgst[i + 1] = sha1_hmac_ctx2.opad.h[1];
    tmps[gid].dgst[i + 2] = sha1_hmac_ctx2.opad.h[2];
    tmps[gid].dgst[i + 3] = sha1_hmac_ctx2.opad.h[3];
    tmps[gid].dgst[i + 4] = sha1_hmac_ctx2.opad.h[4];

    tmps[gid].out[i + 0] = tmps[gid].dgst[i + 0];
    tmps[gid].out[i + 1] = tmps[gid].dgst[i + 1];
    tmps[gid].out[i + 2] = tmps[gid].dgst[i + 2];
    tmps[gid].out[i + 3] = tmps[gid].dgst[i + 3];
    tmps[gid].out[i + 4] = tmps[gid].dgst[i + 4];
  }
}

KERNEL_FQ KERNEL_FA void m49900_loop (KERN_ATTR_TMPS_ESALT (pbkdf2_sha1_tmp_t, openzfs_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x ipad[5];
  u32x opad[5];

  ipad[0] = packv (tmps, ipad, gid, 0);
  ipad[1] = packv (tmps, ipad, gid, 1);
  ipad[2] = packv (tmps, ipad, gid, 2);
  ipad[3] = packv (tmps, ipad, gid, 3);
  ipad[4] = packv (tmps, ipad, gid, 4);

  opad[0] = packv (tmps, opad, gid, 0);
  opad[1] = packv (tmps, opad, gid, 1);
  opad[2] = packv (tmps, opad, gid, 2);
  opad[3] = packv (tmps, opad, gid, 3);
  opad[4] = packv (tmps, opad, gid, 4);

  for (u32 i = 0; i < 10; i += 5)
  {
    u32x dgst[5];
    u32x out[5];

    dgst[0] = packv (tmps, dgst, gid, i + 0);
    dgst[1] = packv (tmps, dgst, gid, i + 1);
    dgst[2] = packv (tmps, dgst, gid, i + 2);
    dgst[3] = packv (tmps, dgst, gid, i + 3);
    dgst[4] = packv (tmps, dgst, gid, i + 4);

    out[0] = packv (tmps, out, gid, i + 0);
    out[1] = packv (tmps, out, gid, i + 1);
    out[2] = packv (tmps, out, gid, i + 2);
    out[3] = packv (tmps, out, gid, i + 3);
    out[4] = packv (tmps, out, gid, i + 4);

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
      w1[1] = 0x80000000;
      w1[2] = 0;
      w1[3] = 0;
      w2[0] = 0;
      w2[1] = 0;
      w2[2] = 0;
      w2[3] = 0;
      w3[0] = 0;
      w3[1] = 0;
      w3[2] = 0;
      w3[3] = (64 + 20) * 8;

      hmac_sha1_run_V (w0, w1, w2, w3, ipad, opad, dgst);

      out[0] ^= dgst[0];
      out[1] ^= dgst[1];
      out[2] ^= dgst[2];
      out[3] ^= dgst[3];
      out[4] ^= dgst[4];
    }

    unpackv (tmps, dgst, gid, i + 0, dgst[0]);
    unpackv (tmps, dgst, gid, i + 1, dgst[1]);
    unpackv (tmps, dgst, gid, i + 2, dgst[2]);
    unpackv (tmps, dgst, gid, i + 3, dgst[3]);
    unpackv (tmps, dgst, gid, i + 4, dgst[4]);

    unpackv (tmps, out, gid, i + 0, out[0]);
    unpackv (tmps, out, gid, i + 1, out[1]);
    unpackv (tmps, out, gid, i + 2, out[2]);
    unpackv (tmps, out, gid, i + 3, out[3]);
    unpackv (tmps, out, gid, i + 4, out[4]);
  }
}

KERNEL_FQ KERNEL_FA void m49900_comp (KERN_ATTR_TMPS_ESALT (pbkdf2_sha1_tmp_t, openzfs_t))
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

  // the wrapping key is the first 32 bytes of the PBKDF2 output, AES-256 for every suite

  u32 ukey[8];

  ukey[0] = tmps[gid].out[0];
  ukey[1] = tmps[gid].out[1];
  ukey[2] = tmps[gid].out[2];
  ukey[3] = tmps[gid].out[3];
  ukey[4] = tmps[gid].out[4];
  ukey[5] = tmps[gid].out[5];
  ukey[6] = tmps[gid].out[6];
  ukey[7] = tmps[gid].out[7];

  const u32 key_len = 32 * 8;

  u32 key[60];

  // AES_GCM_Init encrypts the zero block in place to get the hash subkey

  u32 subKey[4] = { 0 };

  AES_GCM_Init (ukey, key_len, key, subKey, s_te0, s_te1, s_te2, s_te3, s_te4);

  // datasets under one encryption root share the salt, each has its own guid, IV, keys and MAC

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    GLOBAL_AS const openzfs_t *openzfs = &esalt_bufs[final_hash_pos];

    u32 iv[4];

    iv[0] = openzfs->iv[0];
    iv[1] = openzfs->iv[1];
    iv[2] = openzfs->iv[2];
    iv[3] = 0;

    u32 aad[8];

    for (u32 i = 0; i < 8; i++) aad[i] = openzfs->aad[i];

    const u32 aad_len = openzfs->aad_len;

    u32 T[4];

    if (openzfs->suite >= 6)
    {
      u32 J0[4];

      AES_GCM_Prepare_J0 (iv, 12, subKey, J0);

      u32 S[4];

      AES_GCM_GHASH_GLOBAL (subKey, aad, aad_len, openzfs->ct, openzfs->ct_len, S);

      AES_GCM_GCTR (key, key_len, J0, S, 16, T, s_te0, s_te1, s_te2, s_te3, s_te4);
    }
    else
    {
      openzfs_ccm_tag (key, iv, aad, aad_len, openzfs->ct, openzfs->ct_len, T, s_te0, s_te1, s_te2, s_te3, s_te4);
    }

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
