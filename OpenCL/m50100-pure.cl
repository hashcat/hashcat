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
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes-gcm.cl)
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

// salt_buf, big-endian words: PBKDF2 salt of the wrapping key (0 to 3), GCM nonce (4 to 7),
// e_perbackupkey (8 to 19, the last four are not read), checkMsg salt (20 to 27)

typedef struct kobackup_tmp
{
  u32 ipad[8];
  u32 opad[8];

  u32 dgst[8];
  u32 out[8];

} kobackup_tmp_t;

DECLSPEC void hmac_sha256_run_V (PRIVATE_AS u32x *w0, PRIVATE_AS u32x *w1, PRIVATE_AS u32x *w2, PRIVATE_AS u32x *w3, PRIVATE_AS u32x *ipad, PRIVATE_AS u32x *opad, PRIVATE_AS u32x *digest)
{
  digest[0] = ipad[0];
  digest[1] = ipad[1];
  digest[2] = ipad[2];
  digest[3] = ipad[3];
  digest[4] = ipad[4];
  digest[5] = ipad[5];
  digest[6] = ipad[6];
  digest[7] = ipad[7];

  sha256_transform_vector (w0, w1, w2, w3, digest);

  w0[0] = digest[0];
  w0[1] = digest[1];
  w0[2] = digest[2];
  w0[3] = digest[3];
  w1[0] = digest[4];
  w1[1] = digest[5];
  w1[2] = digest[6];
  w1[3] = digest[7];
  w2[0] = 0x80000000;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = (64 + 32) * 8;

  digest[0] = opad[0];
  digest[1] = opad[1];
  digest[2] = opad[2];
  digest[3] = opad[3];
  digest[4] = opad[4];
  digest[5] = opad[5];
  digest[6] = opad[6];
  digest[7] = opad[7];

  sha256_transform_vector (w0, w1, w2, w3, digest);
}

DECLSPEC void kobackup_pbkdf2_loop (GLOBAL_AS kobackup_tmp_t *tmps, const u64 gid, const u32 loop_cnt)
{
  u32x ipad[8];
  u32x opad[8];

  ipad[0] = packv (tmps, ipad, gid, 0);
  ipad[1] = packv (tmps, ipad, gid, 1);
  ipad[2] = packv (tmps, ipad, gid, 2);
  ipad[3] = packv (tmps, ipad, gid, 3);
  ipad[4] = packv (tmps, ipad, gid, 4);
  ipad[5] = packv (tmps, ipad, gid, 5);
  ipad[6] = packv (tmps, ipad, gid, 6);
  ipad[7] = packv (tmps, ipad, gid, 7);

  opad[0] = packv (tmps, opad, gid, 0);
  opad[1] = packv (tmps, opad, gid, 1);
  opad[2] = packv (tmps, opad, gid, 2);
  opad[3] = packv (tmps, opad, gid, 3);
  opad[4] = packv (tmps, opad, gid, 4);
  opad[5] = packv (tmps, opad, gid, 5);
  opad[6] = packv (tmps, opad, gid, 6);
  opad[7] = packv (tmps, opad, gid, 7);

  u32x dgst[8];
  u32x out[8];

  dgst[0] = packv (tmps, dgst, gid, 0);
  dgst[1] = packv (tmps, dgst, gid, 1);
  dgst[2] = packv (tmps, dgst, gid, 2);
  dgst[3] = packv (tmps, dgst, gid, 3);
  dgst[4] = packv (tmps, dgst, gid, 4);
  dgst[5] = packv (tmps, dgst, gid, 5);
  dgst[6] = packv (tmps, dgst, gid, 6);
  dgst[7] = packv (tmps, dgst, gid, 7);

  out[0] = packv (tmps, out, gid, 0);
  out[1] = packv (tmps, out, gid, 1);
  out[2] = packv (tmps, out, gid, 2);
  out[3] = packv (tmps, out, gid, 3);
  out[4] = packv (tmps, out, gid, 4);
  out[5] = packv (tmps, out, gid, 5);
  out[6] = packv (tmps, out, gid, 6);
  out[7] = packv (tmps, out, gid, 7);

  for (u32 j = 0; j < loop_cnt; j++)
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
    w3[3] = (64 + 32) * 8;

    hmac_sha256_run_V (w0, w1, w2, w3, ipad, opad, dgst);

    out[0] ^= dgst[0];
    out[1] ^= dgst[1];
    out[2] ^= dgst[2];
    out[3] ^= dgst[3];
    out[4] ^= dgst[4];
    out[5] ^= dgst[5];
    out[6] ^= dgst[6];
    out[7] ^= dgst[7];
  }

  unpackv (tmps, dgst, gid, 0, dgst[0]);
  unpackv (tmps, dgst, gid, 1, dgst[1]);
  unpackv (tmps, dgst, gid, 2, dgst[2]);
  unpackv (tmps, dgst, gid, 3, dgst[3]);
  unpackv (tmps, dgst, gid, 4, dgst[4]);
  unpackv (tmps, dgst, gid, 5, dgst[5]);
  unpackv (tmps, dgst, gid, 6, dgst[6]);
  unpackv (tmps, dgst, gid, 7, dgst[7]);

  unpackv (tmps, out, gid, 0, out[0]);
  unpackv (tmps, out, gid, 1, out[1]);
  unpackv (tmps, out, gid, 2, out[2]);
  unpackv (tmps, out, gid, 3, out[3]);
  unpackv (tmps, out, gid, 4, out[4]);
  unpackv (tmps, out, gid, 5, out[5]);
  unpackv (tmps, out, gid, 6, out[6]);
  unpackv (tmps, out, gid, 7, out[7]);
}

// first PBKDF2 block of a 32 byte output, for a salt that fits w0 to w3 with its block index

DECLSPEC void kobackup_pbkdf2_first (GLOBAL_AS kobackup_tmp_t *tmps, const u64 gid, PRIVATE_AS sha256_hmac_ctx_t *ctx, PRIVATE_AS u32 *w0, PRIVATE_AS u32 *w1, PRIVATE_AS u32 *w2, PRIVATE_AS u32 *w3, const int len)
{
  tmps[gid].ipad[0] = ctx->ipad.h[0];
  tmps[gid].ipad[1] = ctx->ipad.h[1];
  tmps[gid].ipad[2] = ctx->ipad.h[2];
  tmps[gid].ipad[3] = ctx->ipad.h[3];
  tmps[gid].ipad[4] = ctx->ipad.h[4];
  tmps[gid].ipad[5] = ctx->ipad.h[5];
  tmps[gid].ipad[6] = ctx->ipad.h[6];
  tmps[gid].ipad[7] = ctx->ipad.h[7];

  tmps[gid].opad[0] = ctx->opad.h[0];
  tmps[gid].opad[1] = ctx->opad.h[1];
  tmps[gid].opad[2] = ctx->opad.h[2];
  tmps[gid].opad[3] = ctx->opad.h[3];
  tmps[gid].opad[4] = ctx->opad.h[4];
  tmps[gid].opad[5] = ctx->opad.h[5];
  tmps[gid].opad[6] = ctx->opad.h[6];
  tmps[gid].opad[7] = ctx->opad.h[7];

  sha256_hmac_update_64 (ctx, w0, w1, w2, w3, len);

  sha256_hmac_final (ctx);

  tmps[gid].dgst[0] = ctx->opad.h[0];
  tmps[gid].dgst[1] = ctx->opad.h[1];
  tmps[gid].dgst[2] = ctx->opad.h[2];
  tmps[gid].dgst[3] = ctx->opad.h[3];
  tmps[gid].dgst[4] = ctx->opad.h[4];
  tmps[gid].dgst[5] = ctx->opad.h[5];
  tmps[gid].dgst[6] = ctx->opad.h[6];
  tmps[gid].dgst[7] = ctx->opad.h[7];

  tmps[gid].out[0] = tmps[gid].dgst[0];
  tmps[gid].out[1] = tmps[gid].dgst[1];
  tmps[gid].out[2] = tmps[gid].dgst[2];
  tmps[gid].out[3] = tmps[gid].dgst[3];
  tmps[gid].out[4] = tmps[gid].dgst[4];
  tmps[gid].out[5] = tmps[gid].dgst[5];
  tmps[gid].out[6] = tmps[gid].dgst[6];
  tmps[gid].out[7] = tmps[gid].dgst[7];
}

KERNEL_FQ KERNEL_FA void m50100_init (KERN_ATTR_TMPS (kobackup_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  sha256_hmac_ctx_t ctx;

  sha256_hmac_init_global_swap (&ctx, pws[gid].i, pws[gid].pw_len);

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  w0[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];
  w0[2] = salt_bufs[SALT_POS_HOST].salt_buf[2];
  w0[3] = salt_bufs[SALT_POS_HOST].salt_buf[3];
  w1[0] = 1;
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

  kobackup_pbkdf2_first (tmps, gid, &ctx, w0, w1, w2, w3, 16 + 4);
}

KERNEL_FQ KERNEL_FA void m50100_loop (KERN_ATTR_TMPS (kobackup_tmp_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  kobackup_pbkdf2_loop (tmps, gid, LOOP_CNT);
}

KERNEL_FQ KERNEL_FA void m50100_init2 (KERN_ATTR_TMPS (kobackup_tmp_t))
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
  u32 subKey[4] = { 0 };

  AES_GCM_Init (ukey, key_len, key, subKey, s_te0, s_te1, s_te2, s_te3, s_te4);

  // the nonce is 16 bytes, so J0 is the GHASH of it and its length, not nonce || 1

  u32 iv[4];

  iv[0] = salt_bufs[SALT_POS_HOST].salt_buf[4];
  iv[1] = salt_bufs[SALT_POS_HOST].salt_buf[5];
  iv[2] = salt_bufs[SALT_POS_HOST].salt_buf[6];
  iv[3] = salt_bufs[SALT_POS_HOST].salt_buf[7];

  u32 J0[4] = { 0 };

  AES_GCM_Prepare_J0 (iv, 16, subKey, J0);

  u32 ct[8];

  ct[0] = salt_bufs[SALT_POS_HOST].salt_buf[ 8];
  ct[1] = salt_bufs[SALT_POS_HOST].salt_buf[ 9];
  ct[2] = salt_bufs[SALT_POS_HOST].salt_buf[10];
  ct[3] = salt_bufs[SALT_POS_HOST].salt_buf[11];
  ct[4] = salt_bufs[SALT_POS_HOST].salt_buf[12];
  ct[5] = salt_bufs[SALT_POS_HOST].salt_buf[13];
  ct[6] = salt_bufs[SALT_POS_HOST].salt_buf[14];
  ct[7] = salt_bufs[SALT_POS_HOST].salt_buf[15];

  u32 bkey[8];

  AES_GCM_decrypt (key, key_len, J0, ct, 32, bkey, s_te0, s_te1, s_te2, s_te3, s_te4);

  // the decrypted backup key is the HMAC key of the second PBKDF2, the checkMsg salt its salt

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = bkey[0];
  w0[1] = bkey[1];
  w0[2] = bkey[2];
  w0[3] = bkey[3];
  w1[0] = bkey[4];
  w1[1] = bkey[5];
  w1[2] = bkey[6];
  w1[3] = bkey[7];
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  sha256_hmac_ctx_t ctx;

  sha256_hmac_init_64 (&ctx, w0, w1, w2, w3);

  w0[0] = salt_bufs[SALT_POS_HOST].salt_buf[20];
  w0[1] = salt_bufs[SALT_POS_HOST].salt_buf[21];
  w0[2] = salt_bufs[SALT_POS_HOST].salt_buf[22];
  w0[3] = salt_bufs[SALT_POS_HOST].salt_buf[23];
  w1[0] = salt_bufs[SALT_POS_HOST].salt_buf[24];
  w1[1] = salt_bufs[SALT_POS_HOST].salt_buf[25];
  w1[2] = salt_bufs[SALT_POS_HOST].salt_buf[26];
  w1[3] = salt_bufs[SALT_POS_HOST].salt_buf[27];
  w2[0] = 1;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  kobackup_pbkdf2_first (tmps, gid, &ctx, w0, w1, w2, w3, 32 + 4);
}

KERNEL_FQ KERNEL_FA void m50100_loop2 (KERN_ATTR_TMPS (kobackup_tmp_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  kobackup_pbkdf2_loop (tmps, gid, LOOP_CNT);
}

KERNEL_FQ KERNEL_FA void m50100_comp (KERN_ATTR_TMPS (kobackup_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 r0 = tmps[gid].out[DGST_R0];
  const u32 r1 = tmps[gid].out[DGST_R1];
  const u32 r2 = tmps[gid].out[DGST_R2];
  const u32 r3 = tmps[gid].out[DGST_R3];

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
