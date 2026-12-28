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
#include M2S(INCLUDE_PATH/inc_hash_sha512.cl)
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

#define SIGNAL_PW_MAX 47

// pwblk is the second half of every loop block: the password, the padding and the length of
// 64 + pw_len bytes. It does not change between rounds.

typedef struct signal_backup_tmp
{
  u64  dgst[8];

  u32  pwblk[16];

} signal_backup_tmp_t;

KERNEL_FQ KERNEL_FA void m49400_init (KERN_ATTR_TMPS (signal_backup_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 pw_len = pws[gid].pw_len;

  // pw_max bounds a single word. Rules and a second word can grow the candidate past what pwblk
  // holds, and the comp kernel skips those.

  if (pw_len > SIGNAL_PW_MAX) return;

  // Signal keeps one SHA-512 context and calls digest (input) in a loop, which resets it. So the
  // first round is SHA-512 (salt | pw | pw) and every later one SHA-512 (previous | pw).

  sha512_ctx_t ctx;

  sha512_init (&ctx);

  sha512_update_global_swap (&ctx, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len);

  sha512_update_global_swap (&ctx, pws[gid].i, pw_len);

  sha512_update_global_swap (&ctx, pws[gid].i, pw_len);

  sha512_final (&ctx);

  tmps[gid].dgst[0] = ctx.h[0];
  tmps[gid].dgst[1] = ctx.h[1];
  tmps[gid].dgst[2] = ctx.h[2];
  tmps[gid].dgst[3] = ctx.h[3];
  tmps[gid].dgst[4] = ctx.h[4];
  tmps[gid].dgst[5] = ctx.h[5];
  tmps[gid].dgst[6] = ctx.h[6];
  tmps[gid].dgst[7] = ctx.h[7];

  u32 w[16];

  for (u32 i = 0; i < 12; i++) w[i] = pws[gid].i[i];

  w[12] = 0;
  w[13] = 0;
  w[14] = 0;
  w[15] = 0;

  // pw_max is 47, so the password, 0x80 and the 16 byte length fit into the 64 free bytes

  const u32 idx = pw_len / 4;
  const u32 sh  = (pw_len & 3) * 8;

  w[idx] = (w[idx] & ((1u << sh) - 1)) | (0x80u << sh);

  for (u32 i = idx + 1; i < 12; i++) w[i] = 0;

  for (u32 i = 0; i < 15; i++) tmps[gid].pwblk[i] = hc_swap32_S (w[i]);

  tmps[gid].pwblk[15] = (64 + pw_len) * 8;
}

KERNEL_FQ KERNEL_FA void m49400_loop (KERN_ATTR_TMPS (signal_backup_tmp_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u64x t0 = pack64v (tmps, dgst, gid, 0);
  u64x t1 = pack64v (tmps, dgst, gid, 1);
  u64x t2 = pack64v (tmps, dgst, gid, 2);
  u64x t3 = pack64v (tmps, dgst, gid, 3);
  u64x t4 = pack64v (tmps, dgst, gid, 4);
  u64x t5 = pack64v (tmps, dgst, gid, 5);
  u64x t6 = pack64v (tmps, dgst, gid, 6);
  u64x t7 = pack64v (tmps, dgst, gid, 7);

  u32x w0[4];
  u32x w1[4];
  u32x w2[4];
  u32x w3[4];
  u32x w4[4];
  u32x w5[4];
  u32x w6[4];
  u32x w7[4];

  w4[0] = packv (tmps, pwblk, gid,  0);
  w4[1] = packv (tmps, pwblk, gid,  1);
  w4[2] = packv (tmps, pwblk, gid,  2);
  w4[3] = packv (tmps, pwblk, gid,  3);
  w5[0] = packv (tmps, pwblk, gid,  4);
  w5[1] = packv (tmps, pwblk, gid,  5);
  w5[2] = packv (tmps, pwblk, gid,  6);
  w5[3] = packv (tmps, pwblk, gid,  7);
  w6[0] = packv (tmps, pwblk, gid,  8);
  w6[1] = packv (tmps, pwblk, gid,  9);
  w6[2] = packv (tmps, pwblk, gid, 10);
  w6[3] = packv (tmps, pwblk, gid, 11);
  w7[0] = packv (tmps, pwblk, gid, 12);
  w7[1] = packv (tmps, pwblk, gid, 13);
  w7[2] = packv (tmps, pwblk, gid, 14);
  w7[3] = packv (tmps, pwblk, gid, 15);

  for (u32 i = 0; i < LOOP_CNT; i++)
  {
    w0[0] = h32_from_64 (t0);
    w0[1] = l32_from_64 (t0);
    w0[2] = h32_from_64 (t1);
    w0[3] = l32_from_64 (t1);
    w1[0] = h32_from_64 (t2);
    w1[1] = l32_from_64 (t2);
    w1[2] = h32_from_64 (t3);
    w1[3] = l32_from_64 (t3);
    w2[0] = h32_from_64 (t4);
    w2[1] = l32_from_64 (t4);
    w2[2] = h32_from_64 (t5);
    w2[3] = l32_from_64 (t5);
    w3[0] = h32_from_64 (t6);
    w3[1] = l32_from_64 (t6);
    w3[2] = h32_from_64 (t7);
    w3[3] = l32_from_64 (t7);

    u64x digest[8];

    digest[0] = SHA512M_A;
    digest[1] = SHA512M_B;
    digest[2] = SHA512M_C;
    digest[3] = SHA512M_D;
    digest[4] = SHA512M_E;
    digest[5] = SHA512M_F;
    digest[6] = SHA512M_G;
    digest[7] = SHA512M_H;

    sha512_transform_vector (w0, w1, w2, w3, w4, w5, w6, w7, digest);

    t0 = digest[0];
    t1 = digest[1];
    t2 = digest[2];
    t3 = digest[3];
    t4 = digest[4];
    t5 = digest[5];
    t6 = digest[6];
    t7 = digest[7];
  }

  unpack64v (tmps, dgst, gid, 0, t0);
  unpack64v (tmps, dgst, gid, 1, t1);
  unpack64v (tmps, dgst, gid, 2, t2);
  unpack64v (tmps, dgst, gid, 3, t3);
  unpack64v (tmps, dgst, gid, 4, t4);
  unpack64v (tmps, dgst, gid, 5, t5);
  unpack64v (tmps, dgst, gid, 6, t6);
  unpack64v (tmps, dgst, gid, 7, t7);
}

KERNEL_FQ KERNEL_FA void m49400_comp (KERN_ATTR_TMPS (signal_backup_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  if (pws[gid].pw_len > SIGNAL_PW_MAX) return;

  // HKDF-SHA256 extract with a zero salt over the first 32 bytes of the last digest

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = 0;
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

  sha256_hmac_ctx_t ctx;

  sha256_hmac_init_64 (&ctx, w0, w1, w2, w3);

  w0[0] = h32_from_64_S (tmps[gid].dgst[0]);
  w0[1] = l32_from_64_S (tmps[gid].dgst[0]);
  w0[2] = h32_from_64_S (tmps[gid].dgst[1]);
  w0[3] = l32_from_64_S (tmps[gid].dgst[1]);
  w1[0] = h32_from_64_S (tmps[gid].dgst[2]);
  w1[1] = l32_from_64_S (tmps[gid].dgst[2]);
  w1[2] = h32_from_64_S (tmps[gid].dgst[3]);
  w1[3] = l32_from_64_S (tmps[gid].dgst[3]);

  sha256_hmac_update_64 (&ctx, w0, w1, w2, w3, 32);

  sha256_hmac_final (&ctx);

  // expand with info "Backup Export". The MAC key is the second output block.

  w0[0] = ctx.opad.h[0];
  w0[1] = ctx.opad.h[1];
  w0[2] = ctx.opad.h[2];
  w0[3] = ctx.opad.h[3];
  w1[0] = ctx.opad.h[4];
  w1[1] = ctx.opad.h[5];
  w1[2] = ctx.opad.h[6];
  w1[3] = ctx.opad.h[7];
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  sha256_hmac_ctx_t prk;

  sha256_hmac_init_64 (&prk, w0, w1, w2, w3);

  sha256_hmac_ctx_t ctx1 = prk;

  w0[0] = 0x4261636b;
  w0[1] = 0x75702045;
  w0[2] = 0x78706f72;
  w0[3] = 0x74010000;
  w1[0] = 0;
  w1[1] = 0;
  w1[2] = 0;
  w1[3] = 0;

  sha256_hmac_update_64 (&ctx1, w0, w1, w2, w3, 14);

  sha256_hmac_final (&ctx1);

  sha256_hmac_ctx_t ctx2 = prk;

  w0[0] = ctx1.opad.h[0];
  w0[1] = ctx1.opad.h[1];
  w0[2] = ctx1.opad.h[2];
  w0[3] = ctx1.opad.h[3];
  w1[0] = ctx1.opad.h[4];
  w1[1] = ctx1.opad.h[5];
  w1[2] = ctx1.opad.h[6];
  w1[3] = ctx1.opad.h[7];
  w2[0] = 0x4261636b;
  w2[1] = 0x75702045;
  w2[2] = 0x78706f72;
  w2[3] = 0x74020000;

  sha256_hmac_update_64 (&ctx2, w0, w1, w2, w3, 46);

  sha256_hmac_final (&ctx2);

  // the MAC of the first frame, over its ciphertext. In version 1 the encrypted length comes
  // first, the module carries the bytes as they are in the file.

  w0[0] = ctx2.opad.h[0];
  w0[1] = ctx2.opad.h[1];
  w0[2] = ctx2.opad.h[2];
  w0[3] = ctx2.opad.h[3];
  w1[0] = ctx2.opad.h[4];
  w1[1] = ctx2.opad.h[5];
  w1[2] = ctx2.opad.h[6];
  w1[3] = ctx2.opad.h[7];
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;

  sha256_hmac_ctx_t mac;

  sha256_hmac_init_64 (&mac, w0, w1, w2, w3);

  sha256_hmac_update_global_swap (&mac, salt_bufs[SALT_POS_HOST].salt_buf_pc, salt_bufs[SALT_POS_HOST].salt_len_pc);

  sha256_hmac_final (&mac);

  // Signal keeps the first 10 bytes of the MAC, the module zeroes the rest of the digest

  const u32 r0 = mac.opad.h[0];
  const u32 r1 = mac.opad.h[1];
  const u32 r2 = mac.opad.h[2] & 0xffff0000;
  const u32 r3 = 0;

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
