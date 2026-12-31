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
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

#define SIGNAL_PW_MAX 256

// 256 ASCII characters fill 128 words, the rest stays zero for the terminator

#define SIGNAL_UTF16_WORDS ((SIGNAL_PW_MAX / 2) + 2)

// word position in salt_buf of the encrypted master secret, 12 big-endian words

#define SIGNAL_SALT_SECRET 8

typedef struct signal_tmp
{
  u32 dgst[5];
  u32 valid;

} signal_tmp_t;

KERNEL_FQ KERNEL_FA void m51300_init (KERN_ATTR_TMPS (signal_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const int pw_len = pws[gid].pw_len;

  u32 utf16[SIGNAL_UTF16_WORDS] = { 0 };

  hc_enc_t hc_enc;

  hc_enc_init (&hc_enc);

  const int utf16_len = hc_enc_next_global (&hc_enc, pws[gid].i, pw_len, SIGNAL_PW_MAX, utf16, sizeof (utf16));

  // the state after the ID block and the salt block comes from the host

  sha1_ctx_t ctx;

  sha1_init (&ctx);

  ctx.h[0] = salt_bufs[SALT_POS_HOST].salt_buf_pc[0];
  ctx.h[1] = salt_bufs[SALT_POS_HOST].salt_buf_pc[1];
  ctx.h[2] = salt_bufs[SALT_POS_HOST].salt_buf_pc[2];
  ctx.h[3] = salt_bufs[SALT_POS_HOST].salt_buf_pc[3];
  ctx.h[4] = salt_bufs[SALT_POS_HOST].salt_buf_pc[4];

  ctx.len = 128;

  // Bouncy Castle turns an empty password into no bytes at all, not into a lone terminator

  if (utf16_len > 0)
  {
    const u32 units = (utf16_len / 2) + 1;

    const u32 blocks = (units + 31) / 32;

    u32 pos = 0;

    for (u32 i = 0; i < blocks; i++)
    {
      u32 w[16];

      for (u32 j = 0; j < 16; j++)
      {
        const u32 hi = (utf16[pos / 2] >> ((pos & 1) * 16)) & 0xffff;

        pos = ((pos + 1) == units) ? 0 : (pos + 1);

        const u32 lo = (utf16[pos / 2] >> ((pos & 1) * 16)) & 0xffff;

        pos = ((pos + 1) == units) ? 0 : (pos + 1);

        w[j] = (hi << 16) | (lo << 0);
      }

      sha1_update (&ctx, w, 64);
    }
  }

  sha1_final (&ctx);

  tmps[gid].dgst[0] = ctx.h[0];
  tmps[gid].dgst[1] = ctx.h[1];
  tmps[gid].dgst[2] = ctx.h[2];
  tmps[gid].dgst[3] = ctx.h[3];
  tmps[gid].dgst[4] = ctx.h[4];

  // a candidate that is not UTF-8 must not pass for the empty password

  tmps[gid].valid = (utf16_len >= 0) ? 1 : 0;
}

KERNEL_FQ KERNEL_FA void m51300_loop (KERN_ATTR_TMPS (signal_tmp_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x dgst[5];

  dgst[0] = packv (tmps, dgst, gid, 0);
  dgst[1] = packv (tmps, dgst, gid, 1);
  dgst[2] = packv (tmps, dgst, gid, 2);
  dgst[3] = packv (tmps, dgst, gid, 3);
  dgst[4] = packv (tmps, dgst, gid, 4);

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
    w3[3] = 20 * 8;

    dgst[0] = SHA1M_A;
    dgst[1] = SHA1M_B;
    dgst[2] = SHA1M_C;
    dgst[3] = SHA1M_D;
    dgst[4] = SHA1M_E;

    sha1_transform_vector (w0, w1, w2, w3, dgst);
  }

  unpackv (tmps, dgst, gid, 0, dgst[0]);
  unpackv (tmps, dgst, gid, 1, dgst[1]);
  unpackv (tmps, dgst, gid, 2, dgst[2]);
  unpackv (tmps, dgst, gid, 3, dgst[3]);
  unpackv (tmps, dgst, gid, 4, dgst[4]);
}

KERNEL_FQ KERNEL_FA void m51300_comp (KERN_ATTR_TMPS (signal_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  if (tmps[gid].valid == 0) return;

  // the key is 16 of the 20 bytes

  u32 w[16] = { 0 };

  w[0] = tmps[gid].dgst[0];
  w[1] = tmps[gid].dgst[1];
  w[2] = tmps[gid].dgst[2];
  w[3] = tmps[gid].dgst[3];

  sha1_hmac_ctx_t ctx;

  sha1_hmac_init (&ctx, w, 16);

  // HMAC over the encrypted master secret

  for (u32 i = 0; i < 12; i++) w[i] = salt_bufs[SALT_POS_HOST].salt_buf[SIGNAL_SALT_SECRET + i];

  sha1_hmac_update (&ctx, w, 48);

  sha1_hmac_final (&ctx);

  const u32 r0 = ctx.opad.h[DGST_R0];
  const u32 r1 = ctx.opad.h[DGST_R1];
  const u32 r2 = ctx.opad.h[DGST_R2];
  const u32 r3 = ctx.opad.h[DGST_R3];

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
