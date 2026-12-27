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
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

typedef struct zed_tmp
{
  u32 dgst[8];

} zed_tmp_t;

// UTF-16 needs at most two bytes per password byte. The word after them holds the terminator.

#define ZED_UTF16_MAX   (256 * 2)
#define ZED_UTF16_WORDS ((ZED_UTF16_MAX / 4) + 1)

DECLSPEC u32 zed_utf16_unit (PRIVATE_AS const u32 *buf, const u32 idx)
{
  const u32 unit = (buf[idx / 2] >> ((idx & 1) * 16)) & 0xffff;

  return unit;
}

KERNEL_FQ KERNEL_FA void m50800_init (KERN_ATTR_TMPS (zed_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  // The PKCS#12 KDF (RFC 7292 Appendix B) takes the password as UTF-16BE with a terminator

  u32 pw_utf16[ZED_UTF16_WORDS] = { 0 };

  hc_enc_t hc_enc;

  hc_enc_init (&hc_enc);

  const int utf16_len = hc_enc_next_global (&hc_enc, pws[gid].i, pws[gid].pw_len, 256, pw_utf16, ZED_UTF16_MAX);

  // A candidate that is not valid UTF-8 has no UTF-16 form. Its zeroed state must not match the
  // valid part in front of the broken byte.

  if (utf16_len == -1)
  {
    tmps[gid].dgst[0] = 0;
    tmps[gid].dgst[1] = 0;
    tmps[gid].dgst[2] = 0;
    tmps[gid].dgst[3] = 0;
    tmps[gid].dgst[4] = 0;
    tmps[gid].dgst[5] = 0;
    tmps[gid].dgst[6] = 0;
    tmps[gid].dgst[7] = 0;

    return;
  }

  sha256_ctx_t ctx;

  sha256_init (&ctx);

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  // diversifier ID 3, one block

  w0[0] = 0x03030303;
  w0[1] = 0x03030303;
  w0[2] = 0x03030303;
  w0[3] = 0x03030303;
  w1[0] = 0x03030303;
  w1[1] = 0x03030303;
  w1[2] = 0x03030303;
  w1[3] = 0x03030303;
  w2[0] = 0x03030303;
  w2[1] = 0x03030303;
  w2[2] = 0x03030303;
  w2[3] = 0x03030303;
  w3[0] = 0x03030303;
  w3[1] = 0x03030303;
  w3[2] = 0x03030303;
  w3[3] = 0x03030303;

  sha256_update_64 (&ctx, w0, w1, w2, w3, 64);

  // the 8 byte salt, repeated to one block

  const u32 s0 = salt_bufs[SALT_POS_HOST].salt_buf[0];
  const u32 s1 = salt_bufs[SALT_POS_HOST].salt_buf[1];

  w0[0] = s0;
  w0[1] = s1;
  w0[2] = s0;
  w0[3] = s1;
  w1[0] = s0;
  w1[1] = s1;
  w1[2] = s0;
  w1[3] = s1;
  w2[0] = s0;
  w2[1] = s1;
  w2[2] = s0;
  w2[3] = s1;
  w3[0] = s0;
  w3[1] = s1;
  w3[2] = s0;
  w3[3] = s1;

  sha256_update_64 (&ctx, w0, w1, w2, w3, 64);

  // the password with its terminator, repeated to a multiple of the block size

  const u32 unit_cnt = ((u32) utf16_len / 2) + 1;

  const u32 block_cnt = ((unit_cnt * 2) + 63) / 64;

  u32 unit_pos = 0;

  for (u32 block = 0; block < block_cnt; block++)
  {
    u32 w[16];

    for (u32 i = 0; i < 16; i++)
    {
      const u32 hi = zed_utf16_unit (pw_utf16, unit_pos);

      unit_pos++;

      if (unit_pos == unit_cnt) unit_pos = 0;

      const u32 lo = zed_utf16_unit (pw_utf16, unit_pos);

      unit_pos++;

      if (unit_pos == unit_cnt) unit_pos = 0;

      w[i] = (hi << 16) | lo;
    }

    w0[0] = w[ 0];
    w0[1] = w[ 1];
    w0[2] = w[ 2];
    w0[3] = w[ 3];
    w1[0] = w[ 4];
    w1[1] = w[ 5];
    w1[2] = w[ 6];
    w1[3] = w[ 7];
    w2[0] = w[ 8];
    w2[1] = w[ 9];
    w2[2] = w[10];
    w2[3] = w[11];
    w3[0] = w[12];
    w3[1] = w[13];
    w3[2] = w[14];
    w3[3] = w[15];

    sha256_update_64 (&ctx, w0, w1, w2, w3, 64);
  }

  sha256_final (&ctx);

  tmps[gid].dgst[0] = ctx.h[0];
  tmps[gid].dgst[1] = ctx.h[1];
  tmps[gid].dgst[2] = ctx.h[2];
  tmps[gid].dgst[3] = ctx.h[3];
  tmps[gid].dgst[4] = ctx.h[4];
  tmps[gid].dgst[5] = ctx.h[5];
  tmps[gid].dgst[6] = ctx.h[6];
  tmps[gid].dgst[7] = ctx.h[7];
}

KERNEL_FQ KERNEL_FA void m50800_loop (KERN_ATTR_TMPS (zed_tmp_t))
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

KERNEL_FQ KERNEL_FA void m50800_comp (KERN_ATTR_TMPS (zed_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  // a container stores the first 8 bytes only, the module zeroes the rest of the digest

  const u32 r0 = tmps[gid].dgst[0];
  const u32 r1 = tmps[gid].dgst[1];
  const u32 r2 = 0;
  const u32 r3 = 0;

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
