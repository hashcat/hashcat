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

// Candidate x at one counter: the seed HMAC keyed with the MAC pair,
// then the KDF HMAC keyed with the seed

DECLSPEC void sae_candidate_x (PRIVATE_AS const sha256_ctx_vector_t *ctx_pw, PRIVATE_AS const u32 *mac_opad, const u32 counter, PRIVATE_AS u32x *x)
{
  const u32 pos = ctx_pw->len & 63;

  u32x w0[4];
  u32x w1[4];
  u32x w2[4];
  u32x w3[4];

  w0[0] = ctx_pw->w0[0];
  w0[1] = ctx_pw->w0[1];
  w0[2] = ctx_pw->w0[2];
  w0[3] = ctx_pw->w0[3];
  w1[0] = ctx_pw->w1[0];
  w1[1] = ctx_pw->w1[1];
  w1[2] = ctx_pw->w1[2];
  w1[3] = ctx_pw->w1[3];
  w2[0] = ctx_pw->w2[0];
  w2[1] = ctx_pw->w2[1];
  w2[2] = ctx_pw->w2[2];
  w2[3] = ctx_pw->w2[3];
  w3[0] = ctx_pw->w3[0];
  w3[1] = ctx_pw->w3[1];
  w3[2] = ctx_pw->w3[2];
  w3[3] = ctx_pw->w3[3];

  const u32 pos16 = pos / 16;

  u32 counter_mark[4];

  set_mark_1x4_S (counter_mark, pos ^ 3);

  const u32 counter_x4 = counter * 0x01010101;

  append_helper_1x4 (w0, ((pos16 == 0) ? counter_x4 : 0), counter_mark);
  append_helper_1x4 (w1, ((pos16 == 1) ? counter_x4 : 0), counter_mark);
  append_helper_1x4 (w2, ((pos16 == 2) ? counter_x4 : 0), counter_mark);
  append_helper_1x4 (w3, ((pos16 == 3) ? counter_x4 : 0), counter_mark);

  u32x inner[8];

  inner[0] = ctx_pw->h[0];
  inner[1] = ctx_pw->h[1];
  inner[2] = ctx_pw->h[2];
  inner[3] = ctx_pw->h[3];
  inner[4] = ctx_pw->h[4];
  inner[5] = ctx_pw->h[5];
  inner[6] = ctx_pw->h[6];
  inner[7] = ctx_pw->h[7];

  sha256_transform_vector (w0, w1, w2, w3, inner);

  if (pos >= 55)
  {
    const u32 bit_len = (ctx_pw->len + 1) * 8;

    w0[0] = (pos == 63) ? 0x80000000 : 0;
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
    w3[3] = bit_len;

    sha256_transform_vector (w0, w1, w2, w3, inner);
  }

  w0[0] = inner[0];
  w0[1] = inner[1];
  w0[2] = inner[2];
  w0[3] = inner[3];
  w1[0] = inner[4];
  w1[1] = inner[5];
  w1[2] = inner[6];
  w1[3] = inner[7];
  w2[0] = 0x80000000;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = (64 + 32) * 8;

  u32x seed[8];

  seed[0] = mac_opad[0];
  seed[1] = mac_opad[1];
  seed[2] = mac_opad[2];
  seed[3] = mac_opad[3];
  seed[4] = mac_opad[4];
  seed[5] = mac_opad[5];
  seed[6] = mac_opad[6];
  seed[7] = mac_opad[7];

  sha256_transform_vector (w0, w1, w2, w3, seed);

  w0[0] = seed[0] ^ 0x36363636;
  w0[1] = seed[1] ^ 0x36363636;
  w0[2] = seed[2] ^ 0x36363636;
  w0[3] = seed[3] ^ 0x36363636;
  w1[0] = seed[4] ^ 0x36363636;
  w1[1] = seed[5] ^ 0x36363636;
  w1[2] = seed[6] ^ 0x36363636;
  w1[3] = seed[7] ^ 0x36363636;
  w2[0] = 0x36363636;
  w2[1] = 0x36363636;
  w2[2] = 0x36363636;
  w2[3] = 0x36363636;
  w3[0] = 0x36363636;
  w3[1] = 0x36363636;
  w3[2] = 0x36363636;
  w3[3] = 0x36363636;

  u32x ipad[8];

  ipad[0] = SHA256M_A;
  ipad[1] = SHA256M_B;
  ipad[2] = SHA256M_C;
  ipad[3] = SHA256M_D;
  ipad[4] = SHA256M_E;
  ipad[5] = SHA256M_F;
  ipad[6] = SHA256M_G;
  ipad[7] = SHA256M_H;

  sha256_transform_vector (w0, w1, w2, w3, ipad);

  w0[0] = seed[0] ^ 0x5c5c5c5c;
  w0[1] = seed[1] ^ 0x5c5c5c5c;
  w0[2] = seed[2] ^ 0x5c5c5c5c;
  w0[3] = seed[3] ^ 0x5c5c5c5c;
  w1[0] = seed[4] ^ 0x5c5c5c5c;
  w1[1] = seed[5] ^ 0x5c5c5c5c;
  w1[2] = seed[6] ^ 0x5c5c5c5c;
  w1[3] = seed[7] ^ 0x5c5c5c5c;
  w2[0] = 0x5c5c5c5c;
  w2[1] = 0x5c5c5c5c;
  w2[2] = 0x5c5c5c5c;
  w2[3] = 0x5c5c5c5c;
  w3[0] = 0x5c5c5c5c;
  w3[1] = 0x5c5c5c5c;
  w3[2] = 0x5c5c5c5c;
  w3[3] = 0x5c5c5c5c;

  u32x opad[8];

  opad[0] = SHA256M_A;
  opad[1] = SHA256M_B;
  opad[2] = SHA256M_C;
  opad[3] = SHA256M_D;
  opad[4] = SHA256M_E;
  opad[5] = SHA256M_F;
  opad[6] = SHA256M_G;
  opad[7] = SHA256M_H;

  sha256_transform_vector (w0, w1, w2, w3, opad);

  // KDF message: le16 (1) . "SAE Hunting and Pecking" . P-256 prime . le16 (256), then its padding

  w0[0] = 0x01005341;
  w0[1] = 0x45204875;
  w0[2] = 0x6e74696e;
  w0[3] = 0x6720616e;
  w1[0] = 0x64205065;
  w1[1] = 0x636b696e;
  w1[2] = 0x67ffffff;
  w1[3] = 0xff000000;
  w2[0] = 0x01000000;
  w2[1] = 0x00000000;
  w2[2] = 0x00000000;
  w2[3] = 0x00ffffff;
  w3[0] = 0xffffffff;
  w3[1] = 0xffffffff;
  w3[2] = 0xff000180;
  w3[3] = 0x00000000;

  sha256_transform_vector (w0, w1, w2, w3, ipad);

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
  w3[3] = (64 + 59) * 8;

  sha256_transform_vector (w0, w1, w2, w3, ipad);

  w0[0] = ipad[0];
  w0[1] = ipad[1];
  w0[2] = ipad[2];
  w0[3] = ipad[3];
  w1[0] = ipad[4];
  w1[1] = ipad[5];
  w1[2] = ipad[6];
  w1[3] = ipad[7];
  w2[0] = 0x80000000;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = (64 + 32) * 8;

  sha256_transform_vector (w0, w1, w2, w3, opad);

  x[0] = opad[0];
  x[1] = opad[1];
  x[2] = opad[2];
  x[3] = opad[3];
  x[4] = opad[4];
  x[5] = opad[5];
  x[6] = opad[6];
  x[7] = opad[7];
}

KERNEL_FQ KERNEL_FA void m49800_mxx (KERN_ATTR_VECTOR ())
{
  const u64 lid = get_local_id (0);
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  sha256_hmac_ctx_t ctx_mac;

  sha256_hmac_init_global_swap (&ctx_mac, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len);

  const u32 pw_len = pws[gid].pw_len;

  u32x w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = pws[gid].i[idx];
  }

  const u32x w0l = w[0];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    const u32x w0r = words_buf_r[il_pos / VECT_SIZE];

    const u32x w0lr = w0l | w0r;

    w[0] = w0lr;

    sha256_ctx_vector_t ctx_pw;

    sha256_init_vector_from_scalar (&ctx_pw, &ctx_mac.ipad);

    sha256_update_vector (&ctx_pw, w, pw_len);

    // Each counter is one byte at pos in the last block. The 0x80 follows it,
    // and the length fits too if pos < 55.

    const u32 pos = ctx_pw.len & 63;

    const u32 bit_len = (ctx_pw.len + 1) * 8;

    if (pos < 63) append_0x80_4x4 (ctx_pw.w0, ctx_pw.w1, ctx_pw.w2, ctx_pw.w3, (pos + 1) ^ 3);

    if (pos < 55) ctx_pw.w3[3] = bit_len;

    // Which counter gave the AP its PWE is not known.
    // Each of the 40 an AP always runs is compared.

    for (u32 counter = 1; counter <= 40; counter++)
    {
      u32x x[8];

      sae_candidate_x (&ctx_pw, ctx_mac.opad.h, counter, x);

      const u32x r0 = x[DGST_R0];
      const u32x r1 = x[DGST_R1];
      const u32x r2 = x[DGST_R2];
      const u32x r3 = x[DGST_R3];

      COMPARE_M_SIMD (r0, r1, r2, r3);
    }
  }
}

KERNEL_FQ KERNEL_FA void m49800_sxx (KERN_ATTR_VECTOR ())
{
  const u64 lid = get_local_id (0);
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 search[4] =
  {
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R0],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R1],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R2],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R3]
  };

  sha256_hmac_ctx_t ctx_mac;

  sha256_hmac_init_global_swap (&ctx_mac, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len);

  const u32 pw_len = pws[gid].pw_len;

  u32x w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = pws[gid].i[idx];
  }

  const u32x w0l = w[0];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    const u32x w0r = words_buf_r[il_pos / VECT_SIZE];

    const u32x w0lr = w0l | w0r;

    w[0] = w0lr;

    sha256_ctx_vector_t ctx_pw;

    sha256_init_vector_from_scalar (&ctx_pw, &ctx_mac.ipad);

    sha256_update_vector (&ctx_pw, w, pw_len);

    // Each counter is one byte at pos in the last block. The 0x80 follows it,
    // and the length fits too if pos < 55.

    const u32 pos = ctx_pw.len & 63;

    const u32 bit_len = (ctx_pw.len + 1) * 8;

    if (pos < 63) append_0x80_4x4 (ctx_pw.w0, ctx_pw.w1, ctx_pw.w2, ctx_pw.w3, (pos + 1) ^ 3);

    if (pos < 55) ctx_pw.w3[3] = bit_len;

    // Which counter gave the AP its PWE is not known.
    // Each of the 40 an AP always runs is compared.

    for (u32 counter = 1; counter <= 40; counter++)
    {
      u32x x[8];

      sae_candidate_x (&ctx_pw, ctx_mac.opad.h, counter, x);

      const u32x r0 = x[DGST_R0];
      const u32x r1 = x[DGST_R1];
      const u32x r2 = x[DGST_R2];
      const u32x r3 = x[DGST_R3];

      COMPARE_S_SIMD (r0, r1, r2, r3);
    }
  }
}
