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

typedef struct sqlanywhere17
{
  u32 user_buf[16];
  u32 user_raw[16];
  u32 user_len;
  u32 suffix_buf[4];
  u32 suffix_len;
  u32 raw_buf[10];

} sqlanywhere17_t;

KERNEL_FQ KERNEL_FA void m47100_mxx (KERN_ATTR_VECTOR_ESALT (sqlanywhere17_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 pw_len = pws[gid].pw_len;

  u32x w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = pws[gid].i[idx];
  }

  GLOBAL_AS const sqlanywhere17_t *esalt = &esalt_bufs[DIGESTS_OFFSET_HOST];

  u32x user_buf[16];
  u32x suffix_buf[4];

  for (u32 i = 0; i < 16; i++) user_buf[i] = esalt->user_buf[i];
  for (u32 i = 0; i <  4; i++) suffix_buf[i] = esalt->suffix_buf[i];

  const u32x w0l = w[0];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    const u32x w0r = words_buf_r[il_pos / VECT_SIZE];

    w[0] = w0l | w0r;

    sha256_ctx_vector_t ctx;

    sha256_init_vector (&ctx);

    sha256_update_vector_swap (&ctx, user_buf,   esalt->user_len);
    sha256_update_vector_swap (&ctx, w,          pw_len);
    sha256_update_vector_swap (&ctx, suffix_buf, esalt->suffix_len);

    sha256_final_vector (&ctx);

    const u32x r0 = hc_swap32 (ctx.h[DGST_R0]);
    const u32x r1 = hc_swap32 (ctx.h[DGST_R1]);
    const u32x r2 = hc_swap32 (ctx.h[DGST_R2]);
    const u32x r3 = hc_swap32 (ctx.h[DGST_R3]);

    COMPARE_M_SIMD (r0, r1, r2, r3);
  }
}

KERNEL_FQ KERNEL_FA void m47100_sxx (KERN_ATTR_VECTOR_ESALT (sqlanywhere17_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 search[4] =
  {
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R0],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R1],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R2],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R3]
  };

  const u32 pw_len = pws[gid].pw_len;

  u32x w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = pws[gid].i[idx];
  }

  GLOBAL_AS const sqlanywhere17_t *esalt = &esalt_bufs[DIGESTS_OFFSET_HOST];

  u32x user_buf[16];
  u32x suffix_buf[4];

  for (u32 i = 0; i < 16; i++) user_buf[i] = esalt->user_buf[i];
  for (u32 i = 0; i <  4; i++) suffix_buf[i] = esalt->suffix_buf[i];

  const u32x w0l = w[0];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    const u32x w0r = words_buf_r[il_pos / VECT_SIZE];

    w[0] = w0l | w0r;

    sha256_ctx_vector_t ctx;

    sha256_init_vector (&ctx);

    sha256_update_vector_swap (&ctx, user_buf,   esalt->user_len);
    sha256_update_vector_swap (&ctx, w,          pw_len);
    sha256_update_vector_swap (&ctx, suffix_buf, esalt->suffix_len);

    sha256_final_vector (&ctx);

    const u32x r0 = hc_swap32 (ctx.h[DGST_R0]);
    const u32x r1 = hc_swap32 (ctx.h[DGST_R1]);
    const u32x r2 = hc_swap32 (ctx.h[DGST_R2]);
    const u32x r3 = hc_swap32 (ctx.h[DGST_R3]);

    COMPARE_S_SIMD (r0, r1, r2, r3);
  }
}
