/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

//#define NEW_SIMD_CODE

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_rp.h)
#include M2S(INCLUDE_PATH/inc_rp.cl)
#include M2S(INCLUDE_PATH/inc_scalar.cl)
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

DECLSPEC void sqlanywhere17_hash (PRIVATE_AS const u32 *w, const u32 w_len, GLOBAL_AS const sqlanywhere17_t *esalt, PRIVATE_AS u32 *digest)
{
  sha256_ctx_t ctx;

  sha256_init (&ctx);

  sha256_update_global_swap (&ctx, esalt->user_buf, esalt->user_len);
  sha256_update_swap        (&ctx, w,               w_len);
  sha256_update_global_swap (&ctx, esalt->suffix_buf, esalt->suffix_len);

  sha256_final (&ctx);

  digest[0] = hc_swap32_S (ctx.h[DGST_R0]);
  digest[1] = hc_swap32_S (ctx.h[DGST_R1]);
  digest[2] = hc_swap32_S (ctx.h[DGST_R2]);
  digest[3] = hc_swap32_S (ctx.h[DGST_R3]);
}

KERNEL_FQ KERNEL_FA void m47100_mxx (KERN_ATTR_RULES_ESALT (sqlanywhere17_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  COPY_PW (pws[gid]);

  GLOBAL_AS const sqlanywhere17_t *esalt = &esalt_bufs[DIGESTS_OFFSET_HOST];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos++)
  {
    pw_t tmp = PASTE_PW;

    tmp.pw_len = apply_rules (rules_buf[il_pos].cmds, tmp.i, tmp.pw_len);

    u32 digest[4];

    sqlanywhere17_hash (tmp.i, tmp.pw_len, esalt, digest);

    COMPARE_M_SCALAR (digest[0], digest[1], digest[2], digest[3]);
  }
}

KERNEL_FQ KERNEL_FA void m47100_sxx (KERN_ATTR_RULES_ESALT (sqlanywhere17_t))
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

  COPY_PW (pws[gid]);

  GLOBAL_AS const sqlanywhere17_t *esalt = &esalt_bufs[DIGESTS_OFFSET_HOST];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos++)
  {
    pw_t tmp = PASTE_PW;

    tmp.pw_len = apply_rules (rules_buf[il_pos].cmds, tmp.i, tmp.pw_len);

    u32 digest[4];

    sqlanywhere17_hash (tmp.i, tmp.pw_len, esalt, digest);

    COMPARE_S_SCALAR (digest[0], digest[1], digest[2], digest[3]);
  }
}
