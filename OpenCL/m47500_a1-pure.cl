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
#include M2S(INCLUDE_PATH/inc_scalar.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_cipher_salsa20.cl)
#include M2S(INCLUDE_PATH/inc_auth_poly1305.cl)
#endif

typedef struct rclone
{
  u32 nonce[6];
  u32 ct_len;
  u32 ct[16384];

} rclone_t;

// The key is SHA-256 ("[" . $pass . "][rclone-config]") and the config is a NaCl secretbox under
// it. The Poly1305 tag covers the whole config, so it runs only for a key whose first 32 bytes of
// plaintext hold no control character other than tab, LF and CR. The plaintext is the INI text
// rclone writes, so a correct key always passes, and about one wrong key in 50 does.

DECLSPEC bool rclone_verify (PRIVATE_AS const u32 *w, const u32 pw_len, GLOBAL_AS const rclone_t *esalt, PRIVATE_AS u32 *tag)
{
  const u32 prefix[1] = { 0x5b000000 };

  const u32 suffix[4] = { 0x5d5b7263, 0x6c6f6e65, 0x2d636f6e, 0x6669675d };

  sha256_ctx_t ctx;

  sha256_init (&ctx);

  sha256_update      (&ctx, prefix, 1);
  sha256_update_swap (&ctx, w,      pw_len);
  sha256_update      (&ctx, suffix, 16);

  sha256_final (&ctx);

  u32 key[8];

  for (u32 i = 0; i < 8; i++) key[i] = hc_swap32_S (ctx.h[i]);

  u32 nonce[6];

  for (u32 i = 0; i < 6; i++) nonce[i] = esalt->nonce[i];

  u32 ks[16];

  xsalsa20_stream (ks, 64, nonce, key);

  const u32 ct_len = esalt->ct_len;

  const u32 check_len = (ct_len >= 32) ? 32 : ct_len;

  for (u32 i = 0; i < check_len; i++)
  {
    const u32 shift = (i & 3) * 8;

    const u8 c = (u8) (((esalt->ct[i / 4] ^ ks[8 + (i / 4)]) >> shift) & 0xff);

    if (c >= 0x20) continue;

    if ((c == 0x09) || (c == 0x0a) || (c == 0x0d)) continue;

    return false;
  }

  poly1305_ctx_t poly1305_ctx;

  poly1305_init (&poly1305_ctx, ks);

  poly1305_update_global (&poly1305_ctx, esalt->ct, ct_len);

  poly1305_final (&poly1305_ctx, tag);

  return true;
}

KERNEL_FQ KERNEL_FA void m47500_mxx (KERN_ATTR_ESALT (rclone_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 pw_len = pws[gid].pw_len;

  u32 w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = pws[gid].i[idx];
  }

  GLOBAL_AS const rclone_t *esalt = &esalt_bufs[DIGESTS_OFFSET_HOST];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos++)
  {
    u32 candidate[64];

    const u32 candidate_len = combs_assemble_1x64_le_S (combs_buf, il_pos, COMBS_MODE, w, pw_len, candidate);

    if (candidate_len > 256) continue;

    u32 tag[4];

    if (rclone_verify (candidate, candidate_len, esalt, tag) == false) continue;

    COMPARE_M_SCALAR (tag[0], tag[1], tag[2], tag[3]);
  }
}

KERNEL_FQ KERNEL_FA void m47500_sxx (KERN_ATTR_ESALT (rclone_t))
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

  u32 w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = pws[gid].i[idx];
  }

  GLOBAL_AS const rclone_t *esalt = &esalt_bufs[DIGESTS_OFFSET_HOST];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos++)
  {
    u32 candidate[64];

    const u32 candidate_len = combs_assemble_1x64_le_S (combs_buf, il_pos, COMBS_MODE, w, pw_len, candidate);

    if (candidate_len > 256) continue;

    u32 tag[4];

    if (rclone_verify (candidate, candidate_len, esalt, tag) == false) continue;

    COMPARE_S_SCALAR (tag[0], tag[1], tag[2], tag[3]);
  }
}
