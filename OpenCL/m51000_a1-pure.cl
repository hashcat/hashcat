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
#include M2S(INCLUDE_PATH/inc_hash_sha1.cl)
#endif

typedef struct jksstore
{
  u32 body_len;
  u32 body[65536];

} jksstore_t;

// The digest is SHA-1 (UTF-16BE password . "Mighty Aphrodite" . store body). Java takes the UTF-16
// code units of the password it is given. The keytool prompt first encodes the typed password to
// the bytes of the console charset and widens each byte to one code unit, so a non-ASCII password
// has two readings. With decode 0 every byte is widened, with decode 1 the password is UTF-8.

DECLSPEC bool jksstore_digest (PRIVATE_AS const u32 *w, const u32 pw_len, const u32 decode, GLOBAL_AS const jksstore_t *esalt, PRIVATE_AS u32 *h)
{
  sha1_ctx_t ctx;

  sha1_init (&ctx);

  if (decode == 0)
  {
    sha1_update_utf16be_swap (&ctx, w, pw_len);
  }
  else
  {
    hc_enc_t hc_enc;

    hc_enc_init (&hc_enc);

    while (hc_enc_has_next (&hc_enc, pw_len))
    {
      u32 enc_buf[16] = { 0 };

      const int enc_len = hc_enc_next (&hc_enc, w, pw_len, 256, enc_buf, sizeof (enc_buf));

      if (enc_len == -1) return false;

      // two UTF-16LE code units per word, to big-endian words of UTF-16BE

      for (u32 i = 0; i < 16; i++) enc_buf[i] = hc_rotl32_S (enc_buf[i], 16);

      sha1_update_64 (&ctx, enc_buf + 0, enc_buf + 4, enc_buf + 8, enc_buf + 12, enc_len);
    }
  }

  // "Mighty Aphrodite"

  const u32 magic[4] = { 0x4d696768, 0x74792041, 0x7068726f, 0x64697465 };

  sha1_update (&ctx, magic, 16);

  sha1_update_global_swap (&ctx, esalt->body, esalt->body_len);

  sha1_final (&ctx);

  for (u32 i = 0; i < 5; i++) h[i] = ctx.h[i];

  return true;
}

KERNEL_FQ KERNEL_FA void m51000_mxx (KERN_ATTR_ESALT (jksstore_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 pw_len = pws[gid].pw_len;

  u32 w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = pws[gid].i[idx];
  }

  GLOBAL_AS const jksstore_t *esalt = &esalt_bufs[DIGESTS_OFFSET_HOST];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos++)
  {
    u32 candidate[64];

    const u32 candidate_len = combs_assemble_1x64_le_S (combs_buf, il_pos, COMBS_MODE, w, pw_len, candidate);

    if (candidate_len > 256) continue;

    const u32 readings = (hc_enc_scan (candidate, candidate_len) != 0) ? 2 : 1;

    for (u32 decode = 0; decode < readings; decode++)
    {
      u32 h[5];

      if (jksstore_digest (candidate, candidate_len, decode, esalt, h) == false) continue;

      const u32 r0 = h[DGST_R0];
      const u32 r1 = h[DGST_R1];
      const u32 r2 = h[DGST_R2];
      const u32 r3 = h[DGST_R3];

      COMPARE_M_SCALAR (r0, r1, r2, r3);
    }
  }
}

KERNEL_FQ KERNEL_FA void m51000_sxx (KERN_ATTR_ESALT (jksstore_t))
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

  GLOBAL_AS const jksstore_t *esalt = &esalt_bufs[DIGESTS_OFFSET_HOST];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos++)
  {
    u32 candidate[64];

    const u32 candidate_len = combs_assemble_1x64_le_S (combs_buf, il_pos, COMBS_MODE, w, pw_len, candidate);

    if (candidate_len > 256) continue;

    const u32 readings = (hc_enc_scan (candidate, candidate_len) != 0) ? 2 : 1;

    for (u32 decode = 0; decode < readings; decode++)
    {
      u32 h[5];

      if (jksstore_digest (candidate, candidate_len, decode, esalt, h) == false) continue;

      const u32 r0 = h[DGST_R0];
      const u32 r1 = h[DGST_R1];
      const u32 r2 = h[DGST_R2];
      const u32 r3 = h[DGST_R3];

      COMPARE_S_SCALAR (r0, r1, r2, r3);
    }
  }
}
