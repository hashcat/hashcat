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
#include M2S(INCLUDE_PATH/inc_cipher_twofish.cl)
#endif

#define UBER_CT_MAX 262144

// a candidate has up to 256 bytes, UTF-16 doubles them, and the terminator follows

#define UBER_UTF16_WORDS 130

// The shortest entry has 19 bytes and the end marker follows it. A store without entries is the end
// marker alone. No store body has a length in between.

#define UBER_BODY_EMPTY 1
#define UBER_BODY_MIN   20

typedef struct uber_tmp
{
  u32 key1[5];
  u32 key2[5];

} uber_tmp_t;

typedef struct uber
{
  u32 ct_len;

  u32 ct[UBER_CT_MAX / 4];

} uber_t;

// The password as UTF-16 units with the terminator. Returns their number, or -1 if the candidate is
// not UTF-8. The empty password has no units at all, Bouncy Castle leaves out the terminator too.

DECLSPEC int uber_utf16 (PRIVATE_AS u32 *utf16, GLOBAL_AS const u32 *w, const int pw_len)
{
  for (u32 i = 0; i < UBER_UTF16_WORDS; i++) utf16[i] = 0;

  if (pw_len == 0) return 0;

  hc_enc_t hc_enc;

  hc_enc_init (&hc_enc);

  const int utf16_len = hc_enc_next_global (&hc_enc, w, pw_len, 256, utf16, UBER_UTF16_WORDS * 4);

  if (utf16_len == -1) return -1;

  const int units = (utf16_len / 2) + 1;

  return units;
}

// Adds block = (block + b + carry) mod 2^512, with b the 20 byte digest repeated to 64 bytes, then
// hashes it. Zeros for b and carry leave the block as it is, which is the first output block of the KDF.

DECLSPEC void uber_kdf_update (PRIVATE_AS sha1_ctx_t *ctx, PRIVATE_AS const u32 *block, PRIVATE_AS const u32 *b, const u32 carry_in)
{
  u32 t[16];

  u32 carry = carry_in;

  for (u32 i = 0; i < 16; i++)
  {
    const u32 idx = 15 - i;

    const u32 s = block[idx] + b[idx % 5];
    const u32 r = s + carry;

    carry = ((s < block[idx]) || (r < s)) ? 1 : 0;

    t[idx] = r;
  }

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = t[ 0];
  w0[1] = t[ 1];
  w0[2] = t[ 2];
  w0[3] = t[ 3];
  w1[0] = t[ 4];
  w1[1] = t[ 5];
  w1[2] = t[ 6];
  w1[3] = t[ 7];
  w2[0] = t[ 8];
  w2[1] = t[ 9];
  w2[2] = t[10];
  w2[3] = t[11];
  w3[0] = t[12];
  w3[1] = t[13];
  w3[2] = t[14];
  w3[3] = t[15];

  sha1_update_64 (ctx, w0, w1, w2, w3, 64);
}

// the first SHA1 of one KDF output block, SHA1 (D || S || P)

DECLSPEC void uber_kdf_first (PRIVATE_AS u32 *digest, const u32 id, GLOBAL_AS const u32 *salt_buf, PRIVATE_AS const u32 *utf16, const int units, PRIVATE_AS const u32 *b, const u32 carry)
{
  const u32 zero[5] = { 0 };

  u32 block[16];

  sha1_ctx_t ctx;

  sha1_init (&ctx);

  for (u32 i = 0; i < 16; i++) block[i] = id * 0x01010101;

  uber_kdf_update (&ctx, block, zero, 0);

  for (u32 i = 0; i < 16; i++) block[i] = salt_buf[i];

  uber_kdf_update (&ctx, block, b, carry);

  // the password units repeat to a multiple of 64 bytes

  const int blocks = (units + 31) / 32;

  int pos = 0;

  for (int j = 0; j < blocks; j++)
  {
    for (u32 i = 0; i < 16; i++)
    {
      const u32 hi = (utf16[pos / 2] >> ((pos & 1) * 16)) & 0xffff;

      pos = ((pos + 1) == units) ? 0 : (pos + 1);

      const u32 lo = (utf16[pos / 2] >> ((pos & 1) * 16)) & 0xffff;

      pos = ((pos + 1) == units) ? 0 : (pos + 1);

      block[i] = (hi << 16) | (lo << 0);
    }

    uber_kdf_update (&ctx, block, b, carry);
  }

  sha1_final (&ctx);

  digest[0] = ctx.h[0];
  digest[1] = ctx.h[1];
  digest[2] = ctx.h[2];
  digest[3] = ctx.h[3];
  digest[4] = ctx.h[4];
}

DECLSPEC void uber_sha1_iterate_S (PRIVATE_AS u32 *digest, const u32 cnt)
{
  for (u32 j = 0; j < cnt; j++)
  {
    u32 w0[4];
    u32 w1[4];
    u32 w2[4];
    u32 w3[4];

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
    w3[3] = 20 * 8;

    digest[0] = SHA1M_A;
    digest[1] = SHA1M_B;
    digest[2] = SHA1M_C;
    digest[3] = SHA1M_D;
    digest[4] = SHA1M_E;

    sha1_transform (w0, w1, w2, w3, digest);
  }
}

DECLSPEC void uber_sha1_iterate_V (PRIVATE_AS u32x *digest, const u32 cnt)
{
  for (u32 j = 0; j < cnt; j++)
  {
    u32x w0[4];
    u32x w1[4];
    u32x w2[4];
    u32x w3[4];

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
    w3[3] = 20 * 8;

    digest[0] = SHA1M_A;
    digest[1] = SHA1M_B;
    digest[2] = SHA1M_C;
    digest[3] = SHA1M_D;
    digest[4] = SHA1M_E;

    sha1_transform_vector (w0, w1, w2, w3, digest);
  }
}

// CBC decryption of the 16 byte block with the number pos

DECLSPEC void uber_decrypt (PRIVATE_AS u32 *out, GLOBAL_AS const u32 *ct, const u32 pos, PRIVATE_AS const u32 *iv, PRIVATE_AS const u32 *sk, PRIVATE_AS const u32 *lk)
{
  const u32 off = pos * 4;

  u32 in[4];

  in[0] = ct[off + 0];
  in[1] = ct[off + 1];
  in[2] = ct[off + 2];
  in[3] = ct[off + 3];

  twofish256_decrypt (sk, lk, in, out);

  if (pos == 0)
  {
    out[0] ^= iv[0];
    out[1] ^= iv[1];
    out[2] ^= iv[2];
    out[3] ^= iv[3];
  }
  else
  {
    out[0] ^= ct[off - 4];
    out[1] ^= ct[off - 3];
    out[2] ^= ct[off - 2];
    out[3] ^= ct[off - 1];
  }
}

DECLSPEC u32 uber_byte (PRIVATE_AS const u32 *block, const u32 pos)
{
  const u32 c = (block[pos / 4] >> ((pos & 3) * 8)) & 0xff;

  return c;
}

KERNEL_FQ KERNEL_FA void m51100_init (KERN_ATTR_TMPS_ESALT (uber_tmp_t, uber_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  u32 utf16[UBER_UTF16_WORDS];

  const int units = uber_utf16 (utf16, pws[gid].i, pws[gid].pw_len);

  const u32 zero[5] = { 0 };

  u32 key1[5];

  uber_kdf_first (key1, 1, salt_bufs[SALT_POS_HOST].salt_buf, utf16, units, zero, 0);

  for (u32 i = 0; i < 5; i++)
  {
    tmps[gid].key1[i] = key1[i];
    tmps[gid].key2[i] = 0;
  }
}

KERNEL_FQ KERNEL_FA void m51100_loop (KERN_ATTR_TMPS_ESALT (uber_tmp_t, uber_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x key1[5];

  key1[0] = packv (tmps, key1, gid, 0);
  key1[1] = packv (tmps, key1, gid, 1);
  key1[2] = packv (tmps, key1, gid, 2);
  key1[3] = packv (tmps, key1, gid, 3);
  key1[4] = packv (tmps, key1, gid, 4);

  uber_sha1_iterate_V (key1, LOOP_CNT);

  unpackv (tmps, key1, gid, 0, key1[0]);
  unpackv (tmps, key1, gid, 1, key1[1]);
  unpackv (tmps, key1, gid, 2, key1[2]);
  unpackv (tmps, key1, gid, 3, key1[3]);
  unpackv (tmps, key1, gid, 4, key1[4]);
}

KERNEL_FQ KERNEL_FA void m51100_init2 (KERN_ATTR_TMPS_ESALT (uber_tmp_t, uber_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  // the second key block starts from S and P adjusted by the finished first one

  u32 key1[5];

  for (u32 i = 0; i < 5; i++) key1[i] = tmps[gid].key1[i];

  u32 utf16[UBER_UTF16_WORDS];

  const int units = uber_utf16 (utf16, pws[gid].i, pws[gid].pw_len);

  u32 key2[5];

  uber_kdf_first (key2, 1, salt_bufs[SALT_POS_HOST].salt_buf, utf16, units, key1, 1);

  for (u32 i = 0; i < 5; i++) tmps[gid].key2[i] = key2[i];
}

KERNEL_FQ KERNEL_FA void m51100_loop2 (KERN_ATTR_TMPS_ESALT (uber_tmp_t, uber_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x key2[5];

  key2[0] = packv (tmps, key2, gid, 0);
  key2[1] = packv (tmps, key2, gid, 1);
  key2[2] = packv (tmps, key2, gid, 2);
  key2[3] = packv (tmps, key2, gid, 3);
  key2[4] = packv (tmps, key2, gid, 4);

  uber_sha1_iterate_V (key2, LOOP_CNT);

  unpackv (tmps, key2, gid, 0, key2[0]);
  unpackv (tmps, key2, gid, 1, key2[1]);
  unpackv (tmps, key2, gid, 2, key2[2]);
  unpackv (tmps, key2, gid, 3, key2[3]);
  unpackv (tmps, key2, gid, 4, key2[4]);
}

KERNEL_FQ KERNEL_FA void m51100_comp (KERN_ATTR_TMPS_ESALT (uber_tmp_t, uber_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  u32 ukey[8];

  ukey[0] = hc_swap32_S (tmps[gid].key1[0]);
  ukey[1] = hc_swap32_S (tmps[gid].key1[1]);
  ukey[2] = hc_swap32_S (tmps[gid].key1[2]);
  ukey[3] = hc_swap32_S (tmps[gid].key1[3]);
  ukey[4] = hc_swap32_S (tmps[gid].key1[4]);
  ukey[5] = hc_swap32_S (tmps[gid].key2[0]);
  ukey[6] = hc_swap32_S (tmps[gid].key2[1]);
  ukey[7] = hc_swap32_S (tmps[gid].key2[2]);

  u32 sk[4];
  u32 lk[40];

  twofish256_set_key (sk, lk, ukey);

  // Only the first block needs the IV, and the IV takes a third chain of iterations. It is derived
  // here, for the few candidates that pass the cheap rejects, and once for all digests of the salt.

  u32 iv[5] = { 0 };

  bool have_iv = false;

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    GLOBAL_AS const uber_t *uber = &esalt_bufs[final_hash_pos];

    const u32 ct_len = uber->ct_len;

    // The first reject is the padding. The module takes no line below two blocks, so neither this
    // block nor the one with the end marker is the first.

    u32 block[4];

    uber_decrypt (block, uber->ct, (ct_len / 16) - 1, iv, sk, lk);

    const u32 pad = block[3] >> 24;

    if (pad ==  0) continue;
    if (pad >  16) continue;

    u32 diff = 0;

    for (u32 i = 16 - pad; i < 16; i++) diff |= uber_byte (block, i) ^ pad;

    if (diff != 0) continue;

    // The second reject is the end marker, the zero byte behind the last entry

    if ((pad + 20 + UBER_BODY_EMPTY) > ct_len) continue;

    const u32 body_len = ct_len - pad - 20;

    if (body_len != UBER_BODY_EMPTY)
    {
      if (body_len < UBER_BODY_MIN) continue;

      const u32 marker_pos = body_len - 1;

      uber_decrypt (block, uber->ct, marker_pos / 16, iv, sk, lk);

      if (uber_byte (block, marker_pos & 15) != 0) continue;
    }

    if (have_iv == false)
    {
      u32 utf16[UBER_UTF16_WORDS];

      const int units = uber_utf16 (utf16, pws[gid].i, pws[gid].pw_len);

      // init derived the key of the empty password for a candidate that is not UTF-8

      if (units == -1) return;

      const u32 zero[5] = { 0 };

      uber_kdf_first (iv, 2, salt_bufs[SALT_POS_HOST].salt_buf, utf16, units, zero, 0);

      uber_sha1_iterate_S (iv, salt_bufs[SALT_POS_HOST].salt_iter);

      for (u32 i = 0; i < 4; i++) iv[i] = hc_swap32_S (iv[i]);

      have_iv = true;
    }

    sha1_ctx_t ctx;

    sha1_init (&ctx);

    for (u32 pos = 0; pos < body_len; pos += 64)
    {
      const u32 left = body_len - pos;

      u32 w[16] = { 0 };

      for (u32 i = 0; i < 16; i += 4)
      {
        if ((i * 4) >= left) break;

        uber_decrypt (block, uber->ct, (pos / 16) + (i / 4), iv, sk, lk);

        w[i + 0] = hc_swap32_S (block[0]);
        w[i + 1] = hc_swap32_S (block[1]);
        w[i + 2] = hc_swap32_S (block[2]);
        w[i + 3] = hc_swap32_S (block[3]);
      }

      // sha1_update_64 () needs zeros behind the data

      for (u32 i = left; i < 64; i++) w[i / 4] &= ~(0xffu << (24 - ((i & 3) * 8)));

      u32 w0[4];
      u32 w1[4];
      u32 w2[4];
      u32 w3[4];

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

      sha1_update_64 (&ctx, w0, w1, w2, w3, (left >= 64) ? 64 : left);
    }

    sha1_final (&ctx);

    // the stored SHA1 follows the body at any byte position, over two or three blocks

    u32 stored[5] = { 0 };

    for (u32 i = 0; i < 20; i++)
    {
      const u32 pos = body_len + i;

      if ((i == 0) || ((pos & 15) == 0)) uber_decrypt (block, uber->ct, pos / 16, iv, sk, lk);

      stored[i / 4] |= uber_byte (block, pos & 15) << (24 - ((i & 3) * 8));
    }

    if (ctx.h[0] != stored[0]) continue;
    if (ctx.h[1] != stored[1]) continue;
    if (ctx.h[2] != stored[2]) continue;
    if (ctx.h[3] != stored[3]) continue;
    if (ctx.h[4] != stored[4]) continue;

    if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
    }
  }
}
