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
#include M2S(INCLUDE_PATH/inc_cipher_des.cl)
#endif

#define SAPPSE_PW_MAX   128
#define SAPPSE_DATA_MAX 262144

#define SAPPSE_V2 1
#define SAPPSE_V4 4

// word position in salt_buf, behind the salt repeated to 64 bytes

#define SAPPSE_SALT_VERSION 16

// UTF-16 doubles an ASCII PIN, then the terminator, rounded up to SHA1 blocks

#define SAPPSE_P_BLOCKS ((((SAPPSE_PW_MAX * 2) + 2) + 63) / 64)

// the PIN with its PKCS#7 padding

#define SAPPSE_PIN_WORDS ((SAPPSE_PW_MAX + 8) / 4)

typedef struct sappse_tmp
{
  u32 key1[5];
  u32 iv[5];
  u32 key2[5];

} sappse_tmp_t;

typedef struct sappse
{
  u32 data_len;

  u32 data[SAPPSE_DATA_MAX / 4];

} sappse_t;

typedef struct sappse_des3
{
  u32 K0[16];
  u32 K1[16];
  u32 K2[16];
  u32 K3[16];
  u32 K4[16];
  u32 K5[16];

} sappse_des3_t;

// The P part of the PKCS#12 KDF: the PIN as BMPString with its terminator, repeated to a multiple
// of 64 bytes, as big-endian words. Returns the number of blocks, 0 if the PIN is too long or not
// UTF-8.

DECLSPEC u32 sappse_pin_blocks (PRIVATE_AS u32 *p, GLOBAL_AS const u32 *w, const int pw_len)
{
  // pw_max bounds the base word only, and not even that under -a 9. Rules and a second word can grow
  // the candidate past it.

  if (pw_len > SAPPSE_PW_MAX) return 0;

  u32 utf16[(SAPPSE_PW_MAX / 2) + 2] = { 0 };

  hc_enc_t hc_enc;

  hc_enc_init (&hc_enc);

  const int utf16_len = hc_enc_next_global (&hc_enc, w, pw_len, 256, utf16, sizeof (utf16));

  if (utf16_len == -1) return 0;

  // the buffer is zero behind the last unit, so the terminator is already there

  const u32 units = (utf16_len / 2) + 1;

  const u32 blocks = (units + 31) / 32;

  u32 pos = 0;

  for (u32 i = 0; i < blocks * 16; i++)
  {
    const u32 hi = (utf16[pos / 2] >> ((pos & 1) * 16)) & 0xffff;

    pos = ((pos + 1) == units) ? 0 : (pos + 1);

    const u32 lo = (utf16[pos / 2] >> ((pos & 1) * 16)) & 0xffff;

    pos = ((pos + 1) == units) ? 0 : (pos + 1);

    p[i] = (hi << 16) | (lo << 0);
  }

  return blocks;
}

// I = (I + B + 1) mod 2^512 for one 64 byte block, with B the 20 byte digest repeated to 64 bytes

DECLSPEC void sappse_adjust (PRIVATE_AS u32 *block, PRIVATE_AS const u32 *digest)
{
  u32 carry = 1;

  for (u32 i = 0; i < 16; i++)
  {
    const u32 idx = 15 - i;

    const u32 a = block[idx];
    const u32 b = digest[idx % 5];

    const u32 t = a + b;
    const u32 r = t + carry;

    carry = ((t < a) || (r < t)) ? 1 : 0;

    block[idx] = r;
  }
}

DECLSPEC void sappse_update_block (PRIVATE_AS sha1_ctx_t *ctx, PRIVATE_AS const u32 *block, const int len)
{
  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = block[ 0];
  w0[1] = block[ 1];
  w0[2] = block[ 2];
  w0[3] = block[ 3];
  w1[0] = block[ 4];
  w1[1] = block[ 5];
  w1[2] = block[ 6];
  w1[3] = block[ 7];
  w2[0] = block[ 8];
  w2[1] = block[ 9];
  w2[2] = block[10];
  w2[3] = block[11];
  w3[0] = block[12];
  w3[1] = block[13];
  w3[2] = block[14];
  w3[3] = block[15];

  sha1_update_64 (ctx, w0, w1, w2, w3, len);
}

// the first SHA1 of one KDF output block, SHA1 (D || S || P)

DECLSPEC void sappse_kdf_first (PRIVATE_AS u32 *digest, const u32 id, PRIVATE_AS const u32 *s, PRIVATE_AS const u32 *p, const u32 p_blocks)
{
  u32 d[16];

  for (u32 i = 0; i < 16; i++) d[i] = id * 0x01010101;

  sha1_ctx_t ctx;

  sha1_init (&ctx);

  sappse_update_block (&ctx, d, 64);
  sappse_update_block (&ctx, s, 64);

  for (u32 i = 0; i < p_blocks; i++) sappse_update_block (&ctx, &p[i * 16], 64);

  sha1_final (&ctx);

  digest[0] = ctx.h[0];
  digest[1] = ctx.h[1];
  digest[2] = ctx.h[2];
  digest[3] = ctx.h[3];
  digest[4] = ctx.h[4];
}

DECLSPEC void sappse_sha1_iterate (PRIVATE_AS u32x *digest, const u32 cnt)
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

DECLSPEC void sappse_des3_encrypt (PRIVATE_AS u32 *out, PRIVATE_AS const u32 *in, PRIVATE_AS const sappse_des3_t *ks, SHM_TYPE u32 (*s_SPtrans)[64])
{
  u32 p1[2];
  u32 p2[2];

  _des_crypt_encrypt (p1,  in, ks->K0, ks->K1, s_SPtrans);
  _des_crypt_decrypt (p2,  p1, ks->K2, ks->K3, s_SPtrans);
  _des_crypt_encrypt (out, p2, ks->K4, ks->K5, s_SPtrans);
}

// CBC decryption of the block at word position pos

DECLSPEC void sappse_cbc_decrypt (PRIVATE_AS u32 *out, GLOBAL_AS const u32 *ct, const u32 pos, PRIVATE_AS const u32 *iv, PRIVATE_AS const sappse_des3_t *ks, SHM_TYPE u32 (*s_SPtrans)[64])
{
  u32 in[2];

  in[0] = ct[pos + 0];
  in[1] = ct[pos + 1];

  u32 p1[2];
  u32 p2[2];

  _des_crypt_decrypt (p1,  in, ks->K4, ks->K5, s_SPtrans);
  _des_crypt_encrypt (p2,  p1, ks->K2, ks->K3, s_SPtrans);
  _des_crypt_decrypt (out, p2, ks->K0, ks->K1, s_SPtrans);

  const u32 prev0 = (pos == 0) ? iv[0] : ct[pos - 2];
  const u32 prev1 = (pos == 0) ? iv[1] : ct[pos - 1];

  out[0] ^= prev0;
  out[1] ^= prev1;
}

// PKCS#7 padding length of the last block, 0 if the padding is invalid

DECLSPEC u32 sappse_padding (PRIVATE_AS const u32 *block)
{
  const u32 pad = block[1] >> 24;

  if (pad == 0) return 0;
  if (pad >  8) return 0;

  for (u32 i = 8 - pad; i < 8; i++)
  {
    const u32 c = (block[i / 4] >> ((i & 3) * 8)) & 0xff;

    if (c != pad) return 0;
  }

  return pad;
}

KERNEL_FQ KERNEL_FA void m50900_init (KERN_ATTR_TMPS_ESALT (sappse_tmp_t, sappse_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  u32 s[16];

  for (u32 i = 0; i < 16; i++) s[i] = salt_bufs[SALT_POS_HOST].salt_buf[i];

  u32 p[SAPPSE_P_BLOCKS * 16];

  const u32 p_blocks = sappse_pin_blocks (p, pws[gid].i, pws[gid].pw_len);

  // PKCS#12 KDF, ID 1 is the key and ID 2 the IV

  u32 key1[5];
  u32 iv[5];

  sappse_kdf_first (key1, 1, s, p, p_blocks);
  sappse_kdf_first (iv,   2, s, p, p_blocks);

  for (u32 i = 0; i < 5; i++)
  {
    tmps[gid].key1[i] = key1[i];
    tmps[gid].iv[i]   = iv[i];
    tmps[gid].key2[i] = 0;
  }
}

KERNEL_FQ KERNEL_FA void m50900_loop (KERN_ATTR_TMPS_ESALT (sappse_tmp_t, sappse_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x key1[5];
  u32x iv[5];

  key1[0] = packv (tmps, key1, gid, 0);
  key1[1] = packv (tmps, key1, gid, 1);
  key1[2] = packv (tmps, key1, gid, 2);
  key1[3] = packv (tmps, key1, gid, 3);
  key1[4] = packv (tmps, key1, gid, 4);

  iv[0] = packv (tmps, iv, gid, 0);
  iv[1] = packv (tmps, iv, gid, 1);
  iv[2] = packv (tmps, iv, gid, 2);
  iv[3] = packv (tmps, iv, gid, 3);
  iv[4] = packv (tmps, iv, gid, 4);

  sappse_sha1_iterate (key1, LOOP_CNT);
  sappse_sha1_iterate (iv,   LOOP_CNT);

  unpackv (tmps, key1, gid, 0, key1[0]);
  unpackv (tmps, key1, gid, 1, key1[1]);
  unpackv (tmps, key1, gid, 2, key1[2]);
  unpackv (tmps, key1, gid, 3, key1[3]);
  unpackv (tmps, key1, gid, 4, key1[4]);

  unpackv (tmps, iv, gid, 0, iv[0]);
  unpackv (tmps, iv, gid, 1, iv[1]);
  unpackv (tmps, iv, gid, 2, iv[2]);
  unpackv (tmps, iv, gid, 3, iv[3]);
  unpackv (tmps, iv, gid, 4, iv[4]);
}

KERNEL_FQ KERNEL_FA void m50900_init2 (KERN_ATTR_TMPS_ESALT (sappse_tmp_t, sappse_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  // the second key block starts from S and P adjusted by the finished first one

  u32 key1[5];

  for (u32 i = 0; i < 5; i++) key1[i] = tmps[gid].key1[i];

  u32 s[16];

  for (u32 i = 0; i < 16; i++) s[i] = salt_bufs[SALT_POS_HOST].salt_buf[i];

  u32 p[SAPPSE_P_BLOCKS * 16];

  const u32 p_blocks = sappse_pin_blocks (p, pws[gid].i, pws[gid].pw_len);

  sappse_adjust (s, key1);

  for (u32 i = 0; i < p_blocks; i++) sappse_adjust (&p[i * 16], key1);

  u32 key2[5];

  sappse_kdf_first (key2, 1, s, p, p_blocks);

  for (u32 i = 0; i < 5; i++) tmps[gid].key2[i] = key2[i];
}

KERNEL_FQ KERNEL_FA void m50900_loop2 (KERN_ATTR_TMPS_ESALT (sappse_tmp_t, sappse_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x key2[5];

  key2[0] = packv (tmps, key2, gid, 0);
  key2[1] = packv (tmps, key2, gid, 1);
  key2[2] = packv (tmps, key2, gid, 2);
  key2[3] = packv (tmps, key2, gid, 3);
  key2[4] = packv (tmps, key2, gid, 4);

  sappse_sha1_iterate (key2, LOOP_CNT);

  unpackv (tmps, key2, gid, 0, key2[0]);
  unpackv (tmps, key2, gid, 1, key2[1]);
  unpackv (tmps, key2, gid, 2, key2[2]);
  unpackv (tmps, key2, gid, 3, key2[3]);
  unpackv (tmps, key2, gid, 4, key2[4]);
}

KERNEL_FQ KERNEL_FA void m50900_comp (KERN_ATTR_TMPS_ESALT (sappse_tmp_t, sappse_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * des shared
   */

  #ifdef REAL_SHM

  LOCAL_VK u32 s_SPtrans[8][64];
  LOCAL_VK u32 s_skb[8][64];

  for (u32 i = lid; i < 64; i += lsz)
  {
    s_SPtrans[0][i] = c_SPtrans[0][i];
    s_SPtrans[1][i] = c_SPtrans[1][i];
    s_SPtrans[2][i] = c_SPtrans[2][i];
    s_SPtrans[3][i] = c_SPtrans[3][i];
    s_SPtrans[4][i] = c_SPtrans[4][i];
    s_SPtrans[5][i] = c_SPtrans[5][i];
    s_SPtrans[6][i] = c_SPtrans[6][i];
    s_SPtrans[7][i] = c_SPtrans[7][i];

    s_skb[0][i] = c_skb[0][i];
    s_skb[1][i] = c_skb[1][i];
    s_skb[2][i] = c_skb[2][i];
    s_skb[3][i] = c_skb[3][i];
    s_skb[4][i] = c_skb[4][i];
    s_skb[5][i] = c_skb[5][i];
    s_skb[6][i] = c_skb[6][i];
    s_skb[7][i] = c_skb[7][i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a (*s_SPtrans)[64] = c_SPtrans;
  CONSTANT_AS u32a (*s_skb)[64]     = c_skb;

  #endif

  if (gid >= GID_CNT) return;

  // init derived no key for a candidate above the maximum

  if (pws[gid].pw_len > SAPPSE_PW_MAX) return;

  // the 24 byte key takes one word of the second block

  u32 ukey[6];

  ukey[0] = hc_swap32_S (tmps[gid].key1[0]);
  ukey[1] = hc_swap32_S (tmps[gid].key1[1]);
  ukey[2] = hc_swap32_S (tmps[gid].key1[2]);
  ukey[3] = hc_swap32_S (tmps[gid].key1[3]);
  ukey[4] = hc_swap32_S (tmps[gid].key1[4]);
  ukey[5] = hc_swap32_S (tmps[gid].key2[0]);

  u32 iv[2];

  iv[0] = hc_swap32_S (tmps[gid].iv[0]);
  iv[1] = hc_swap32_S (tmps[gid].iv[1]);

  sappse_des3_t ks;

  _des_crypt_keysetup (ukey[0], ukey[1], ks.K0, ks.K1, s_skb);
  _des_crypt_keysetup (ukey[2], ukey[3], ks.K2, ks.K3, s_skb);
  _des_crypt_keysetup (ukey[4], ukey[5], ks.K4, ks.K5, s_skb);

  if (salt_bufs[SALT_POS_HOST].salt_buf[SAPPSE_SALT_VERSION] == SAPPSE_V2)
  {
    // version 2 stores the PIN encrypted under its own key

    const int pw_len = pws[gid].pw_len;

    const u32 pin_len = ((pw_len / 8) + 1) * 8;

    u32 pin[SAPPSE_PIN_WORDS];

    for (u32 i = 0; i < pin_len / 4; i++) pin[i] = hc_bounded_word_global_le_S (pws[gid].i, i, pw_len - (int) (i * 4));

    const u32 pad = pin_len - pw_len;

    for (u32 i = pw_len; i < pin_len; i++) pin[i / 4] |= pad << ((i & 3) * 8);

    u32 enc[SAPPSE_PIN_WORDS] = { 0 };

    u32 prev[2];

    prev[0] = iv[0];
    prev[1] = iv[1];

    for (u32 i = 0; i < pin_len / 4; i += 2)
    {
      u32 in[2];

      in[0] = pin[i + 0] ^ prev[0];
      in[1] = pin[i + 1] ^ prev[1];

      sappse_des3_encrypt (prev, in, &ks, s_SPtrans);

      enc[i + 0] = prev[0];
      enc[i + 1] = prev[1];
    }

    for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
    {
      const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

      if (enc[0] != digests_buf[final_hash_pos].digest_buf[DGST_R0]) continue;
      if (enc[1] != digests_buf[final_hash_pos].digest_buf[DGST_R1]) continue;
      if (enc[2] != digests_buf[final_hash_pos].digest_buf[DGST_R2]) continue;
      if (enc[3] != digests_buf[final_hash_pos].digest_buf[DGST_R3]) continue;

      GLOBAL_AS const sappse_t *sappse = &esalt_bufs[final_hash_pos];

      if (sappse->data_len != pin_len) continue;

      // the digest holds the first 16 bytes only

      u32 diff = 0;

      for (u32 i = 4; i < pin_len / 4; i++) diff |= enc[i] ^ sappse->data[i];

      if (diff != 0) continue;

      if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
      {
        mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
      }
    }

    return;
  }

  // version 4 stores the SHA1 of the decrypted content

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    GLOBAL_AS const sappse_t *sappse = &esalt_bufs[final_hash_pos];

    const u32 ct_words = sappse->data_len / 4;

    u32 dec[2];

    // two cheap rejects before the whole content: the padding, then the DER SEQUENCE tag

    sappse_cbc_decrypt (dec, sappse->data, ct_words - 2, iv, &ks, s_SPtrans);

    const u32 pad = sappse_padding (dec);

    if (pad == 0) continue;

    sappse_cbc_decrypt (dec, sappse->data, 0, iv, &ks, s_SPtrans);

    if ((dec[0] & 0xff) != 0x30) continue;

    const u32 pt_len = sappse->data_len - pad;

    sha1_ctx_t ctx;

    sha1_init (&ctx);

    for (u32 pos = 0; pos < pt_len; pos += 64)
    {
      u32 w[16] = { 0 };

      for (u32 i = 0; i < 16; i += 2)
      {
        const u32 idx = (pos / 4) + i;

        if (idx >= ct_words) break;

        sappse_cbc_decrypt (dec, sappse->data, idx, iv, &ks, s_SPtrans);

        // sha1_update_64 () needs zeros behind the data

        if ((idx + 2) == ct_words)
        {
          const u32 keep = 8 - pad;

          dec[0] = (keep >= 4) ? dec[0] : (dec[0] & ((1u << (keep * 8)) - 1));
          dec[1] = (keep >= 4) ? (dec[1] & ((1u << ((keep - 4) * 8)) - 1)) : 0;
        }

        w[i + 0] = hc_swap32_S (dec[0]);
        w[i + 1] = hc_swap32_S (dec[1]);
      }

      const u32 left = pt_len - pos;

      sappse_update_block (&ctx, w, (left >= 64) ? 64 : left);
    }

    sha1_final (&ctx);

    if (ctx.h[0] != digests_buf[final_hash_pos].digest_buf[DGST_R0]) continue;
    if (ctx.h[1] != digests_buf[final_hash_pos].digest_buf[DGST_R1]) continue;
    if (ctx.h[2] != digests_buf[final_hash_pos].digest_buf[DGST_R2]) continue;
    if (ctx.h[3] != digests_buf[final_hash_pos].digest_buf[DGST_R3]) continue;

    // the host sorts and deduplicates on four words only, SHA1 has five

    if (ctx.h[4] != digests_buf[final_hash_pos].digest_buf[4]) continue;

    if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
    }
  }
}
