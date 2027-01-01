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
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#include M2S(INCLUDE_PATH/inc_cipher_twofish.cl)
#include M2S(INCLUDE_PATH/inc_cipher_cast.cl)
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

#define PGPDISK_ALG_CAST5   3
#define PGPDISK_ALG_TWOFISH 4

// word position in salt_buf, behind the salt

#define PGPDISK_SALT_ALG 4

// Each SHA1 of the KDF runs over the salt and then one unit per iteration. A unit is the start of
// another SHA1, as long as the key part it makes, and the low byte of the iteration number. CAST5
// has a key of 16 bytes and takes 8 bytes of salt. The other ciphers have a key of 32 bytes, made
// in two parts, and take 16 bytes of salt.

#define PGPDISK_UNIT_CAST5  17
#define PGPDISK_UNIT_FIRST  21
#define PGPDISK_UNIT_SECOND 13

#define PGPDISK_SALT_LEN_CAST5 8
#define PGPDISK_SALT_LEN       16

// s is the message block that comes next, with zeros in place of the iteration numbers

typedef struct pgpdisk_tmp
{
  u32 h[5];
  u32 s[16];

  u32 key1[5];

} pgpdisk_tmp_t;

// The iteration number in the message word that starts at byte pos of unit cnt

DECLSPEC u32 pgpdisk_counter (const u32 unit, const u32 pos, const u32 cnt)
{
  const u32 dist = unit - 1 - pos;

  if (dist >= 4) return 0;

  const u32 r = (cnt & 0xff) << (24 - (dist * 8));

  return r;
}

// Number of bytes from a unit start to the start of a block. The 256 units on top keep it positive
// in the first block and do not change the low byte of the unit number.

DECLSPEC u32 pgpdisk_offset (const u32 unit, const u32 salt_len, const u32 block)
{
  const u32 off = (block * 64) + (unit * 256) - salt_len;

  return off;
}

// All units are one byte longer than a multiple of 4. The word one unit back is therefore always
// spread over two words in the same way, whatever the position.

DECLSPEC void pgpdisk_next_S (PRIVATE_AS u32 *s, const u32 unit)
{
  const u32 back = (unit + 3) / 4;

  for (u32 i = 0; i < 16; i++) s[i] = (s[(i - back + 0) & 15] << 24) | (s[(i - back + 1) & 15] >> 8);
}

DECLSPEC void pgpdisk_message_S (PRIVATE_AS u32 *w, PRIVATE_AS const u32 *s, GLOBAL_AS const u32 *salt, const u32 unit, const u32 salt_len, const u32 block)
{
  const u32 off = pgpdisk_offset (unit, salt_len, block);

  u32 pos = off % unit;
  u32 cnt = off / unit;

  for (u32 i = 0; i < 16; i++)
  {
    w[i] = s[i] | pgpdisk_counter (unit, pos, cnt);

    pos += 4;

    if (pos >= unit)
    {
      pos -= unit;
      cnt += 1;
    }
  }

  if (block > 0) return;

  const u32 salt_words = salt_len / 4;

  for (u32 i = 0; i < salt_words; i++) w[i] = salt[i];
}

// SHA1 over the first part of the key, if there is one, and the password

DECLSPEC void pgpdisk_password (PRIVATE_AS u32 *digest, GLOBAL_AS const u32 *pw, const u32 pw_len, PRIVATE_AS const u32 *key1, const u32 key1_len)
{
  sha1_ctx_t ctx;

  sha1_init (&ctx);

  if (key1_len > 0)
  {
    u32 w[16] = { 0 };

    for (u32 i = 0; i < 5; i++) w[i] = key1[i];

    sha1_update (&ctx, w, key1_len);
  }

  sha1_update_global_swap (&ctx, pw, pw_len);

  sha1_final (&ctx);

  for (u32 i = 0; i < 5; i++) digest[i] = ctx.h[i];
}

// Starts a chain. The first block holds the salt and is hashed here if the message fills it.

DECLSPEC void pgpdisk_chain_init (PRIVATE_AS u32 *h, PRIVATE_AS u32 *s, PRIVATE_AS const u32 *digest, GLOBAL_AS const u32 *salt, const u32 unit, const u32 salt_len, const u32 iter)
{
  h[0] = SHA1M_A;
  h[1] = SHA1M_B;
  h[2] = SHA1M_C;
  h[3] = SHA1M_D;
  h[4] = SHA1M_E;

  // as if units came before the first block as well, so that the next one follows from it

  u32 pos = pgpdisk_offset (unit, salt_len, 0) % unit;

  for (u32 i = 0; i < 16; i++)
  {
    u32 v = 0;

    for (u32 j = 0; j < 4; j++)
    {
      const u32 c = (pos == (unit - 1)) ? 0 : (digest[pos / 4] >> (24 - ((pos & 3) * 8))) & 0xff;

      v = (v << 8) | c;

      pos = ((pos + 1) == unit) ? 0 : (pos + 1);
    }

    s[i] = v;
  }

  if ((salt_len + (unit * iter)) < 64) return;

  u32 w[16];

  pgpdisk_message_S (w, s, salt, unit, salt_len, 0);

  sha1_transform (&w[0], &w[4], &w[8], &w[12], h);

  pgpdisk_next_S (s, unit);
}

// Hashes what is left behind the last full block

DECLSPEC void pgpdisk_chain_final (PRIVATE_AS u32 *h, PRIVATE_AS const u32 *s, GLOBAL_AS const u32 *salt, const u32 unit, const u32 salt_len, const u32 iter)
{
  const u32 total = salt_len + (unit * iter);

  const u32 left = total & 63;

  u32 w[16];

  pgpdisk_message_S (w, s, salt, unit, salt_len, total / 64);

  const u32 last = left / 4;

  const u32 bits = (left & 3) * 8;

  w[last] = (w[last] & ~(0xffffffff >> bits)) | (0x80000000 >> bits);

  for (u32 i = last + 1; i < 16; i++) w[i] = 0;

  if (left >= 56)
  {
    sha1_transform (&w[0], &w[4], &w[8], &w[12], h);

    for (u32 i = 0; i < 16; i++) w[i] = 0;
  }

  w[15] = total * 8;

  sha1_transform (&w[0], &w[4], &w[8], &w[12], h);
}

// The full blocks that end within these iterations. The launches of one chain join up this way. The
// first block is left out because init has done it.

DECLSPEC void pgpdisk_chain_loop (PRIVATE_AS u32x *h, PRIVATE_AS u32x *s, const u32 unit, const u32 salt_len, const u32 loop_pos, const u32 loop_cnt)
{
  const u32 back = (unit + 3) / 4;

  const u32 block_first = (salt_len + (unit * loop_pos)) / 64;

  const u32 block_pos = (block_first == 0) ? 1 : block_first;
  const u32 block_end = (salt_len + (unit * (loop_pos + loop_cnt))) / 64;

  const u32 off = pgpdisk_offset (unit, salt_len, block_pos);

  u32 pos = off % unit;
  u32 cnt = off / unit;

  for (u32 block = block_pos; block < block_end; block++)
  {
    u32x w[16];

    #ifdef _unroll
    #pragma unroll
    #endif
    for (u32 i = 0; i < 16; i++)
    {
      w[i] = s[i] | pgpdisk_counter (unit, pos, cnt);

      pos += 4;

      if (pos >= unit)
      {
        pos -= unit;
        cnt += 1;
      }
    }

    sha1_transform_vector (&w[0], &w[4], &w[8], &w[12], h);

    #ifdef _unroll
    #pragma unroll
    #endif
    for (u32 i = 0; i < 16; i++) s[i] = (s[(i - back + 0) & 15] << 24) | (s[(i - back + 1) & 15] >> 8);
  }
}

KERNEL_FQ KERNEL_FA void m51800_init (KERN_ATTR_TMPS (pgpdisk_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const bool is_cast5 = (salt_bufs[SALT_POS_HOST].salt_buf[PGPDISK_SALT_ALG] == PGPDISK_ALG_CAST5);

  const u32 unit     = (is_cast5 == true) ? PGPDISK_UNIT_CAST5     : PGPDISK_UNIT_FIRST;
  const u32 salt_len = (is_cast5 == true) ? PGPDISK_SALT_LEN_CAST5 : PGPDISK_SALT_LEN;

  const u32 key1[5] = { 0 };

  u32 digest[5];

  pgpdisk_password (digest, pws[gid].i, pws[gid].pw_len, key1, 0);

  u32 h[5];
  u32 s[16];

  pgpdisk_chain_init (h, s, digest, salt_bufs[SALT_POS_HOST].salt_buf, unit, salt_len, salt_bufs[SALT_POS_HOST].salt_iter);

  for (u32 i = 0; i <  5; i++) tmps[gid].h[i]    = h[i];
  for (u32 i = 0; i < 16; i++) tmps[gid].s[i]    = s[i];
  for (u32 i = 0; i <  5; i++) tmps[gid].key1[i] = 0;
}

KERNEL_FQ KERNEL_FA void m51800_loop (KERN_ATTR_TMPS (pgpdisk_tmp_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x h[5];
  u32x s[16];

  for (u32 i = 0; i <  5; i++) h[i] = packv (tmps, h, gid, i);
  for (u32 i = 0; i < 16; i++) s[i] = packv (tmps, s, gid, i);

  // The cipher is the same in all lanes. An association attack has one salt per candidate, but it
  // refuses mixed iteration counts, and only CAST5 has no second loop.

  if (salt_bufs[SALT_POS_HOST].salt_buf[PGPDISK_SALT_ALG] == PGPDISK_ALG_CAST5)
  {
    pgpdisk_chain_loop (h, s, PGPDISK_UNIT_CAST5, PGPDISK_SALT_LEN_CAST5, LOOP_POS, LOOP_CNT);
  }
  else
  {
    pgpdisk_chain_loop (h, s, PGPDISK_UNIT_FIRST, PGPDISK_SALT_LEN, LOOP_POS, LOOP_CNT);
  }

  // unpackv () is several statements

  for (u32 i = 0; i < 5; i++)
  {
    unpackv (tmps, h, gid, i, h[i]);
  }

  for (u32 i = 0; i < 16; i++)
  {
    unpackv (tmps, s, gid, i, s[i]);
  }
}

KERNEL_FQ KERNEL_FA void m51800_init2 (KERN_ATTR_TMPS (pgpdisk_tmp_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const bool is_cast5 = (salt_bufs[SALT_POS_HOST].salt_buf[PGPDISK_SALT_ALG] == PGPDISK_ALG_CAST5);

  const u32 unit     = (is_cast5 == true) ? PGPDISK_UNIT_CAST5     : PGPDISK_UNIT_FIRST;
  const u32 salt_len = (is_cast5 == true) ? PGPDISK_SALT_LEN_CAST5 : PGPDISK_SALT_LEN;

  const u32 iter = salt_bufs[SALT_POS_HOST].salt_iter;

  u32 key1[5];
  u32 s[16];

  for (u32 i = 0; i <  5; i++) key1[i] = tmps[gid].h[i];
  for (u32 i = 0; i < 16; i++) s[i]    = tmps[gid].s[i];

  pgpdisk_chain_final (key1, s, salt_bufs[SALT_POS_HOST].salt_buf, unit, salt_len, iter);

  for (u32 i = 0; i < 5; i++) tmps[gid].key1[i] = key1[i];

  if (is_cast5 == true) return;

  u32 digest[5];

  pgpdisk_password (digest, pws[gid].i, pws[gid].pw_len, key1, 20);

  u32 h[5];

  pgpdisk_chain_init (h, s, digest, salt_bufs[SALT_POS_HOST].salt_buf, PGPDISK_UNIT_SECOND, PGPDISK_SALT_LEN, iter);

  for (u32 i = 0; i <  5; i++) tmps[gid].h[i] = h[i];
  for (u32 i = 0; i < 16; i++) tmps[gid].s[i] = s[i];
}

KERNEL_FQ KERNEL_FA void m51800_loop2 (KERN_ATTR_TMPS (pgpdisk_tmp_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x h[5];
  u32x s[16];

  for (u32 i = 0; i <  5; i++) h[i] = packv (tmps, h, gid, i);
  for (u32 i = 0; i < 16; i++) s[i] = packv (tmps, s, gid, i);

  pgpdisk_chain_loop (h, s, PGPDISK_UNIT_SECOND, PGPDISK_SALT_LEN, LOOP_POS, LOOP_CNT);

  // unpackv () is several statements

  for (u32 i = 0; i < 5; i++)
  {
    unpackv (tmps, h, gid, i, h[i]);
  }

  for (u32 i = 0; i < 16; i++)
  {
    unpackv (tmps, s, gid, i, s[i]);
  }
}

KERNEL_FQ KERNEL_FA void m51800_comp (KERN_ATTR_TMPS (pgpdisk_tmp_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * aes and cast shared
   */

  #ifdef REAL_SHM

  LOCAL_VK u32 s_te0[256];
  LOCAL_VK u32 s_te1[256];
  LOCAL_VK u32 s_te2[256];
  LOCAL_VK u32 s_te3[256];
  LOCAL_VK u32 s_te4[256];

  LOCAL_VK u32 s_S[8][256];

  for (u32 i = lid; i < 256; i += lsz)
  {
    s_te0[i] = te0[i];
    s_te1[i] = te1[i];
    s_te2[i] = te2[i];
    s_te3[i] = te3[i];
    s_te4[i] = te4[i];

    s_S[0][i] = S[0][i];
    s_S[1][i] = S[1][i];
    s_S[2][i] = S[2][i];
    s_S[3][i] = S[3][i];
    s_S[4][i] = S[4][i];
    s_S[5][i] = S[5][i];
    s_S[6][i] = S[6][i];
    s_S[7][i] = S[7][i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_te0 = te0;
  CONSTANT_AS u32a *s_te1 = te1;
  CONSTANT_AS u32a *s_te2 = te2;
  CONSTANT_AS u32a *s_te3 = te3;
  CONSTANT_AS u32a *s_te4 = te4;

  CONSTANT_AS u32a (*s_S)[256] = S;

  #endif

  if (gid >= GID_CNT) return;

  // The derived key encrypts its own first block, and the disk stores the result. That is 16 bytes,
  // and 8 bytes for CAST5, where the other two digest words are zero.

  const u32 alg = salt_bufs[SALT_POS_HOST].salt_buf[PGPDISK_SALT_ALG];

  u32 ukey[8];

  for (u32 i = 0; i < 5; i++) ukey[i] = tmps[gid].key1[i];

  u32 out[4] = { 0 };

  if (alg == PGPDISK_ALG_CAST5)
  {
    u8 key[16];

    for (u32 i = 0; i < 16; i++) key[i] = (u8) (ukey[i / 4] >> (24 - ((i & 3) * 8)));

    CAST_KEY ck;

    Cast5SetKey (&ck, 16, key, s_S);

    u8 block[8];

    Cast5Encrypt (key, block, &ck, s_S);

    for (u32 i = 0; i < 8; i++) out[i / 4] |= ((u32) block[i]) << (24 - ((i & 3) * 8));
  }
  else
  {
    u32 h[5];
    u32 s[16];

    for (u32 i = 0; i <  5; i++) h[i] = tmps[gid].h[i];
    for (u32 i = 0; i < 16; i++) s[i] = tmps[gid].s[i];

    pgpdisk_chain_final (h, s, salt_bufs[SALT_POS_HOST].salt_buf, PGPDISK_UNIT_SECOND, PGPDISK_SALT_LEN, salt_bufs[SALT_POS_HOST].salt_iter);

    ukey[5] = h[0];
    ukey[6] = h[1];
    ukey[7] = h[2];

    if (alg == PGPDISK_ALG_TWOFISH)
    {
      for (u32 i = 0; i < 8; i++) ukey[i] = hc_swap32_S (ukey[i]);

      u32 sk[4];
      u32 lk[40];

      twofish256_set_key (sk, lk, ukey);

      twofish256_encrypt (sk, lk, ukey, out);

      for (u32 i = 0; i < 4; i++) out[i] = hc_swap32_S (out[i]);
    }
    else
    {
      u32 ks[60];

      AES256_set_encrypt_key (ks, ukey, s_te0, s_te1, s_te2, s_te3);

      AES256_encrypt (ks, ukey, out, s_te0, s_te1, s_te2, s_te3, s_te4);
    }
  }

  const u32 r0 = out[DGST_R0];
  const u32 r1 = out[DGST_R1];
  const u32 r2 = out[DGST_R2];
  const u32 r3 = out[DGST_R3];

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
