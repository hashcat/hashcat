/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// RAR 2.0: a 32 round block cipher over 16 byte blocks, with a substitution table shuffled by the
// password and a key that moves on with every ciphertext block.
//
// Shuffling the table is what a candidate costs, and it is done here. A stored entry small enough
// to sit in the esalt is decrypted and its CRC32 compared here as well. Anything else, a
// compressed or a larger entry, goes to the host hook with the key and the table, where it is
// decrypted and unpacked.

// The cipher and its key setup are written from the format as
// https://github.com/bitplane/rar-research describes it (RAR15_40_FORMAT_SPECIFICATION.md section
// 14.4).

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_checksum_crc.cl)
#endif

// The room of the run for the stored entry, which the module passes. 262144 is the most it gives.

#ifndef RAR1520_KERNEL_DATA
#define RAR1520_KERNEL_DATA 262144
#endif

// The most threads a work group may have, each with a table of its own in shared memory.

#define RAR20_GROUP_THREADS 64

typedef struct rar20_tmp
{
  u32 key[4];
  u8  subst[256];

} rar20_tmp_t;

typedef struct rar20_hook
{
  u32 key[4];

  u32 hook_success;

  u8  subst[256];

} rar20_hook_t;

typedef struct rar1520
{
  u32 version;
  u32 method;
  u32 crc32;
  u32 unpack_size;
  u32 data_len;
  u32 in_kernel;
  u32 stream_crc32;

  u32 data[RAR1520_KERNEL_DATA / 4];

} rar1520_t;

// The table every key starts from, before the password shuffles it.

CONSTANT_VK u8a rar20_sbox_start[256] =
{
  215,  19, 149,  35,  73, 197, 192, 205, 249,  28,  16, 119,  48, 221,   2,  42,
  232,   1, 177, 233,  14,  88, 219,  25, 223, 195, 244,  90,  87, 239, 153, 137,
  255, 199, 147,  70,  92,  66, 246,  13, 216,  40,  62,  29, 217, 230,  86,   6,
   71,  24, 171, 196, 101, 113, 218, 123,  93,  91, 163, 178, 202,  67,  44, 235,
  107, 250,  75, 234,  49, 167, 125, 211,  83, 114, 157, 144,  32, 193, 143,  36,
  158, 124, 247, 187,  89, 214, 141,  47, 121, 228,  61, 130, 213, 194, 174, 251,
   97, 110,  54, 229, 115,  57, 152,  94, 105, 243, 212,  55, 209, 245,  63,  11,
  164, 200,  31, 156,  81, 176, 227,  21,  76,  99, 139, 188, 127,  17, 248,  51,
  207, 120, 189, 210,   8, 226,  41,  72, 183, 203, 135, 165, 166,  60,  98,   7,
  122,  38, 155, 170,  69, 172, 252, 238,  39, 134,  59, 128, 236,  27, 240,  80,
  131,   3,  85, 206, 145,  79, 154, 142, 159, 220, 201, 133,  74,  64,  20, 129,
  224, 185, 138, 103, 173, 182,  43,  34, 254,  82, 198, 151, 231, 180,  58,  10,
  118,  26, 102,  12,  50, 132,  22, 191, 136, 111, 162, 179,  45,   4, 148, 108,
  161,  56,  78, 126, 242, 222,  15, 175, 146,  23,  33, 241, 181, 190,  77, 225,
    0,  46, 169, 186,  68,  95, 237,  65,  53, 208, 253, 168,   9,  18, 100,  52,
  116, 184, 160,  96, 109,  37,  30, 106, 140, 104, 150,   5, 204, 117, 112,  84
};

// Each of the four bytes of x replaced by its entry in the table of the key.

DECLSPEC u32 rar20_sbox32 (LOCAL_AS const u8 *sbox, const u32 x)
{
  const u32 lo = ((u32) sbox[(x >>  0) & 0xff] <<  0) | ((u32) sbox[(x >>  8) & 0xff] <<  8);
  const u32 hi = ((u32) sbox[(x >> 16) & 0xff] << 16) | ((u32) sbox[(x >> 24) & 0xff] << 24);

  const u32 y = lo | hi;

  return y;
}

// One round of the Feistel network: the pair (x, y) and the round key rk give what is XORed into
// the other pair, (*p, *q). The rounds alternate between the two pairs, so none of them is moved.

DECLSPEC void rar20_round (LOCAL_AS const u8 *sbox, const u32 rk, const u32 x, const u32 y, PRIVATE_AS u32 *p, PRIVATE_AS u32 *q)
{
  *p ^= rar20_sbox32 (sbox, (x + hc_rotl32_S (y, 11)) ^ rk);
  *q ^= rar20_sbox32 (sbox, (y ^ hc_rotl32_S (x, 17)) + rk);
}

// One block of four little-endian words through the 32 rounds, in place. Encryption takes the key
// words as round keys from the first to the last, 0, 1, 2, 3 and again, decryption from the last
// to the first. Either way every key word then takes in the CRC32 table entries of the ciphertext
// bytes at its own position in the four words: the block as written when encrypting, and as read
// when decrypting.

DECLSPEC void rar20_block (PRIVATE_AS u32 *key, LOCAL_AS const u8 *sbox, PRIVATE_AS u32 *block, const u32 decrypt, SHM_TYPE u32 *s_crc32tab)
{
  u32 rk[4];

  for (u32 i = 0; i < 4; i++) rk[i] = (decrypt == 1) ? key[3 - i] : key[i];

  u32 a = block[0] ^ key[0];
  u32 b = block[1] ^ key[1];
  u32 c = block[2] ^ key[2];
  u32 d = block[3] ^ key[3];

  for (u32 pass = 0; pass < 8; pass++)
  {
    rar20_round (sbox, rk[0], c, d, &a, &b);
    rar20_round (sbox, rk[1], a, b, &c, &d);
    rar20_round (sbox, rk[2], c, d, &a, &b);
    rar20_round (sbox, rk[3], a, b, &c, &d);
  }

  u32 out[4];

  out[0] = c ^ key[0];
  out[1] = d ^ key[1];
  out[2] = a ^ key[2];
  out[3] = b ^ key[3];

  u32 ct[4];

  for (u32 i = 0; i < 4; i++) ct[i] = (decrypt == 1) ? block[i] : out[i];

  for (u32 i = 0; i < 4; i++) block[i] = out[i];

  for (u32 j = 0; j < 4; j++)
  {
    const u32 shift = j * 8;

    key[j] ^= s_crc32tab[(ct[0] >> shift) & 0xff] ^ s_crc32tab[(ct[1] >> shift) & 0xff] ^ s_crc32tab[(ct[2] >> shift) & 0xff] ^ s_crc32tab[(ct[3] >> shift) & 0xff];
  }
}

KERNEL_FQ KERNEL_FA void m46600_init (KERN_ATTR_TMPS_HOOKS_ESALT (rar20_tmp_t, rar20_hook_t, rar1520_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  // The CRC32 table is read twice for each pair of password bytes in each of 256 rounds, so it is
  // copied to where a device reads it fastest, the shared memory of the work group.

  #ifdef REAL_SHM

  LOCAL_VK u32 s_crc32tab[256];

  for (u32 i = lid; i < 256; i += lsz) s_crc32tab[i] = crc32tab[i];

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_crc32tab = crc32tab;

  #endif

  if (gid >= GID_CNT) return;

  const u32 pw_len = (pws[gid].pw_len > 127) ? 127 : pws[gid].pw_len;

  // The password in 36 words, with zeros after it: the byte a password of odd length pairs its last
  // byte with, and the padding of its last block.

  const u32 words = (pw_len + 3) / 4;

  u32 psw[36];

  for (u32 i = 0; i < 36; i++) psw[i] = (i < words) ? pws[gid].i[i] : 0;

  const u32 tail = pw_len & 3;

  if (tail != 0) psw[words - 1] &= 0xffffffff >> ((4 - tail) * 8);

  // Each thread shuffles a table of its own in the shared memory of the work group and stores it
  // when it is done, which on an RTX 4090 runs three times as fast as in private memory. The tmps
  // buffer, and a word for each byte, measured slower still. The module keeps a work group to
  // RAR20_GROUP_THREADS threads.

  LOCAL_VK u8 s_sbox[RAR20_GROUP_THREADS][256];

  LOCAL_AS u8 *sbox = s_sbox[lid];

  for (u32 i = 0; i < 256; i++) sbox[i] = rar20_sbox_start[i];

  // 256 rounds, each over the pairs of password bytes in order. For round r and the pair (lo, hi)
  // at byte i, with T the low byte of a CRC32 table entry, a run of swaps goes from place T[lo - r]
  // up to place T[hi + r]. Its first swap exchanges the place with the one i + 1 further on, and
  // each next swap moves the first place on by one and the second by two.

  for (u32 r = 0; r < 256; r++)
  {
    for (u32 i = 0; i < pw_len; i += 2)
    {
      const u32 pair = psw[i / 4] >> ((i & 2) * 8);

      const u32 stop = s_crc32tab[((pair >> 8) + r) & 0xff] & 0xff;

      u32 p = s_crc32tab[(pair - r) & 0xff] & 0xff;
      u32 q = (p + i + 1) & 0xff;

      while (p != stop)
      {
        const u8 t = sbox[p];

        sbox[p] = sbox[q];
        sbox[q] = t;

        p = (p + 1) & 0xff;
        q = (q + 2) & 0xff;
      }
    }
  }

  for (u32 i = 0; i < 256; i++) tmps[gid].subst[i] = sbox[i];

  // The key starts from four constants and moves on with the password, encrypted in blocks of 16
  // bytes.

  u32 key[4];

  key[0] = 0xD3A3B879;
  key[1] = 0x3F6D12F7;
  key[2] = 0x7515A235;
  key[3] = 0xA4E7F123;

  for (u32 off = 0; off < pw_len; off += 16)
  {
    u32 block[4];

    for (u32 j = 0; j < 4; j++) block[j] = psw[(off / 4) + j];

    rar20_block (key, sbox, block, 0, s_crc32tab);
  }

  for (u32 i = 0; i < 4; i++) tmps[gid].key[i] = key[i];
}

KERNEL_FQ KERNEL_FA void m46600_loop (KERN_ATTR_TMPS_HOOKS_ESALT (rar20_tmp_t, rar20_hook_t, rar1520_t))
{
  // The cipher has no iterated key derivation.
}

KERNEL_FQ KERNEL_FA void m46600_hook23 (KERN_ATTR_TMPS_HOOKS_ESALT (rar20_tmp_t, rar20_hook_t, rar1520_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  // Only an entry the kernel does not verify itself goes to the host.

  if (esalt_bufs[DIGESTS_OFFSET_HOST].in_kernel == 1) return;

  hooks[gid].key[0] = tmps[gid].key[0];
  hooks[gid].key[1] = tmps[gid].key[1];
  hooks[gid].key[2] = tmps[gid].key[2];
  hooks[gid].key[3] = tmps[gid].key[3];

  for (u32 i = 0; i < 256; i++) hooks[gid].subst[i] = tmps[gid].subst[i];

  hooks[gid].hook_success = 0;
}

// Whether the stored entry in esalt decrypts, with the key and the table in tmp, to bytes with the
// CRC32 of the file. The table is copied to sbox, in shared memory. Blocks from unpack_size on add
// nothing to the CRC32, so they are not decrypted.

DECLSPEC u32 rar20_stored_matches (GLOBAL_AS const rar20_tmp_t *tmp, GLOBAL_AS const rar1520_t *esalt, LOCAL_AS u8 *sbox, SHM_TYPE u32 *s_crc32tab)
{
  for (u32 i = 0; i < 256; i++) sbox[i] = tmp->subst[i];

  u32 key[4];

  for (u32 i = 0; i < 4; i++) key[i] = tmp->key[i];

  const u32 unpack_size = esalt->unpack_size;

  const u32 end = (esalt->data_len < unpack_size) ? esalt->data_len : unpack_size;

  u32 reg = 0xffffffff;

  for (u32 off = 0; off < end; off += 16)
  {
    u32 block[4];

    for (u32 j = 0; j < 4; j++) block[j] = esalt->data[(off / 4) + j];

    rar20_block (key, sbox, block, 1, s_crc32tab);

    const u32 bytes = ((unpack_size - off) < 16) ? (unpack_size - off) : 16;

    for (u32 i = 0; i < bytes; i++)
    {
      const u32 c = (block[i / 4] >> ((i & 3) * 8)) & 0xff;

      reg = (reg >> 8) ^ s_crc32tab[(reg ^ c) & 0xff];
    }
  }

  const u32 matches = ((reg ^ 0xffffffff) == esalt->crc32) ? 1 : 0;

  return matches;
}

KERNEL_FQ KERNEL_FA void m46600_comp (KERN_ATTR_TMPS_HOOKS_ESALT (rar20_tmp_t, rar20_hook_t, rar1520_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  // The CRC32 table is read for every byte of the entry, so it is copied to where a device reads
  // it fastest, the shared memory of the work group.

  #ifdef REAL_SHM

  LOCAL_VK u32 s_crc32tab[256];

  for (u32 i = lid; i < 256; i += lsz) s_crc32tab[i] = crc32tab[i];

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_crc32tab = crc32tab;

  #endif

  // The table of this thread, in shared memory as well.

  LOCAL_VK u8 s_sbox[RAR20_GROUP_THREADS][256];

  LOCAL_AS u8 *sbox = s_sbox[lid];

  if (gid >= GID_CNT) return;

  const u32 in_kernel = esalt_bufs[DIGESTS_OFFSET_HOST].in_kernel;

  const u32 matched = (in_kernel == 1) ? rar20_stored_matches (&tmps[gid], &esalt_bufs[DIGESTS_OFFSET_HOST], sbox, s_crc32tab) : hooks[gid].hook_success;

  if (matched == 1)
  {
    if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
    }
  }
}
