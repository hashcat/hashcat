/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 * NOTE........: the parts derived from UnRAR 7.3.2 come under UnRAR's license, paragraph 2 below
 */

// What module 46800 needs on the host to verify a RAR 5.0 entry that has no password check value:
// the RAR 5.0 decompressor and BLAKE2sp. Included as one translation unit, nothing exported.
//
// The decompressor follows UnRAR 7.3.2 (unpack50.cpp, SlotToLength and InsertOldDist in
// unpackinline.cpp, the window minimum of unpack.cpp, with the decoder state of unpack.hpp and the
// table sizes of compress.hpp), written out in C for a hook that needs one thing from it: the
// checksum of what a candidate password unpacks to. The checksums follow DataHash in hash.cpp and
// hash.hpp and ConvertHashToMAC in crypt5.cpp, the test of an encrypted header ReadHeader50 in
// arcread.cpp. BLAKE2s is written after RFC 7693, with the parameter block of blake2s.cpp and the
// tree of blake2sp.cpp, which is the BLAKE2 reference code (CC0). The Huffman code, the bit input
// and the window are in rar_common.c, which follows the same release.
//
// UnRAR's license, paragraph 2, which has to accompany code derived from its source:
//
//   UnRAR source code may be used in any software to handle
//   RAR archives without limitations free of charge, but cannot be
//   used to develop RAR (WinRAR) compatible archiver and to
//   re-create RAR compression algorithm, which is proprietary.
//   Distribution of modified UnRAR source code in separate form
//   or as a part of other software is permitted, provided that
//   full text of this paragraph, starting from "UnRAR source code"
//   words, is included in license, or in documentation if license
//   is not available, and in source code comments of resulting package.
//
// The full license is in docs/license_libs/UNRAR_LICENSE.txt.

#include "cpu_crc32.h"
#include "emu_inc_hash_sha256.h"

#include "rar_common.c"

// ---- HMAC-SHA256 ----

// HMAC-SHA256 with a 32 byte key over a message of at most 32 bytes, through hashcat's SHA-256,
// which reads whole words and zero padded blocks.

static void rar50_hmac_sha256 (const u8 *key, const u8 *msg, const u32 msg_len, u8 *out)
{
  u32 k[16];
  u32 m[16];

  memset (k, 0, sizeof (k));
  memset (m, 0, sizeof (m));

  memcpy (k, key, 32);
  memcpy (m, msg, msg_len);

  sha256_hmac_ctx_t ctx;

  sha256_hmac_init_swap (&ctx, k, 32);

  sha256_hmac_update_swap (&ctx, m, (int) msg_len);

  sha256_hmac_final (&ctx);

  for (u32 i = 0; i < 8; i++)
  {
    const u32 h = byte_swap_32 (ctx.opad.h[i]);

    memcpy (&out[i * 4], &h, 4);
  }
}

// ---- BLAKE2sp ----

// The BLAKE2s of hashcat starts from the parameters of a plain hash and has no last node flag, and
// the tree of BLAKE2sp needs both, so the compression function is written out here.

#define RAR50_ROR32(x,n) (((x) >> (n)) | ((x) << (32 - (n))))

static const u32 rar50_blake2s_iv[8] =
{
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

static const u8 rar50_blake2s_sigma[10][16] =
{
  {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
  { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
  { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
  {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
  {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
  {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
  { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
  { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
  {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
  { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 }
};

typedef struct rar50_blake2s
{
  u32 h[8];
  u64 t;
  u8  buf[64];
  u32 buf_len;
  bool last_node;

} rar50_blake2s_t;

#define RAR50_B2S_G(a,b,c,d,x,y)                   \
{                                                  \
  v[a] = v[a] + v[b] + (x); v[d] = RAR50_ROR32 (v[d] ^ v[a], 16); \
  v[c] = v[c] + v[d];       v[b] = RAR50_ROR32 (v[b] ^ v[c], 12); \
  v[a] = v[a] + v[b] + (y); v[d] = RAR50_ROR32 (v[d] ^ v[a],  8); \
  v[c] = v[c] + v[d];       v[b] = RAR50_ROR32 (v[b] ^ v[c],  7); \
}

static void rar50_blake2s_compress (rar50_blake2s_t *s, const u8 *block, const bool final)
{
  u32 m[16];
  u32 v[16];

  for (u32 i = 0; i < 16; i++) m[i] = (u32) block[i * 4] | ((u32) block[i * 4 + 1] << 8) | ((u32) block[i * 4 + 2] << 16) | ((u32) block[i * 4 + 3] << 24);

  for (u32 i = 0; i < 8; i++)
  {
    v[i]     = s->h[i];
    v[i + 8] = rar50_blake2s_iv[i];
  }

  v[12] ^= (u32) (s->t >>  0);
  v[13] ^= (u32) (s->t >> 32);

  if (final == true)
  {
    v[14] ^= 0xffffffff;

    if (s->last_node == true) v[15] ^= 0xffffffff;
  }

  for (u32 r = 0; r < 10; r++)
  {
    const u8 *sg = rar50_blake2s_sigma[r];

    RAR50_B2S_G (0, 4,  8, 12, m[sg[ 0]], m[sg[ 1]]);
    RAR50_B2S_G (1, 5,  9, 13, m[sg[ 2]], m[sg[ 3]]);
    RAR50_B2S_G (2, 6, 10, 14, m[sg[ 4]], m[sg[ 5]]);
    RAR50_B2S_G (3, 7, 11, 15, m[sg[ 6]], m[sg[ 7]]);
    RAR50_B2S_G (0, 5, 10, 15, m[sg[ 8]], m[sg[ 9]]);
    RAR50_B2S_G (1, 6, 11, 12, m[sg[10]], m[sg[11]]);
    RAR50_B2S_G (2, 7,  8, 13, m[sg[12]], m[sg[13]]);
    RAR50_B2S_G (3, 4,  9, 14, m[sg[14]], m[sg[15]]);
  }

  for (u32 i = 0; i < 8; i++) s->h[i] ^= v[i] ^ v[i + 8];
}

// One node of the BLAKE2sp tree: 8 leaves at depth 0 and the root at depth 1.

static void rar50_blake2s_init_node (rar50_blake2s_t *s, const u32 node_offset, const u32 node_depth, const bool last_node)
{
  memset (s, 0, sizeof (rar50_blake2s_t));

  for (u32 i = 0; i < 8; i++) s->h[i] = rar50_blake2s_iv[i];

  // Word 0: digest length 32, no key, fanout 8, depth 2. Word 3: the node depth and an inner hash
  // length of 32.

  s->h[0] ^= 32 | (8u << 16) | (2u << 24);
  s->h[2] ^= node_offset;
  s->h[3] ^= (node_depth << 16) | (32u << 24);

  s->last_node = last_node;
}

static void rar50_blake2s_update (rar50_blake2s_t *s, const u8 *in, const u64 len)
{
  u64 at = 0;

  while (at < len)
  {
    // A full buffer is only compressed once more input arrives, because the last block is special.

    if (s->buf_len == 64)
    {
      s->t += 64;

      rar50_blake2s_compress (s, s->buf, false);

      s->buf_len = 0;
    }

    const u64 take = MIN (len - at, (u64) (64 - s->buf_len));

    memcpy (&s->buf[s->buf_len], &in[at], take);

    s->buf_len += (u32) take;

    at += take;
  }
}

static void rar50_blake2s_final (rar50_blake2s_t *s, u8 *out)
{
  s->t += s->buf_len;

  memset (&s->buf[s->buf_len], 0, 64 - s->buf_len);

  rar50_blake2s_compress (s, s->buf, true);

  for (u32 i = 0; i < 8; i++)
  {
    out[i * 4 + 0] = (u8) (s->h[i] >>  0);
    out[i * 4 + 1] = (u8) (s->h[i] >>  8);
    out[i * 4 + 2] = (u8) (s->h[i] >> 16);
    out[i * 4 + 3] = (u8) (s->h[i] >> 24);
  }
}

typedef struct rar50_blake2sp
{
  rar50_blake2s_t leaf[8];

  u64 total;

} rar50_blake2sp_t;

static void rar50_blake2sp_init (rar50_blake2sp_t *s)
{
  for (u32 i = 0; i < 8; i++) rar50_blake2s_init_node (&s->leaf[i], i, 0, (i == 7));

  s->total = 0;
}

// Input is dealt to the leaves in 64 byte blocks, round robin.

static void rar50_blake2sp_update (rar50_blake2sp_t *s, const u8 *in, const u64 len)
{
  u64 at = 0;

  while (at < len)
  {
    const u32    leaf = (u32) ((s->total / 64) % 8);
    const u64 room = 64 - (u64) (s->total % 64);
    const u64 take = MIN (len - at, room);

    rar50_blake2s_update (&s->leaf[leaf], &in[at], take);

    s->total += take;

    at += take;
  }
}

static void rar50_blake2sp_final (rar50_blake2sp_t *s, u8 *out)
{
  rar50_blake2s_t root;

  rar50_blake2s_init_node (&root, 0, 1, true);

  for (u32 i = 0; i < 8; i++)
  {
    u8 digest[32];

    rar50_blake2s_final (&s->leaf[i], digest);

    rar50_blake2s_update (&root, digest, 32);
  }

  rar50_blake2s_final (&root, out);
}

// ---- the checksum an entry is verified against ----

#define RAR50_CHECK_CRC32          0
#define RAR50_CHECK_CRC32_MAC      1
#define RAR50_CHECK_BLAKE2SP       2
#define RAR50_CHECK_BLAKE2SP_MAC   3
#define RAR50_CHECK_HEADER         4

typedef struct rar50_sum
{
  bool use_blake;

  u32 crc;

  rar50_blake2sp_t blake;

} rar50_sum_t;

static void rar50_sum_init (rar50_sum_t *sum, const u32 check_type)
{
  sum->use_blake = ((check_type == RAR50_CHECK_BLAKE2SP) || (check_type == RAR50_CHECK_BLAKE2SP_MAC));

  sum->crc = 0xffffffff;

  if (sum->use_blake == true) rar50_blake2sp_init (&sum->blake);
}

// Also the sum () of rar_window_sum ().

static void rar50_sum_update (void *arg, const u8 *buf, const u64 len)
{
  rar50_sum_t *sum = (rar50_sum_t *) arg;

  if (sum->use_blake == true)
  {
    rar50_blake2sp_update (&sum->blake, buf, len);
  }
  else
  {
    sum->crc = rar_crc32 (sum->crc, buf, len);
  }
}

// Whether the finished checksum is the one in the hash line. hash_key is the second PBKDF2 output,
// which RAR 5.0 keys the checksum with when the entry's HASHMAC flag is set.

static bool rar50_sum_matches (rar50_sum_t *sum, const u32 check_type, const u8 *hash_key, const u8 *want)
{
  if (sum->use_blake == true)
  {
    u8 digest[32];

    rar50_blake2sp_final (&sum->blake, digest);

    if (check_type == RAR50_CHECK_BLAKE2SP_MAC)
    {
      u8 mac[32];

      rar50_hmac_sha256 (hash_key, digest, 32, mac);

      const bool mac_ok = (memcmp (mac, want, 32) == 0);

      return mac_ok;
    }

    const bool digest_ok = (memcmp (digest, want, 32) == 0);

    return digest_ok;
  }

  u32 crc = sum->crc ^ 0xffffffff;

  if (check_type == RAR50_CHECK_CRC32_MAC)
  {
    u8 raw[4];
    u8 mac[32];

    raw[0] = (u8) (crc >>  0);
    raw[1] = (u8) (crc >>  8);
    raw[2] = (u8) (crc >> 16);
    raw[3] = (u8) (crc >> 24);

    rar50_hmac_sha256 (hash_key, raw, 4, mac);

    crc = 0;

    for (u32 i = 0; i < 32; i++) crc ^= (u32) mac[i] << ((i & 3) * 8);
  }

  const u32 want_crc = ((u32) want[0] << 24) | ((u32) want[1] << 16) | ((u32) want[2] << 8) | (u32) want[3];

  const bool crc_ok = (crc == want_crc);

  return crc_ok;
}

// ---- Unpack50 ----

// The alphabet sizes: literals and match codes, distance codes as rar 5.x and as rar 7.x write
// them, low distance bits, repeat lengths, and the code the tables themselves are written in.

#define RAR50_NC   306
#define RAR50_DCB   64
#define RAR50_DCX   80
#define RAR50_LDC   16
#define RAR50_RC    44
#define RAR50_BC    20

#define RAR50_TABLE_MAX (RAR50_NC + RAR50_DCX + RAR50_RC + RAR50_LDC)

#define RAR50_FILTER_DELTA 0
#define RAR50_FILTER_E8    1
#define RAR50_FILTER_E8E9  2
#define RAR50_FILTER_ARM   3

#define RAR50_FILTER_BLOCK_MAX 0x400000
#define RAR50_FILTERS_MAX      8192

// The window is sized to the file, up to this. A file larger than the window still unpacks as
// long as no match reaches further back than the window is long.

#define RAR50_WIN_MIN 0x40000
#define RAR50_WIN_MAX 0x10000000

typedef struct rar50_filter
{
  u64 start;
  u32 length;
  u32 type;
  u32 channels;

} rar50_filter_t;

typedef struct rar50_ctx
{
  // The window hands bytes on to the checksum after their filters ran.

  rar_bits_t   bits;
  rar_window_t w;

  rar50_sum_t *sum;

  rar50_filter_t *filters;
  u32            filters_cnt;
  u32            filters_at;

  u8 *filter_src;
  u8 *filter_dst;

  bool extra_dist;

  rar_huff_t ld;
  rar_huff_t dd;
  rar_huff_t ldd;
  rar_huff_t rd;
  rar_huff_t bd;

  bool tables_read;

  // the block being read

  i64 block_start;
  i64 block_size;
  u32 block_bit_size;
  bool block_last;
  bool block_tables;

  bool failed;
  bool unsupported;

} rar50_ctx_t;

// The buffers one hook thread keeps between candidates.

typedef struct rar50_buffers
{
  u8  *win;
  u64  win_size;

  // The smallest window size whose allocation has failed in this run, 0 if none. A later entry that
  // needs this window size or more is refused without a retry, while a smaller one may still fit.

  u64  win_failed;

  // Set when a filter buffer, which is a fixed size, has failed to allocate, so it is not retried.

  bool filters_failed;

  u8  *filter_src;
  u8  *filter_dst;

  rar50_filter_t *filters;

} rar50_buffers_t;

static void rar50_buffers_free (rar50_buffers_t *b)
{
  hcfree (b->win);
  hcfree (b->filter_src);
  hcfree (b->filter_dst);
  hcfree (b->filters);

  memset (b, 0, sizeof (rar50_buffers_t));
}

static bool rar50_buffers_ready (rar50_buffers_t *b, const u64 unpack_size)
{
  u64 want = RAR50_WIN_MIN;

  while ((want < unpack_size) && (want < RAR50_WIN_MAX)) want <<= 1;

  if ((b->win == NULL) || (b->win_size < want))
  {
    // A window this large or larger already failed to allocate in this run. Asking again would only
    // fail and reprint, so refuse it without a retry.

    if ((b->win_failed != 0) && (want >= b->win_failed)) return false;

    hcfree (b->win);

    b->win      = (u8 *) hcmalloc (want);
    b->win_size = (b->win == NULL) ? 0 : want;

    if (b->win == NULL) b->win_failed = want;
  }

  if ((b->filter_src == NULL) && (b->filters_failed == false)) b->filter_src = (u8 *) hcmalloc (RAR50_FILTER_BLOCK_MAX);
  if ((b->filter_dst == NULL) && (b->filters_failed == false)) b->filter_dst = (u8 *) hcmalloc (RAR50_FILTER_BLOCK_MAX);
  if ((b->filters    == NULL) && (b->filters_failed == false)) b->filters    = (rar50_filter_t *) hccalloc (RAR50_FILTERS_MAX, sizeof (rar50_filter_t));

  if (b->win == NULL) return false;

  if ((b->filter_src == NULL) || (b->filter_dst == NULL) || (b->filters == NULL))
  {
    b->filters_failed = true;

    return false;
  }

  return true;
}

// Whether the bytes at the start of a file can be its first RAR 5.0 block header: the flags byte, the
// checksum byte and 1 to 3 size bytes. The first 16 decrypted bytes are enough to ask this.

static bool rar50_block_header_ok (const u8 *in)
{
  const u8 flags = in[0];

  // The first block of a file has to bring the tables, or there are none to decode it with.

  if ((flags & 0x80) == 0) return false;

  const u32 byte_count = ((flags >> 3) & 3) + 1;

  if (byte_count == 4) return false;

  u8 sum = 0x5a ^ flags;

  for (u32 i = 0; i < byte_count; i++) sum ^= in[2 + i];

  const bool ok = (sum == in[1]);

  return ok;
}

static bool rar50_read_block_header (rar50_ctx_t *ctx)
{
  rar_addbits (&ctx->bits, (u32) ((8 - (ctx->bits.bit & 7)) & 7));

  const u8 flags = (u8) (rar_getbits (&ctx->bits) >> 8);

  rar_addbits (&ctx->bits, 8);

  const u32 byte_count = ((flags >> 3) & 3) + 1;

  if (byte_count == 4) return false;

  ctx->block_bit_size = (flags & 7) + 1;

  const u8 saved_sum = (u8) (rar_getbits (&ctx->bits) >> 8);

  rar_addbits (&ctx->bits, 8);

  u32 block_size = 0;

  for (u32 i = 0; i < byte_count; i++)
  {
    block_size += (rar_getbits (&ctx->bits) >> 8) << (i * 8);

    rar_addbits (&ctx->bits, 8);
  }

  const u8 sum = (u8) (0x5a ^ flags ^ block_size ^ (block_size >> 8) ^ (block_size >> 16));

  if (sum != saved_sum) return false;

  if (ctx->failed == true) return false;

  // A block cannot be longer than what is left of the entry.

  const u64 block_start = ctx->bits.bit >> 3;

  if ((block_start + block_size) > (ctx->bits.in_bits >> 3)) return false;

  ctx->block_size   = (i64) block_size;
  ctx->block_start  = (i64) block_start;
  ctx->block_last   = ((flags & 0x40) != 0);
  ctx->block_tables = ((flags & 0x80) != 0);

  return true;
}

static bool rar50_read_tables (rar50_ctx_t *ctx)
{
  // A block may only do without tables once an earlier one has brought them.

  if (ctx->block_tables == false) return ctx->tables_read;

  u8 bit_length[RAR50_BC];

  for (u32 i = 0; i < RAR50_BC; i++)
  {
    const u32 length = (rar_getbits (&ctx->bits) >> 12) & 0xf;

    rar_addbits (&ctx->bits, 4);

    if (length == 15)
    {
      u32 zero_count = (rar_getbits (&ctx->bits) >> 12) & 0xf;

      rar_addbits (&ctx->bits, 4);

      if (zero_count == 0)
      {
        bit_length[i] = 15;
      }
      else
      {
        zero_count += 2;

        for (u32 j = 0; (j < zero_count) && (i < RAR50_BC); j++, i++) bit_length[i] = 0;

        i--;
      }
    }
    else
    {
      bit_length[i] = (u8) length;
    }
  }

  if (rar_huff_fits (bit_length, RAR50_BC) == false) return false;

  rar_huff_make_tables (bit_length, &ctx->bd, RAR50_BC);

  u8 table[RAR50_TABLE_MAX];

  const u32 dcodes     = (ctx->extra_dist == true) ? RAR50_DCX : RAR50_DCB;
  const u32 table_size = RAR50_NC + dcodes + RAR50_RC + RAR50_LDC;

  for (u32 i = 0; i < table_size; )
  {
    if (ctx->failed == true) return false;

    const u32 number = rar_decode_number (&ctx->bits, &ctx->bd);

    if (number < 16)
    {
      table[i] = (u8) number;

      i++;
    }
    else if (number < 18)
    {
      u32 n;

      if (number == 16)
      {
        n = (rar_getbits (&ctx->bits) >> 13) + 3;

        rar_addbits (&ctx->bits, 3);
      }
      else
      {
        n = (rar_getbits (&ctx->bits) >> 9) + 11;

        rar_addbits (&ctx->bits, 7);
      }

      // There is nothing to repeat at the first position.

      if (i == 0) return false;

      for (u32 j = 0; (j < n) && (i < table_size); j++, i++) table[i] = table[i - 1];
    }
    else
    {
      u32 n;

      if (number == 18)
      {
        n = (rar_getbits (&ctx->bits) >> 13) + 3;

        rar_addbits (&ctx->bits, 3);
      }
      else
      {
        n = (rar_getbits (&ctx->bits) >> 9) + 11;

        rar_addbits (&ctx->bits, 7);
      }

      for (u32 j = 0; (j < n) && (i < table_size); j++, i++) table[i] = 0;
    }
  }

  if (ctx->failed == true) return false;

  ctx->tables_read = true;

  if (rar_huff_fits (&table[0], RAR50_NC) == false) return false;

  rar_huff_make_tables (&table[0],                             &ctx->ld,  RAR50_NC);
  if (rar_huff_fits (&table[RAR50_NC], dcodes) == false) return false;

  rar_huff_make_tables (&table[RAR50_NC],                      &ctx->dd,  dcodes);
  if (rar_huff_fits (&table[RAR50_NC + dcodes], RAR50_LDC) == false) return false;

  rar_huff_make_tables (&table[RAR50_NC + dcodes],             &ctx->ldd, RAR50_LDC);
  if (rar_huff_fits (&table[RAR50_NC + dcodes + RAR50_LDC], RAR50_RC) == false) return false;

  rar_huff_make_tables (&table[RAR50_NC + dcodes + RAR50_LDC], &ctx->rd,  RAR50_RC);

  return true;
}

static u32 rar50_slot_to_length (rar50_ctx_t *ctx, const u32 slot)
{
  u32 lbits;
  u32 length = 2;

  if (slot < 8)
  {
    lbits = 0;

    length += slot;
  }
  else
  {
    lbits = (slot / 4) - 1;

    length += (4 | (slot & 3)) << lbits;
  }

  if (lbits > 0)
  {
    length += rar_getbits (&ctx->bits) >> (16 - lbits);

    rar_addbits (&ctx->bits, lbits);
  }

  return length;
}

static void rar50_apply_filter (rar50_ctx_t *ctx, const rar50_filter_t *flt, u8 **out)
{
  u8 *data = ctx->filter_src;

  const u32 size = flt->length;

  *out = data;

  switch (flt->type)
  {
    case RAR50_FILTER_E8:
    case RAR50_FILTER_E8E9:
    {
      rar_filter_e8 (data, size, (u32) flt->start, (flt->type == RAR50_FILTER_E8E9), 0xffffff);

      break;
    }

    case RAR50_FILTER_ARM:
    {
      const u32 file_offset = (u32) flt->start;

      for (u32 cur = 0; cur + 3 < size; cur += 4)
      {
        u8 *d = &data[cur];

        // BL with the Always condition

        if (d[3] == 0xeb)
        {
          u32 offset = (u32) d[0] + ((u32) d[1] << 8) + ((u32) d[2] << 16);

          offset -= (file_offset + cur) / 4;

          d[0] = (u8) (offset >>  0);
          d[1] = (u8) (offset >>  8);
          d[2] = (u8) (offset >> 16);
        }
      }

      break;
    }

    case RAR50_FILTER_DELTA:
    {
      rar_filter_delta (data, ctx->filter_dst, size, flt->channels);

      *out = ctx->filter_dst;

      break;
    }

    default:

      // A filter type this decoder does not know: the bytes would reach the checksum untransformed.

      ctx->unsupported = true;

      break;
  }
}

// Hands unpacked bytes to the checksum, running each filter over its block once the block is
// complete. Bytes in front of an incomplete block wait in the window.

static void rar50_flush (void *arg)
{
  rar50_ctx_t *ctx = (rar50_ctx_t *) arg;

  while (ctx->filters_at < ctx->filters_cnt)
  {
    const rar50_filter_t *flt = &ctx->filters[ctx->filters_at];

    if (flt->start < ctx->w.written)
    {
      // A filter whose block start lies behind the write border. UnRAR 7.3.2 UnpWriteBuf()
      // gates on WrapDown(BlockStart-WrittenBorder)<WriteSizeLeft, which the wrap makes a huge
      // value here, so the filter never matches and is dropped from the queue without error.
      // Those bytes already reached the checksum unfiltered and the CRC still validates, so the
      // filter is a no-op. Skip it, re-summing nothing that was already written.

      ctx->filters_at++;

      continue;
    }

    if (flt->start >= ctx->w.produced)
    {
      break;
    }

    if (flt->start > ctx->w.written)
    {
      rar_window_sum (&ctx->w, ctx->w.written, flt->start, rar50_sum_update, ctx->sum);

      ctx->w.written = flt->start;
    }

    if (ctx->w.produced < flt->start + flt->length) return;

    if (flt->length > 0)
    {
      for (u32 i = 0; i < flt->length; i++) ctx->filter_src[i] = ctx->w.buf[(flt->start + i) & ctx->w.mask];

      u8 *out = NULL;

      rar50_apply_filter (ctx, flt, &out);

      rar50_sum_update (ctx->sum, out, flt->length);

      ctx->w.written += flt->length;
    }

    ctx->filters_at++;
  }

  if (ctx->filters_at == ctx->filters_cnt)
  {
    ctx->filters_at  = 0;
    ctx->filters_cnt = 0;
  }

  if ((ctx->filters_cnt == 0) || (ctx->filters[ctx->filters_at].start >= ctx->w.produced))
  {
    const u64 to = (ctx->filters_cnt == 0) ? ctx->w.produced : MIN (ctx->w.produced, ctx->filters[ctx->filters_at].start);

    rar_window_sum (&ctx->w, ctx->w.written, to, rar50_sum_update, ctx->sum);

    ctx->w.written = to;
  }
}

static u32 rar50_read_filter_data (rar50_ctx_t *ctx)
{
  const u32 byte_count = (rar_getbits (&ctx->bits) >> 14) + 1;

  rar_addbits (&ctx->bits, 2);

  u32 data = 0;

  for (u32 i = 0; i < byte_count; i++)
  {
    data += (rar_getbits (&ctx->bits) >> 8) << (i * 8);

    rar_addbits (&ctx->bits, 8);
  }

  return data;
}

static bool rar50_read_filter (rar50_ctx_t *ctx)
{
  rar50_filter_t flt;

  memset (&flt, 0, sizeof (flt));

  const u32 block_start = rar50_read_filter_data (ctx);

  flt.length = rar50_read_filter_data (ctx);

  if (flt.length > RAR50_FILTER_BLOCK_MAX) flt.length = 0;

  flt.type = rar_getbits (&ctx->bits) >> 13;

  rar_addbits (&ctx->bits, 3);

  if (flt.type == RAR50_FILTER_DELTA)
  {
    flt.channels = (rar_getbits (&ctx->bits) >> 11) + 1;

    rar_addbits (&ctx->bits, 5);
  }

  flt.start = ctx->w.produced + block_start;

  if (ctx->filters_cnt >= RAR50_FILTERS_MAX)
  {
    rar50_flush (ctx);

    if (ctx->filters_cnt >= RAR50_FILTERS_MAX)
    {
      ctx->unsupported = true;

      return false;
    }
  }

  ctx->filters[ctx->filters_cnt] = flt;

  ctx->filters_cnt++;

  return true;
}

// Unpacks one RAR 5.0 file that does not continue a solid stream, feeding the unpacked bytes to sum.
// extra_dist selects the rar 7.x distance table. Returns true when the stream reached unpack_size
// bytes, where UnRAR cuts it, and every one of them reached the checksum. *header_ok says whether
// the first block header was valid, which is what tells a wrong password from a stream of the
// other table layout. *unsupported says the stream is one this decoder cannot unpack.

static bool rar50_unpack (rar50_buffers_t *buffers, const rar_input_t *input, const u64 unpack_size, const bool extra_dist, rar50_sum_t *sum, bool *header_ok, bool *unsupported)
{
  // Too large for the hook thread's stack, so it lives in static storage per thread.

  static __thread rar50_ctx_t ctx;

  memset (&ctx, 0, sizeof (ctx));

  rar_bits_init (&ctx.bits, input, &ctx.failed);

  ctx.w.buf          = buffers->win;
  ctx.w.mask         = buffers->win_size - 1;
  ctx.w.dest_size    = unpack_size;
  ctx.w.flush        = rar50_flush;
  ctx.w.flush_arg    = &ctx;
  ctx.w.short_window = true;
  ctx.w.failed       = &ctx.failed;
  ctx.w.unsupported  = &ctx.unsupported;

  ctx.sum        = sum;
  ctx.filters    = buffers->filters;
  ctx.filter_src = buffers->filter_src;
  ctx.filter_dst = buffers->filter_dst;
  ctx.extra_dist = extra_dist;

  *header_ok   = false;
  *unsupported = false;

  u64 old_dist[4] = { (u64) -1, (u64) -1, (u64) -1, (u64) -1 };

  u32 last_length = 0;

  if (rar50_read_block_header (&ctx) == false) return false;

  *header_ok = true;

  if (rar50_read_tables (&ctx) == false) return false;

  if (ctx.tables_read == false) return false;

  while (ctx.failed == false)
  {
    // The end of the block: the last byte holds block_bit_size bits.

    bool file_done = false;

    while (1)
    {
      const i64 addr = (i64) (ctx.bits.bit >> 3);
      const u32 inb  = (u32) (ctx.bits.bit & 7);

      const i64 last = ctx.block_start + ctx.block_size - 1;

      if ((addr > last) || ((addr == last) && (inb >= ctx.block_bit_size)))
      {
        if (ctx.block_last == true)
        {
          file_done = true;

          break;
        }

        if ((rar50_read_block_header (&ctx) == false) || (rar50_read_tables (&ctx) == false))
        {
          ctx.failed = true;

          break;
        }

        continue;
      }

      break;
    }

    if (file_done == true) break;

    if (ctx.failed == true) break;

    // UnRAR hands on nothing past the unpacked size, so what the stream holds after it cannot
    // change the checksum.

    if (ctx.w.produced >= ctx.w.dest_size) break;

    const u32 main_slot = rar_decode_number (&ctx.bits, &ctx.ld);

    if (main_slot < 256)
    {
      rar_emit (&ctx.w, (u8) main_slot);

      continue;
    }

    if (main_slot >= 262)
    {
      u32 length = rar50_slot_to_length (&ctx, main_slot - 262);

      u64 dist = 1;

      u32 dbits;

      const u32 dist_slot = rar_decode_number (&ctx.bits, &ctx.dd);

      if (dist_slot < 4)
      {
        dbits = 0;

        dist += dist_slot;
      }
      else
      {
        dbits = (dist_slot / 2) - 1;

        dist += (u64) (2 | (dist_slot & 1)) << dbits;
      }

      if (dbits > 0)
      {
        if (dbits >= 4)
        {
          if (dbits > 4)
          {
            // The high bits, up to 34 of them for the rar 7.x table, in two reads.

            u32 left = dbits - 4;

            u64 high = 0;

            while (left > 0)
            {
              const u32 take = MIN (left, 16);

              high = (high << take) | (rar_getbits (&ctx.bits) >> (16 - take));

              rar_addbits (&ctx.bits, take);

              left -= take;
            }

            dist += high << 4;
          }

          dist += rar_decode_number (&ctx.bits, &ctx.ldd);
        }
        else
        {
          dist += rar_getbits (&ctx.bits) >> (16 - dbits);

          rar_addbits (&ctx.bits, dbits);
        }
      }

      if (dist > 0x100)
      {
        length++;

        if (dist > 0x2000)
        {
          length++;

          if (dist > 0x40000) length++;
        }
      }

      old_dist[3] = old_dist[2];
      old_dist[2] = old_dist[1];
      old_dist[1] = old_dist[0];
      old_dist[0] = dist;

      last_length = length;

      rar_copy (&ctx.w, length, dist);

      continue;
    }

    if (main_slot == 256)
    {
      if (rar50_read_filter (&ctx) == false) break;

      continue;
    }

    if (main_slot == 257)
    {
      if (last_length != 0) rar_copy (&ctx.w, last_length, old_dist[0]);

      continue;
    }

    // 258..261: one of the 4 last distances

    const u32 dist_num = main_slot - 258;

    const u64 dist = old_dist[dist_num];

    for (u32 i = dist_num; i > 0; i--) old_dist[i] = old_dist[i - 1];

    old_dist[0] = dist;

    const u32 length_slot = rar_decode_number (&ctx.bits, &ctx.rd);

    const u32 length = rar50_slot_to_length (&ctx, length_slot);

    last_length = length;

    rar_copy (&ctx.w, length, dist);
  }

  if (ctx.failed == false) rar50_flush (&ctx);

  *unsupported = ctx.unsupported;

  if (ctx.failed      == true) return false;
  if (ctx.unsupported == true) return false;

  // Every byte has to have reached the checksum: a filter still waiting for its block means the
  // stream ended inside one.

  const bool complete = ((ctx.w.produced == ctx.w.dest_size) && (ctx.w.written == ctx.w.dest_size));

  return complete;
}

// ---- checktype 4: the first header behind an archive encryption header ----

// The decrypted bytes begin with a header: its CRC32, its size as a vint, then that many bytes
// which the CRC32 covers together with the size field. The first header of an archive is the main
// archive header, type 1.
//
// How many bytes the header takes, CRC32 and size field included, as the first 16 bytes say, and
// in *type_pos where its type byte is. 0 for a size field that cannot be one or for a header longer
// than len.

static u64 rar50_header_end (const u8 *plain, const u32 len, u32 *type_pos)
{
  u64 size  = 0;
  u32 shift = 0;
  u32 pos   = 4;

  while (1)
  {
    // A header size takes at most 3 bytes.

    if ((pos >= 16) || (shift > 14)) return 0;

    const u8 b = plain[pos];

    pos++;

    size |= (u64) (b & 0x7f) << shift;

    shift += 7;

    if ((b & 0x80) == 0) break;
  }

  if (size < 2) return 0;

  const u64 end = (u64) pos + size;

  if (end > len) return 0;

  *type_pos = pos;

  return end;
}

static bool rar50_header_matches (const u8 *plain, const u32 len)
{
  if (len < 16) return false;

  const u32 want = (u32) plain[0] | ((u32) plain[1] << 8) | ((u32) plain[2] << 16) | ((u32) plain[3] << 24);

  u32 pos = 0;

  const u64 end = rar50_header_end (plain, len, &pos);

  if (end == 0) return false;

  const u64 size = end - pos;

  if (plain[pos] != 1) return false;

  const u32 crc = cpu_crc32_buffer (&plain[4], (size_t) ((pos - 4) + size));

  const bool ok = (crc == want);

  return ok;
}
