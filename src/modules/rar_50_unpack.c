/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// What module 46800 needs on the host to verify a RAR 5.0 entry that has no password check value:
// the RAR 5.0 decompressor and BLAKE2sp. Included as one translation unit, nothing exported.
//
// The decompressor, its filters, the keyed checksum and the block layout the test of an encrypted
// header reads are written from the format as https://github.com/bitplane/rar-research describes it
// (RAR5_FORMAT_SPECIFICATION.md). BLAKE2s is written after RFC 7693 and BLAKE2sp after
// blake2sp-ref.c of the BLAKE2 reference code (CC0).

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

// One node of the BLAKE2sp tree, set up as blake2sp-ref.c of the BLAKE2 reference code (CC0) sets
// up its leaves and its root: the parameter block of RFC 7693, read as eight little-endian words
// and XORed into the IV. BLAKE2sp asks for a 32 byte digest without a key, a fanout of 8, a depth
// of 2 and an inner digest of 32 bytes; a leaf has its index as the node offset and depth 0, the
// root offset 0 and depth 1. The last leaf and the root are flagged as last nodes by the caller.

static void rar50_blake2s_init_node (rar50_blake2s_t *s, const u32 node_offset, const u32 node_depth)
{
  u8 param[32];

  memset (param, 0, sizeof (param));

  param[ 0] = 32;
  param[ 1] = 0;
  param[ 2] = 8;
  param[ 3] = 2;
  param[ 8] = (u8) (node_offset >>  0);
  param[ 9] = (u8) (node_offset >>  8);
  param[10] = (u8) (node_offset >> 16);
  param[11] = (u8) (node_offset >> 24);
  param[14] = (u8) node_depth;
  param[15] = 32;

  memset (s, 0, sizeof (rar50_blake2s_t));

  for (u32 i = 0; i < 8; i++)
  {
    const u8 *w = &param[i * 4];

    s->h[i] = rar50_blake2s_iv[i] ^ ((u32) w[0] | ((u32) w[1] << 8) | ((u32) w[2] << 16) | ((u32) w[3] << 24));
  }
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
  for (u32 i = 0; i < 8; i++) rar50_blake2s_init_node (&s->leaf[i], i, 0);

  s->leaf[7].last_node = true;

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

// The digests of the eight leaves, in order, are the input of the root.

static void rar50_blake2sp_final (rar50_blake2sp_t *s, u8 *out)
{
  u8 leaf_digest[8][32];

  for (u32 i = 0; i < 8; i++) rar50_blake2s_final (&s->leaf[i], leaf_digest[i]);

  rar50_blake2s_t root;

  rar50_blake2s_init_node (&root, 0, 1);

  root.last_node = true;

  for (u32 i = 0; i < 8; i++) rar50_blake2s_update (&root, leaf_digest[i], 32);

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

// Whether the finished checksum is the one in the hash line. RAR 5.0 stores the CRC32 or the
// BLAKE2sp digest of a file as it is, or, where the encryption record of the entry sets HashMAC, as
// HMAC-SHA256 of it under hash_key, the second PBKDF2 output. The HMAC of a CRC32 runs over its 4
// bytes little-endian and is XORed down to 4 bytes in strides of 4, which are read little-endian
// again; the HMAC of a digest takes its place whole.

static bool rar50_sum_matches (rar50_sum_t *sum, const u32 check_type, const u8 *hash_key, const u8 *want)
{
  u8  value[32];
  u32 value_len = 4;

  if (sum->use_blake == true)
  {
    rar50_blake2sp_final (&sum->blake, value);

    value_len = 32;
  }
  else
  {
    const u32 crc = sum->crc ^ 0xffffffff;

    value[0] = (u8) (crc >>  0);
    value[1] = (u8) (crc >>  8);
    value[2] = (u8) (crc >> 16);
    value[3] = (u8) (crc >> 24);
  }

  const u32 keyed_type = (sum->use_blake == true) ? RAR50_CHECK_BLAKE2SP_MAC : RAR50_CHECK_CRC32_MAC;

  if (check_type == keyed_type)
  {
    u8 mac[32];

    rar50_hmac_sha256 (hash_key, value, value_len, mac);

    if (value_len == 32)
    {
      memcpy (value, mac, 32);
    }
    else
    {
      memset (value, 0, 4);

      for (u32 i = 0; i < 32; i++) value[i % 4] ^= mac[i];
    }
  }

  if (sum->use_blake == true)
  {
    const bool digest_ok = (memcmp (value, want, 32) == 0);

    return digest_ok;
  }

  // The hash line holds the CRC32 as a number, most significant byte first.

  const u32 got  = ((u32) value[0] <<  0) | ((u32) value[1] <<  8) | ((u32) value[2] << 16) | ((u32) value[3] << 24);
  const u32 line = ((u32) want[0]  << 24) | ((u32) want[1]  << 16) | ((u32) want[2]  <<  8) | ((u32) want[3]  <<  0);

  const bool crc_ok = (got == line);

  return crc_ok;
}

// ---- the RAR 5.0 decompressor ----

// The alphabet sizes: literals and match codes, distance codes as rar 5.x and as rar 7.x write
// them, low distance bits, repeat lengths, and the code the tables themselves are written in.

#define RAR50_SYMS_MAIN     306
#define RAR50_SYMS_DIST      64
#define RAR50_SYMS_DIST_EXT  80
#define RAR50_SYMS_LOW       16
#define RAR50_SYMS_LEN       44
#define RAR50_SYMS_PRE       20

#define RAR50_SYMS_ALL (RAR50_SYMS_MAIN + RAR50_SYMS_DIST_EXT + RAR50_SYMS_LEN + RAR50_SYMS_LOW)

#define RAR50_FILTER_DELTA 0
#define RAR50_FILTER_E8    1
#define RAR50_FILTER_E8E9  2
#define RAR50_FILTER_ARM   3

// The limits of the format: a filter block is at most 4 MiB, and at most 8192 filters are pending
// at a time.

#define RAR50_FILTER_BLOCK_MAX 0x400000
#define RAR50_FILTERS_MAX      8192

// The window is sized to the file, at least 1 MiB and up to the maximum. A file larger than the
// window still unpacks as long as no match reaches further back than the window is long.

#define RAR50_WIN_MIN 0x100000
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

  bool dist_ext;

  rar_huff_t huff_main;
  rar_huff_t huff_dist;
  rar_huff_t huff_low;
  rar_huff_t huff_len;
  rar_huff_t huff_pre;

  bool have_tables;

  // the block being read: the bit position its payload ends at, whether it is the last block of
  // the file, and whether it brings tables

  u64  block_end;
  bool block_final;
  bool block_new_tables;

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

// The next count bits of the stream, 1 to 16 of them, as a number.

static u32 rar50_take (rar50_ctx_t *ctx, const u32 count)
{
  const u32 value = rar_bits_peek (&ctx->bits) >> (16 - count);

  rar_bits_skip (&ctx->bits, count);

  return value;
}

// A block starts on a byte boundary with a header of 3 to 5 bytes: the flags, a check byte that
// gives 0x5a XORed with the other bytes of the header, and the size of the payload in 1 to 3 bytes,
// lowest first. The low 3 bits of the flags are the number of bits used of the last payload byte
// less one, bits 3 and 4 the number of size bytes less one, bit 6 marks the last block of the file
// and bit 7 a block that brings tables.

static u32 rar50_block_head (rar50_ctx_t *ctx, u8 *head)
{
  rar_bits_skip (&ctx->bits, (u32) ((8 - (ctx->bits.bit & 7)) & 7));

  head[0] = (u8) rar50_take (ctx, 8);

  const u32 len = 3 + ((head[0] >> 3) & 3);

  // Four size bytes is a value the flags cannot have.

  if (len == 6) return 0;

  u32 fold = head[0];

  for (u32 i = 1; i < len; i++)
  {
    head[i] = (u8) rar50_take (ctx, 8);

    fold ^= head[i];
  }

  const u32 got = ((fold == 0x5a) && (ctx->failed == false)) ? len : 0;

  return got;
}

// Reads the header of the next block and where its payload ends, which has to be inside the entry.

static bool rar50_block_open (rar50_ctx_t *ctx)
{
  u8 head[5];

  const u32 len = rar50_block_head (ctx, head);

  if (len == 0) return false;

  u64 size = 0;

  for (u32 i = len - 1; i >= 2; i--) size = (size << 8) | head[i];

  const u64 payload = ctx->bits.bit >> 3;

  if ((payload + size) > (ctx->bits.in_bits >> 3)) return false;

  ctx->block_end        = ((payload + size - 1) * 8) + (head[0] & 7) + 1;
  ctx->block_final      = ((head[0] & 0x40) != 0);
  ctx->block_new_tables = ((head[0] & 0x80) != 0);

  return true;
}

// The code lengths of the four alphabets come in a code of their own. First the 20 lengths of that
// code, 4 bits each, where a 15 is followed by 4 more bits: 0 for the length 15, or a count n for
// n + 2 zeros. Then the lengths of the main, distance, low distance bits and repeat length
// alphabets in one run: 0 to 15 are lengths, 16 and 17 repeat the length before and 18 and 19
// write zeros, 3 to 10 times after 3 more bits for the even symbols, 11 to 138 times after 7 for
// the odd ones.

static bool rar50_tables_load (rar50_ctx_t *ctx)
{
  // A block may only do without tables once an earlier one has brought them.

  if (ctx->block_new_tables == false) return ctx->have_tables;

  u8 level[RAR50_SYMS_PRE];

  u32 pos = 0;

  while (pos < RAR50_SYMS_PRE)
  {
    const u32 length = rar50_take (ctx, 4);

    const u32 zeros = (length == 15) ? rar50_take (ctx, 4) : 0;

    if (zeros == 0)
    {
      level[pos] = (u8) length;

      pos++;

      continue;
    }

    for (u32 n = 0; (n < zeros + 2) && (pos < RAR50_SYMS_PRE); n++)
    {
      level[pos] = 0;

      pos++;
    }
  }

  if (rar_huff_fits (level, RAR50_SYMS_PRE) == false) return false;

  rar_huff_make_tables (level, &ctx->huff_pre, RAR50_SYMS_PRE);

  const u32 dist_syms = (ctx->dist_ext == true) ? RAR50_SYMS_DIST_EXT : RAR50_SYMS_DIST;

  rar_huff_t *huff[4] = { &ctx->huff_main, &ctx->huff_dist, &ctx->huff_low, &ctx->huff_len };

  const u32 syms[4] = { RAR50_SYMS_MAIN, dist_syms, RAR50_SYMS_LOW, RAR50_SYMS_LEN };

  const u32 total = syms[0] + syms[1] + syms[2] + syms[3];

  u8 lengths[RAR50_SYMS_ALL];

  u32 at = 0;

  while ((at < total) && (ctx->failed == false))
  {
    const u32 sym = rar_huff_read (&ctx->bits, &ctx->huff_pre);

    if (sym < 16)
    {
      lengths[at] = (u8) sym;

      at++;

      continue;
    }

    const bool repeat = (sym < 18);

    const u32 run = ((sym & 1) == 0) ? rar50_take (ctx, 3) + 3 : rar50_take (ctx, 7) + 11;

    // There is no length to repeat before the first one.

    if ((repeat == true) && (at == 0)) return false;

    const u8 fill = (repeat == true) ? lengths[at - 1] : 0;

    for (u32 n = 0; (n < run) && (at < total); n++)
    {
      lengths[at] = fill;

      at++;
    }
  }

  if (ctx->failed == true) return false;

  u32 from = 0;

  for (u32 t = 0; t < 4; t++)
  {
    if (rar_huff_fits (&lengths[from], syms[t]) == false) return false;

    from += syms[t];
  }

  from = 0;

  for (u32 t = 0; t < 4; t++)
  {
    rar_huff_make_tables (&lengths[from], huff[t], syms[t]);

    from += syms[t];
  }

  ctx->have_tables = true;

  return true;
}

// Moves on to the next block while the payload of the current one is used up. False after the
// last block of the file, and where the next block header or its tables are not valid, which fails
// the stream.

static bool rar50_block_next (rar50_ctx_t *ctx)
{
  while (ctx->bits.bit >= ctx->block_end)
  {
    if (ctx->block_final == true) return false;

    const bool next_ok = ((rar50_block_open (ctx) == true) && (rar50_tables_load (ctx) == true));

    if (next_ok == false)
    {
      ctx->failed = true;

      return false;
    }
  }

  return true;
}

// A match length from its slot, 0 to 43: slots 0 to 7 are the lengths 2 to 9, and from slot 8 on
// each group of four slots doubles the step and reads one more bit.

static u32 rar50_match_length (rar50_ctx_t *ctx, const u32 slot)
{
  if (slot < 8)
  {
    const u32 length = slot + 2;

    return length;
  }

  const u32 bits = (slot / 4) - 1;

  const u32 length = ((4 | (slot & 3)) << bits) + rar50_take (ctx, bits) + 2;

  return length;
}

// A match distance from the slot the distance alphabet gives: slots 0 to 3 are the distances 1 to
// 4, and from slot 4 on each pair of slots doubles the step and reads one more bit. Of 4 bits or
// more, the lowest 4 come through the low distance code and the rest from the stream, up to 34 of
// them in the distance alphabet of rar 7.x.

static u64 rar50_match_dist (rar50_ctx_t *ctx)
{
  const u32 slot = rar_huff_read (&ctx->bits, &ctx->huff_dist);

  if (slot < 4)
  {
    const u64 dist = slot + 1;

    return dist;
  }

  const u32 bits = (slot / 2) - 1;

  u64 dist = ((u64) (2 | (slot & 1)) << bits) + 1;

  if (bits < 4)
  {
    dist += rar50_take (ctx, bits);

    return dist;
  }

  u64 high = 0;
  u32 left = bits - 4;

  while (left > 16)
  {
    high = (high << 16) | rar50_take (ctx, 16);

    left -= 16;
  }

  if (left > 0) high = (high << left) | rar50_take (ctx, left);

  dist += high << 4;

  dist += rar_huff_read (&ctx->bits, &ctx->huff_low);

  return dist;
}

// A new match that reaches further back than 256 bytes, 8 KiB and 256 KiB is one byte longer than
// its slot says for each of them.

static const u64 rar50_far_dist[3] = { 0x100, 0x2000, 0x40000 };

// Hands the window bytes up to position to on to the checksum as they are.

static void rar50_pass (rar50_ctx_t *ctx, const u64 to)
{
  if (to <= ctx->w.written) return;

  rar_window_sum (&ctx->w, ctx->w.written, to, rar50_sum_update, ctx->sum);

  ctx->w.written = to;
}

// The ARM filter: the target of each BL instruction with the condition always, back from absolute
// to relative. The instructions are the 4 byte words from the start of the block, and a target
// counts in words from the position of its instruction in the file.

static void rar50_filter_arm (u8 *data, const u32 size, const u32 file_offset)
{
  for (u32 pos = 0; pos + 4 <= size; pos += 4)
  {
    if (data[pos + 3] != 0xeb) continue;

    const u32 insn = ((u32) data[pos + 0] << 0) | ((u32) data[pos + 1] << 8) | ((u32) data[pos + 2] << 16) | ((u32) data[pos + 3] << 24);

    const u32 rel = ((insn - ((file_offset + pos) >> 2)) & 0x00ffffff) | 0xeb000000;

    data[pos + 0] = (u8) (rel >>  0);
    data[pos + 1] = (u8) (rel >>  8);
    data[pos + 2] = (u8) (rel >> 16);
    data[pos + 3] = (u8) (rel >> 24);
  }
}

// Runs a filter over its block, which is complete in the window, and hands the result on to the
// checksum. E8, E8E9 and ARM take the position of the block in the file.

static void rar50_filter_run (rar50_ctx_t *ctx, const rar50_filter_t *flt)
{
  // The block in one piece, out of the window, which may wrap inside it.

  for (u32 done = 0; done < flt->length; )
  {
    const u64 at   = (flt->start + done) & ctx->w.mask;
    const u64 take = MIN ((u64) (flt->length - done), (ctx->w.mask + 1) - at);

    memcpy (&ctx->filter_src[done], &ctx->w.buf[at], take);

    done += (u32) take;
  }

  const u32 file_offset = (u32) flt->start;

  const u8 *out = ctx->filter_src;

  if (flt->type == RAR50_FILTER_DELTA)
  {
    rar_filter_delta (ctx->filter_src, ctx->filter_dst, flt->length, flt->channels);

    out = ctx->filter_dst;
  }
  else if (flt->type == RAR50_FILTER_ARM)
  {
    rar50_filter_arm (ctx->filter_src, flt->length, file_offset);
  }
  else if (flt->type <= RAR50_FILTER_E8E9)
  {
    rar_filter_e8 (ctx->filter_src, flt->length, file_offset, (flt->type == RAR50_FILTER_E8E9), 0xffffff);
  }
  else
  {
    // Types 4 to 7 are not defined, and the block would reach the checksum unfiltered.

    ctx->unsupported = true;
  }

  rar50_sum_update (ctx->sum, out, flt->length);

  ctx->w.written = flt->start + flt->length;
}

// The flush () of the window: hands on what it can. The bytes from the start of a filter block
// wait in the window until the whole block is unpacked.

static void rar50_flush (void *arg)
{
  rar50_ctx_t *ctx = (rar50_ctx_t *) arg;

  for (; ctx->filters_at < ctx->filters_cnt; ctx->filters_at++)
  {
    const rar50_filter_t *flt = &ctx->filters[ctx->filters_at];

    // A filter block has to start at or after the end of the one before. One that starts before
    // what was handed on already does not, and its filter is dropped: its bytes reached the
    // checksum as they were.

    if (flt->start < ctx->w.written) continue;

    if (flt->start >= ctx->w.produced) break;

    rar50_pass (ctx, flt->start);

    if ((flt->start + flt->length) > ctx->w.produced) return;

    if (flt->length > 0) rar50_filter_run (ctx, flt);
  }

  // The queue starts over once every filter in it has run.

  if (ctx->filters_at == ctx->filters_cnt)
  {
    ctx->filters_at  = 0;
    ctx->filters_cnt = 0;
  }

  rar50_pass (ctx, ctx->w.produced);
}

// A number of a filter record: 2 bits give its size, 1 to 4 bytes, which follow lowest first.

static u32 rar50_filter_number (rar50_ctx_t *ctx)
{
  u8 le[4] = { 0, 0, 0, 0 };

  const u32 bytes = rar50_take (ctx, 2) + 1;

  for (u32 i = 0; i < bytes; i++) le[i] = (u8) rar50_take (ctx, 8);

  const u32 value = (u32) le[0] | ((u32) le[1] << 8) | ((u32) le[2] << 16) | ((u32) le[3] << 24);

  return value;
}

// The filter record after symbol 256: where the block starts, counted from the next byte to unpack,
// its length, the filter type in 3 bits and, for the delta filter, the number of channels less one
// in 5 more. A filter that claims a block longer than the format allows is kept with a length of 0.

static bool rar50_filter_queue (rar50_ctx_t *ctx)
{
  const u32 offset = rar50_filter_number (ctx);
  const u32 length = rar50_filter_number (ctx);

  const u32 type = rar50_take (ctx, 3);

  const u32 channels = (type == RAR50_FILTER_DELTA) ? rar50_take (ctx, 5) + 1 : 0;

  // A filter that ran keeps its place until every filter in the queue has run. When the queue is
  // full, the filters that ran give theirs up to those still waiting, and only a queue of waiting
  // filters, more than the format allows, makes the stream unsupported.

  if (ctx->filters_cnt >= RAR50_FILTERS_MAX)
  {
    rar50_flush (ctx);

    if (ctx->filters_at > 0)
    {
      memmove (ctx->filters, &ctx->filters[ctx->filters_at], (ctx->filters_cnt - ctx->filters_at) * sizeof (rar50_filter_t));

      ctx->filters_cnt -= ctx->filters_at;
      ctx->filters_at   = 0;
    }

    if (ctx->filters_cnt >= RAR50_FILTERS_MAX)
    {
      ctx->unsupported = true;

      return false;
    }
  }

  rar50_filter_t *flt = &ctx->filters[ctx->filters_cnt];

  flt->start    = ctx->w.produced + offset;
  flt->length   = (length > RAR50_FILTER_BLOCK_MAX) ? 0 : length;
  flt->type     = type;
  flt->channels = channels;

  ctx->filters_cnt++;

  return true;
}

// Unpacks one RAR 5.0 file that does not continue a solid stream and feeds what it unpacks to sum.
// dist_ext selects the distance alphabet of rar 7.x. Returns true when the stream gave unpack_size
// bytes, the unpacked size of the file header, and every one of them reached the checksum.
// *header_ok says whether the first block header was valid, which is what tells a wrong password
// from a stream of the other table layout. *unsupported says the stream is one this decoder cannot
// unpack.

static bool rar50_unpack (rar50_buffers_t *buffers, const rar_input_t *input, const u64 unpack_size, const bool dist_ext, rar50_sum_t *sum, bool *header_ok, bool *unsupported)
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
  ctx.dist_ext   = dist_ext;

  *header_ok   = false;
  *unsupported = false;

  if (rar50_block_open (&ctx) == false) return false;

  *header_ok = true;

  if (rar50_tables_load (&ctx) == false) return false;

  // The four distances used last, newest first, and the length of the last match. Until a match
  // fills them they hold a distance no window reaches, which copies zeros, and symbol 257 does
  // nothing before the first match.

  u64 dists[4] = { (u64) -1, (u64) -1, (u64) -1, (u64) -1 };

  u32 prior_len = 0;

  while (ctx.failed == false)
  {
    if (rar50_block_next (&ctx) == false) break;

    // The unpacked size is where the file ends: what the stream holds after it does not reach the
    // checksum.

    if (ctx.w.produced >= ctx.w.dest_size) break;

    const u32 sym = rar_huff_read (&ctx.bits, &ctx.huff_main);

    if (sym < 256)
    {
      rar_emit (&ctx.w, (u8) sym);

      continue;
    }

    if (sym == 256)
    {
      if (rar50_filter_queue (&ctx) == false) break;

      continue;
    }

    if (sym == 257)
    {
      if (prior_len > 0) rar_copy (&ctx.w, prior_len, dists[0]);

      continue;
    }

    // 258 to 261 repeat one of the recent distances, with a length from the repeat length alphabet.
    // From 262 on the symbol is the length slot of a new match, and a distance follows.

    u32 pick   = 3;
    u32 length = 0;
    u64 dist   = 0;

    if (sym >= 262)
    {
      length = rar50_match_length (&ctx, sym - 262);

      dist = rar50_match_dist (&ctx);

      for (u32 i = 0; i < 3; i++)
      {
        if (dist > rar50_far_dist[i]) length++;
      }
    }
    else
    {
      pick = sym - 258;

      dist = dists[pick];

      length = rar50_match_length (&ctx, rar_huff_read (&ctx.bits, &ctx.huff_len));
    }

    // The distance moves to the front, and a new one pushes out the oldest.

    for (u32 i = pick; i > 0; i--) dists[i] = dists[i - 1];

    dists[0] = dist;

    prior_len = length;

    rar_copy (&ctx.w, length, dist);
  }

  if (ctx.failed == false) rar50_flush (&ctx);

  *unsupported = ctx.unsupported;

  if (ctx.failed      == true) return false;
  if (ctx.unsupported == true) return false;

  // A filter that still waits for its block means the stream ended inside it, before all bytes
  // reached the checksum.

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
