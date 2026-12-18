/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// RAR 1.5 and RAR 2.0: what modules 46500 and 46600 do on the host. Included as one
// translation unit, nothing exported.
//
// The kernel sets the cipher up from the password. A small stored entry it also verifies itself.
// Every other entry comes here with the key the kernel derived, to be decrypted, unpacked if it
// is compressed, and compared with the CRC32 of the file.
//
// The ciphers and the decompressors are written from the format as
// https://github.com/bitplane/rar-research describes it: RAR13_FORMAT_SPECIFICATION.md section 6
// for the RAR 1.5 decompressor, which RAR 1.5 shares with RAR 1.3, and
// RAR15_40_FORMAT_SPECIFICATION.md sections 14, 16 and 17 for the ciphers and RAR 2.0.

#include "cpu_crc32.h"

#include "rar_common.c"

// The largest stored RAR 2.0 entry the kernel verifies itself, which a discrete GPU does many times
// faster than the host. It travels in the esalt, which every hash of a run has at one size, so it
// is not the whole 4 MiB a line may carry. The size of the run is taken from its lines, see
// rar1520_kernel_room (). A stored RAR 1.5 entry needs no such room, see rar1520_t.

#define RAR1520_KERNEL_DATA 262144

// The most encrypted data one hash line may carry. tools/rar2hashcat.py writes an entry whole up to
// this size and nothing above it, because a cut stream cannot be checked against the file CRC32.

#define RAR1520_DATA_MAX (4 * 1024 * 1024)

// RAR 2.0 dictionaries go up to 1 MiB. RAR 1.5 uses 64 KiB of the same window.

#define RAR1520_WIN_SIZE 0x100000
#define RAR1520_WIN_MASK (RAR1520_WIN_SIZE - 1)

// ---- RAR 1.5 cipher, from the key the kernel set up ----

// A 16 bit word rotated right by one bit.

#define RAR15_ROR16(x) ((((x) >> 1) | ((x) << 15)) & 0xffff)

// Moves the four 16 bit key words w on by one byte and answers the byte of key stream that goes
// with it, the high half of the first word.

static u8 rar15_key_step (u32 *w)
{
  w[0] = (w[0] + 0x1234) & 0xffff;

  const u32 mix = rar_crc32tab[0][(w[0] >> 1) & 0xff];

  w[1] = (w[1] ^ mix) & 0xffff;
  w[2] = (w[2] - (mix >> 16)) & 0xffff;
  w[3] = RAR15_ROR16 (RAR15_ROR16 (w[3]) ^ w[1]);
  w[0] = w[0] ^ w[2] ^ w[3];

  const u8 stream = (u8) (w[0] >> 8);

  return stream;
}

// XORs len bytes with the key stream, which decrypts as it encrypts. The key words are left at
// the byte after the last.

static void rar15_decrypt (u32 *key, const u8 *in, u8 *out, const u32 len)
{
  u32 w[4];

  memcpy (w, key, sizeof (w));

  for (u32 i = 0; i < len; i++) out[i] = in[i] ^ rar15_key_step (w);

  memcpy (key, w, sizeof (w));
}

// ---- RAR 2.0 cipher, from the key and the table the kernel set up ----

static u32 rar20_rotl (const u32 x, const u32 n)
{
  const u32 r = (x << n) | (x >> (32 - n));

  return r;
}

// Each of the four bytes of x replaced by its entry in the 256 byte table of the key.

static u32 rar20_sbox32 (const u8 *sbox, const u32 x)
{
  const u32 lo = ((u32) sbox[(x >>  0) & 0xff] <<  0) | ((u32) sbox[(x >>  8) & 0xff] <<  8);
  const u32 hi = ((u32) sbox[(x >> 16) & 0xff] << 16) | ((u32) sbox[(x >> 24) & 0xff] << 24);

  const u32 y = lo | hi;

  return y;
}

// One round of the Feistel network: the pair (x, y) and the round key rk give what is XORed into
// the other pair, (*p, *q). The rounds alternate between the two pairs, so none of them is moved.

static void rar20_round (const u8 *sbox, const u32 rk, const u32 x, const u32 y, u32 *p, u32 *q)
{
  *p ^= rar20_sbox32 (sbox, (x + rar20_rotl (y, 11)) ^ rk);
  *q ^= rar20_sbox32 (sbox, (y ^ rar20_rotl (x, 17)) + rk);
}

// Little-endian words, the byte order of the RAR 2.0 cipher.

static u32 rar_le32_get (const u8 *b)
{
  const u32 v = (u32) b[0] | ((u32) b[1] << 8) | ((u32) b[2] << 16) | ((u32) b[3] << 24);

  return v;
}

static void rar_le32_put (const u32 v, u8 *b)
{
  b[0] = (u8) (v >>  0);
  b[1] = (u8) (v >>  8);
  b[2] = (u8) (v >> 16);
  b[3] = (u8) (v >> 24);
}

// Decrypts len bytes, a multiple of 16. The 32 rounds take the key words as round keys from the
// last to the first, 3, 2, 1, 0 and again, which undoes encryption. Every key word then takes in
// the CRC32 table entries of the ciphertext bytes at its own position in the four words, so the
// key is left where the next block starts.

static void rar20_decrypt (u32 *key, const u8 *sbox, const u8 *in, u8 *out, const u32 len)
{
  u32 k[4];

  memcpy (k, key, sizeof (k));

  for (u32 off = 0; off + 16 <= len; off += 16)
  {
    u32 ct[4];

    for (u32 i = 0; i < 4; i++) ct[i] = rar_le32_get (&in[off + (i * 4)]);

    u32 a = ct[0] ^ k[0];
    u32 b = ct[1] ^ k[1];
    u32 c = ct[2] ^ k[2];
    u32 d = ct[3] ^ k[3];

    for (u32 pass = 0; pass < 8; pass++)
    {
      rar20_round (sbox, k[3], c, d, &a, &b);
      rar20_round (sbox, k[2], a, b, &c, &d);
      rar20_round (sbox, k[1], c, d, &a, &b);
      rar20_round (sbox, k[0], a, b, &c, &d);
    }

    rar_le32_put (c ^ k[0], &out[off +  0]);
    rar_le32_put (d ^ k[1], &out[off +  4]);
    rar_le32_put (a ^ k[2], &out[off +  8]);
    rar_le32_put (b ^ k[3], &out[off + 12]);

    for (u32 j = 0; j < 4; j++)
    {
      const u32 shift = j * 8;

      k[j] ^= rar_crc32tab[0][(ct[0] >> shift) & 0xff] ^ rar_crc32tab[0][(ct[1] >> shift) & 0xff] ^ rar_crc32tab[0][(ct[2] >> shift) & 0xff] ^ rar_crc32tab[0][(ct[3] >> shift) & 0xff];
    }
  }

  memcpy (key, k, sizeof (k));
}

// An encrypted entry that is decrypted as the decoder reads on, through rar1520_more (). data is
// the entry, size bytes of it. plain is where it is decrypted to, and done says how much of it is
// decrypted. Both ciphers move their key on with what they decrypt, so key is that of byte done.

typedef struct rar1520_source
{
  u32       version;
  u32       key[4];
  const u8 *subst;
  const u8 *data;
  u8       *plain;
  u64       size;
  u64       done;

} rar1520_source_t;

// The least rar1520_more () decrypts at once: one block of the RAR 2.0 cipher, which costs as much
// as a hundred blocks of AES do with the AES instructions. The first table of a RAR 2.0 stream
// lies within it, and turns nearly every wrong password away.

#define RAR1520_FIRST_CHUNK 16

// Decrypts on to byte upto, which is a multiple of 16 or the end of the entry.

static void rar1520_source_upto (rar1520_source_t *source, const u64 upto)
{
  if (upto <= source->done) return;

  const u32 len = (u32) (upto - source->done);

  if (source->version == 20)
  {
    rar20_decrypt (source->key, source->subst, &source->data[source->done], &source->plain[source->done], len);
  }
  else
  {
    rar15_decrypt (source->key, &source->data[source->done], &source->plain[source->done], len);
  }

  source->done = upto;
}

// The more () of a stream that is decrypted on demand, see rar_bits_t: decrypts on to byte want or
// further, at least twice what is there, and answers how far plain is decrypted.

static u64 rar1520_more (void *arg, MAYBE_UNUSED const u64 have, const u64 want)
{
  rar1520_source_t *source = (rar1520_source_t *) arg;

  if (want <= source->done) return source->done;

  u64 upto = MAX (want, source->done * 2);

  upto = MAX (upto, RAR1520_FIRST_CHUNK);
  upto = (upto + 15) & ~15ull;
  upto = MIN (upto, source->size);

  rar1520_source_upto (source, upto);

  return upto;
}

// ---- what both decompressors share ----

// The ciphers run in front of the decoder, so the window hands its bytes on to the CRC32 and
// nothing else.

typedef struct rar1520_ctx
{
  rar_bits_t   bits;
  rar_window_t w;

  u32 crc;

  bool failed;

} rar1520_ctx_t;

static void rar1520_flush (void *arg)
{
  rar1520_ctx_t *ctx = (rar1520_ctx_t *) arg;

  rar_window_sum (&ctx->w, ctx->w.written, ctx->w.produced, rar_window_crc32, &ctx->crc);

  ctx->w.written = ctx->w.produced;
}

// A stream to unpack to unpack_size bytes in win.

static void rar1520_ctx_init (rar1520_ctx_t *ctx, u8 *win, const rar_input_t *input, const u32 unpack_size)
{
  memset (ctx, 0, sizeof (rar1520_ctx_t));

  rar_bits_init (&ctx->bits, input, &ctx->failed);

  ctx->w.buf       = win;
  ctx->w.mask      = RAR1520_WIN_MASK;
  ctx->w.dest_size = unpack_size;
  ctx->w.flush     = rar1520_flush;
  ctx->w.flush_arg = ctx;
  ctx->w.failed    = &ctx->failed;

  ctx->crc = 0xffffffff;
}

// Whether the stream produced exactly unpack_size bytes, with their CRC32 in *crc32.

static bool rar1520_ctx_done (rar1520_ctx_t *ctx, u32 *crc32)
{
  rar1520_flush (ctx);

  *crc32 = ctx->crc ^ 0xffffffff;

  const bool ok = ((ctx->failed == false) && (ctx->w.produced == ctx->w.dest_size));

  return ok;
}

static void rar1520_copy (rar1520_ctx_t *ctx, const u32 length, const u32 dist)
{
  // A match past the unpacked size, which RAR 1.5 and 2.0 never write.

  if (ctx->w.produced + length > ctx->w.dest_size)
  {
    ctx->failed = true;

    return;
  }

  // A match that starts before the first byte of the file, which no known packer writes either:
  // none finds a match in data it has not seen. The bytes before the file read as zeros, so an
  // entry that holds one would still unpack, and is turned away here. Nearly every wrong password
  // brings one within its first matches, and RAR 1.5 has no other test, so this is what ends its
  // stream.

  if (dist > ctx->w.produced)
  {
    ctx->failed = true;

    return;
  }

  rar_copy (&ctx->w, length, dist);
}

// ---- RAR 1.5 decompressor ----

// The fixed codes RAR 1.5 writes its numbers in, each as the number of its codes of every length
// from 1 to 12 bits. They are canonical: the codes of a length follow on from those of the length
// before, and the symbols count up through them, shortest first. Each code fills the whole code
// space, so the next 16 bits always start with one of its codes.
//
// Two codes for match lengths, the second for longer ones, and five for positions in the
// adaptive tables, from the one that favours the first positions most to the flattest. The
// middle one also reads the flag bytes and the distances of short matches.

static const u8 rar15_length_codes[2][13] =
{
  { 0, 0, 2, 1, 2, 2, 4, 5, 4, 4, 8, 0, 224 },
  { 0, 0, 0, 5, 2, 2, 4, 5, 4, 4, 8, 2, 220 },
};

static const u8 rar15_place_codes[5][13] =
{
  { 0, 0, 0, 0, 8,  8,  8,  9,   0,   0,  0,  0, 224 },
  { 0, 0, 0, 0, 0,  4, 40, 16,  16,   4,  0, 47, 130 },
  { 0, 0, 0, 0, 0,  2,  5, 46,  64, 116, 24,  0,   0 },
  { 0, 0, 0, 0, 0,  0,  2, 14, 202,  33,  6,  0,   0 },
  { 0, 0, 0, 0, 0,  0,  0,  0, 255,   2,  0,  0,   0 },
};

// The place code of a literal goes by how far above these limits the average literal position
// is, and that of a long match distance by its own average. The further down the tables the
// symbols are, the flatter the code.

static const u32 rar15_lit_limits[4] = { 0x0dff, 0x35ff, 0x5dff, 0x75ff };
static const u32 rar15_far_limits[2] = { 0x06ff, 0x28ff };

// The short match codes, left aligned in a byte, and their lengths in bits, for the 15 kinds of a
// short match. The first set is used while short matches average below 37, the second above.
// A toggle in the stream adds a bit to the code of kind 1 in the first set and of kind 3 in the
// second. Without it, that code covers the one of kind 14, which then cannot be written.

static const u8 rar15_short_codes[2][15] =
{
  { 0x00, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0 },
  { 0x00, 0x40, 0x60, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0 },
};

static const u8 rar15_short_widths[2][15] =
{
  { 1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4 },
  { 2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4 },
};

static const u32 rar15_short_toggled[2] = { 1, 3 };

// The kind of short match and the bits its code takes, by the next byte of the stream, for each
// set and toggle. Filled by rar15_state_init ().

typedef struct rar15_short_table
{
  u8 kind[256];
  u8 width[256];

} rar15_short_table_t;

static rar15_short_table_t rar15_short_tables[2][2];

// An adaptive table: 256 symbols in the high byte of each entry, with a count of their uses in
// the low byte, kept in order of the count, highest first, so that what is used often moves to a
// position with a short code. above[c] is how many entries count more than c, which is the
// position the entries of count c start at.

typedef struct rar15_ranks
{
  u16 entry[256];
  u8  above[256];

} rar15_ranks_t;

// Gives the counts again by position, 7 to the first 32 entries down to 0 to the last 32, when
// one would run over.

static void rar15_ranks_rescale (rar15_ranks_t *ranks)
{
  for (u32 i = 0; i < 256; i++)
  {
    const u32 group = i >> 5;

    ranks->entry[i] = (u16) ((ranks->entry[i] & 0xff00) | (group ^ 7));

    // 32 entries for each count above c, none above a count of 7 or more.

    ranks->above[i] = (i < 8) ? (u8) ((7 - i) << 5) : 0;
  }
}

// The symbol at pos, which counts one more use and changes places with the first entry of its old
// count. max_count is the highest count the table keeps.

static u32 rar15_ranks_use (rar15_ranks_t *ranks, const u32 pos, const u32 max_count)
{
  if ((ranks->entry[pos] & 0xff) >= max_count) rar15_ranks_rescale (ranks);

  const u32 entry = ranks->entry[pos];

  const u32 to = ranks->above[entry & 0xff]++;

  ranks->entry[pos] = ranks->entry[to];
  ranks->entry[to]  = (u16) (entry + 1);

  const u32 sym = entry >> 8;

  return sym;
}

// What a RAR 1.5 stream carries from one symbol to the next. The four tables give the literals,
// the high bits of long match distances, the flag bytes, and the distances of short matches,
// which move up one place with each use. The averages pick the codes, the weights of literals
// and long matches decide which of them takes the shorter flag, and a run of literals that ends
// with a flag byte switches the flags off (lit_only) until the literal code asks for them back.

typedef struct rar15_state
{
  rar15_ranks_t lits;
  rar15_ranks_t fars;
  rar15_ranks_t flag_bytes;

  u8 nears[256];

  u32 lit_avg;
  u32 far_avg;
  u32 short_avg;
  u32 long_avg;
  u32 near_avg;
  u32 bonus_dist;
  u32 lit_weight;
  u32 lz_weight;
  u32 lit_run;
  u32 short_alt;
  u32 rep_run;
  u32 flags;
  u32 flags_left;

  bool lit_only;

  u32 recent[4];
  u32 recent_at;
  u32 prev_dist;
  u32 prev_len;

} rar15_state_t;

// The next n bits of the stream, n up to 16.

static u32 rar15_read_bits (rar1520_ctx_t *ctx, const u32 n)
{
  const u32 value = rar_bits_peek (&ctx->bits) >> (16 - n);

  rar_bits_skip (&ctx->bits, n);

  return value;
}

// The next symbol of code count, one of the tables above.

static u32 rar15_read_code (rar1520_ctx_t *ctx, const u8 *count)
{
  const u32 next = rar_bits_peek (&ctx->bits);

  u32 first_code = 0;
  u32 first_sym  = 0;

  for (u32 len = 1; ; len++)
  {
    const u32 shift = 16 - len;

    const u32 end = first_code + ((u32) count[len] << shift);

    if (next < end)
    {
      rar_bits_skip (&ctx->bits, len);

      const u32 sym = first_sym + ((next - first_code) >> shift);

      return sym;
    }

    first_code = end;
    first_sym += count[len];
  }
}

// The index of the place code for avg, which the n ascending limits divide.

static u32 rar15_pick (const u32 avg, const u32 *limits, const u32 n)
{
  u32 idx = 0;

  while ((idx < n) && (avg > limits[idx])) idx++;

  return idx;
}

static void rar15_average (u32 *avg, const u32 value, const u32 shift)
{
  *avg += value;
  *avg -= *avg >> shift;
}

static void rar15_weigh (u32 *gain, u32 *lose)
{
  *gain += 16;

  if (*gain <= 0xff) return;

  *gain  = 0x90;
  *lose >>= 1;
}

// The next flag byte, from its table.

static void rar15_flag_byte (rar1520_ctx_t *ctx, rar15_state_t *s)
{
  const u32 pos = rar15_read_code (ctx, rar15_place_codes[2]);

  // A corrupt stream can name a position past the table.

  if (pos < 256) s->flags = rar15_ranks_use (&s->flag_bytes, pos, 0xff);

  s->flags_left = 8;
}

// The next flag bit. Once a flag byte is used up, it is the first bit of the next one.

static u32 rar15_flag (rar1520_ctx_t *ctx, rar15_state_t *s)
{
  if (s->flags_left == 0) rar15_flag_byte (ctx, s);

  s->flags_left--;

  const u32 bit = s->flags >> 7;

  s->flags = (s->flags << 1) & 0xff;

  return bit;
}

// A match whose distance joins the last four.

static void rar15_match (rar1520_ctx_t *ctx, rar15_state_t *s, const u32 length, const u32 dist)
{
  s->recent[s->recent_at] = dist;

  s->recent_at = (s->recent_at + 1) & 3;

  s->prev_dist = dist;
  s->prev_len  = length;

  rar1520_copy (ctx, length, dist);
}

static void rar15_literal (rar1520_ctx_t *ctx, rar15_state_t *s)
{
  const u32 code = rar15_pick (s->lit_avg, rar15_lit_limits, 4);

  const u32 sym = rar15_read_code (ctx, rar15_place_codes[code]);

  u32 pos = sym & 0xff;

  if (s->lit_only == true)
  {
    // Without flags, symbol 0 is not a literal and every literal is one symbol up. It leads a bit
    // that turns the flags back on, or else a match of length 3 or 4 with a distance in a place
    // code and 5 bits, which joins none of the last distances.

    if (sym == 0)
    {
      if (rar15_read_bits (ctx, 1) == 1)
      {
        s->lit_only = false;
        s->lit_run  = 0;

        return;
      }

      const u32 length = 3 + rar15_read_bits (ctx, 1);

      const u32 high = rar15_read_code (ctx, rar15_place_codes[2]);

      const u32 dist = (high << 5) | rar15_read_bits (ctx, 5);

      rar1520_copy (ctx, length, dist);

      return;
    }

    pos = sym - 1;
  }
  else
  {
    if ((s->lit_run >= 16) && (s->flags_left == 0)) s->lit_only = true;

    s->lit_run++;
  }

  rar15_average (&s->lit_avg, pos, 8);

  rar15_weigh (&s->lit_weight, &s->lz_weight);

  const u32 byte = rar15_ranks_use (&s->lits, pos, 0xa1);

  rar_emit (&ctx->w, (u8) byte);
}

// The length symbol of a long match. Its code goes by the average length: from 64 one of the two
// length codes, below it as many zeros as the symbol and a one, or eight zeros and 8 bits.

static u32 rar15_long_length (rar1520_ctx_t *ctx, rar15_state_t *s)
{
  u32 length = 0;

  if (s->long_avg >= 64)
  {
    length = rar15_read_code (ctx, rar15_length_codes[(s->long_avg >= 122) ? 1 : 0]);
  }
  else
  {
    while ((length < 8) && (rar15_read_bits (ctx, 1) == 0)) length++;

    if (length == 8) length = rar15_read_bits (ctx, 8);
  }

  rar15_average (&s->long_avg, length, 5);

  return length;
}

// The distance of a long match: its high bits from the table of distances, by a place code its
// own average picks, and the low 7 bits as they are.

static u32 rar15_long_dist (rar1520_ctx_t *ctx, rar15_state_t *s)
{
  const u32 place = rar15_read_code (ctx, rar15_place_codes[rar15_pick (s->far_avg, rar15_far_limits, 2)]);

  rar15_average (&s->far_avg, place, 8);

  const u32 high = rar15_ranks_use (&s->fars, place & 0xff, 0xff);

  const u32 dist = (high << 7) | rar15_read_bits (ctx, 7);

  return dist;
}

static void rar15_long_match (rar1520_ctx_t *ctx, rar15_state_t *s)
{
  s->lit_run = 0;

  rar15_weigh (&s->lz_weight, &s->lit_weight);

  // Where the next long matches get their extra byte, which goes by the averages as they stand
  // before this match.

  const bool far_bonus = ((s->near_avg > 0xb0) || ((s->lit_avg >= 0x2a00) && (s->long_avg < 0x40)));

  const u32 length = rar15_long_length (ctx, s);
  const u32 dist   = rar15_long_dist (ctx, s);

  if ((length == 0) && (dist <= s->bonus_dist))
  {
    rar15_average (&s->near_avg, 1, 8);
  }
  else if ((length != 1) && (length != 4) && (s->near_avg > 0))
  {
    s->near_avg--;
  }

  const u32 total = length + 3 + ((dist >= s->bonus_dist) ? 1 : 0) + ((dist <= 256) ? 8 : 0);

  s->bonus_dist = (far_bonus == true) ? 0x7f00 : 0x2001;

  rar15_match (ctx, s, total, dist);
}

// The kind of a short match: 0 to 8 a match of length 2 to 10 at a distance from the near table,
// 9 the last match again, 10 to 13 one of the last four distances with a length code, 14 a length
// code and a distance of 32 KiB and up in 15 bits.

static void rar15_short_match (rar1520_ctx_t *ctx, rar15_state_t *s)
{
  s->lit_run = 0;

  // After the last match came twice in a row, one bit says whether it comes again.

  if (s->rep_run == 2)
  {
    if (rar15_read_bits (ctx, 1) == 1)
    {
      rar1520_copy (ctx, s->prev_len, s->prev_dist);

      return;
    }

    s->rep_run = 0;
  }

  const u32 set = (s->short_avg >= 37) ? 1 : 0;

  const rar15_short_table_t *table = &rar15_short_tables[set][s->short_alt];

  const u32 next = rar_bits_peek (&ctx->bits) >> 8;

  const u32 kind = table->kind[next];

  rar_bits_skip (&ctx->bits, table->width[next]);

  if (kind == 9)
  {
    s->rep_run++;

    rar1520_copy (ctx, s->prev_len, s->prev_dist);

    return;
  }

  s->rep_run = 0;

  if (kind == 14)
  {
    const u32 length = rar15_read_code (ctx, rar15_length_codes[1]) + 5;

    const u32 dist = 0x8000 | rar15_read_bits (ctx, 15);

    s->prev_dist = dist;
    s->prev_len  = length;

    rar1520_copy (ctx, length, dist);

    return;
  }

  if (kind >= 10)
  {
    const u32 dist = s->recent[(s->recent_at - (kind - 9)) & 3];

    const u32 sym = rar15_read_code (ctx, rar15_length_codes[0]);

    // The last length symbol with the most recent distance is not a match: it flips the toggle of
    // the short codes.

    if ((kind == 10) && (sym == 255))
    {
      s->short_alt ^= 1;

      return;
    }

    u32 length = sym + 2;

    if (dist > 256)            length++;
    if (dist >= s->bonus_dist) length++;

    rar15_match (ctx, s, length, dist);

    return;
  }

  rar15_average (&s->short_avg, kind, 4);

  const u32 pos = rar15_read_code (ctx, rar15_place_codes[2]) & 0xff;

  const u8 near_dist = s->nears[pos];

  if (pos > 0)
  {
    s->nears[pos]     = s->nears[pos - 1];
    s->nears[pos - 1] = near_dist;
  }

  rar15_match (ctx, s, kind + 2, (u32) near_dist + 1);
}

// The state every RAR 1.5 stream starts from, which is the same for all of them. It is worked out
// once, by rar15_state_init () before any hook thread runs, and copied for every candidate, whose
// stream seldom gets past its first matches.

static rar15_state_t rar15_state_start;

static void rar15_state_init (void)
{
  rar15_state_t *s = &rar15_state_start;

  memset (s, 0, sizeof (rar15_state_t));

  for (u32 i = 0; i < 256; i++)
  {
    s->lits.entry[i]       = (u16) (i << 8);
    s->fars.entry[i]       = (u16) (i << 8);
    s->flag_bytes.entry[i] = (u16) (((256 - i) & 0xff) << 8);
    s->nears[i]            = (u8) i;
  }

  rar15_ranks_rescale (&s->fars);

  s->lit_avg    = 0x3500;
  s->bonus_dist = 0x2001;
  s->lit_weight = 0x80;
  s->lz_weight  = 0x80;
  s->prev_dist  = 0xffffffff;

  for (u32 i = 0; i < 4; i++) s->recent[i] = 0xffffffff;

  // Every byte starts one code of a set. Where a code covers a longer one, the first kind of the
  // two takes the byte, so the kinds are filled in from the last.

  for (u32 set = 0; set < 2; set++)
  {
    for (u32 toggle = 0; toggle < 2; toggle++)
    {
      rar15_short_table_t *table = &rar15_short_tables[set][toggle];

      for (u32 i = 0; i < 15; i++)
      {
        const u32 kind = 14 - i;

        const u32 longer = ((toggle == 1) && (kind == rar15_short_toggled[set])) ? 1 : 0;

        const u32 width = rar15_short_widths[set][kind] + longer;

        const u32 from = rar15_short_codes[set][kind];
        const u32 upto = from + (1u << (8 - width));

        for (u32 b = from; b < upto; b++)
        {
          table->kind[b]  = (u8) kind;
          table->width[b] = (u8) width;
        }
      }
    }
  }
}

// Unpacks one RAR 1.5 file that does not continue a solid stream. Returns true when the stream
// produced exactly unpack_size bytes, with their CRC32 in *crc32.

static bool rar15_unpack (u8 *win, const rar_input_t *input, const u32 unpack_size, u32 *crc32)
{
  rar1520_ctx_t ctx;

  rar1520_ctx_init (&ctx, win, input, unpack_size);

  rar15_state_t s = rar15_state_start;

  // The first flag byte opens the stream, ahead of anything it flags.

  if (unpack_size > 0) rar15_flag_byte (&ctx, &s);

  while ((ctx.w.produced < ctx.w.dest_size) && (ctx.failed == false))
  {
    if (s.lit_only == true)
    {
      rar15_literal (&ctx, &s);

      continue;
    }

    // Flag 1 names the heavier of a literal and a long match, a tie going to the literal, 01 the
    // lighter, and 00 a short match.

    const bool lz_heavier = (s.lz_weight > s.lit_weight);

    bool take_long = false;

    if (rar15_flag (&ctx, &s) == 1)
    {
      take_long = lz_heavier;
    }
    else if (rar15_flag (&ctx, &s) == 1)
    {
      take_long = (lz_heavier == false);
    }
    else
    {
      rar15_short_match (&ctx, &s);

      continue;
    }

    if (take_long == true)
    {
      rar15_long_match (&ctx, &s);
    }
    else
    {
      rar15_literal (&ctx, &s);
    }
  }

  const bool ok = rar1520_ctx_done (&ctx, crc32);

  return ok;
}

// ---- RAR 2.0 decompressor ----

// The alphabet sizes: literals and match codes, distances, repeat lengths, the code the tables
// themselves are written in, and one audio channel.

#define RAR20_SYMS_MAIN  298
#define RAR20_SYMS_DIST   48
#define RAR20_SYMS_LEN    28
#define RAR20_SYMS_PRE    19
#define RAR20_SYMS_AUDIO 257

// The predictor of one audio channel. It guesses the next byte from the last one and five taps:
// the last difference between two bytes of the channel, how much that changed from the difference
// before, the same change one and two bytes further back, and the last difference of whichever
// channel had the turn before. cost[0] sums how far off the guesses were with the taps as they
// are, each further pair how far off they would have been with one tap a step lower or higher.

typedef struct rar20_audio
{
  i32 tap[5];
  i32 hist[4];

  i32 last_diff;
  i32 last_byte;

  u32 cost[11];
  u32 bytes;

} rar20_audio_t;

typedef struct rar20_state
{
  // The code lengths the last block left, which a block that keeps them changes.

  u8   lens[RAR20_SYMS_AUDIO * 4];

  bool audio;
  u32  chans;
  u32  chan;
  i32  cross;

  rar20_audio_t pred[4];

  // The last four match distances, a ring in which dists_at is where the next one goes, and the
  // last match.

  u32 dists[4];
  u32 dists_at;
  u32 rep_len;
  u32 rep_dist;

  // The codes are the last members: each is built before it is read, so a new stream clears only
  // what stands in front of them, see RAR20_STATE_CLEAR.

  rar_huff_t code_main;
  rar_huff_t code_dist;
  rar_huff_t code_len;
  rar_huff_t code_pre;
  rar_huff_t code_audio[4];

} rar20_state_t;

#define RAR20_STATE_CLEAR offsetof (rar20_state_t, code_main)

// Moves the tap whose step would have cost least, where one would have cost less than none, and
// starts the costs over. Of equal costs the first wins. Cost 2t + 1 is tap t a step lower, 2t + 2
// a step higher, and a tap stays within -17 and 16.

static void rar20_audio_adapt (rar20_audio_t *p)
{
  u32 best = 0;

  for (u32 i = 1; i < 11; i++)
  {
    if (p->cost[i] < p->cost[best]) best = i;
  }

  memset (p->cost, 0, sizeof (p->cost));

  if (best == 0) return;

  const u32 t = (best - 1) / 2;

  const bool lower = ((best & 1) == 1);

  if ((lower == true)  && (p->tap[t] >= -16)) p->tap[t]--;
  if ((lower == false) && (p->tap[t] <   16)) p->tap[t]++;
}

// The byte that code gives for the channel whose turn it is: the guess of its predictor less the
// code, mod 256. Every 32 bytes of the channel its taps adapt.

static u8 rar20_audio_sample (rar20_state_t *u, const u32 code)
{
  rar20_audio_t *p = &u->pred[u->chan];

  p->bytes++;

  p->hist[3] = p->hist[2];
  p->hist[2] = p->hist[1];
  p->hist[1] = p->last_diff - p->hist[0];
  p->hist[0] = p->last_diff;

  const i32 in[5] = { p->hist[0], p->hist[1], p->hist[2], p->hist[3], u->cross };

  i32 sum = 8 * p->last_byte;

  for (u32 t = 0; t < 5; t++) sum += p->tap[t] * in[t];

  const u32 guess = ((u32) sum >> 3) & 0xff;

  const u32 byte = (guess - code) & 0xff;

  // How far off the guess was, at the scale of sum, and how far off it would have been with each
  // tap a step lower or higher.

  const i32 off = 8 * (i32) (i8) code;

  p->cost[0] += rar_abs (off);

  for (u32 t = 0; t < 5; t++)
  {
    p->cost[1 + (t * 2)] += rar_abs (off - in[t]);
    p->cost[2 + (t * 2)] += rar_abs (off + in[t]);
  }

  p->last_diff = (i8) (byte - (u32) p->last_byte);
  p->last_byte = (i32) byte;

  u->cross = p->last_diff;

  if ((p->bytes & 0x1f) == 0) rar20_audio_adapt (p);

  const u8 out = (u8) byte;

  return out;
}

// BC, the table the other tables are coded with: a complete code, or codes of a single length that
// fit the code space, which rars up to 0.6.0 writes for it. Either decodes, so both are taken.

static bool rar20_bc_ok (const u8 *lengths)
{
  u32 used  = 0;
  u32 first = 0;

  bool same = true;

  for (u32 i = 0; i < RAR20_SYMS_PRE; i++)
  {
    const u32 length = lengths[i];

    if (length == 0) continue;

    if (first == 0) first = length;

    if (length != first) same = false;

    used += 0x8000 >> length;
  }

  if (used == 0x8000) return true;

  if ((used == 0) || (used > 0x8000)) return false;

  return same;
}

// rar_huff_read () for the tables after BC, which need not fill the code space. Bits past the last
// code of such a table stand for no symbol, and no packer writes them, but the stream of a wrong
// key soon brings them. Read as some symbol all the same, a table of one code, or of none, unpacks
// one byte over and over, which on a short entry of one repeated byte often matches the CRC32.

static u32 rar20_huff_read (rar1520_ctx_t *ctx, const rar_huff_t *dec)
{
  const u32 next = rar_bits_peek (&ctx->bits);

  if (next >= dec->end)
  {
    ctx->failed = true;

    return 0;
  }

  u32 bits = 0;

  const u32 sym = rar_huff_decode (dec, next, &bits);

  rar_bits_skip (&ctx->bits, bits);

  return sym;
}

// The next n bits of the stream as a number, n up to 16.

static u32 rar20_bits (rar1520_ctx_t *ctx, const u32 n)
{
  if (n == 0) return 0;

  const u32 value = rar_bits_peek (&ctx->bits) >> (16 - n);

  rar_bits_skip (&ctx->bits, n);

  return value;
}

// Decodes count code lengths into lens, with the code of the length symbols. 0 to 15 are added to
// the length the block before left at the same place, mod 16. 16 repeats the length before it 3 to
// 6 times, 17 and 18 write 3 to 10 and 11 to 138 zeros. A run stops at the end of the table.

static bool rar20_read_lens (rar1520_ctx_t *ctx, const rar20_state_t *u, u8 *lens, const u32 count)
{
  // The extra bits of symbols 16, 17 and 18, and the shortest run each stands for.

  static const u8 run_bits[3] = { 2, 3,  7 };
  static const u8 run_min[3]  = { 3, 3, 11 };

  u32 at = 0;

  while (at < count)
  {
    if (ctx->failed == true) return false;

    const u32 sym = rar_huff_read (&ctx->bits, &u->code_pre);

    if (sym < 16)
    {
      lens[at] = (u8) ((u->lens[at] + sym) & 0xf);

      at++;

      continue;
    }

    const u32 run = run_min[sym - 16] + rar20_bits (ctx, run_bits[sym - 16]);

    // There is nothing to repeat at the first place.

    if ((sym == 16) && (at == 0)) return false;

    const u8 fill = (sym == 16) ? lens[at - 1] : 0;

    const u32 end = MIN (at + run, count);

    while (at < end)
    {
      lens[at] = fill;

      at++;
    }
  }

  const bool ok = (ctx->failed == false);

  return ok;
}

// Reads the header of a block and the codes it is written in. Two bits say whether it is an audio
// or an LZ block, and whether its code lengths change those of the block before or start from
// zeros. An audio block has two more for its number of channels, less one.

static bool rar20_load_codes (rar1520_ctx_t *ctx, rar20_state_t *u)
{
  const u32 head = rar20_bits (ctx, 2);

  u->audio = ((head & 2) != 0);

  if ((head & 1) == 0) memset (u->lens, 0, sizeof (u->lens));

  u32 count = RAR20_SYMS_MAIN + RAR20_SYMS_DIST + RAR20_SYMS_LEN;

  if (u->audio == true)
  {
    u->chans = rar20_bits (ctx, 2) + 1;

    // The turn stays with its channel where the block has that channel.

    if (u->chan >= u->chans) u->chan = 0;

    count = RAR20_SYMS_AUDIO * u->chans;
  }

  u8 pre[RAR20_SYMS_PRE];

  for (u32 i = 0; i < RAR20_SYMS_PRE; i++) pre[i] = (u8) rar20_bits (ctx, 4);

  // Nearly every wrong password ends here: fewer than 2 in 100,000 wrong keys give a BC that
  // passes, and 4 in 10 one that fits the code space without filling it.

  if (rar20_bc_ok (pre) == false) return false;

  rar_huff_make_tables (pre, &u->code_pre, RAR20_SYMS_PRE);

  u8 block_lens[RAR20_SYMS_AUDIO * 4];

  if (rar20_read_lens (ctx, u, block_lens, count) == false) return false;

  // The lengths make one code for each channel of an audio block, or the three of an LZ block, in
  // that order. A code only has to fit the code space, so that every table a writer can produce is
  // taken: rars writes incomplete ones. The stream of a wrong key that brings one ends at its first
  // bits outside the codes, in rar20_huff_read ().

  rar_huff_t *code[4];

  u32 start[4];
  u32 size[4];

  u32 parts = 3;

  if (u->audio == true)
  {
    for (u32 i = 0; i < u->chans; i++)
    {
      code[i]  = &u->code_audio[i];
      start[i] = RAR20_SYMS_AUDIO * i;
      size[i]  = RAR20_SYMS_AUDIO;
    }

    parts = u->chans;
  }
  else
  {
    code[0]  = &u->code_main;
    start[0] = 0;
    size[0]  = RAR20_SYMS_MAIN;

    code[1]  = &u->code_dist;
    start[1] = RAR20_SYMS_MAIN;
    size[1]  = RAR20_SYMS_DIST;

    code[2]  = &u->code_len;
    start[2] = RAR20_SYMS_MAIN + RAR20_SYMS_DIST;
    size[2]  = RAR20_SYMS_LEN;
  }

  for (u32 i = 0; i < parts; i++)
  {
    if (rar_huff_fits (&block_lens[start[i]], size[i]) == false) return false;
  }

  for (u32 i = 0; i < parts; i++) rar_huff_make_tables (&block_lens[start[i]], code[i], size[i]);

  memcpy (u->lens, block_lens, count);

  return true;
}

static void rar20_copy (rar1520_ctx_t *ctx, rar20_state_t *u, const u32 length, const u32 dist)
{
  u->rep_dist = dist;

  u->dists[u->dists_at] = dist;

  u->dists_at = (u->dists_at + 1) & 3;

  u->rep_len = length;

  rar1520_copy (ctx, length, dist);
}

// What a length or distance slot stands for: the least value, and how many bits after the slot
// are added to it. near is the distance of the matches of length 2 that symbols 261 to 268 give.

static const u8  rar20_len_base[RAR20_SYMS_LEN]   = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224 };
static const u8  rar20_len_bits[RAR20_SYMS_LEN]   = { 0, 0, 0, 0, 0, 0, 0, 0, 1,  1,  1,  1,  2,  2,  2,  2,  3,  3,  3,  3,  4,  4,  4,   4,   5,   5,   5,   5 };
static const u32 rar20_dist_base[RAR20_SYMS_DIST] = { 0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040 };
static const u8  rar20_dist_bits[RAR20_SYMS_DIST] = { 0, 0, 0, 0, 1, 1, 2,  2,  3,  3,  4,  4,  5,  5,   6,   6,   7,   7,   8,   8,    9,    9,   10,   10,   11,   11,   12,    12,    13,    13,    14,    14,    15,    15,     16,     16,     16,     16,     16,     16,     16,     16,     16,     16,     16,     16,     16,     16 };
static const u8  rar20_near_base[8]               = { 0, 4, 8, 16, 32, 64, 128, 192 };
static const u8  rar20_near_bits[8]               = { 2, 2, 3,  4,  5,  6,   6,   6 };

// A match is one byte longer for each of these distances it reaches. A repeated distance counts
// from the first of them, a new one from the second.

static const u32 rar20_far[3] = { 0x101, 0x2000, 0x40000 };

static u32 rar20_far_bonus (const u32 dist, const u32 first)
{
  u32 bonus = 0;

  for (u32 i = first; i < 3; i++)
  {
    if (dist >= rar20_far[i]) bonus++;
  }

  return bonus;
}

// One symbol of an LZ block and what follows it: a literal, the last match again (256), a match at
// one of the last four distances (257 to 260), a short match close by (261 to 268), a new block
// (269), or a new match (270 on). False where a new block brings codes that do not read.

static bool rar20_lz_symbol (rar1520_ctx_t *ctx, rar20_state_t *u)
{
  const u32 sym = rar20_huff_read (ctx, &u->code_main);

  if (sym < 256)
  {
    rar_emit (&ctx->w, (u8) sym);

    return true;
  }

  if (sym == 269)
  {
    const bool ok = rar20_load_codes (ctx, u);

    return ok;
  }

  u32 len  = u->rep_len;
  u32 dist = u->rep_dist;

  if (sym >= 270)
  {
    const u32 slot = sym - 270;

    len = rar20_len_base[slot] + 3 + rar20_bits (ctx, rar20_len_bits[slot]);

    const u32 dist_slot = rar20_huff_read (ctx, &u->code_dist);

    dist = rar20_dist_base[dist_slot] + 1 + rar20_bits (ctx, rar20_dist_bits[dist_slot]);

    len += rar20_far_bonus (dist, 1);
  }
  else if (sym >= 261)
  {
    const u32 slot = sym - 261;

    len  = 2;
    dist = rar20_near_base[slot] + 1 + rar20_bits (ctx, rar20_near_bits[slot]);
  }
  else if (sym >= 257)
  {
    dist = u->dists[(u->dists_at - (sym - 256)) & 3];

    const u32 len_slot = rar20_huff_read (ctx, &u->code_len);

    len = rar20_len_base[len_slot] + 2 + rar20_bits (ctx, rar20_len_bits[len_slot]);

    len += rar20_far_bonus (dist, 0);
  }

  rar20_copy (ctx, u, len, dist);

  return true;
}

// One symbol of an audio block: a byte of the channel whose turn it is, or a new block (256).
// False where the new block brings codes that do not read.

static bool rar20_audio_symbol (rar1520_ctx_t *ctx, rar20_state_t *u)
{
  const u32 sym = rar20_huff_read (ctx, &u->code_audio[u->chan]);

  if (sym == 256)
  {
    const bool ok = rar20_load_codes (ctx, u);

    return ok;
  }

  rar_emit (&ctx->w, rar20_audio_sample (u, sym));

  // The channels take turns, a byte each.

  u->chan = (u->chan + 1 == u->chans) ? 0 : u->chan + 1;

  return true;
}

// Unpacks one RAR 2.0 file that does not continue a solid stream. Returns true when the stream
// produced exactly unpack_size bytes, with their CRC32 in *crc32.

static bool rar20_unpack (u8 *win, const rar_input_t *input, const u32 unpack_size, u32 *crc32)
{
  rar1520_ctx_t ctx;

  rar1520_ctx_init (&ctx, win, input, unpack_size);

  // Too large for the stack of a hook thread next to the candidate buffers, so it is static, one
  // for each thread.

  static __thread rar20_state_t u;

  memset (&u, 0, RAR20_STATE_CLEAR);

  u.chans = 1;

  // Before the first match there is no distance to repeat. A copy from 0xffffffff bytes back fails
  // in rar1520_copy ().

  for (u32 i = 0; i < 4; i++) u.dists[i] = 0xffffffff;

  u.rep_dist = 0xffffffff;

  *crc32 = 0;

  if (rar20_load_codes (&ctx, &u) == false) return false;

  bool more = true;

  while ((more == true) && (ctx.w.produced < ctx.w.dest_size) && (ctx.failed == false))
  {
    more = (u.audio == true) ? rar20_audio_symbol (&ctx, &u) : rar20_lz_symbol (&ctx, &u);
  }

  const bool ok = rar1520_ctx_done (&ctx, crc32);

  return ok;
}

// ---- what the two modules share beyond the algorithms ----

// The key as the kernel set it up: 4 words, and for RAR 2.0 the 256 byte substitution table as
// well. What goes to the host and comes back for every candidate is kept as small as each cipher
// allows: the hook buffer crosses the bus twice a batch, and at some million candidates a second
// its size decides the speed of a discrete GPU.

typedef struct rar15_tmp
{
  u32 key[4];

} rar15_tmp_t;

// For RAR 1.5 the four key words are 16 bits each and travel to the host as key[0] | key[1] << 16
// and key[2] | key[3] << 16. The answer has a word of its own, which the kernel clears: a candidate
// the host skips, when a run is stopped, has to read as no match, not as its key.

typedef struct rar15_hook
{
  u32 word[2];

  u32 hook_success;

} rar15_hook_t;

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

// One per hash, and what the kernel sees of it. in_kernel says the kernel verifies the entry
// itself, which it does for a stored one.
//
// For RAR 2.0 that takes the entry, so it has to fit data. The kernel declares data with the room
// of the run, which module_jit_build_options () passes as RAR1520_KERNEL_DATA, so the two agree on
// the size of an esalt.
//
// For RAR 1.5 it takes two numbers. The key stream of that cipher does not depend on the data, and
// a CRC32 is linear, so the CRC32 of the decrypted entry is that of the encrypted entry combined
// with one of the key stream alone, started from zero and not inverted. stream_crc32 is what that
// one has to be for the right password, the CRC32 of the file XOR the CRC32 of the encrypted
// entry, and unpack_size is how long the key stream is. So a stored RAR 1.5 entry of any size is
// verified in the kernel, and its esalt has no data.

typedef struct rar1520
{
  u32 version;
  u32 method;
  u32 crc32;
  u32 unpack_size;
  u32 data_len;
  u32 in_kernel;
  u32 stream_crc32;

  u32 data[];

} rar1520_t;

typedef struct rar1520_hook_salt
{
  // version is 15 for RAR 1.5 and 20 for RAR 2.0. method is 0x30 for a stored entry and 0x31 to
  // 0x35 for a compressed one. crc32 is that of the unpacked file. data is the whole encrypted
  // entry, of which data_len bytes are used. It is part of the hook salt, so that it lives and
  // dies with the slot hashcat keeps for the hash and nothing is left to free: a hash is parsed
  // and dropped in more places than a module is told about. How many bytes of it a slot has is
  // decided for the run, by rar_data_room ().

  u32 version;
  u32 method;
  u32 crc32;
  u32 unpack_size;
  u32 data_len;
  u32 in_kernel;

  u8  data[];

} rar1520_hook_salt_t;

// One decrypted copy of the entry and one window per hook thread, allocated on first use. The
// window is tried once, as the entry is.

typedef struct rar1520_work
{
  rar_work_t work;

  u8  *win;
  bool win_tried;

} rar1520_work_t;

// Hook thread i of every device is handed the same one of these, and the devices run at the same
// time, so each device has a set of buffers of its own.

typedef struct rar1520_hook_extra
{
  rar1520_work_t work[DEVICES_MAX];

  // the size of one hook salt in this run, for the hooks, which are not handed the hashconfig

  u64 hook_salt_size;

} rar1520_hook_extra_t;

// The size a stored entry of this unpacked size has in the archive. RAR 2.0 pads it to its 16
// byte block.

static u32 rar1520_stored_len (const u32 version, const u32 unpack_size)
{
  const u32 stored_len = (version == 20) ? ((unpack_size + 15) & ~15u) : unpack_size;

  return stored_len;
}

static void rar1520_hook23 (hc_device_param_t *device_param, const void *hook_extra_param, const void *hook_salts_buf, const u32 salt_pos, const u64 pw_pos)
{
  // The interface hands this over as const, but it belongs to this module and this hook thread.

  rar1520_hook_extra_t *shared = (rar1520_hook_extra_t *) hook_extra_param;

  const rar1520_hook_salt_t *rl = (const rar1520_hook_salt_t *) ((const u8 *) hook_salts_buf + ((u64) salt_pos * shared->hook_salt_size));

  // The kernel verified this one, and its hook buffer was never written.

  if (rl->in_kernel == 1) return;

  // The two ciphers have hook records of their own size.

  u32 key[4];

  const u8 *subst        = NULL;
  u32      *hook_success = NULL;

  if (rl->version == 20)
  {
    rar20_hook_t *hook_items = (rar20_hook_t *) device_param->hooks_buf;

    key[0] = hook_items[pw_pos].key[0];
    key[1] = hook_items[pw_pos].key[1];
    key[2] = hook_items[pw_pos].key[2];
    key[3] = hook_items[pw_pos].key[3];

    subst        = hook_items[pw_pos].subst;
    hook_success = &hook_items[pw_pos].hook_success;
  }
  else
  {
    rar15_hook_t *hook_items = (rar15_hook_t *) device_param->hooks_buf;

    key[0] = (hook_items[pw_pos].word[0] >>  0) & 0xffff;
    key[1] = (hook_items[pw_pos].word[0] >> 16) & 0xffff;
    key[2] = (hook_items[pw_pos].word[1] >>  0) & 0xffff;
    key[3] = (hook_items[pw_pos].word[1] >> 16) & 0xffff;

    hook_success = &hook_items[pw_pos].hook_success;
  }

  *hook_success = 0;

  if ((rl->data_len == 0) || (rl->data_len > RAR1520_DATA_MAX)) return;

  rar1520_work_t *extra = &shared->work[device_param->device_id];

  u8 *plain = rar_work_plain (&extra->work, RAR1520_DATA_MAX + 16);

  if (plain == NULL) return;

  // The entry is decrypted as far as it is read: all of it for a stored entry, and for a
  // compressed one as far as the decoder gets, which for a wrong password is not far.

  rar1520_source_t source;

  source.version = rl->version;
  source.key[0]  = key[0];
  source.key[1]  = key[1];
  source.key[2]  = key[2];
  source.key[3]  = key[3];
  source.subst   = subst;
  source.data    = rl->data;
  source.plain   = plain;
  source.size    = rl->data_len;
  source.done    = 0;

  if (rl->method == 0x30)
  {
    rar1520_source_upto (&source, source.size);

    const u32 stored_crc32 = rar_crc32 (0xffffffff, plain, rl->unpack_size) ^ 0xffffffff;

    if (stored_crc32 == rl->crc32) *hook_success = 1;

    return;
  }

  // The window, a fixed size, tried once like the entry buffer.

  if ((extra->win == NULL) && (extra->win_tried == false))
  {
    extra->win       = (u8 *) hcmalloc (RAR1520_WIN_SIZE);
    extra->win_tried = true;
  }

  if (extra->win == NULL)
  {
    extra->work.no_memory_cnt++;

    return;
  }

  u32 crc32 = 0;

  bool ok = false;

  rar_input_t input;

  input.buf  = plain;
  input.have = source.done;
  input.size = source.size;
  input.more = rar1520_more;
  input.arg  = &source;

  if (rl->version == 20)
  {
    ok = rar20_unpack (extra->win, &input, rl->unpack_size, &crc32);
  }
  else
  {
    ok = rar15_unpack (extra->win, &input, rl->unpack_size, &crc32);
  }

  if ((ok == true) && (crc32 == rl->crc32)) *hook_success = 1;
}

// name is the RAR version of the module, for its warnings.

static bool rar1520_hook_extra_param_term (hashcat_ctx_t *hashcat_ctx, const user_options_t *user_options, void *hook_extra_param, const char *name)
{
  rar1520_hook_extra_t *extra = (rar1520_hook_extra_t *) hook_extra_param;

  for (u32 d = 0; d < DEVICES_MAX; d++)
  {
    rar_work_term (&extra->work[d].work);

    hcfree (extra->work[d].win);

    extra->work[d].win       = NULL;
    extra->work[d].win_tried = false;
  }

  rar_work_report (hashcat_ctx, user_options, name);

  return true;
}

// How many candidates go to the device at once. A batch is not done before every candidate in it
// is verified, which for a stored entry means decrypting the whole entry for each: in the kernel
// for one it holds, on the host otherwise. The autotuner sees neither, and with an entry of some
// hundred kilobytes the batch it picks takes minutes. So the batch is sized from the entry that is
// the most work, with one allowance for what a device gets through and a smaller one for the host.
//
// A compressed entry is not that work. The decoder gives a wrong password up after a few symbols,
// and the host tests as many candidates a second on an entry of 4 MB as on one of 80 KB. It counts
// as RAR1520_PACKED_WORK bytes at most, whatever its size.
//
// A batch holds the processors of the device times its threads times the kernel accel. The threads
// are not settled when this is asked, so the most a backend has been seen to pick stands in for
// them, which only ever makes the batch smaller than meant.
//
// The answer is a tuning database row for this device: its name, the mode, the vector width, the
// kernel accel and the kernel loops, with A for a value left to the autotuner. accel_cap is the
// most the mode wants at any size, 0 for no such limit.

#define RAR1520_BATCH_BYTES   1000000000
#define RAR1520_KERNEL_BYTES  100000000000
#define RAR1520_PACKED_WORK   1024
#define RAR1520_BATCH_THREADS 64
#define RAR1520_ACCEL_ROW_MAX 1024

static char *rar1520_extra_tuningdb_block (const hashconfig_t *hashconfig, const user_options_t *user_options, const backend_ctx_t *backend_ctx, const hashes_t *hashes, const u32 device_id, const u32 accel_cap)
{
  const hc_device_param_t *device_param = &backend_ctx->devices_param[device_id];

  const u8 *salts = (const u8 *) hashes->hook_salts_buf;

  // The work for one candidate, in bytes read and written, and the smallest batch any entry asks
  // for.

  u64 batch = 0;

  for (u32 i = 0; i < hashes->salts_cnt; i++)
  {
    const rar1520_hook_salt_t *rl = (const rar1520_hook_salt_t *) (salts + ((u64) i * hashconfig->hook_salt_size));

    u64 work = rl->data_len;

    if (rl->method != 0x30) work = MIN (work + rl->unpack_size, RAR1520_PACKED_WORK);

    if (work == 0) continue;

    const u64 allowance = (rl->in_kernel == 1) ? RAR1520_KERNEL_BYTES : RAR1520_BATCH_BYTES;

    const u64 wanted = MAX (allowance / work, 1);

    if ((batch == 0) || (wanted < batch)) batch = wanted;
  }

  // 0 stands for a value left to the autotuner.

  u32 kernel_accel = accel_cap;

  if (batch > 0)
  {
    const u64 per_accel = (u64) MAX (device_param->device_processors, 1) * RAR1520_BATCH_THREADS;

    const u64 accel = MAX (batch / per_accel, 1);

    // A row may name at most RAR1520_ACCEL_ROW_MAX. An entry small enough to ask for more is left to
    // the autotuner.

    if (accel < RAR1520_ACCEL_ROW_MAX) kernel_accel = (u32) accel;

    if ((accel_cap > 0) && ((kernel_accel == 0) || (kernel_accel > accel_cap))) kernel_accel = accel_cap;
  }

  if (user_options->kernel_accel_chgd == true) kernel_accel = user_options->kernel_accel;

  char *device_name = hcstrdup (device_param->device_name);

  const size_t device_name_len = strlen (device_name);

  for (size_t i = 0; i < device_name_len; i++)
  {
    if (device_name[i] == ' ') device_name[i] = '_';
  }

  char *lines_buf = NULL;

  if (kernel_accel == 0)
  {
    hc_asprintf (&lines_buf, "%s * %u 1 A A\n", device_name, user_options->hash_mode);
  }
  else
  {
    hc_asprintf (&lines_buf, "%s * %u 1 %u A\n", device_name, user_options->hash_mode, kernel_accel);
  }

  hcfree (device_name);

  return lines_buf;
}

// The room of the esalt for the stored RAR 2.0 entry the kernel verifies, from the lines of the run
// like the room of the hook salt. An entry that does not fit is verified on the host instead, so
// the room is cut down further than that of the hook salt when the free memory asks for it. It is a
// power of two, so that a few kernel builds serve every run.

MAYBE_UNUSED static u64 rar1520_kernel_room (const user_options_extra_t *user_options_extra)
{
  u64 longest = 0;
  u64 lines   = 0;

  if (rar_scan_lines (user_options_extra, &longest, &lines) == false) return RAR1520_KERNEL_DATA;

  u64 room = RAR_ROOM_MIN;

  while ((room < (longest / 2)) && (room < RAR1520_KERNEL_DATA)) room *= 2;

  // A quarter of the free memory for the esalts.

  const u64 capped = rar_room_cap (room, lines, 4);

  while (room > capped) room /= 2;

  room = MAX (room, RAR_ROOM_MIN);

  return room;
}

MAYBE_UNUSED static char *rar1520_kernel_room_option (const hashconfig_t *hashconfig)
{
  char *option = NULL;

  hc_asprintf (&option, "-D RAR1520_KERNEL_DATA=%" PRIu64, hashconfig->esalt_size - sizeof (rar1520_t));

  return option;
}

// $rar$15$*crc*ps*us*method*data$/rar$ and the same under $rar$20$, numbers in hex: the CRC32 of the
// file, the size of the encrypted entry, which is the data the line carries, the unpacked size and
// the method, 30 for a stored entry and 31 to 35 for a compressed one.

static int rar1520_hash_decode (const char *signature, const u32 version, u32 *digest, salt_t *salt, rar1520_t *esalt, const u64 kernel_room, rar1520_hook_salt_t *rl, const u64 room, const char *line_buf, const int line_len)
{
  if ((line_len < 14) || (memcmp (&line_buf[line_len - 6], SIGNATURE_RAR_STOP, 6) != 0)) return (PARSER_SIGNATURE_UNMATCHED);

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt = 6;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = signature;

  token.sep[0]     = '*';
  token.len[0]     = 8;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // crc
  token.sep[1]     = '*';
  token.len[1]     = 8;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE16;

  // ps
  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 8;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE16;

  // us
  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 8;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE16;

  // method
  token.sep[4]     = '*';
  token.len_min[4] = 1;
  token.len_max[4] = 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE16;

  // data
  token.len_min[5] = 2;
  token.len_max[5] = RAR1520_DATA_MAX * 2;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len - 6, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // Of the hook salt only what is in front of the data: data_len says how much of the data counts.

  memset (rl,    0, sizeof (rar1520_hook_salt_t));
  memset (esalt, 0, sizeof (rar1520_t));

  const u32 data_size = (u32) hc_strtoull ((const char *) token.buf[2], NULL, 16);

  rl->version     = version;
  rl->crc32       = (u32) hc_strtoull ((const char *) token.buf[1], NULL, 16);
  rl->unpack_size = (u32) hc_strtoull ((const char *) token.buf[3], NULL, 16);
  rl->method      = (u32) hc_strtoull ((const char *) token.buf[4], NULL, 16);

  if ((rl->method < 0x30) || (rl->method > 0x35)) return (PARSER_SALT_VALUE);

  // The line has to carry the whole entry: the CRC32 covers every byte of it.

  if (data_size == 0) return (PARSER_SALT_LENGTH);

  // More than a hook salt of this run holds, so not one of the hashes this run is about.

  if (data_size > room) return (PARSER_SALT_LENGTH);

  if ((u32) token.len[5] != data_size * 2) return (PARSER_SALT_LENGTH);

  if ((version == 20) && ((data_size % 16) != 0)) return (PARSER_SALT_LENGTH);

  // An empty file has nothing to check a password against.

  if (rl->unpack_size == 0) return (PARSER_SALT_VALUE);

  if ((rl->method == 0x30) && (data_size != rar1520_stored_len (version, rl->unpack_size))) return (PARSER_SALT_VALUE);

  rl->data_len = data_size;

  for (u32 i = 0; i < data_size; i++) rl->data[i] = hex_to_u8 (&token.buf[5][i * 2]);

  // A stored RAR 1.5 entry the kernel verifies without its data, see rar1520_t, so any size of it
  // goes there. A stored RAR 2.0 entry has to fit the room of the esalt.

  const u32 data_crc32 = cpu_crc32_buffer (rl->data, rl->data_len);

  rl->in_kernel = ((rl->method == 0x30) && ((version == 15) || (data_size <= kernel_room))) ? 1 : 0;

  esalt->version      = rl->version;
  esalt->method       = rl->method;
  esalt->crc32        = rl->crc32;
  esalt->unpack_size  = rl->unpack_size;
  esalt->data_len     = rl->data_len;
  esalt->in_kernel    = rl->in_kernel;
  esalt->stream_crc32 = rl->crc32 ^ data_crc32;

  if ((rl->in_kernel == 1) && (version == 20)) memcpy (esalt->data, rl->data, data_size);

  // Neither cipher has a salt, so the entry itself tells two hashes apart.

  salt->salt_buf[0] = rl->version;
  salt->salt_buf[1] = rl->crc32;
  salt->salt_buf[2] = rl->unpack_size;
  salt->salt_buf[3] = rl->data_len;
  salt->salt_buf[4] = data_crc32;
  salt->salt_buf[5] = rl->method;

  salt->salt_len = 24;

  digest[0] = rl->crc32;
  digest[1] = rl->unpack_size;
  digest[2] = rl->data_len;
  digest[3] = salt->salt_buf[4];

  return (PARSER_OK);
}

// The self-test hash of both modules is a compressed entry, so that the self-test runs the host hook
// and the decompressor. The benchmark keeps a stored entry the kernel verifies, so that it measures
// the device and not the host: each part of it is parsed from line here, into memory hashcat frees.

#define RAR1520_PART_SALT      0
#define RAR1520_PART_ESALT     1
#define RAR1520_PART_HOOK_SALT 2

MAYBE_UNUSED static void *rar1520_benchmark_part (const hashconfig_t *hashconfig, const char *signature, const u32 version, const char *line, const u32 part)
{
  u32 digest[4];

  salt_t              *salt  = (salt_t *)              hcmalloc (sizeof (salt_t));
  rar1520_t           *esalt = (rar1520_t *)           hcmalloc (hashconfig->esalt_size);
  rar1520_hook_salt_t *rl    = (rar1520_hook_salt_t *) hcmalloc (hashconfig->hook_salt_size);

  const bool have_memory = ((salt != NULL) && (esalt != NULL) && (rl != NULL));

  if (have_memory == true)
  {
    const u64 kernel_room = hashconfig->esalt_size     - sizeof (rar1520_t);
    const u64 room        = hashconfig->hook_salt_size - sizeof (rar1520_hook_salt_t);

    rar1520_hash_decode (signature, version, digest, salt, esalt, kernel_room, rl, room, line, (int) strlen (line));
  }

  void *keep = NULL;

  if (part == RAR1520_PART_SALT)      keep = salt;
  if (part == RAR1520_PART_ESALT)     keep = esalt;
  if (part == RAR1520_PART_HOOK_SALT) keep = rl;

  if (keep != salt)  hcfree (salt);
  if (keep != esalt) hcfree (esalt);
  if (keep != rl)    hcfree (rl);

  return keep;
}

static int rar1520_hash_encode (const char *signature, const rar1520_hook_salt_t *rl, char *line_buf, const int line_size)
{
  int line_len = snprintf (line_buf, line_size, "%s*%08x*%x*%x*%x*", signature, rl->crc32, rl->data_len, rl->unpack_size, rl->method);

  if ((u64) line_len + ((u64) rl->data_len * 2) + 8 >= (u64) line_size) return 0;

  line_len += hex_encode (rl->data, (int) rl->data_len, (u8 *) &line_buf[line_len]);

  line_len += snprintf (&line_buf[line_len], line_size - line_len, "%s", SIGNATURE_RAR_STOP);

  return line_len;
}
