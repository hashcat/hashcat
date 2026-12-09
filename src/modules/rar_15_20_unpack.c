/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 * NOTE........: the parts derived from UnRAR 7.3.2 come under UnRAR's license, paragraph 2 below
 */

// RAR 1.5 and RAR 2.0: what modules 46500 and 46600 do on the host. Included as one
// translation unit, nothing exported.
//
// The kernel sets the cipher up from the password. A small stored entry it also verifies itself.
// Every other entry comes here with the key the kernel derived, to be decrypted, unpacked if it
// is compressed, and compared with the CRC32 of the file.
//
// The ciphers and decompressors follow UnRAR 7.3.2 (crypt1.cpp, crypt2.cpp and crypt.cpp,
// unpack15.cpp, unpack20.cpp, DecodeNumber in unpackinline.cpp and UnpInitData in unpack.cpp, with
// the table sizes of compress.hpp, the decoder state of unpack.hpp and the byte order helpers of
// rawint.hpp), written out in C for a hook that needs one thing from them: the CRC32 of what a
// candidate password unpacks to. The Huffman code, the bit input and the window are in
// rar_common.c, which follows the same release. The end of the file, from the kernel and hook
// structures on, is written for hashcat: the hook, the parser and the batch tuning.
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

// ---- RAR 1.5 cipher (Crypt15), from the key the kernel set up ----

// The key moves on with every byte, and is left where the next byte starts.

static void rar15_decrypt (u32 *key, const u8 *in, u8 *out, const u32 len)
{
  u32 k0 = key[0];
  u32 k1 = key[1];
  u32 k2 = key[2];
  u32 k3 = key[3];

  for (u32 i = 0; i < len; i++)
  {
    k0 = (k0 + 0x1234) & 0xffff;

    const u32 t = rar_crc32tab[0][(k0 & 0x1fe) >> 1];

    k1 = (k1 ^ t) & 0xffff;
    k2 = (k2 - (t >> 16)) & 0xffff;
    k0 = (k0 ^ k2) & 0xffff;
    k3 = (((k3 >> 1) | (k3 << 15)) & 0xffff) ^ k1;
    k3 = ((k3 >> 1) | (k3 << 15)) & 0xffff;
    k0 = (k0 ^ k3) & 0xffff;

    out[i] = in[i] ^ (u8) (k0 >> 8);
  }

  key[0] = k0;
  key[1] = k1;
  key[2] = k2;
  key[3] = k3;
}

// ---- RAR 2.0 cipher (DecryptBlock20), from the key and the table the kernel set up ----

#define RAR20_ROL32(x,n) (((x) << (n)) | ((x) >> (32 - (n))))

#define RAR20_SUBST(t,st) ( (u32) (st)[ (t)        & 0xff]        \
                         | ((u32) (st)[((t) >>  8) & 0xff] <<  8) \
                         | ((u32) (st)[((t) >> 16) & 0xff] << 16) \
                         | ((u32) (st)[((t) >> 24) & 0xff] << 24))

static u32 rar20_get4 (const u8 *b)
{
  const u32 v = (u32) b[0] | ((u32) b[1] << 8) | ((u32) b[2] << 16) | ((u32) b[3] << 24);

  return v;
}

static void rar20_put4 (const u32 v, u8 *b)
{
  b[0] = (u8) (v >>  0);
  b[1] = (u8) (v >>  8);
  b[2] = (u8) (v >> 16);
  b[3] = (u8) (v >> 24);
}

// Decrypts len bytes, a multiple of 16. The key moves on with every ciphertext block, and is left
// where the next block starts.

static void rar20_decrypt (u32 *key, const u8 *subst, const u8 *in, u8 *out, const u32 len)
{
  for (u32 off = 0; off + 16 <= len; off += 16)
  {
    u8 ct[16];

    memcpy (ct, &in[off], 16);

    u32 a = rar20_get4 (&ct[ 0]) ^ key[0];
    u32 b = rar20_get4 (&ct[ 4]) ^ key[1];
    u32 c = rar20_get4 (&ct[ 8]) ^ key[2];
    u32 d = rar20_get4 (&ct[12]) ^ key[3];

    for (u32 i = 0; i < 32; i++)
    {
      const u32 k = key[(31 - i) & 3];

      u32 t = (c + RAR20_ROL32 (d, 11)) ^ k;

      const u32 ta = a ^ RAR20_SUBST (t, subst);

      t = (d ^ RAR20_ROL32 (c, 17)) + k;

      const u32 tb = b ^ RAR20_SUBST (t, subst);

      a = c;
      b = d;
      c = ta;
      d = tb;
    }

    rar20_put4 (c ^ key[0], &out[off +  0]);
    rar20_put4 (d ^ key[1], &out[off +  4]);
    rar20_put4 (a ^ key[2], &out[off +  8]);
    rar20_put4 (b ^ key[3], &out[off + 12]);

    for (u32 i = 0; i < 16; i += 4)
    {
      key[0] ^= rar_crc32tab[0][ct[i + 0]];
      key[1] ^= rar_crc32tab[0][ct[i + 1]];
      key[2] ^= rar_crc32tab[0][ct[i + 2]];
      key[3] ^= rar_crc32tab[0][ct[i + 3]];
    }
  }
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
  // none finds a match in data it has not seen. UnRAR 7.3.2 writes zeros for it, and releases
  // 4.2.4 to 7.0.1 read zeros from the window they clear when they allocate it, at least in the
  // first file they unpack, so an entry that holds one would unpack there and is turned away here.
  // Nearly every wrong password brings one within its first matches, and RAR 1.5 has no other
  // test, so this is what ends its stream.

  if (dist > ctx->w.produced)
  {
    ctx->failed = true;

    return;
  }

  rar_copy (&ctx->w, length, dist);
}

// ---- Unpack15 ----

static const u32 rar1520_dec_l1[]  = { 0x8000, 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf200, 0xffff };
static const u32 rar1520_pos_l1[]  = { 0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32 };
static const u32 rar1520_dec_l2[]  = { 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf240, 0xffff };
static const u32 rar1520_pos_l2[]  = { 0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36 };
static const u32 rar1520_dec_hf0[] = { 0x8000, 0xc000, 0xe000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xffff };
static const u32 rar1520_pos_hf0[] = { 0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33 };
static const u32 rar1520_dec_hf1[] = { 0x2000, 0xc000, 0xe000, 0xf000, 0xf200, 0xf200, 0xf7e0, 0xffff };
static const u32 rar1520_pos_hf1[] = { 0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127 };
static const u32 rar1520_dec_hf2[] = { 0x1000, 0x2400, 0x8000, 0xc000, 0xfa00, 0xffff, 0xffff, 0xffff };
static const u32 rar1520_pos_hf2[] = { 0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0 };
static const u32 rar1520_dec_hf3[] = { 0x0800, 0x2400, 0xee00, 0xfe80, 0xffff, 0xffff, 0xffff };
static const u32 rar1520_pos_hf3[] = { 0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0 };
static const u32 rar1520_dec_hf4[] = { 0xff00, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff };
static const u32 rar1520_pos_hf4[] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0 };

static const u8 rar1520_short_len1[] = { 1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0 };
static const u8 rar1520_short_xor1[] = { 0x00, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0 };
static const u8 rar1520_short_len2[] = { 2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0 };
static const u8 rar1520_short_xor2[] = { 0x00, 0x40, 0x60, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0 };

typedef struct rar15_state
{
  u16 ch_set[256];
  u16 ch_set_a[256];
  u16 ch_set_b[256];
  u16 ch_set_c[256];

  u8  n_to_pl[256];
  u8  n_to_pl_b[256];
  u8  n_to_pl_c[256];

  u32 avr_plc;
  u32 avr_plc_b;
  u32 avr_ln1;
  u32 avr_ln2;
  u32 avr_ln3;
  u32 max_dist3;
  u32 nhfb;
  u32 nlzb;
  u32 num_huf;
  u32 buf60;
  u32 st_mode;
  u32 l_count;
  u32 flag_buf;
  i32 flags_cnt;

  u32 old_dist[4];
  u32 old_dist_ptr;
  u32 last_dist;
  u32 last_length;

} rar15_state_t;

static void rar15_corr_huff (u16 *char_set, u8 *num_to_place)
{
  u32 pos = 0;

  for (u32 n = 0; n < 8; n++)
  {
    const u16 rank = (u16) (7 - n);

    for (u32 j = 0; j < 32; j++, pos++) char_set[pos] = (char_set[pos] & ~0xff) | rank;
  }

  memset (num_to_place, 0, 256);

  for (u32 rank = 0; rank < 7; rank++) num_to_place[rank] = (u8) ((7 - rank) * 32);
}

static u32 rar15_decode_num (rar1520_ctx_t *ctx, u32 start_pos, const u32 *dec_tab, const u32 *pos_tab)
{
  const u32 num = rar_getbits (&ctx->bits) & 0xfff0;

  u32 i = 0;

  for (i = 0; dec_tab[i] <= num; i++) start_pos++;

  rar_addbits (&ctx->bits, start_pos);

  const u32 base = (i > 0) ? dec_tab[i - 1] : 0;

  const u32 value = ((num - base) >> (16 - start_pos)) + pos_tab[start_pos];

  return value;
}

static void rar15_remember (rar15_state_t *u, const u32 dist, const u32 length)
{
  u->old_dist[u->old_dist_ptr] = dist;

  u->old_dist_ptr = (u->old_dist_ptr + 1) & 3;

  u->last_length = length;
  u->last_dist   = dist;
}

static void rar15_get_flags_buf (rar1520_ctx_t *ctx, rar15_state_t *u)
{
  const u32 place = rar15_decode_num (ctx, 5, rar1520_dec_hf2, rar1520_pos_hf2);

  // A corrupt stream can name a place past the table.

  if (place >= 256) return;

  u32 flags;
  u32 new_place;

  while (1)
  {
    flags = u->ch_set_c[place];

    new_place = u->n_to_pl_c[flags & 0xff]++;

    u->flag_buf = flags >> 8;

    flags++;

    if ((flags & 0xff) != 0) break;

    rar15_corr_huff (u->ch_set_c, u->n_to_pl_c);
  }

  u->ch_set_c[place]     = u->ch_set_c[new_place];
  u->ch_set_c[new_place] = (u16) flags;
}

static void rar15_short_lz (rar1520_ctx_t *ctx, rar15_state_t *u)
{
  u->num_huf = 0;

  u32 bit_field = rar_getbits (&ctx->bits);

  if (u->l_count == 2)
  {
    rar_addbits (&ctx->bits, 1);

    if (bit_field >= 0x8000)
    {
      rar1520_copy (ctx, u->last_length, u->last_dist);

      return;
    }

    bit_field = (bit_field << 1) & 0xffff;

    u->l_count = 0;
  }

  bit_field >>= 8;

  const u8 *lens = (u->avr_ln1 < 37) ? rar1520_short_len1 : rar1520_short_len2;
  const u8 *xors = (u->avr_ln1 < 37) ? rar1520_short_xor1 : rar1520_short_xor2;
  const u32 buf  = (u->avr_ln1 < 37) ? 1 : 3;

  u32 length;

  for (length = 0; ; length++)
  {
    if (length >= 15)
    {
      ctx->failed = true;

      return;
    }

    const u32 len = (length == buf) ? (u->buf60 + 3) : lens[length];

    if (((bit_field ^ xors[length]) & (~(0xff >> len) & 0xff)) == 0)
    {
      rar_addbits (&ctx->bits, len);

      break;
    }
  }

  if (length >= 9)
  {
    if (length == 9)
    {
      u->l_count++;

      rar1520_copy (ctx, u->last_length, u->last_dist);

      return;
    }

    if (length == 14)
    {
      u->l_count = 0;

      length = rar15_decode_num (ctx, 3, rar1520_dec_l2, rar1520_pos_l2) + 5;

      const u32 dist = (rar_getbits (&ctx->bits) >> 1) | 0x8000;

      rar_addbits (&ctx->bits, 15);

      u->last_length = length;
      u->last_dist   = dist;

      rar1520_copy (ctx, length, dist);

      return;
    }

    u->l_count = 0;

    const u32 save_length = length;

    const u32 dist = u->old_dist[(u->old_dist_ptr - (length - 9)) & 3];

    length = rar15_decode_num (ctx, 2, rar1520_dec_l1, rar1520_pos_l1) + 2;

    if ((length == 0x101) && (save_length == 10))
    {
      u->buf60 ^= 1;

      return;
    }

    if (dist > 256) length++;

    if (dist >= u->max_dist3) length++;

    rar15_remember (u, dist, length);

    rar1520_copy (ctx, length, dist);

    return;
  }

  u->l_count = 0;

  u->avr_ln1 += length;
  u->avr_ln1 -= u->avr_ln1 >> 4;

  const u32 place = rar15_decode_num (ctx, 5, rar1520_dec_hf2, rar1520_pos_hf2) & 0xff;

  u32 dist = u->ch_set_a[place];

  if (place > 0)
  {
    const u16 last = u->ch_set_a[place - 1];

    u->ch_set_a[place]     = last;
    u->ch_set_a[place - 1] = (u16) dist;
  }

  length += 2;

  dist++;

  rar15_remember (u, dist, length);

  rar1520_copy (ctx, length, dist);
}

static void rar15_long_lz (rar1520_ctx_t *ctx, rar15_state_t *u)
{
  u->num_huf = 0;

  u->nlzb += 16;

  if (u->nlzb > 0xff)
  {
    u->nlzb = 0x90;

    u->nhfb >>= 1;
  }

  const u32 old_avr2 = u->avr_ln2;

  u32 bit_field = rar_getbits (&ctx->bits);

  u32 length;

  if (u->avr_ln2 >= 122)
  {
    length = rar15_decode_num (ctx, 3, rar1520_dec_l2, rar1520_pos_l2);
  }
  else if (u->avr_ln2 >= 64)
  {
    length = rar15_decode_num (ctx, 2, rar1520_dec_l1, rar1520_pos_l1);
  }
  else if (bit_field < 0x100)
  {
    length = bit_field;

    rar_addbits (&ctx->bits, 16);
  }
  else
  {
    for (length = 0; ((bit_field << length) & 0x8000) == 0; length++);

    rar_addbits (&ctx->bits, length + 1);
  }

  u->avr_ln2 += length;
  u->avr_ln2 -= u->avr_ln2 >> 5;

  u32 place;

  if      (u->avr_plc_b > 0x28ff) place = rar15_decode_num (ctx, 5, rar1520_dec_hf2, rar1520_pos_hf2);
  else if (u->avr_plc_b > 0x06ff) place = rar15_decode_num (ctx, 5, rar1520_dec_hf1, rar1520_pos_hf1);
  else                            place = rar15_decode_num (ctx, 4, rar1520_dec_hf0, rar1520_pos_hf0);

  u->avr_plc_b += place;
  u->avr_plc_b -= u->avr_plc_b >> 8;

  const u32 idx = place & 0xff;

  u32 dist;
  u32 new_place;

  while (1)
  {
    dist = u->ch_set_b[idx];

    new_place = u->n_to_pl_b[dist & 0xff]++;

    dist++;

    if ((dist & 0xff) != 0) break;

    rar15_corr_huff (u->ch_set_b, u->n_to_pl_b);
  }

  u->ch_set_b[idx]       = u->ch_set_b[new_place];
  u->ch_set_b[new_place] = (u16) dist;

  dist = ((dist & 0xff00) | (rar_getbits (&ctx->bits) >> 8)) >> 1;

  rar_addbits (&ctx->bits, 7);

  const u32 old_avr3 = u->avr_ln3;

  if ((length != 1) && (length != 4))
  {
    if ((length == 0) && (dist <= u->max_dist3))
    {
      u->avr_ln3++;
      u->avr_ln3 -= u->avr_ln3 >> 8;
    }
    else if (u->avr_ln3 > 0)
    {
      u->avr_ln3--;
    }
  }

  length += 3;

  if (dist >= u->max_dist3) length++;

  if (dist <= 256) length += 8;

  const bool far_dist = ((old_avr3 > 0xb0) || ((u->avr_plc >= 0x2a00) && (old_avr2 < 0x40)));

  u->max_dist3 = (far_dist == true) ? 0x7f00 : 0x2001;

  rar15_remember (u, dist, length);

  rar1520_copy (ctx, length, dist);
}

static void rar15_huff_decode (rar1520_ctx_t *ctx, rar15_state_t *u)
{
  const u32 bit_field = rar_getbits (&ctx->bits);

  u32 place;

  if      (u->avr_plc > 0x75ff) place = rar15_decode_num (ctx, 8, rar1520_dec_hf4, rar1520_pos_hf4);
  else if (u->avr_plc > 0x5dff) place = rar15_decode_num (ctx, 6, rar1520_dec_hf3, rar1520_pos_hf3);
  else if (u->avr_plc > 0x35ff) place = rar15_decode_num (ctx, 5, rar1520_dec_hf2, rar1520_pos_hf2);
  else if (u->avr_plc > 0x0dff) place = rar15_decode_num (ctx, 5, rar1520_dec_hf1, rar1520_pos_hf1);
  else                          place = rar15_decode_num (ctx, 4, rar1520_dec_hf0, rar1520_pos_hf0);

  place &= 0xff;

  if (u->st_mode == 1)
  {
    if ((place == 0) && (bit_field > 0x0fff)) place = 0x100;

    if (place-- == 0)
    {
      const u32 field = rar_getbits (&ctx->bits);

      rar_addbits (&ctx->bits, 1);

      if ((field & 0x8000) != 0)
      {
        u->num_huf = 0;
        u->st_mode = 0;

        return;
      }

      const u32 length = ((field & 0x4000) != 0) ? 4 : 3;

      rar_addbits (&ctx->bits, 1);

      u32 dist = rar15_decode_num (ctx, 5, rar1520_dec_hf2, rar1520_pos_hf2);

      dist = (dist << 5) | (rar_getbits (&ctx->bits) >> 11);

      rar_addbits (&ctx->bits, 5);

      rar1520_copy (ctx, length, dist);

      return;
    }
  }
  else
  {
    if ((u->num_huf >= 16) && (u->flags_cnt == 0)) u->st_mode = 1;

    u->num_huf++;
  }

  u->avr_plc += place;
  u->avr_plc -= u->avr_plc >> 8;

  u->nhfb += 16;

  if (u->nhfb > 0xff)
  {
    u->nhfb = 0x90;

    u->nlzb >>= 1;
  }

  const u32 idx = place & 0xff;

  rar_emit (&ctx->w, (u8) (u->ch_set[idx] >> 8));

  u32 cur;
  u32 new_place;

  while (1)
  {
    cur = u->ch_set[idx];

    new_place = u->n_to_pl[cur & 0xff]++;

    cur++;

    if ((cur & 0xff) <= 0xa1) break;

    rar15_corr_huff (u->ch_set, u->n_to_pl);
  }

  u->ch_set[idx]       = u->ch_set[new_place];
  u->ch_set[new_place] = (u16) cur;
}

// The state every RAR 1.5 stream starts from (UnpInitData15 and InitHuff), which is the same for
// all of them. It is worked out once, by rar15_state_init () before any hook thread runs, and
// copied for every candidate, whose stream seldom gets past its first matches.

static rar15_state_t rar15_state_start;

static void rar15_state_init (void)
{
  rar15_state_t *u = &rar15_state_start;

  memset (u, 0, sizeof (rar15_state_t));

  u->avr_plc   = 0x3500;
  u->max_dist3 = 0x2001;
  u->nhfb      = 0x80;
  u->nlzb      = 0x80;

  u->old_dist[0] = u->old_dist[1] = u->old_dist[2] = u->old_dist[3] = 0xffffffff;

  u->last_dist = 0xffffffff;

  for (u32 i = 0; i < 256; i++)
  {
    u->ch_set[i]   = (u16) (i << 8);
    u->ch_set_b[i] = (u16) (i << 8);
    u->ch_set_a[i] = (u16) i;
    u->ch_set_c[i] = (u16) (((0 - i) & 0xff) << 8);
  }

  rar15_corr_huff (u->ch_set_b, u->n_to_pl_b);
}

// Unpacks one RAR 1.5 file that does not continue a solid stream. Returns true when the stream
// produced exactly unpack_size bytes, with their CRC32 in *crc32.

static bool rar15_unpack (u8 *win, const rar_input_t *input, const u32 unpack_size, u32 *crc32)
{
  rar1520_ctx_t ctx;

  rar1520_ctx_init (&ctx, win, input, unpack_size);

  rar15_state_t u = rar15_state_start;

  if (unpack_size > 0)
  {
    rar15_get_flags_buf (&ctx, &u);

    u.flags_cnt = 8;
  }

  while ((ctx.w.produced < ctx.w.dest_size) && (ctx.failed == false))
  {
    if (u.st_mode == 1)
    {
      rar15_huff_decode (&ctx, &u);

      continue;
    }

    if (--u.flags_cnt < 0)
    {
      rar15_get_flags_buf (&ctx, &u);

      u.flags_cnt = 7;
    }

    if ((u.flag_buf & 0x80) != 0)
    {
      u.flag_buf = (u.flag_buf << 1) & 0xff;

      if (u.nlzb > u.nhfb) rar15_long_lz (&ctx, &u); else rar15_huff_decode (&ctx, &u);
    }
    else
    {
      u.flag_buf = (u.flag_buf << 1) & 0xff;

      if (--u.flags_cnt < 0)
      {
        rar15_get_flags_buf (&ctx, &u);

        u.flags_cnt = 7;
      }

      if ((u.flag_buf & 0x80) != 0)
      {
        u.flag_buf = (u.flag_buf << 1) & 0xff;

        if (u.nlzb > u.nhfb) rar15_huff_decode (&ctx, &u); else rar15_long_lz (&ctx, &u);
      }
      else
      {
        u.flag_buf = (u.flag_buf << 1) & 0xff;

        rar15_short_lz (&ctx, &u);
      }
    }
  }

  const bool ok = rar1520_ctx_done (&ctx, crc32);

  return ok;
}

// ---- Unpack20 ----

// The alphabet sizes: literals and match codes, distances, repeat lengths, the code the tables
// themselves are written in, and one audio channel.

#define RAR20_NC 298
#define RAR20_DC  48
#define RAR20_RC  28
#define RAR20_BC  19
#define RAR20_MC 257

typedef struct rar20_audio
{
  i32 k1;
  i32 k2;
  i32 k3;
  i32 k4;
  i32 k5;

  i32 d1;
  i32 d2;
  i32 d3;
  i32 d4;

  i32 last_delta;
  i32 last_char;

  u32 dif[11];
  u32 byte_count;

} rar20_audio_t;

typedef struct rar20_state
{
  u8  old_table[RAR20_MC * 4];

  bool audio_block;
  u32 channels;
  u32 cur_channel;
  i32 channel_delta;

  rar20_audio_t aud[4];

  u32 old_dist[4];
  u32 old_dist_ptr;
  u32 last_dist;
  u32 last_length;

  // The Huffman tables are the last members: each is built before it is read, so a new stream
  // clears only what stands in front of them, see RAR20_STATE_CLEAR.

  rar_huff_t ld;
  rar_huff_t dd;
  rar_huff_t rd;
  rar_huff_t bd;
  rar_huff_t md[4];

} rar20_state_t;

#define RAR20_STATE_CLEAR offsetof (rar20_state_t, ld)

static u8 rar20_decode_audio (rar20_state_t *u, const i32 delta)
{
  rar20_audio_t *v = &u->aud[u->cur_channel];

  v->byte_count++;

  v->d4 = v->d3;
  v->d3 = v->d2;
  v->d2 = v->last_delta - v->d1;
  v->d1 = v->last_delta;

  i32 pch = 8 * v->last_char + v->k1 * v->d1 + v->k2 * v->d2 + v->k3 * v->d3 + v->k4 * v->d4 + v->k5 * u->channel_delta;

  pch = (pch >> 3) & 0xff;

  const u32 ch = (u32) (pch - delta);

  i32 d = (i8) delta;

  d = (i32) ((u32) d << 3);

  v->dif[0]  += rar_abs (d);
  v->dif[1]  += rar_abs (d - v->d1);
  v->dif[2]  += rar_abs (d + v->d1);
  v->dif[3]  += rar_abs (d - v->d2);
  v->dif[4]  += rar_abs (d + v->d2);
  v->dif[5]  += rar_abs (d - v->d3);
  v->dif[6]  += rar_abs (d + v->d3);
  v->dif[7]  += rar_abs (d - v->d4);
  v->dif[8]  += rar_abs (d + v->d4);
  v->dif[9]  += rar_abs (d - u->channel_delta);
  v->dif[10] += rar_abs (d + u->channel_delta);

  v->last_delta = (i8) (ch - (u32) v->last_char);

  u->channel_delta = v->last_delta;

  v->last_char = (i32) ch;

  if ((v->byte_count & 0x1f) == 0)
  {
    u32 min_dif     = v->dif[0];
    u32 num_min_dif = 0;

    v->dif[0] = 0;

    for (u32 i = 1; i < 11; i++)
    {
      if (v->dif[i] < min_dif)
      {
        min_dif     = v->dif[i];
        num_min_dif = i;
      }

      v->dif[i] = 0;
    }

    switch (num_min_dif)
    {
      case  1: if (v->k1 >= -16) v->k1--; break;
      case  2: if (v->k1 <   16) v->k1++; break;
      case  3: if (v->k2 >= -16) v->k2--; break;
      case  4: if (v->k2 <   16) v->k2++; break;
      case  5: if (v->k3 >= -16) v->k3--; break;
      case  6: if (v->k3 <   16) v->k3++; break;
      case  7: if (v->k4 >= -16) v->k4--; break;
      case  8: if (v->k4 <   16) v->k4++; break;
      case  9: if (v->k5 >= -16) v->k5--; break;
      case 10: if (v->k5 <   16) v->k5++; break;
    }
  }

  return (u8) ch;
}

// BC, the table the other tables are coded with: a complete code, or codes of a single length that
// fit the code space, which rars up to 0.6.0 writes for it. UnRAR decodes both.

static bool rar20_bc_ok (const u8 *lengths)
{
  u32 used  = 0;
  u32 first = 0;

  bool same = true;

  for (u32 i = 0; i < RAR20_BC; i++)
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

// rar_decode_number () for the tables after BC, which need not fill the code space. UnRAR decodes
// bits past their last code as some symbol all the same, but no packer writes such bits, and the
// stream of a wrong key soon brings them. Without this, a table of one code, or of none, unpacks
// one byte over and over, which on a short entry of one repeated byte often matches the CRC32.

static u32 rar20_decode_number (rar1520_ctx_t *ctx, const rar_huff_t *dec)
{
  const u32 bit_field = rar_getbits (&ctx->bits);

  // decode_len[15] is where the codes end, 0x10000 when they fill the code space.

  if (bit_field >= dec->decode_len[15])
  {
    ctx->failed = true;

    return 0;
  }

  u32 bits = 0;

  const u32 number = rar_huff_decode (dec, bit_field, &bits);

  rar_addbits (&ctx->bits, bits);

  return number;
}

static bool rar20_read_tables (rar1520_ctx_t *ctx, rar20_state_t *u)
{
  u8 bit_length[RAR20_BC];
  u8 table[RAR20_MC * 4];

  const u32 bit_field = rar_getbits (&ctx->bits);

  u->audio_block = ((bit_field & 0x8000) != 0);

  if ((bit_field & 0x4000) == 0) memset (u->old_table, 0, sizeof (u->old_table));

  rar_addbits (&ctx->bits, 2);

  u32 table_size;

  if (u->audio_block == true)
  {
    u->channels = ((bit_field >> 12) & 3) + 1;

    if (u->cur_channel >= u->channels) u->cur_channel = 0;

    rar_addbits (&ctx->bits, 2);

    table_size = RAR20_MC * u->channels;
  }
  else
  {
    table_size = RAR20_NC + RAR20_DC + RAR20_RC;
  }

  for (u32 i = 0; i < RAR20_BC; i++)
  {
    bit_length[i] = (u8) (rar_getbits (&ctx->bits) >> 12);

    rar_addbits (&ctx->bits, 4);
  }

  // Fewer than 2 in 100,000 wrong keys bring a BC that passes, and 4 in 10 one that only fits the
  // code space, so this is the test that ends nearly every wrong password.

  if (rar20_bc_ok (bit_length) == false) return false;

  rar_huff_make_tables (bit_length, &u->bd, RAR20_BC);

  for (u32 i = 0; i < table_size; )
  {
    if (ctx->failed == true) return false;

    const u32 number = rar_decode_number (&ctx->bits, &u->bd);

    if (number < 16)
    {
      table[i] = (u8) ((number + u->old_table[i]) & 0xf);

      i++;
    }
    else if (number == 16)
    {
      const u32 n = (rar_getbits (&ctx->bits) >> 14) + 3;

      rar_addbits (&ctx->bits, 2);

      // There is nothing to repeat at the first position.

      if (i == 0) return false;

      for (u32 j = 0; (j < n) && (i < table_size); j++, i++) table[i] = table[i - 1];
    }
    else
    {
      u32 n;

      if (number == 17)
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

  // The tables after BC only have to fit the code space, so that every table a writer can produce
  // is taken: rars writes incomplete ones. The stream of a wrong key that brings one ends at its
  // first bits outside the codes, in rar20_decode_number ().

  if (u->audio_block == true)
  {
    for (u32 i = 0; i < u->channels; i++)
    {
      if (rar_huff_fits (&table[i * RAR20_MC], RAR20_MC) == false) return false;

      rar_huff_make_tables (&table[i * RAR20_MC], &u->md[i], RAR20_MC);
    }
  }
  else
  {
    if (rar_huff_fits (&table[0],                   RAR20_NC) == false) return false;
    if (rar_huff_fits (&table[RAR20_NC],            RAR20_DC) == false) return false;
    if (rar_huff_fits (&table[RAR20_NC + RAR20_DC], RAR20_RC) == false) return false;

    rar_huff_make_tables (&table[0],                   &u->ld, RAR20_NC);
    rar_huff_make_tables (&table[RAR20_NC],            &u->dd, RAR20_DC);
    rar_huff_make_tables (&table[RAR20_NC + RAR20_DC], &u->rd, RAR20_RC);
  }

  memcpy (u->old_table, table, table_size);

  return true;
}

static void rar20_copy (rar1520_ctx_t *ctx, rar20_state_t *u, const u32 length, const u32 dist)
{
  u->last_dist = dist;

  u->old_dist[u->old_dist_ptr] = dist;

  u->old_dist_ptr = (u->old_dist_ptr + 1) & 3;

  u->last_length = length;

  rar1520_copy (ctx, length, dist);
}

// Unpacks one RAR 2.0 file that does not continue a solid stream. Returns true when the stream
// produced exactly unpack_size bytes, with their CRC32 in *crc32.

static bool rar20_unpack (u8 *win, const rar_input_t *input, const u32 unpack_size, u32 *crc32)
{
  static const u8  ldecode[]  = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224 };
  static const u8  lbits[]    = { 0, 0, 0, 0, 0, 0, 0, 0, 1,  1,  1,  1,  2,  2,  2,  2,  3,  3,  3,  3,  4,  4,  4,   4,   5,   5,   5,   5 };
  static const u32 ddecode[]  = { 0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040 };
  static const u8  dbits[]    = { 0, 0, 0, 0, 1, 1, 2,  2,  3,  3,  4,  4,  5,  5,   6,   6,   7,   7,   8,   8,    9,    9,   10,   10,   11,   11,   12,    12,    13,    13,    14,    14,    15,    15,     16,     16,     16,     16,     16,     16,     16,     16,     16,     16,     16,     16,     16,     16 };
  static const u8  sddecode[] = { 0, 4, 8, 16, 32, 64, 128, 192 };
  static const u8  sdbits[]   = { 2, 2, 3,  4,  5,  6,   6,   6 };

  rar1520_ctx_t ctx;

  rar1520_ctx_init (&ctx, win, input, unpack_size);

  // Too large for the hook thread's stack next to the candidate buffers, so it lives in static
  // storage per thread.

  static __thread rar20_state_t u;

  memset (&u, 0, RAR20_STATE_CLEAR);

  u.channels = 1;

  // No distance has been used yet.

  u.old_dist[0] = 0xffffffff;
  u.old_dist[1] = 0xffffffff;
  u.old_dist[2] = 0xffffffff;
  u.old_dist[3] = 0xffffffff;

  u.last_dist = 0xffffffff;

  *crc32 = 0;

  if (rar20_read_tables (&ctx, &u) == false) return false;

  while ((ctx.w.produced < ctx.w.dest_size) && (ctx.failed == false))
  {
    if (u.audio_block == true)
    {
      const u32 number = rar20_decode_number (&ctx, &u.md[u.cur_channel]);

      if (number == 256)
      {
        if (rar20_read_tables (&ctx, &u) == false) break;

        continue;
      }

      rar_emit (&ctx.w, rar20_decode_audio (&u, (i32) number));

      u.cur_channel++;

      if (u.cur_channel == u.channels) u.cur_channel = 0;

      continue;
    }

    u32 number = rar20_decode_number (&ctx, &u.ld);

    if (number < 256)
    {
      rar_emit (&ctx.w, (u8) number);

      continue;
    }

    if (number > 269)
    {
      number -= 270;

      u32 length = ldecode[number] + 3;

      u32 bits = lbits[number];

      if (bits > 0)
      {
        length += rar_getbits (&ctx.bits) >> (16 - bits);

        rar_addbits (&ctx.bits, bits);
      }

      const u32 dist_number = rar20_decode_number (&ctx, &u.dd);

      u32 dist = ddecode[dist_number] + 1;

      bits = dbits[dist_number];

      if (bits > 0)
      {
        dist += rar_getbits (&ctx.bits) >> (16 - bits);

        rar_addbits (&ctx.bits, bits);
      }

      if (dist >= 0x2000)
      {
        length++;

        if (dist >= 0x40000) length++;
      }

      rar20_copy (&ctx, &u, length, dist);

      continue;
    }

    if (number == 269)
    {
      if (rar20_read_tables (&ctx, &u) == false) break;

      continue;
    }

    if (number == 256)
    {
      rar20_copy (&ctx, &u, u.last_length, u.last_dist);

      continue;
    }

    if (number < 261)
    {
      const u32 dist = u.old_dist[(u.old_dist_ptr - (number - 256)) & 3];

      const u32 length_number = rar20_decode_number (&ctx, &u.rd);

      u32 length = ldecode[length_number] + 2;

      const u32 bits = lbits[length_number];

      if (bits > 0)
      {
        length += rar_getbits (&ctx.bits) >> (16 - bits);

        rar_addbits (&ctx.bits, bits);
      }

      if (dist >= 0x101)
      {
        length++;

        if (dist >= 0x2000)
        {
          length++;

          if (dist >= 0x40000) length++;
        }
      }

      rar20_copy (&ctx, &u, length, dist);

      continue;
    }

    number -= 261;

    u32 dist = sddecode[number] + 1;

    const u32 bits = sdbits[number];

    if (bits > 0)
    {
      dist += rar_getbits (&ctx.bits) >> (16 - bits);

      rar_addbits (&ctx.bits, bits);
    }

    rar20_copy (&ctx, &u, 2, dist);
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
// is verified, which means decrypting the whole entry for each: in the kernel for a stored entry
// it holds, on the host otherwise, where a compressed one is unpacked to its full size as well.
// The autotuner sees neither, and with an entry of some hundred kilobytes the batch it picks takes
// minutes. So the batch is sized from the entry that is the most work, with one allowance for
// what a device gets through and a smaller one for the host.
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

    if (rl->method != 0x30) work += rl->unpack_size;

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
