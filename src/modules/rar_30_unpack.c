/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// The RAR 3.0 decompressor module 46700 verifies a compressed entry with. Included as one
// translation unit, nothing exported.
//
// The LZ blocks, the filter records, the six standard filters and the window flush that runs them
// are written from the format as https://github.com/bitplane/rar-research describes it
// (RAR15_40_FORMAT_SPECIFICATION.md sections 18 to 20, RARVM_SPECIFICATION.md,
// FILTER_TRANSFORMS.md). The PPM model is 7-Zip's Ppmd7, see rar3/ppmd7/ORIGIN.txt, and the head
// of a PPM block and the escape protocol around it are written here from what RAR's archives hold
// (rar30_ppm_start, rar30_step_ppm).
//
// It takes a stream the way any rar 3.x or 4.x release writes it: LZ and PPM blocks in any order,
// filter records anywhere in the stream with positions relative to where they appear, filters
// applied one after another to the same block, and a 4 MiB dictionary.
//
// Nearly all it is given is the stream of a wrong password, and what such a stream costs decides
// how fast the hook is. So in a few places it gives a stream up that the format would let a
// decoder go on with: at a table that neither RAR nor rars writes (rar30_table_ok), at a first
// block or a PPM model size that RAR does not write (rar30_first_block_ok, RAR30_PPM_MEM_MAX), and
// at a command behind a PPM escape that RAR does not write (rar30_step_ppm). Each place says what
// it rests on. None of them changes what a stream written by RAR or by rars unpacks to.

#include "cpu_crc32.h"

#include "rar_common.c"

typedef struct rar30_ctx rar30_ctx_t;

// The PPM model: PPMd var.H with Subbotin's range coder, as 7-Zip carries it, unchanged.

#include "rar3/ppmd7/Ppmd7.c"
#include "rar3/ppmd7/Ppmd7aDec.c"

// The alphabet sizes: literals and match codes, distances, low distance bits, repeat lengths, and
// the code the tables themselves are written in.

#define RAR30_SYMS_MAIN 299
#define RAR30_SYMS_DIST  60
#define RAR30_SYMS_LOW   17
#define RAR30_SYMS_LEN   28
#define RAR30_SYMS_PRE   20

#define RAR30_SYMS_ALL (RAR30_SYMS_MAIN + RAR30_SYMS_DIST + RAR30_SYMS_LEN + RAR30_SYMS_LOW)

#define RAR30_LOW_REPEAT 16

// RAR 3.0 dictionaries go up to 4 MiB.

#define RAR30_WIN_SIZE 0x400000
#define RAR30_WIN_MASK (RAR30_WIN_SIZE - 1)

// A filter works on a copy of its block in the memory of RAR's filter VM, which is this large.

#define RAR30_FILTER_MEM 0x40000
#define RAR30_FILTER_MEM_MASK (RAR30_FILTER_MEM - 1)

// The format sets no limit on the filter programs a stream numbers, or on the filters it has
// waiting for their blocks. Up to one more than this is taken of each, the number the RAR 5.0
// format sets for its filters waiting at once, and a stream that goes past it is given up.

#define RAR30_FILTERS_MAX 8192

// The most memory RAR gives the PPM model of a block, in MiB: its switch -mc takes 1 to 128 and
// cuts a larger number down to 128. The head of a block can ask for up to 256. A block that asks
// for more than this is taken for the block of a wrong password, which half of the wrong
// passwords that seem to start a PPM block give: see rar30_first_block_ok ().

#define RAR30_PPM_MEM_MAX 128

// The longest filter record a 16 bit length can announce.

#define RAR30_RECORD_MAX 0x10000

// The six programs RAR 3.0 writes, numbered here; NONE is any other program, and a cleared filter.

#define RAR30_FILTER_NONE    0
#define RAR30_FILTER_DELTA   1
#define RAR30_FILTER_RGB     2
#define RAR30_FILTER_AUDIO   3
#define RAR30_FILTER_E8      4
#define RAR30_FILTER_E8E9    5
#define RAR30_FILTER_ITANIUM 6

// A filter waiting for its block to be unpacked. start is a position in the file, which is
// compared with the positions of the window modulo its size. used is cleared when the filter has
// run. wrap_ahead marks a block that starts a whole window or more past the first byte not handed
// on when the record came, which modulo the window would look a window early: the next flush
// passes it over once.

typedef struct rar30_filter
{
  u64 start;
  u32 length;
  u32 type;
  u32 r[7];

  bool used;
  bool wrap_ahead;

} rar30_filter_t;

// The buffers one hook thread keeps between candidates.

typedef struct rar30_buffers
{
  u8 *win;
  u8 *vm_mem;

  rar30_filter_t *stack;

  u8  *slot_type;
  u32 *slot_length;

  // The PPM model and its memory, which serves every candidate of the hook thread and only grows.
  // ppm_no_memory says the stream asked for more than could be allocated, which says nothing about
  // the password. ppm_failed is the smallest size that could not be had in this run, 0 if none: a
  // later stream that asks for as much is refused without a retry.

  CPpmd7   ppm;
  ISzAlloc ppm_arena;
  u8      *ppm_mem;
  size_t   ppm_size;
  size_t   ppm_failed;
  bool     ppm_no_memory;

  // The state of the decoder and the filter record it is reading, which are too large for the
  // stack of a hook thread. They are reached through this pointer and not kept in thread-local
  // storage: in a module, which is a shared object, every function that touches thread-local
  // storage asks the dynamic linker where it is, and the PPM model did so for every symbol.

  rar30_ctx_t *ctx;

  u8 *record;

  // The distances the 60 distance slots start at, and the extra bits each takes.

  u32 dist_base[RAR30_SYMS_DIST];
  u8  dist_bits[RAR30_SYMS_DIST];

  bool ready;

} rar30_buffers_t;

struct rar30_ctx
{
  // The window hands bytes on through their filters or not. hashed counts what was handed on,
  // which a filter can make more or less than its block. It is the file position a filter is given.

  rar_bits_t   bits;
  rar_window_t w;

  rar30_buffers_t *buffers;

  u64 hashed;
  u32 crc;

  u8 prev_lengths[RAR30_SYMS_ALL];

  bool block_ppm;

  u32 recent[4];
  u32 prev_len;
  u32 low_prev;
  u32 low_repeat;

  // The escape byte, 2 until a PPM block head gives another, whether this stream has started a PPM
  // model, and the reader the range decoder takes the stream through.

  u32     ppm_esc;
  bool    ppm_ready;
  IByteIn ppm_in;

  u32 slot_cnt;
  u32 filter_prev;

  u32 stack_cnt;
  u32 stack_holes;

  bool ran_off;
  bool failed;

  // The Huffman tables come last, so that a new stream need not clear them: rar30_block_head ()
  // builds them before the block they belong to is decoded.

  rar_huff_t huff_main;
  rar_huff_t huff_dist;
  rar_huff_t huff_low;
  rar_huff_t huff_len;
  rar_huff_t huff_pre;
};

#define RAR30_CTX_CLEAR (offsetof (rar30_ctx_t, huff_main))

// The PPM model memory, handed to Ppmd7 as its allocator. A model that fits is given the memory
// there is, a larger one makes it larger. Ppmd7 frees before it asks for another size, which
// keeps the memory, so the free does nothing.

static void *rar30_ppm_alloc (ISzAllocPtr p, size_t size)
{
  rar30_buffers_t *b = (rar30_buffers_t *) (void *) ((const u8 *) p - offsetof (rar30_buffers_t, ppm_arena));

  if (size <= b->ppm_size) return b->ppm_mem;

  if ((b->ppm_failed != 0) && (size >= b->ppm_failed))
  {
    b->ppm_no_memory = true;

    return NULL;
  }

  hcfree (b->ppm_mem);

  b->ppm_mem  = (u8 *) hcmalloc (size);
  b->ppm_size = (b->ppm_mem == NULL) ? 0 : size;

  if (b->ppm_mem == NULL)
  {
    b->ppm_failed    = size;
    b->ppm_no_memory = true;
  }

  return b->ppm_mem;
}

static void rar30_ppm_free (ISzAllocPtr p, void *address)
{
  (void) p;
  (void) address;
}

// The 60 distance slots: where each starts and how many extra bits follow it.

static const u32 rar30_dist_base[RAR30_SYMS_DIST] =
{
        0,       1,       2,       3,       4,       6,       8,      12,      16,      24,
       32,      48,      64,      96,     128,     192,     256,     384,     512,     768,
     1024,    1536,    2048,    3072,    4096,    6144,    8192,   12288,   16384,   24576,
    32768,   49152,   65536,   98304,  131072,  196608,  262144,  327680,  393216,  458752,
   524288,  589824,  655360,  720896,  786432,  851968,  917504,  983040, 1048576, 1310720,
  1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728, 3407872, 3670016, 3932160
};

static const u8 rar30_dist_bits[RAR30_SYMS_DIST] =
{
   0,  0,  0,  0,  1,  1,  2,  2,  3,  3,  4,  4,  5,  5,  6,  6,  7,  7,  8,  8,
   9,  9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16,
  16, 16, 16, 16, 16, 16, 16, 16, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18
};

static void rar30_buffers_free (rar30_buffers_t *b)
{
  hcfree (b->win);
  hcfree (b->vm_mem);
  hcfree (b->stack);
  hcfree (b->slot_type);
  hcfree (b->slot_length);
  hcfree (b->ppm_mem);
  hcfree (b->ctx);
  hcfree (b->record);

  memset (b, 0, sizeof (rar30_buffers_t));
}

static bool rar30_buffers_ready (rar30_buffers_t *b)
{
  if (b->ready == true) return true;

  if (b->win         == NULL) b->win         = (u8 *) hcmalloc (RAR30_WIN_SIZE);
  if (b->vm_mem      == NULL) b->vm_mem      = (u8 *) hcmalloc (RAR30_FILTER_MEM + 4);
  if (b->stack       == NULL) b->stack       = (rar30_filter_t *) hccalloc (RAR30_FILTERS_MAX + 1, sizeof (rar30_filter_t));
  if (b->slot_type   == NULL) b->slot_type   = (u8 *) hcmalloc (RAR30_FILTERS_MAX + 1);
  if (b->slot_length == NULL) b->slot_length = (u32 *) hccalloc (RAR30_FILTERS_MAX + 1, sizeof (u32));
  if (b->ctx         == NULL) b->ctx         = (rar30_ctx_t *) hcmalloc (sizeof (rar30_ctx_t));
  if (b->record      == NULL) b->record      = (u8 *) hcmalloc (RAR30_RECORD_MAX);

  if (b->win         == NULL) return false;
  if (b->vm_mem      == NULL) return false;
  if (b->stack       == NULL) return false;
  if (b->slot_type   == NULL) return false;
  if (b->slot_length == NULL) return false;
  if (b->ctx         == NULL) return false;
  if (b->record      == NULL) return false;

  memcpy (b->dist_base, rar30_dist_base, sizeof (rar30_dist_base));
  memcpy (b->dist_bits, rar30_dist_bits, sizeof (rar30_dist_bits));

  Ppmd7_Construct (&b->ppm);

  b->ppm_arena.Alloc = rar30_ppm_alloc;
  b->ppm_arena.Free  = rar30_ppm_free;

  b->ready = true;

  return true;
}

// The next whole byte, for the PPM model, which reads the stream from where the bit reader stands.

static u8 rar30_get_char (rar30_ctx_t *ctx)
{
  rar_bits_t *b = &ctx->bits;

  const u64 byte = b->bit >> 3;

  b->bit += 8;

  if (b->bit > b->in_bits)
  {
    ctx->ran_off = true;

    return 0;
  }

  if (byte >= b->have) rar_bits_more (b, byte + 1);

  const u8 c = b->in[byte];

  return c;
}

// ---- filters ----

// Itanium code comes in bundles of 16 bytes: a template of 5 bits, then three instructions of 41
// bits each, from bit 5 on. The template says which of the three can be branches. A branch, whose
// bits 37 to 40 are 5, holds a target of 20 bits from its bit 13 on, counted in bundles, which the
// packer made absolute by adding the number of the bundle in the file.

#define RAR30_ITANIUM_INSN_BITS 41

static u64 rar30_bundle_insn (const u64 *half, const u32 pos)
{
  const u32 word  = pos / 64;
  const u32 shift = pos % 64;

  u64 bits = half[word + 0] >> shift;

  if ((shift + RAR30_ITANIUM_INSN_BITS) > 64) bits |= half[word + 1] << (64 - shift);

  const u64 insn = bits & (((u64) 1 << RAR30_ITANIUM_INSN_BITS) - 1);

  return insn;
}

static void rar30_bundle_set_insn (u64 *half, const u32 pos, const u64 insn)
{
  const u64 mask = ((u64) 1 << RAR30_ITANIUM_INSN_BITS) - 1;

  const u32 word  = pos / 64;
  const u32 shift = pos % 64;

  half[word + 0] = (half[word + 0] & ~(mask << shift)) | (insn << shift);

  if ((shift + RAR30_ITANIUM_INSN_BITS) <= 64) return;

  const u32 back = 64 - shift;

  half[word + 1] = (half[word + 1] & ~(mask >> back)) | (insn >> back);
}

static void rar30_bundle_patch (u8 *bundle, const u32 bundle_no)
{
  // The instructions of each template that can be branches, a bit for each.

  static const u8 branch_slots[32] =
  {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0
  };

  const u32 slots = branch_slots[bundle[0] & 0x1f];

  if (slots == 0) return;

  u64 half[2] = { 0, 0 };

  for (u32 i = 0; i < 16; i++) half[i / 8] |= (u64) bundle[i] << (8 * (i % 8));

  for (u32 slot = 0; slot < 3; slot++)
  {
    if ((slots & (1 << slot)) == 0) continue;

    const u32 pos = 5 + (slot * RAR30_ITANIUM_INSN_BITS);

    const u64 insn = rar30_bundle_insn (half, pos);

    if (((insn >> 37) & 0xf) != 5) continue;

    const u32 target   = (u32) (insn >> 13) & 0xfffff;
    const u64 relative = (target - bundle_no) & 0xfffff;

    rar30_bundle_set_insn (half, pos, (insn & ~((u64) 0xfffff << 13)) | (relative << 13));
  }

  for (u32 i = 0; i < 16; i++) bundle[i] = (u8) (half[i / 8] >> (8 * (i % 8)));
}

static u8 *rar30_filter_delta (u8 *mem, const u32 size, const u32 channels)
{
  if ((size > RAR30_FILTER_MEM / 2) || (channels == 0) || (channels > 1024)) return NULL;

  u8 *dst = &mem[size];

  rar_filter_delta (mem, dst, size, channels);

  return dst;
}

// The guess of the RGB filter from the byte before in the same plane and the two above it in the
// line before: whichever of the three is nearest to left + up - up_left.

static u32 rar30_rgb_guess (const u32 left, const u32 up, const u32 up_left)
{
  const u32 off_left    = rar_abs ((i32) up   - (i32) up_left);
  const u32 off_up      = rar_abs ((i32) left - (i32) up_left);
  const u32 off_up_left = rar_abs ((i32) left + (i32) up - (2 * (i32) up_left));

  if ((off_left <= off_up) && (off_left <= off_up_left)) return left;

  if (off_up <= off_up_left) return up;

  return up_left;
}

// The RGB filter: the block holds the three bytes of each pixel as three planes of the bytes less
// that guess, with red and blue less green. r0 is the length of a line plus 3, red_at the byte of
// a pixel red is in. A line holds one pixel or more and no part of one: with another length the
// bytes above a byte are in a plane that is not rebuilt yet, or are the byte itself, and the block
// would come out as whatever the memory held before.

static u8 *rar30_filter_rgb (u8 *mem, const u32 size, const u32 r0, const u32 red_at)
{
  const u32 line = r0 - 3;

  if ((size > RAR30_FILTER_MEM / 2) || (size < 3) || (line > size) || (red_at > 2)) return NULL;

  if ((line == 0) || ((line % 3) != 0)) return NULL;

  u8 *img = &mem[size];

  u32 in = 0;

  for (u32 plane = 0; plane < 3; plane++)
  {
    u32 left = 0;

    for (u32 at = plane; at < size; at += 3)
    {
      const u32 guess = (at >= line + 3) ? rar30_rgb_guess (left, img[at - line], img[at - line - 3]) : left;

      img[at] = (u8) (guess - mem[in]);

      left = img[at];

      in++;
    }
  }

  for (u32 at = red_at; at + 2 < size; at += 3)
  {
    const u8 green = img[at + 1];

    img[at + 0] = (u8) (img[at + 0] + green);
    img[at + 2] = (u8) (img[at + 2] + green);
  }

  return img;
}

// The audio filter: each of the interleaved channels is a plane of the bytes less a guess from the
// byte before and its last three deltas, each with a weight. After the first byte of a channel and
// every 32 bytes on, one weight moves by 1, towards what would have missed least since: the
// residue alone, or with one of the deltas taken off or added.

static u8 *rar30_filter_audio (u8 *mem, const u32 size, const u32 channels)
{
  if ((size > RAR30_FILTER_MEM / 2) || (channels == 0) || (channels > 128)) return NULL;

  u8 *pcm = &mem[size];

  u32 in = 0;

  for (u32 channel = 0; channel < channels; channel++)
  {
    i32 delta[3]  = { 0, 0, 0 };
    i32 weight[3] = { 0, 0, 0 };

    u32 miss[7] = { 0, 0, 0, 0, 0, 0, 0 };

    u8  last = 0;
    i32 step = 0;

    for (u32 at = channel, n = 0; at < size; at += channels, n++)
    {
      delta[2] = delta[1];
      delta[1] = step - delta[0];
      delta[0] = step;

      u32 sum = 8 * (u32) last;

      for (u32 j = 0; j < 3; j++) sum += (u32) (weight[j] * delta[j]);

      const u8 residue = mem[in];

      in++;

      const u8 sample = (u8) ((sum >> 3) - residue);

      pcm[at] = sample;

      step = (i8) (u8) (sample - last);
      last = sample;

      const i32 err = 8 * (i32) (i8) residue;

      miss[0] += rar_abs (err);

      for (u32 j = 0; j < 3; j++)
      {
        miss[1 + (2 * j)] += rar_abs (err - delta[j]);
        miss[2 + (2 * j)] += rar_abs (err + delta[j]);
      }

      if ((n % 32) != 0) continue;

      u32 best = 0;

      for (u32 j = 1; j < 7; j++)
      {
        if (miss[j] < miss[best]) best = j;
      }

      memset (miss, 0, sizeof (miss));

      if (best == 0) continue;

      const u32 k = (best - 1) / 2;

      if ((best % 2) == 1)
      {
        if (weight[k] >= -16) weight[k]--;
      }
      else if (weight[k] < 16)
      {
        weight[k]++;
      }
    }
  }

  return pcm;
}

// Runs a queued filter over its block, which is at the start of the filter memory, and sets *out
// to its output. Returns the length of the output: R4, the block length unless the record set it
// apart, cut to the filter memory. A filter that turns its parameters down hands the block on as
// it is. Delta, RGB and audio write their output behind the block.

static u32 rar30_filter_run (rar30_ctx_t *ctx, rar30_filter_t *flt, u8 **out)
{
  u8 *mem = ctx->buffers->vm_mem;

  const u32 size = flt->r[4];
  const u32 pos  = (u32) ctx->hashed;

  u8 *res = NULL;

  if (size <= RAR30_FILTER_MEM)
  {
    switch (flt->type)
    {
      case RAR30_FILTER_E8:
      case RAR30_FILTER_E8E9:
      {
        rar_filter_e8 (mem, size, pos, (flt->type == RAR30_FILTER_E8E9), 0xffffffff);

        res = mem;

        break;
      }

      case RAR30_FILTER_ITANIUM:
      {
        u32 bundle_no = pos >> 4;

        for (u32 at = 0; at + 21 < size; at += 16)
        {
          rar30_bundle_patch (&mem[at], bundle_no);

          bundle_no++;
        }

        res = mem;

        break;
      }

      case RAR30_FILTER_DELTA: res = rar30_filter_delta (mem, size, flt->r[0]);            break;
      case RAR30_FILTER_RGB:   res = rar30_filter_rgb   (mem, size, flt->r[0], flt->r[1]); break;
      case RAR30_FILTER_AUDIO: res = rar30_filter_audio (mem, size, flt->r[0]);            break;
    }
  }

  *out = (res == NULL) ? mem : res;

  flt->used = false;

  ctx->stack_holes++;

  const u32 out_size = size & RAR30_FILTER_MEM_MASK;

  return out_size;
}

// Hands window bytes to the CRC32: nothing past the unpacked size, though every byte counts as
// handed on.

static void rar30_write_area (rar30_ctx_t *ctx, const u64 from, const u64 to)
{
  const u64 size = to - from;

  if (ctx->hashed < ctx->w.dest_size)
  {
    const u64 take = MIN (size, ctx->w.dest_size - ctx->hashed);

    rar_window_sum (&ctx->w, from, from + take, rar_window_crc32, &ctx->crc);
  }

  ctx->hashed += size;
}

// Whether the filter at index next of the queue runs on the output of the one before it: one that
// waits for a block at the same position, as long as that output.

static bool rar30_filter_follows (const rar30_ctx_t *ctx, const u32 next, const u64 block_at, const u32 size)
{
  if (next >= ctx->stack_cnt) return false;

  const rar30_filter_t *flt = &ctx->buffers->stack[next];

  if (flt->used       == false) return false;
  if (flt->wrap_ahead == true)  return false;
  if (flt->length     != size)  return false;

  const bool same_block = (((flt->start - block_at) & RAR30_WIN_MASK) == 0);

  return same_block;
}

// Hands the bytes unpacked since the last flush on to the CRC32. A filter runs once all of its
// block is unpacked, and the filters queued right behind it for the same block run on its output,
// one after another. A filter whose block starts past the bytes unpacked waits, and one whose
// block is not complete yet holds back the bytes from its start.

static void rar30_flush (void *arg)
{
  rar30_ctx_t *ctx = (rar30_ctx_t *) arg;

  rar30_filter_t *queue = ctx->buffers->stack;

  const u64 produced = ctx->w.produced;

  u64 done = ctx->w.written;

  for (u32 i = 0; i < ctx->stack_cnt; i++)
  {
    rar30_filter_t *flt = &queue[i];

    if (flt->used == false) continue;

    if (flt->wrap_ahead == true)
    {
      flt->wrap_ahead = false;

      continue;
    }

    const u64 block_at = done + ((flt->start - done) & RAR30_WIN_MASK);

    if (block_at >= produced) continue;

    rar30_write_area (ctx, done, block_at);

    done = block_at;

    if ((produced - block_at) < flt->length)
    {
      for (u32 j = i; j < ctx->stack_cnt; j++) queue[j].wrap_ahead = false;

      ctx->w.written = block_at;

      return;
    }

    // A program that is none of the six standard ones. RAR writes only those, and the stream of a
    // wrong password now and then holds the record of another. Such a stream is given up here.

    if (flt->type == RAR30_FILTER_NONE)
    {
      ctx->failed = true;

      return;
    }

    u8 *mem = ctx->buffers->vm_mem;

    const u64 off  = block_at & RAR30_WIN_MASK;
    const u64 head = MIN ((u64) flt->length, RAR30_WIN_SIZE - off);

    memcpy (mem, &ctx->w.buf[off], head);
    memcpy (&mem[head], ctx->w.buf, flt->length - head);

    u8 *out = NULL;

    u32 out_size = rar30_filter_run (ctx, flt, &out);

    while (rar30_filter_follows (ctx, i + 1, block_at, out_size) == true)
    {
      i++;

      if (queue[i].type == RAR30_FILTER_NONE)
      {
        ctx->failed = true;

        return;
      }

      if (out != mem) memmove (mem, out, out_size);

      out_size = rar30_filter_run (ctx, &queue[i], &out);
    }

    // The output counts whole, past the unpacked size or not, and a file it takes past that size
    // is not complete.

    ctx->crc = rar_crc32 (ctx->crc, out, out_size);

    ctx->hashed += out_size;

    done = block_at + flt->length;
  }

  rar30_write_area (ctx, done, produced);

  ctx->w.written = produced;
}

// The filters that ran leave holes in the queue, which are closed, in the order the rest came in,
// when the next filter record is added. Until then a hole keeps the filter behind it from running
// on the output of the one before it.

static void rar30_stack_compact (rar30_ctx_t *ctx)
{
  rar30_filter_t *stack = ctx->buffers->stack;

  u32 kept = 0;

  for (u32 i = 0; i < ctx->stack_cnt; i++)
  {
    if (stack[i].used == false) continue;

    if (kept != i) stack[kept] = stack[i];

    kept++;
  }

  ctx->stack_cnt   = kept;
  ctx->stack_holes = 0;
}

// ---- filter records ----

// The next count bits, up to 16, of a stream or of a filter record.

static u32 rar30_bits (rar_bits_t *b, const u32 count)
{
  if (count == 0) return 0;

  const u32 value = rar_bits_peek (b) >> (16 - count);

  rar_bits_skip (b, count);

  return value;
}

// A number in a filter record: 2 bits say whether 4, 8, 16 or 32 bits of it follow. A byte below
// 16 makes a negative number: it and the 4 bits behind it are the low byte, the bits above it are
// set.

static u32 rar30_record_number (rar_bits_t *rec)
{
  static const u8 widths[4] = { 4, 8, 16, 32 };

  const u32 width = widths[rar30_bits (rec, 2)];

  u32 value = 0;

  for (u32 left = width; left > 0; )
  {
    const u32 take = MIN (left, 16);

    value = (value << take) | rar30_bits (rec, take);

    left -= take;
  }

  if ((width == 8) && (value < 16)) value = 0xffffff00 | (value << 4) | rar30_bits (rec, 4);

  return value;
}

// The six standard programs, by their length and CRC32.

typedef struct rar30_program
{
  u32 size;
  u32 crc32;
  u32 type;

} rar30_program_t;

static const rar30_program_t rar30_programs[] =
{
  {  29, 0x0e06077d, RAR30_FILTER_DELTA   },
  {  53, 0xad576887, RAR30_FILTER_E8      },
  {  57, 0x3cd7e57e, RAR30_FILTER_E8E9    },
  { 120, 0x3769893f, RAR30_FILTER_ITANIUM },
  { 149, 0x1c2c5dc8, RAR30_FILTER_RGB     },
  { 216, 0xbc85e701, RAR30_FILTER_AUDIO   },
};

#define RAR30_PROGRAM_MAX 216

// Which standard filter the program of size bytes is that the record goes on with. It follows the
// fields bit by bit, so it need not start on a byte. Its first byte makes the XOR of all of them
// 0, which it has to pass before its CRC32 counts.

static u32 rar30_program_filter (rar_bits_t *rec, const u32 size)
{
  const u32 known_cnt = sizeof (rar30_programs) / sizeof (rar30_programs[0]);

  for (u32 i = 0; i < known_cnt; i++)
  {
    const rar30_program_t *known = &rar30_programs[i];

    if (known->size != size) continue;

    u8 program[RAR30_PROGRAM_MAX];

    u8 xor_all = 0;

    for (u32 j = 0; j < size; j++)
    {
      program[j] = (u8) rar30_bits (rec, 8);

      xor_all ^= program[j];
    }

    if (xor_all != 0) return RAR30_FILTER_NONE;

    if (cpu_crc32_buffer (program, size) != known->crc32) return RAR30_FILTER_NONE;

    return known->type;
  }

  return RAR30_FILTER_NONE;
}

// Queues the filter of a record. flags is its first byte, and the size bytes of buf behind it hold
// the fields bit by bit. A program number comes first where 0x80 says so, else the record goes
// with the program of the record before. Then come the start of the block, its length where 0x20
// says so, else the last one the program was given, the registers where 0x10 says so, and the
// program where its number is a new one. Global data (0x08) means nothing to the standard
// programs and is not read.

static bool rar30_queue_filter (rar30_ctx_t *ctx, const u32 flags, const u8 *buf, const u32 size)
{
  rar30_buffers_t *b = ctx->buffers;

  // The record is all there, and bits past its end read as zeros.

  rar_input_t input;

  input.buf  = buf;
  input.have = size;
  input.size = size;
  input.more = NULL;
  input.arg  = NULL;

  bool past_end = false;

  rar_bits_t rec;

  rar_bits_init (&rec, &input, &past_end);

  // The number 0 forgets every program and filter so far, so that the program it gives is the
  // first one anew. The count of programs so far is the number of a new one.

  bool reset = false;

  u32 slot = ctx->filter_prev;

  if ((flags & 0x80) != 0)
  {
    const u32 number = rar30_record_number (&rec);

    reset = (number == 0);

    slot = (reset == true) ? 0 : number - 1;
  }

  const u32 programs = (reset == true) ? 0 : ctx->slot_cnt;

  if (slot > programs) return false;

  const bool new_program = (slot == programs);

  if ((new_program == true) && (slot > RAR30_FILTERS_MAX)) return false;

  // The start of the block counts from where the record stands in the unpacked data.

  u32 offset = rar30_record_number (&rec);

  if ((flags & 0x40) != 0) offset += 258;

  u32 length = 0;

  if ((flags & 0x20) != 0)
  {
    length = rar30_record_number (&rec);
  }
  else if (new_program == false)
  {
    length = b->slot_length[slot];
  }

  // A block longer than the filter memory is not something RAR writes.

  if (length > RAR30_FILTER_MEM) return false;

  u32 r[7] = { 0, 0, 0, 0, length, 0, 0 };

  if ((flags & 0x10) != 0)
  {
    const u32 given = rar30_bits (&rec, 7);

    for (u32 i = 0; i < 7; i++)
    {
      if ((given & (1 << i)) != 0) r[i] = rar30_record_number (&rec);
    }
  }

  u32 type = RAR30_FILTER_NONE;

  if (new_program == true)
  {
    const u32 program_size = rar30_record_number (&rec);

    if ((program_size == 0) || (program_size >= 0x10000)) return false;

    if (((rec.bit >> 3) + program_size) > size) return false;

    type = rar30_program_filter (&rec, program_size);
  }
  else
  {
    type = b->slot_type[slot];
  }

  if (reset == true)
  {
    ctx->slot_cnt    = 0;
    ctx->stack_cnt   = 0;
    ctx->stack_holes = 0;
  }

  if (ctx->stack_holes > 0) rar30_stack_compact (ctx);

  if (ctx->stack_cnt > RAR30_FILTERS_MAX) return false;

  if (new_program == true) ctx->slot_cnt++;

  ctx->filter_prev = slot;

  b->slot_type[slot]   = (u8) type;
  b->slot_length[slot] = length;

  rar30_filter_t *flt = &b->stack[ctx->stack_cnt];

  flt->start  = ctx->w.produced + offset;
  flt->length = length;
  flt->type   = type;
  flt->used   = true;

  memcpy (flt->r, r, sizeof (r));

  // A block that starts where the window still holds bytes not handed on is a whole window ahead
  // of them.

  const u64 room = (ctx->w.written - ctx->w.produced) & RAR30_WIN_MASK;

  flt->wrap_ahead = ((room != 0) && (offset >= room));

  ctx->stack_cnt++;

  return true;
}

// The bytes the range decoder reads: the next whole byte where the bit reader stands.

static Byte rar30_ppm_read (IByteInPtr p)
{
  rar30_ctx_t *ctx = (rar30_ctx_t *) (void *) ((const u8 *) p - offsetof (rar30_ctx_t, ppm_in));

  return (Byte) rar30_get_char (ctx);
}

// One PPM symbol. Ppmd7 answers below 0 for a stream it cannot decode.

static bool rar30_ppm_char (rar30_ctx_t *ctx, u32 *out)
{
  const int sym = Ppmd7a_DecodeSymbol (&ctx->buffers->ppm);

  if ((sym < 0) || (ctx->ran_off == true)) return false;

  *out = (u32) sym;

  return true;
}

static bool rar30_ppm_symbols (rar30_ctx_t *ctx, u32 *sym, const u32 cnt)
{
  for (u32 i = 0; i < cnt; i++)
  {
    if (rar30_ppm_char (ctx, &sym[i]) == false) return false;
  }

  return true;
}

// The head of a PPM block: a byte of flags; where it starts a model (0x20), the model memory in
// MiB less 1; where 0x40 says so, a new escape byte; then the four bytes the range decoder starts
// from. The model order is the low 5 bits plus 1, from 17 on in steps of 3. A block without 0x20
// goes on with the model of the block before it.

static bool rar30_ppm_start (rar30_ctx_t *ctx)
{
  rar30_buffers_t *b = ctx->buffers;

  const u32 flags = rar30_get_char (ctx);

  const bool start = ((flags & 0x20) != 0);

  u32 mem_mb = 0;

  if (start == true)
  {
    mem_mb = (u32) rar30_get_char (ctx) + 1;
  }
  else if (ctx->ppm_ready == false)
  {
    return false;
  }

  if ((flags & 0x40) != 0) ctx->ppm_esc = rar30_get_char (ctx);

  if (ctx->ran_off == true) return false;

  if (start == true)
  {
    u32 order = (flags & 0x1f) + 1;

    if (order > 16) order = 16 + (3 * (order - 16));

    if (order < PPMD7_MIN_ORDER) return false;

    if (Ppmd7_Alloc (&b->ppm, mem_mb << 20, &b->ppm_arena) == False) return false;

    Ppmd7_Init (&b->ppm, order);

    ctx->ppm_ready = true;
  }

  ctx->ppm_in.Read = rar30_ppm_read;

  b->ppm.rc.dec.Stream = &ctx->ppm_in;

  const BoolInt rc_ok = Ppmd7a_RangeDec_Init (&b->ppm.rc.dec);

  return (rc_ok == True) && (ctx->ran_off == false);
}

// Reads a filter record out of the LZ stream or, when ppm is set, out of the PPM stream.

static bool rar30_read_record (rar30_ctx_t *ctx, const bool ppm)
{
  u8 *buf = ctx->buffers->record;

  u32 next[3];

  for (u32 i = 0; i < 3; i++) next[i] = 0;

  if (ppm == true)
  {
    if (rar30_ppm_char (ctx, &next[0]) == false) return false;
  }
  else
  {
    next[0] = rar_bits_peek (&ctx->bits) >> 8;

    rar_bits_skip (&ctx->bits, 8);
  }

  const u32 first_byte = next[0];

  u32 length = (first_byte & 7) + 1;

  if (length == 7)
  {
    if (ppm == true)
    {
      if (rar30_ppm_char (ctx, &next[1]) == false) return false;
    }
    else
    {
      next[1] = rar_bits_peek (&ctx->bits) >> 8;

      rar_bits_skip (&ctx->bits, 8);
    }

    length = next[1] + 7;
  }
  else if (length == 8)
  {
    if (ppm == true)
    {
      if (rar30_ppm_char (ctx, &next[1]) == false) return false;
      if (rar30_ppm_char (ctx, &next[2]) == false) return false;

      length = (next[1] * 256) + next[2];
    }
    else
    {
      length = rar_bits_peek (&ctx->bits);

      rar_bits_skip (&ctx->bits, 16);
    }
  }

  if (length == 0) return false;

  for (u32 i = 0; i < length; i++)
  {
    if (ppm == true)
    {
      u32 ch = 0;

      if (rar30_ppm_char (ctx, &ch) == false) return false;

      buf[i] = (u8) ch;
    }
    else
    {
      buf[i] = (u8) (rar_bits_peek (&ctx->bits) >> 8);

      rar_bits_skip (&ctx->bits, 8);
    }
  }

  if (ctx->ran_off == true) return false;

  const bool ok = rar30_queue_filter (ctx, first_byte, buf, length);

  return ok;
}

// ---- blocks ----

// Whether a set of code lengths is a table to go on with. A decoder can be built from any set, but
// what a wrong key brings is almost never one of these shapes. RAR writes complete codes, and no
// code where a block does not use an alphabet (min_codes 0). rars writes two more: one code of one
// bit for an alphabet the block uses one symbol of, and codes of a single length, the shortest
// that holds them, up to 0.9.1 where a Huffman code would need more than 15 bits and up to 0.6.0
// in every pre-table. Taking codes of any single length lets so many wrong keys through that it
// costs more than 1% of the speed on an entry of 3 to 4 MiB packed. This test costs a small part
// of that. The pre-table needs at least two codes: neither writer gives it one, and a wrong key
// brings a pre-table of one code three times as often as a complete one. Other shapes a decoder
// could go on with are turned away, such as the pre-table of 15 codes of 4 and 5 bits in a stream
// of unknown origin: taking every pre-table that fits sends 15% of wrong keys on to the main
// tables.

static bool rar30_table_ok (const u8 *lengths, const u32 size, const u32 min_codes)
{
  u32 used  = 0;
  u32 codes = 0;
  u32 first = 0;

  bool same = true;

  for (u32 i = 0; i < size; i++)
  {
    const u32 length = lengths[i] & 0xf;

    if (length == 0) continue;

    if (first == 0) first = length;

    if (length != first) same = false;

    used += 0x8000 >> length;

    codes++;
  }

  if (codes < min_codes) return false;

  if (used == 0x8000) return true;

  if (used == 0) return true;

  if ((used > 0x8000) || (same == false)) return false;

  if (first == 1) return true;

  const bool shortest = (codes > (1u << (first - 1)));

  return shortest;
}

// The 20 code lengths of the pre-table, of 4 bits each. 15 is followed by 4 bits more, which are
// either 0 for a length of 15 or a run of that many zero lengths and 2 more.

static void rar30_read_pre (rar_bits_t *bits, u8 *pre)
{
  u32 i = 0;

  while (i < RAR30_SYMS_PRE)
  {
    const u32 length = rar30_bits (bits, 4);

    if (length != 15)
    {
      pre[i] = (u8) length;

      i++;

      continue;
    }

    const u32 zeros = rar30_bits (bits, 4);

    if (zeros == 0)
    {
      pre[i] = 15;

      i++;

      continue;
    }

    const u32 run = MIN (zeros + 2, RAR30_SYMS_PRE - i);

    memset (&pre[i], 0, run);

    i += run;
  }
}

// The code lengths of the four tables, in the code of the pre-table. Symbols 0 to 15 add to the
// length of the block before modulo 16. 16 and 17 repeat the length before, 18 and 19 give zeros,
// the even ones 3 to 10 times and the odd ones 11 to 138.

static bool rar30_read_lengths (rar30_ctx_t *ctx, u8 *lengths)
{
  rar_bits_t *bits = &ctx->bits;

  u32 i = 0;

  while (i < RAR30_SYMS_ALL)
  {
    if (ctx->ran_off == true) return false;

    const u32 sym = rar_huff_read (bits, &ctx->huff_pre);

    if (sym < 16)
    {
      lengths[i] = (u8) ((ctx->prev_lengths[i] + sym) & 0xf);

      i++;

      continue;
    }

    const bool many = ((sym & 1) == 1);

    const u32 count = (many == true) ? 11 + rar30_bits (bits, 7) : 3 + rar30_bits (bits, 3);

    u8 fill = 0;

    if (sym < 18)
    {
      // There is nothing to repeat at the first position.

      if (i == 0) return false;

      fill = lengths[i - 1];
    }

    const u32 run = MIN (count, RAR30_SYMS_ALL - i);

    memset (&lengths[i], fill, run);

    i += run;
  }

  const bool read = (ctx->ran_off == false);

  return read;
}

// The head of a block, which starts on a byte. A first bit of 1 makes a PPM block, whose head
// rar30_ppm_start () reads. In an LZ block a second bit of 1 keeps the code lengths of the block
// before for the new ones to change, and the pre-table and the code lengths follow.

static bool rar30_block_head (rar30_ctx_t *ctx)
{
  rar_bits_t *bits = &ctx->bits;

  rar_bits_skip (bits, (u32) ((8 - (bits->bit & 7)) & 7));

  const u32 head = rar_bits_peek (bits);

  if ((head & 0x8000) != 0)
  {
    ctx->block_ppm = true;

    // A block that starts a model says how much memory in the byte behind its first one, and RAR
    // asks for no more than RAR30_PPM_MEM_MAX. This is the test rar30_first_block_ok () makes on
    // the first block, for the ones after it, and it keeps the model memory of a hook thread
    // from growing past that for a stream RAR did not write.

    const bool reset  = ((head & 0x2000) != 0);
    const u32  mem_mb = (head & 0xff) + 1;

    if ((reset == true) && (mem_mb > RAR30_PPM_MEM_MAX)) return false;

    const bool started = rar30_ppm_start (ctx);

    const bool ok = ((started == true) && (ctx->ran_off == false));

    return ok;
  }

  ctx->block_ppm  = false;
  ctx->low_prev   = 0;
  ctx->low_repeat = 0;

  if ((head & 0x4000) == 0) memset (ctx->prev_lengths, 0, sizeof (ctx->prev_lengths));

  rar_bits_skip (bits, 2);

  u8 pre[RAR30_SYMS_PRE];

  rar30_read_pre (bits, pre);

  if (rar30_table_ok (pre, RAR30_SYMS_PRE, 2) == false) return false;

  rar_huff_make_tables (pre, &ctx->huff_pre, RAR30_SYMS_PRE);

  u8 lengths[RAR30_SYMS_ALL];

  if (rar30_read_lengths (ctx, lengths) == false) return false;

  // The tables follow one another: literals and match codes, distances, low distance bits and
  // repeat lengths. Only the first has to have a code.

  rar_huff_t *tables[4] = { &ctx->huff_main, &ctx->huff_dist, &ctx->huff_low, &ctx->huff_len };

  static const u32 syms[4]      = { RAR30_SYMS_MAIN, RAR30_SYMS_DIST, RAR30_SYMS_LOW, RAR30_SYMS_LEN };
  static const u32 min_codes[4] = { 1, 0, 0, 0 };

  u32 at = 0;

  for (u32 i = 0; i < 4; i++)
  {
    if (rar30_table_ok (&lengths[at], syms[i], min_codes[i]) == false) return false;

    rar_huff_make_tables (&lengths[at], tables[i], syms[i]);

    at += syms[i];
  }

  memcpy (ctx->prev_lengths, lengths, sizeof (ctx->prev_lengths));

  return true;
}

// One step of a PPM block. A symbol other than the escape byte is a byte of the file. The escape
// byte is followed by a command: 0 ends the block and the head of the next follows, 1 is the
// escape byte itself, 2 ends the file, 3 brings a filter record, 4 a match of three symbols of
// distance and one of length, and 5 a run of the last byte. RAR writes no other command, so
// another one is taken for what it nearly always is, the stream of a wrong password, which shows
// one within a few hundred symbols where the model itself would go on for thousands. Returns
// false when the file or the stream ends.

static bool rar30_step_ppm (rar30_ctx_t *ctx)
{
  u32 sym[4];

  if (rar30_ppm_symbols (ctx, sym, 1) == false)
  {
    ctx->failed = true;

    return false;
  }

  const u32 esc = ctx->ppm_esc;

  if (sym[0] != esc)
  {
    rar_emit (&ctx->w, (u8) sym[0]);

    return true;
  }

  bool ok = rar30_ppm_symbols (ctx, sym, 1);

  if (ok == true)
  {
    const u32 cmd = sym[0];

    if (cmd == 1)
    {
      rar_emit (&ctx->w, (u8) esc);

      return true;
    }

    if (cmd == 2) return false;

    if (cmd == 0)
    {
      ok = rar30_block_head (ctx);
    }
    else if (cmd == 3)
    {
      ok = rar30_read_record (ctx, true);
    }
    else if (cmd == 4)
    {
      ok = rar30_ppm_symbols (ctx, sym, 4);

      if (ok == true) rar_copy (&ctx->w, sym[3] + 32, ((sym[0] << 16) | (sym[1] << 8) | sym[2]) + 2);
    }
    else if (cmd == 5)
    {
      ok = rar30_ppm_symbols (ctx, sym, 1);

      if (ok == true) rar_copy (&ctx->w, sym[0] + 4, 1);
    }
    else
    {
      ok = false;
    }
  }

  if (ok == false) ctx->failed = true;

  return ok;
}

// The 28 length slots: a base and the extra bits behind the slot. A new match adds 3 to the base,
// a repeated distance 2.

static const u8 rar30_len_base[RAR30_SYMS_LEN] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224 };
static const u8 rar30_len_bits[RAR30_SYMS_LEN] = { 0, 0, 0, 0, 0, 0, 0, 0, 1,  1,  1,  1,  2,  2,  2,  2,  3,  3,  3,  3,  4,  4,  4,   4,   5,   5,   5,   5 };

// The distances of the 8 symbols for a match of 2 bytes, and the extra bits behind each.

static const u8 rar30_short_base[8] = { 0, 4, 8, 16, 32, 64, 128, 192 };
static const u8 rar30_short_bits[8] = { 2, 2, 3,  4,  5,  6,   6,   6 };

// Puts dist in front of the four recent distances. Those before index from move back by one, over
// the one at from: the last one for a new distance, the one repeated for a repeat.

static void rar30_recent_front (rar30_ctx_t *ctx, const u32 from, const u32 dist)
{
  for (u32 i = from; i > 0; i--) ctx->recent[i] = ctx->recent[i - 1];

  ctx->recent[0] = dist;
}

static u32 rar30_lz_length (rar_bits_t *bits, const u32 slot, const u32 shortest)
{
  const u32 length = shortest + rar30_len_base[slot] + rar30_bits (bits, rar30_len_bits[slot]);

  return length;
}

// A new distance: a slot and the extra bits behind it. From slot 10 on the low 4 of them have a
// code of their own, whose symbol 16 takes the last low bits for this distance and the next 15.

static u32 rar30_lz_distance (rar30_ctx_t *ctx)
{
  rar_bits_t *bits = &ctx->bits;

  const u32 slot = rar_huff_read (bits, &ctx->huff_dist);

  const u32 extra = ctx->buffers->dist_bits[slot];

  u32 dist = ctx->buffers->dist_base[slot] + 1;

  if (slot < 10)
  {
    dist += rar30_bits (bits, extra);

    return dist;
  }

  dist += rar30_bits (bits, extra - 4) << 4;

  if (ctx->low_repeat > 0)
  {
    ctx->low_repeat--;
  }
  else
  {
    const u32 low = rar_huff_read (bits, &ctx->huff_low);

    if (low == RAR30_LOW_REPEAT)
    {
      ctx->low_repeat = RAR30_LOW_REPEAT - 1;
    }
    else
    {
      ctx->low_prev = low;
    }
  }

  dist += ctx->low_prev;

  return dist;
}

// One symbol of an LZ block. Returns false when the file or the stream ends.

static bool rar30_step_lz (rar30_ctx_t *ctx)
{
  rar_bits_t *bits = &ctx->bits;

  const u32 sym = rar_huff_read (bits, &ctx->huff_main);

  if (sym < 256)
  {
    rar_emit (&ctx->w, (u8) sym);

    return true;
  }

  // The end of a block. A 1 behind it says the next block follows, 00 and 01 end the file.

  if (sym == 256)
  {
    if (rar30_bits (bits, 1) == 0)
    {
      rar_bits_skip (bits, 1);

      return false;
    }

    const bool ok = rar30_block_head (ctx);

    if (ok == false) ctx->failed = true;

    return ok;
  }

  if (sym == 257)
  {
    const bool ok = rar30_read_record (ctx, false);

    if (ok == false) ctx->failed = true;

    return ok;
  }

  // A match: 258 repeats the last one, if there is one.

  u32 length = ctx->prev_len;
  u32 dist   = ctx->recent[0];

  if (sym >= 271)
  {
    length = rar30_lz_length (bits, sym - 271, 3);
    dist   = rar30_lz_distance (ctx);

    if (dist >= 0x2000)  length++;
    if (dist >= 0x40000) length++;

    rar30_recent_front (ctx, 3, dist);
  }
  else if (sym >= 263)
  {
    const u32 slot = sym - 263;

    length = 2;
    dist   = rar30_short_base[slot] + 1 + rar30_bits (bits, rar30_short_bits[slot]);

    rar30_recent_front (ctx, 3, dist);
  }
  else if (sym >= 259)
  {
    const u32 back = sym - 259;

    dist = ctx->recent[back];

    rar30_recent_front (ctx, back, dist);

    const u32 slot = rar_huff_read (bits, &ctx->huff_len);

    length = rar30_lz_length (bits, slot, 2);
  }
  else if (length == 0)
  {
    return true;
  }

  ctx->prev_len = length;

  rar_copy (&ctx->w, length, dist);

  return true;
}

// The 4 bits at a bit position, most significant bit first.

static u32 rar30_nibble (const u8 *in, const u32 bit)
{
  const u32 byte = bit >> 3;

  const u32 pair = ((u32) in[byte + 0] << 8) | (u32) in[byte + 1];

  const u32 nibble = (pair >> (12 - (bit & 7))) & 0xf;

  return nibble;
}

// Whether the first decrypted block can start a RAR 3.0 stream. The first 16 bytes are enough to
// ask this, and it turns away nearly every wrong password before anything else is decrypted.
//
// A PPM block that opens a file has to reset its model, since there is no model to continue, and
// must not ask for an order of 1, which PPMd var.H does not take (PPMD7_MIN_ORDER), so the block
// would be given up either way. The third test of a PPM block is not a limit of the format, which
// can ask for a model of up to 256 MiB: RAR lets a user ask for 1 to 128 MiB of model memory and
// writes no more than that (RAR30_PPM_MEM_MAX). The two tests of an LZ block are not limits of the
// format either, in which a block can start with any pre-table: such a block cannot keep a table
// it does not have yet, and the 20 code lengths of its pre-table have to pass rar30_table_ok ().
// They are implemented similar to the check_huffman () function from John The Ripper, with
// permission from magnum and JtR.

static bool rar30_first_block_ok (const u8 *in)
{
  if ((in[0] & 0x80) != 0)
  {
    const bool reset = ((in[0] & 0x20) != 0);
    const bool order = ((in[0] & 0x1f) != 0);

    // The byte behind is the model memory in MiB, less 1.

    const bool memory = (((u32) in[1] + 1) <= RAR30_PPM_MEM_MAX);

    return ((reset == true) && (order == true) && (memory == true));
  }

  if ((in[0] & 0x40) != 0) return false;

  // The pre-table is 20 code lengths of 4 bits behind the 2 flag bits, with a length of 15
  // followed by a 4 bit count of zero lengths. A table that runs past the 16 bytes is left to the
  // decoder.

  u8 bit_length[RAR30_SYMS_PRE];

  u32 bit = 2;

  for (u32 i = 0; i < RAR30_SYMS_PRE; i++)
  {
    if (bit + 20 > 128) return true;

    const u32 length = rar30_nibble (in, bit);

    bit += 4;

    if (length != 15)
    {
      bit_length[i] = (u8) length;

      continue;
    }

    const u32 zero_count = rar30_nibble (in, bit);

    bit += 4;

    if (zero_count == 0)
    {
      bit_length[i] = 15;

      continue;
    }

    for (u32 j = 0; (j < zero_count + 2) && (i < RAR30_SYMS_PRE); j++, i++) bit_length[i] = 0;

    i--;
  }

  const bool ok = rar30_table_ok (bit_length, RAR30_SYMS_PRE, 2);

  return ok;
}

// Unpacks one RAR 3.0 file that does not continue a solid stream. Returns true when the stream
// reached unpack_size bytes, where the file ends whatever the stream holds after it, and every one
// of them was handed on, with their CRC32 in *crc32. buffers->ppm_no_memory says the stream asked
// for more PPM model memory than could be allocated.

static bool rar30_unpack (rar30_buffers_t *buffers, const rar_input_t *input, const u64 unpack_size, u32 *crc32)
{
  rar30_ctx_t *ctx = buffers->ctx;

  buffers->ppm_no_memory = false;

  memset (ctx, 0, RAR30_CTX_CLEAR);

  rar_bits_init (&ctx->bits, input, &ctx->ran_off);

  ctx->w.buf       = buffers->win;
  ctx->w.mask      = RAR30_WIN_MASK;
  ctx->w.dest_size = unpack_size;
  ctx->w.flush     = rar30_flush;
  ctx->w.flush_arg = ctx;
  ctx->w.failed    = &ctx->failed;

  ctx->buffers = buffers;
  ctx->crc     = 0xffffffff;
  ctx->ppm_esc = 2;

  // No distance has been used yet.

  ctx->recent[0] = 0xffffffff;
  ctx->recent[1] = 0xffffffff;
  ctx->recent[2] = 0xffffffff;
  ctx->recent[3] = 0xffffffff;

  *crc32 = 0;

  bool more = rar30_block_head (ctx);

  if (more == false) ctx->failed = true;

  while (more == true)
  {
    if (ctx->ran_off == true) break;
    if (ctx->failed  == true) break;

    // Nothing past the unpacked size is handed on, so what the stream holds after it cannot
    // change the CRC32.

    if (ctx->w.produced >= ctx->w.dest_size) break;

    if (ctx->block_ppm == true)
    {
      more = rar30_step_ppm (ctx);
    }
    else
    {
      more = rar30_step_lz (ctx);
    }
  }

  if (ctx->failed == true) return false;

  // A stream that read past its end is not this file, whatever it has produced: its last symbols
  // were read out of bits that are not there.

  if (ctx->ran_off == true) return false;

  rar30_flush (ctx);

  if (ctx->failed == true) return false;

  *crc32 = ctx->crc ^ 0xffffffff;

  const bool complete = ((ctx->w.produced == ctx->w.dest_size) && (ctx->w.written == ctx->w.dest_size) && (ctx->hashed == ctx->w.dest_size));

  return complete;
}
