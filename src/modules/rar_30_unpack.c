/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 * NOTE........: the parts derived from UnRAR 7.3.2 come under UnRAR's license, paragraph 2 below
 */

// The RAR 3.0 decompressor module 46700 verifies a compressed entry with. Included as one
// translation unit, nothing exported.
//
// It follows UnRAR 7.3.2 (unpack30.cpp, the standard filters in rarvm.cpp and rarvm.hpp,
// InsertOldDist in unpackinline.cpp, UnpInitData in unpack.cpp, UnpWriteArea and UnpWriteData in
// unpack50.cpp, with the decoder state of unpack.hpp and the table sizes of compress.hpp), written
// out in C for a hook that needs one thing from it: the CRC32 of what a candidate password unpacks
// to. The Huffman code, the bit input and the window are in rar_common.c, which follows the same
// release, and the PPM model in rar_30_ppm.c.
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
//
// It takes a stream the way any rar 3.x or 4.x release writes it: LZ and PPM
// blocks in any order, filter records anywhere in the stream with positions relative to where they
// appear, filters applied one after another to the same block, and a 4 MiB dictionary.
//
// Nearly all it is given is the stream of a wrong password, and what such a stream costs decides
// how fast the hook is. So in a few places it gives a stream up where UnRAR would go on: at a
// table that neither RAR nor rars writes (rar30_table_ok), at a first block or a PPM model size
// that RAR does not write (rar30_first_block_ok, RAR30_PPM_MEM_MAX), and at a byte behind a PPM
// escape that UnRAR's own source says cannot be there (rar30_step_ppm). Each place says what it
// rests on. None of them changes what a stream written by RAR or by rars unpacks to.

#include "cpu_crc32.h"

#include "rar_common.c"

typedef struct rar30_ctx rar30_ctx_t;

// The PPM model, which reads the stream through rar30_get_char ().

#include "rar_30_ppm.c"

// The alphabet sizes: literals and match codes, distances, low distance bits, repeat lengths, and
// the code the tables themselves are written in.

#define RAR30_NC  299
#define RAR30_DC   60
#define RAR30_LDC  17
#define RAR30_RC   28
#define RAR30_BC   20

#define RAR30_TABLE_SIZE (RAR30_NC + RAR30_DC + RAR30_RC + RAR30_LDC)

#define RAR30_LOW_DIST_REP_COUNT 16

// RAR 3.0 dictionaries go up to 4 MiB.

#define RAR30_WIN_SIZE 0x400000
#define RAR30_WIN_MASK (RAR30_WIN_SIZE - 1)

// A filter works on a copy of its block in the memory of RAR's filter VM, which is this large.

#define RAR30_VM_MEMSIZE 0x40000
#define RAR30_VM_MEMMASK (RAR30_VM_MEMSIZE - 1)

// UnRAR takes up to this many filter numbers, and up to one more filter waiting for its block.

#define RAR30_FILTERS_MAX 8192

// The most memory RAR gives the PPM model of a block, in MiB: its switch -mc takes 1 to 128 and
// cuts a larger number down to 128. UnRAR itself would take a block that asks for up to 256. A
// block that asks for more than this is taken for the block of a wrong password, which half of
// the wrong passwords that seem to start a PPM block give: see rar30_first_block_ok ().

#define RAR30_PPM_MEM_MAX 128

// The longest filter record a 16 bit length can announce.

#define RAR30_VM_CODE_MAX 0x10000

#define RAR30_FILTER_NONE    0
#define RAR30_FILTER_E8      1
#define RAR30_FILTER_E8E9    2
#define RAR30_FILTER_ITANIUM 3
#define RAR30_FILTER_DELTA   4
#define RAR30_FILTER_RGB     5
#define RAR30_FILTER_AUDIO   6

// A filter waiting for its block to be unpacked. start is a position in the file. Where UnRAR
// compares positions in its window, the port compares them modulo the window, so a filter is
// applied where UnRAR applies it. used is cleared when the filter has run, and next_window is
// UnRAR's flag for a block that starts a whole window ahead.

typedef struct rar30_filter
{
  u64 start;
  u32 length;
  u32 type;
  u32 r[7];

  bool used;
  bool next_window;

} rar30_filter_t;

// The buffers one hook thread keeps between candidates.

typedef struct rar30_buffers
{
  u8 *win;
  u8 *vm_mem;

  rar30_filter_t *stack;

  u8  *slot_type;
  u32 *slot_length;

  rar30_ppm_heap_t ppm_heap;

  // The state of the decoder and the filter record it is reading, which are too large for the
  // stack of a hook thread. They are reached through this pointer and not kept in thread-local
  // storage: in a module, which is a shared object, every function that touches thread-local
  // storage asks the dynamic linker where it is, and the PPM model did so for every symbol.

  rar30_ctx_t *ctx;

  u8 *vm_code;

  // The distances the 60 distance slots start at, and the extra bits each takes.

  u32 ddecode[RAR30_DC];
  u8  dbits[RAR30_DC];

  bool ready;

} rar30_buffers_t;

struct rar30_ctx
{
  // The window hands bytes on through their filters or not. hashed counts what was handed on,
  // which a filter can make more or less than its block, and is what UnRAR calls WrittenFileSize.

  rar_bits_t   bits;
  rar_window_t w;

  rar30_buffers_t *buffers;

  u64 hashed;
  u32 crc;

  u8 old_table[RAR30_TABLE_SIZE];

  bool tables_read;
  bool block_ppm;

  u32 old_dist[4];
  u32 last_length;
  u32 prev_low_dist;
  u32 low_dist_rep_count;

  u32 ppm_esc;

  u32 slot_cnt;
  u32 last_filter;

  u32 stack_cnt;
  u32 stack_holes;

  bool ran_off;
  bool failed;

  // The large parts come last, so that a new stream need not clear them. The PPM model sets its
  // estimators, which are its last members, when it starts, and no block is decoded with a model
  // that was not started in this stream. The Huffman tables are built by rar30_read_tables ()
  // before the block they belong to is decoded.

  rar30_ppm_t ppm;

  rar_huff_t ld;
  rar_huff_t dd;
  rar_huff_t ldd;
  rar_huff_t rd;
  rar_huff_t bd;
};

#define RAR30_CTX_CLEAR (offsetof (rar30_ctx_t, ppm) + offsetof (rar30_ppm_t, see2_cont))

static void rar30_buffers_free (rar30_buffers_t *b)
{
  hcfree (b->win);
  hcfree (b->vm_mem);
  hcfree (b->stack);
  hcfree (b->slot_type);
  hcfree (b->slot_length);
  hcfree (b->ppm_heap.mem);
  hcfree (b->ctx);
  hcfree (b->vm_code);

  memset (b, 0, sizeof (rar30_buffers_t));
}

static bool rar30_buffers_ready (rar30_buffers_t *b)
{
  if (b->ready == true) return true;

  if (b->win         == NULL) b->win         = (u8 *) hcmalloc (RAR30_WIN_SIZE);
  if (b->vm_mem      == NULL) b->vm_mem      = (u8 *) hcmalloc (RAR30_VM_MEMSIZE + 4);
  if (b->stack       == NULL) b->stack       = (rar30_filter_t *) hccalloc (RAR30_FILTERS_MAX + 1, sizeof (rar30_filter_t));
  if (b->slot_type   == NULL) b->slot_type   = (u8 *) hcmalloc (RAR30_FILTERS_MAX + 1);
  if (b->slot_length == NULL) b->slot_length = (u32 *) hccalloc (RAR30_FILTERS_MAX + 1, sizeof (u32));
  if (b->ctx         == NULL) b->ctx         = (rar30_ctx_t *) hcmalloc (sizeof (rar30_ctx_t));
  if (b->vm_code     == NULL) b->vm_code     = (u8 *) hcmalloc (RAR30_VM_CODE_MAX);

  if (b->win         == NULL) return false;
  if (b->vm_mem      == NULL) return false;
  if (b->stack       == NULL) return false;
  if (b->slot_type   == NULL) return false;
  if (b->slot_length == NULL) return false;
  if (b->ctx         == NULL) return false;
  if (b->vm_code     == NULL) return false;

  // 60 distance slots: 4 with no extra bits, then pairs with 1 to 15 bits, 14 with 16 bits and 12
  // with 18.

  static const u8 dbit_counts[] = { 4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12 };

  u32 dist = 0;
  u32 slot = 0;

  for (u32 bit_length = 0; bit_length < 19; bit_length++)
  {
    for (u32 j = 0; j < dbit_counts[bit_length]; j++, slot++, dist += (1u << bit_length))
    {
      b->ddecode[slot] = dist;
      b->dbits[slot]   = (u8) bit_length;
    }
  }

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

static u32 rar30_itanium_getbits (const u8 *data, const u32 bit_pos, const u32 bit_count)
{
  const u32 addr = bit_pos / 8;
  const u32 bit  = bit_pos & 7;

  u32 field = (u32) data[addr + 0] | ((u32) data[addr + 1] << 8) | ((u32) data[addr + 2] << 16) | ((u32) data[addr + 3] << 24);

  field >>= bit;

  const u32 value = field & (0xffffffff >> (32 - bit_count));

  return value;
}

static void rar30_itanium_setbits (u8 *data, const u32 value, const u32 bit_pos, const u32 bit_count)
{
  const u32 addr = bit_pos / 8;
  const u32 bit  = bit_pos & 7;

  u32 and_mask = 0xffffffff >> (32 - bit_count);

  and_mask = ~(and_mask << bit);

  u32 field = value << bit;

  for (u32 i = 0; i < 4; i++)
  {
    data[addr + i] &= (u8) and_mask;
    data[addr + i] |= (u8) field;

    and_mask = (and_mask >> 8) | 0xff000000;

    field >>= 8;
  }
}

// Runs one standard filter over the block in mem, with the registers in r: r[4] is the block
// length and r[6] the position of the block in the file. Returns false when the filter refuses
// the block, in which case UnRAR passes it on untouched.

static bool rar30_run_filter (u8 *mem, const u32 type, const u32 *r)
{
  const u32 data_size = r[4];

  if ((type == RAR30_FILTER_E8) || (type == RAR30_FILTER_E8E9))
  {
    if ((data_size > RAR30_VM_MEMSIZE) || (data_size < 4)) return false;

    rar_filter_e8 (mem, data_size, r[6], (type == RAR30_FILTER_E8E9), 0xffffffff);

    return true;
  }

  if (type == RAR30_FILTER_ITANIUM)
  {
    static const u8 masks[16] = { 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0 };

    if ((data_size > RAR30_VM_MEMSIZE) || (data_size < 21)) return false;

    u32 file_offset = r[6] >> 4;

    for (u32 cur = 0; cur < data_size - 21; cur += 16, file_offset++)
    {
      u8 *data = &mem[cur];

      const u32 low = data[0] & 0x1f;

      if (low < 0x10) continue;

      const u8 cmd_mask = masks[low - 0x10];

      for (u32 i = 0; i <= 2; i++)
      {
        if ((cmd_mask & (1 << i)) == 0) continue;

        const u32 start_pos = (i * 41) + 5;

        const u32 op_type = rar30_itanium_getbits (data, start_pos + 37, 4);

        if (op_type != 5) continue;

        const u32 offset = rar30_itanium_getbits (data, start_pos + 13, 20);

        rar30_itanium_setbits (data, (offset - file_offset) & 0xfffff, start_pos + 13, 20);
      }
    }

    return true;
  }

  if (type == RAR30_FILTER_DELTA)
  {
    const u32 channels = r[0];

    if ((data_size > RAR30_VM_MEMSIZE / 2) || (channels > 1024) || (channels == 0)) return false;

    rar_filter_delta (mem, &mem[data_size], data_size, channels);

    return true;
  }

  if (type == RAR30_FILTER_RGB)
  {
    const u32 width = r[0] - 3;
    const u32 pos_r = r[1];

    if ((data_size > RAR30_VM_MEMSIZE / 2) || (data_size < 3) || (width > data_size) || (pos_r > 2)) return false;

    u8 *dest = &mem[data_size];

    u32 src_pos = 0;

    for (u32 channel = 0; channel < 3; channel++)
    {
      u32 prev = 0;

      for (u32 i = channel; i < data_size; i += 3, src_pos++)
      {
        u32 predicted = prev;

        if (i >= width + 3)
        {
          const u32 upper      = dest[i - width];
          const u32 upper_left = dest[i - width - 3];

          predicted = prev + upper - upper_left;

          const u32 pa = rar_abs ((i32) (predicted - prev));
          const u32 pb = rar_abs ((i32) (predicted - upper));
          const u32 pc = rar_abs ((i32) (predicted - upper_left));

          if ((pa <= pb) && (pa <= pc))
          {
            predicted = prev;
          }
          else if (pb <= pc)
          {
            predicted = upper;
          }
          else
          {
            predicted = upper_left;
          }
        }

        dest[i] = (u8) (predicted - mem[src_pos]);

        prev = dest[i];
      }
    }

    for (u32 i = pos_r; i + 2 < data_size; i += 3)
    {
      const u8 g = dest[i + 1];

      dest[i + 0] = (u8) (dest[i + 0] + g);
      dest[i + 2] = (u8) (dest[i + 2] + g);
    }

    return true;
  }

  if (type == RAR30_FILTER_AUDIO)
  {
    const u32 channels = r[0];

    if ((data_size > RAR30_VM_MEMSIZE / 2) || (channels > 128) || (channels == 0)) return false;

    u8 *dest = &mem[data_size];

    u32 src_pos = 0;

    for (u32 channel = 0; channel < channels; channel++)
    {
      u32 prev_byte  = 0;
      u32 prev_delta = 0;

      u32 dif[7];

      memset (dif, 0, sizeof (dif));

      i32 d1 = 0;
      i32 d2 = 0;
      i32 d3 = 0;

      i32 k1 = 0;
      i32 k2 = 0;
      i32 k3 = 0;

      for (u32 i = channel, byte_count = 0; i < data_size; i += channels, byte_count++, src_pos++)
      {
        d3 = d2;
        d2 = (i32) prev_delta - d1;
        d1 = (i32) prev_delta;

        u32 predicted = (8 * prev_byte) + (u32) (k1 * d1) + (u32) (k2 * d2) + (u32) (k3 * d3);

        predicted = (predicted >> 3) & 0xff;

        const u32 cur_byte = mem[src_pos];

        predicted -= cur_byte;

        dest[i] = (u8) predicted;

        prev_delta = (u32) (i32) (i8) (predicted - prev_byte);
        prev_byte  = predicted;

        i32 d = (i8) cur_byte;

        d = (i32) ((u32) d << 3);

        dif[0] += rar_abs (d);
        dif[1] += rar_abs (d - d1);
        dif[2] += rar_abs (d + d1);
        dif[3] += rar_abs (d - d2);
        dif[4] += rar_abs (d + d2);
        dif[5] += rar_abs (d - d3);
        dif[6] += rar_abs (d + d3);

        if ((byte_count & 0x1f) != 0) continue;

        u32 min_dif     = dif[0];
        u32 num_min_dif = 0;

        dif[0] = 0;

        for (u32 j = 1; j < 7; j++)
        {
          if (dif[j] < min_dif)
          {
            min_dif     = dif[j];
            num_min_dif = j;
          }

          dif[j] = 0;
        }

        switch (num_min_dif)
        {
          case 1: if (k1 >= -16) k1--; break;
          case 2: if (k1 <   16) k1++; break;
          case 3: if (k2 >= -16) k2--; break;
          case 4: if (k2 <   16) k2++; break;
          case 5: if (k3 >= -16) k3--; break;
          case 6: if (k3 <   16) k3++; break;
        }
      }
    }

    return true;
  }

  return false;
}

// Hands window bytes to the CRC32 as UnpWriteArea () and UnpWriteData () do: nothing past the
// unpacked size, though every byte counts as handed on.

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

// Hands unpacked bytes to the CRC32, running each filter over its block once the block is
// complete, as UnpWriteBuf30 () does. A filter whose block does not start in the bytes not handed
// on yet is passed over and waits, one whose block starts there but is not complete holds back the
// bytes from its start.

static void rar30_flush (void *arg)
{
  rar30_ctx_t *ctx = (rar30_ctx_t *) arg;

  rar30_filter_t *stack = ctx->buffers->stack;

  u8 *mem = ctx->buffers->vm_mem;

  u64 border = ctx->w.written;

  for (u32 i = 0; i < ctx->stack_cnt; i++)
  {
    rar30_filter_t *flt = &stack[i];

    if (flt->used == false) continue;

    if (flt->next_window == true)
    {
      flt->next_window = false;

      continue;
    }

    const u64 write_size = ctx->w.produced - border;

    const u64 ahead = (flt->start - border) & RAR30_WIN_MASK;

    if (ahead >= write_size) continue;

    const u64 block_start = border + ahead;

    if (block_start != border)
    {
      rar30_write_area (ctx, border, block_start);

      border = block_start;
    }

    if (flt->length > ctx->w.produced - border)
    {
      for (u32 j = i; j < ctx->stack_cnt; j++) stack[j].next_window = false;

      ctx->w.written = border;

      return;
    }

    // A program that is none of the standard ones. UnRAR no longer runs those and hands on
    // nothing for their block (RarVM::Execute leaves FilteredDataSize at 0), so the file comes out
    // short of its size and no password is confirmed on it. No RAR release writes such a program,
    // and the stream of a wrong password now and then holds the record of one.

    if (flt->type == RAR30_FILTER_NONE)
    {
      ctx->failed = true;

      return;
    }

    const u32 block_length = flt->length;

    for (u32 k = 0; k < block_length; k++) mem[k] = ctx->w.buf[(block_start + k) & RAR30_WIN_MASK];

    u8 *out      = mem;
    u32 out_size = 0;

    // Filters given for the same block run one after another, each on the output of the last.

    while (true)
    {
      rar30_filter_t *cur = &stack[i];

      u32 r[7];

      memcpy (r, cur->r, sizeof (r));

      r[6] = (u32) ctx->hashed;

      const bool ok = rar30_run_filter (mem, cur->type, r);

      out_size = r[4] & RAR30_VM_MEMMASK;

      const bool moved = ((cur->type == RAR30_FILTER_DELTA) || (cur->type == RAR30_FILTER_RGB) || (cur->type == RAR30_FILTER_AUDIO));

      out = mem;

      if ((moved == true) && (ok == true) && ((2 * out_size) <= RAR30_VM_MEMSIZE)) out = &mem[out_size];

      cur->used = false;

      ctx->stack_holes++;

      if ((i + 1) >= ctx->stack_cnt) break;

      const rar30_filter_t *next = &stack[i + 1];

      if (next->used == false) break;

      if (((next->start - block_start) & RAR30_WIN_MASK) != 0) break;

      if (next->length != out_size) break;

      if (next->next_window == true) break;

      if (next->type == RAR30_FILTER_NONE)
      {
        ctx->failed = true;

        return;
      }

      if (out != mem) memmove (mem, out, out_size);

      i++;
    }

    // UnRAR hands the output of a filter on whole, past the unpacked size or not.

    ctx->crc = rar_crc32 (ctx->crc, out, out_size);

    ctx->hashed += out_size;

    border = block_start + block_length;
  }

  rar30_write_area (ctx, border, ctx->w.produced);

  ctx->w.written = ctx->w.produced;
}

// The filters that ran leave holes in the queue, which UnRAR closes, in the order the rest came
// in, when the next filter record is added.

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

// A filter record is read out of the stream first and then parsed, with a bit reader of its own.

static u32 rar30_code_read_data (rar_bits_t *code)
{
  u32 data = rar_getbits (code);

  switch (data & 0xc000)
  {
    case 0x0000:

      code->bit += 6;

      data = (data >> 10) & 0xf;

      break;

    case 0x4000:

      if ((data & 0x3c00) == 0)
      {
        data = 0xffffff00 | ((data >> 2) & 0xff);

        code->bit += 14;
      }
      else
      {
        data = (data >> 6) & 0xff;

        code->bit += 10;
      }

      break;

    case 0x8000:

      code->bit += 2;

      data = rar_getbits (code);

      code->bit += 16;

      break;

    default:

      code->bit += 2;

      data = rar_getbits (code) << 16;

      code->bit += 16;

      data |= rar_getbits (code);

      code->bit += 16;

      break;
  }

  return data;
}

// Which of the 6 standard filters a program is, by its length and CRC32.

static u32 rar30_filter_of (const u8 *program, const u32 size)
{
  u8 xor_sum = 0;

  for (u32 i = 1; i < size; i++) xor_sum ^= program[i];

  if (xor_sum != program[0]) return RAR30_FILTER_NONE;

  const u32 crc = cpu_crc32_buffer (program, size);

  if ((size ==  53) && (crc == 0xad576887)) return RAR30_FILTER_E8;
  if ((size ==  57) && (crc == 0x3cd7e57e)) return RAR30_FILTER_E8E9;
  if ((size == 120) && (crc == 0x3769893f)) return RAR30_FILTER_ITANIUM;
  if ((size ==  29) && (crc == 0x0e06077d)) return RAR30_FILTER_DELTA;
  if ((size == 149) && (crc == 0x1c2c5dc8)) return RAR30_FILTER_RGB;
  if ((size == 216) && (crc == 0xbc85e701)) return RAR30_FILTER_AUDIO;

  return RAR30_FILTER_NONE;
}

static bool rar30_add_vm_code (rar30_ctx_t *ctx, const u32 first_byte, const u8 *buf, const u32 size)
{
  rar30_buffers_t *b = ctx->buffers;

  // The record is all there, and its reader moves on by hand, never past its end.

  rar_bits_t code;

  memset (&code, 0, sizeof (code));

  code.in      = buf;
  code.have    = size;
  code.in_bits = (u64) size * 8;

  u32 filt_pos = ctx->last_filter;

  if ((first_byte & 0x80) != 0)
  {
    filt_pos = rar30_code_read_data (&code);

    if (filt_pos == 0)
    {
      // Forget every filter seen so far.

      ctx->slot_cnt    = 0;
      ctx->last_filter = 0;
      ctx->stack_cnt   = 0;
      ctx->stack_holes = 0;
    }
    else
    {
      filt_pos--;
    }
  }

  if (filt_pos > ctx->slot_cnt) return false;

  ctx->last_filter = filt_pos;

  const bool new_filter = (filt_pos == ctx->slot_cnt);

  if (new_filter == true)
  {
    if (filt_pos > RAR30_FILTERS_MAX) return false;

    b->slot_type[filt_pos]   = RAR30_FILTER_NONE;
    b->slot_length[filt_pos] = 0;

    ctx->slot_cnt++;
  }

  if (ctx->stack_holes > 0) rar30_stack_compact (ctx);

  if (ctx->stack_cnt > RAR30_FILTERS_MAX) return false;

  rar30_filter_t flt;

  memset (&flt, 0, sizeof (flt));

  u32 block_start = rar30_code_read_data (&code);

  if ((first_byte & 0x40) != 0) block_start += 258;

  // The position counts from where the record stands in the unpacked data. A block that starts
  // where the window still holds bytes not handed on is one window ahead of them.

  flt.start = ctx->w.produced + block_start;

  const u64 window_left = (ctx->w.written - ctx->w.produced) & RAR30_WIN_MASK;

  flt.next_window = ((window_left != 0) && (window_left <= block_start));

  flt.used = true;

  if ((first_byte & 0x20) != 0)
  {
    flt.length = rar30_code_read_data (&code);

    b->slot_length[filt_pos] = flt.length;
  }
  else
  {
    flt.length = b->slot_length[filt_pos];
  }

  flt.r[4] = flt.length;

  if ((first_byte & 0x10) != 0)
  {
    const u32 init_mask = rar_getbits (&code) >> 9;

    code.bit += 7;

    for (u32 i = 0; i < 7; i++)
    {
      if ((init_mask & (1 << i)) != 0) flt.r[i] = rar30_code_read_data (&code);
    }
  }

  if (new_filter == true)
  {
    const u32 program_size = rar30_code_read_data (&code);

    if ((program_size >= 0x10000) || (program_size == 0)) return false;

    const u32 program_at = (u32) (code.bit >> 3);

    if (program_at + program_size > size) return false;

    // UnRAR reads the program through its bit reader, so it need not start on a byte.

    u8 program[256];

    if (program_size <= sizeof (program))
    {
      for (u32 i = 0; i < program_size; i++)
      {
        program[i] = (u8) (rar_getbits (&code) >> 8);

        code.bit += 8;
      }

      b->slot_type[filt_pos] = (u8) rar30_filter_of (program, program_size);
    }
  }

  // A filter longer than the VM memory is not something RAR writes.

  if (flt.length > RAR30_VM_MEMSIZE) return false;

  flt.type = b->slot_type[filt_pos];

  b->stack[ctx->stack_cnt] = flt;

  ctx->stack_cnt++;

  return true;
}

static bool rar30_ppm_char (rar30_ctx_t *ctx, u32 *out)
{
  const i32 sym = (i32) rar30_ppm_decode_char (&ctx->ppm);

  if ((sym < 0) || (ctx->ran_off == true)) return false;

  *out = (u32) sym;

  return true;
}

// Reads a filter record out of the LZ stream or, when ppm is set, out of the PPM stream.

static bool rar30_read_vm_code (rar30_ctx_t *ctx, const bool ppm)
{
  u8 *buf = ctx->buffers->vm_code;

  u32 next[3];

  for (u32 i = 0; i < 3; i++) next[i] = 0;

  if (ppm == true)
  {
    if (rar30_ppm_char (ctx, &next[0]) == false) return false;
  }
  else
  {
    next[0] = rar_getbits (&ctx->bits) >> 8;

    rar_addbits (&ctx->bits, 8);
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
      next[1] = rar_getbits (&ctx->bits) >> 8;

      rar_addbits (&ctx->bits, 8);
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
      length = rar_getbits (&ctx->bits);

      rar_addbits (&ctx->bits, 16);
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
      buf[i] = (u8) (rar_getbits (&ctx->bits) >> 8);

      rar_addbits (&ctx->bits, 8);
    }
  }

  if (ctx->ran_off == true) return false;

  const bool ok = rar30_add_vm_code (ctx, first_byte, buf, length);

  return ok;
}

// ---- blocks ----

// Whether a set of code lengths is a table to go on with. UnRAR builds a decoder from any set, but
// what a wrong key brings is almost never one of these shapes. RARLAB's programs write complete
// codes, and no code where a block does not use an alphabet (min_codes 0). rars writes two more,
// which UnRAR unpacks as well: one code of one bit for an alphabet the block uses one symbol of,
// and codes of a single length, the shortest that holds them, up to 0.9.1 where a Huffman code
// would need more than 15 bits and up to 0.6.0 in every BC. Taking codes of any single length
// lets so many wrong keys through that it costs more than 1% of the speed on an entry of 3 to 4 MiB
// packed; this test costs a small part of that. BC needs at least two codes: neither writer gives
// it one, and a wrong key brings a BC of one code three times as often as a complete BC. Other
// shapes are turned away although UnRAR unpacks them, such as the BC of 15 codes of 4 and 5 bits
// in a stream of unknown origin: taking every BC that fits sends 15% of wrong keys on to the main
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

static bool rar30_read_tables (rar30_ctx_t *ctx)
{
  u8 bit_length[RAR30_BC];
  u8 table[RAR30_TABLE_SIZE];

  rar_addbits (&ctx->bits, (u32) ((8 - (ctx->bits.bit & 7)) & 7));

  const u32 bit_field = rar_getbits (&ctx->bits);

  if ((bit_field & 0x8000) != 0)
  {
    ctx->block_ppm = true;

    // A block that starts a model says how much memory in the byte behind its first one, and RAR
    // asks for no more than RAR30_PPM_MEM_MAX. This is the test rar30_first_block_ok () makes on
    // the first block, for the ones after it, and it keeps the model memory of a hook thread
    // from growing past that for a stream RAR did not write.

    if (((bit_field & 0x2000) != 0) && (((bit_field & 0xff) + 1) > RAR30_PPM_MEM_MAX)) return false;

    const bool ok = rar30_ppm_decode_init (&ctx->ppm, &ctx->buffers->ppm_heap, ctx, &ctx->ppm_esc);

    if (ctx->ran_off == true) return false;

    return ok;
  }

  ctx->block_ppm = false;

  ctx->prev_low_dist      = 0;
  ctx->low_dist_rep_count = 0;

  if ((bit_field & 0x4000) == 0) memset (ctx->old_table, 0, sizeof (ctx->old_table));

  rar_addbits (&ctx->bits, 2);

  for (u32 i = 0; i < RAR30_BC; i++)
  {
    const u32 length = (rar_getbits (&ctx->bits) >> 12) & 0xf;

    rar_addbits (&ctx->bits, 4);

    if (length != 15)
    {
      bit_length[i] = (u8) length;

      continue;
    }

    const u32 zero_count = (rar_getbits (&ctx->bits) >> 12) & 0xf;

    rar_addbits (&ctx->bits, 4);

    if (zero_count == 0)
    {
      bit_length[i] = 15;

      continue;
    }

    for (u32 j = 0; (j < zero_count + 2) && (i < RAR30_BC); j++, i++) bit_length[i] = 0;

    i--;
  }

  if (rar30_table_ok (bit_length, RAR30_BC, 2) == false) return false;

  rar_huff_make_tables (bit_length, &ctx->bd, RAR30_BC);

  for (u32 i = 0; i < RAR30_TABLE_SIZE; )
  {
    if (ctx->ran_off == true) return false;

    const u32 number = rar_decode_number (&ctx->bits, &ctx->bd);

    if (number < 16)
    {
      table[i] = (u8) ((number + ctx->old_table[i]) & 0xf);

      i++;

      continue;
    }

    u32 n = 0;

    if ((number == 16) || (number == 18))
    {
      n = (rar_getbits (&ctx->bits) >> 13) + 3;

      rar_addbits (&ctx->bits, 3);
    }
    else
    {
      n = (rar_getbits (&ctx->bits) >> 9) + 11;

      rar_addbits (&ctx->bits, 7);
    }

    if (number < 18)
    {
      // There is nothing to repeat at the first position.

      if (i == 0) return false;

      for (u32 j = 0; (j < n) && (i < RAR30_TABLE_SIZE); j++, i++) table[i] = table[i - 1];
    }
    else
    {
      for (u32 j = 0; (j < n) && (i < RAR30_TABLE_SIZE); j++, i++) table[i] = 0;
    }
  }

  if (ctx->ran_off == true) return false;

  ctx->tables_read = true;

  if (rar30_table_ok (&table[0], RAR30_NC, 1) == false) return false;

  rar_huff_make_tables (&table[0],                               &ctx->ld,  RAR30_NC);
  if (rar30_table_ok (&table[RAR30_NC], RAR30_DC, 0) == false) return false;

  rar_huff_make_tables (&table[RAR30_NC],                        &ctx->dd,  RAR30_DC);
  if (rar30_table_ok (&table[RAR30_NC + RAR30_DC], RAR30_LDC, 0) == false) return false;

  rar_huff_make_tables (&table[RAR30_NC + RAR30_DC],             &ctx->ldd, RAR30_LDC);
  if (rar30_table_ok (&table[RAR30_NC + RAR30_DC + RAR30_LDC], RAR30_RC, 0) == false) return false;

  rar_huff_make_tables (&table[RAR30_NC + RAR30_DC + RAR30_LDC], &ctx->rd,  RAR30_RC);

  memcpy (ctx->old_table, table, sizeof (ctx->old_table));

  return true;
}

// One step of a PPM block. Returns false when the file or the stream ends.

static bool rar30_step_ppm (rar30_ctx_t *ctx)
{
  u32 ch = 0;

  if (rar30_ppm_char (ctx, &ch) == false)
  {
    ctx->failed = true;

    return false;
  }

  if (ch != ctx->ppm_esc)
  {
    rar_emit (&ctx->w, (u8) ch);

    return true;
  }

  u32 next = 0;

  if (rar30_ppm_char (ctx, &next) == false)
  {
    ctx->failed = true;

    return false;
  }

  // 0 ends the PPM block, 1 is the escape character itself, 2 ends the file, 3 is a filter record,
  // 4 a match and 5 a run of the last byte.

  if (next == 0)
  {
    const bool ok = rar30_read_tables (ctx);

    if (ok == false) ctx->failed = true;

    return ok;
  }

  if (next == 2) return false;

  if (next == 3)
  {
    const bool ok = rar30_read_vm_code (ctx, true);

    if (ok == false) ctx->failed = true;

    return ok;
  }

  if (next == 4)
  {
    u32 dist   = 0;
    u32 length = 0;

    for (u32 i = 0; i < 4; i++)
    {
      u32 c = 0;

      if (rar30_ppm_char (ctx, &c) == false)
      {
        ctx->failed = true;

        return false;
      }

      if (i == 3)
      {
        length = c;
      }
      else
      {
        dist = (dist << 8) + c;
      }
    }

    rar_copy (&ctx->w, length + 32, dist + 2);

    return true;
  }

  if (next == 5)
  {
    u32 length = 0;

    if (rar30_ppm_char (ctx, &length) == false)
    {
      ctx->failed = true;

      return false;
    }

    rar_copy (&ctx->w, length + 4, 1);

    return true;
  }

  // UnRAR takes whatever is left for the escape character and says of it: "If we are here, NextCh
  // must be 1" (Unpack29 in unpack30.cpp). It does not look, and unpacks a stream that has another
  // code here as if it had a 1. RAR writes none, so such a code is taken for what it nearly always
  // is, the stream of a wrong password, which shows one within a few hundred symbols where the
  // PPM model itself would go on for thousands.

  if (next != 1)
  {
    ctx->failed = true;

    return false;
  }

  rar_emit (&ctx->w, (u8) ch);

  return true;
}

static void rar30_insert_old_dist (rar30_ctx_t *ctx, const u32 dist)
{
  ctx->old_dist[3] = ctx->old_dist[2];
  ctx->old_dist[2] = ctx->old_dist[1];
  ctx->old_dist[1] = ctx->old_dist[0];
  ctx->old_dist[0] = dist;
}

// One step of an LZ block. Returns false when the file or the stream ends.

static bool rar30_step_lz (rar30_ctx_t *ctx)
{
  static const u8 ldecode[]  = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224 };
  static const u8 lbits[]    = { 0, 0, 0, 0, 0, 0, 0, 0, 1,  1,  1,  1,  2,  2,  2,  2,  3,  3,  3,  3,  4,  4,  4,   4,   5,   5,   5,   5 };
  static const u8 sddecode[] = { 0, 4, 8, 16, 32, 64, 128, 192 };
  static const u8 sdbits[]   = { 2, 2, 3,  4,  5,  6,   6,   6 };

  const u32 *ddecode = ctx->buffers->ddecode;
  const u8  *dbits   = ctx->buffers->dbits;

  u32 number = rar_decode_number (&ctx->bits, &ctx->ld);

  if (number < 256)
  {
    rar_emit (&ctx->w, (u8) number);

    return true;
  }

  if (number >= 271)
  {
    number -= 271;

    u32 length = ldecode[number] + 3;

    const u32 length_bits = lbits[number];

    if (length_bits > 0)
    {
      length += rar_getbits (&ctx->bits) >> (16 - length_bits);

      rar_addbits (&ctx->bits, length_bits);
    }

    const u32 dist_number = rar_decode_number (&ctx->bits, &ctx->dd);

    u32 dist = ddecode[dist_number] + 1;

    const u32 bits = dbits[dist_number];

    if (bits > 0)
    {
      if (dist_number > 9)
      {
        if (bits > 4)
        {
          dist += (rar_getbits (&ctx->bits) >> (20 - bits)) << 4;

          rar_addbits (&ctx->bits, bits - 4);
        }

        if (ctx->low_dist_rep_count > 0)
        {
          ctx->low_dist_rep_count--;

          dist += ctx->prev_low_dist;
        }
        else
        {
          const u32 low_dist = rar_decode_number (&ctx->bits, &ctx->ldd);

          if (low_dist == 16)
          {
            ctx->low_dist_rep_count = RAR30_LOW_DIST_REP_COUNT - 1;

            dist += ctx->prev_low_dist;
          }
          else
          {
            dist += low_dist;

            ctx->prev_low_dist = low_dist;
          }
        }
      }
      else
      {
        dist += rar_getbits (&ctx->bits) >> (16 - bits);

        rar_addbits (&ctx->bits, bits);
      }
    }

    if (dist >= 0x2000)
    {
      length++;

      if (dist >= 0x40000) length++;
    }

    rar30_insert_old_dist (ctx, dist);

    ctx->last_length = length;

    rar_copy (&ctx->w, length, dist);

    return true;
  }

  if (number == 256)
  {
    // The end of a block: either new tables follow, or the file ends here.

    const u32 bit_field = rar_getbits (&ctx->bits);

    if ((bit_field & 0x8000) != 0)
    {
      rar_addbits (&ctx->bits, 1);

      const bool ok = rar30_read_tables (ctx);

      if (ok == false) ctx->failed = true;

      return ok;
    }

    rar_addbits (&ctx->bits, 2);

    return false;
  }

  if (number == 257)
  {
    const bool ok = rar30_read_vm_code (ctx, false);

    if (ok == false) ctx->failed = true;

    return ok;
  }

  if (number == 258)
  {
    if (ctx->last_length != 0) rar_copy (&ctx->w, ctx->last_length, ctx->old_dist[0]);

    return true;
  }

  if (number < 263)
  {
    const u32 dist_num = number - 259;

    const u32 dist = ctx->old_dist[dist_num];

    for (u32 i = dist_num; i > 0; i--) ctx->old_dist[i] = ctx->old_dist[i - 1];

    ctx->old_dist[0] = dist;

    const u32 length_number = rar_decode_number (&ctx->bits, &ctx->rd);

    u32 length = ldecode[length_number] + 2;

    const u32 bits = lbits[length_number];

    if (bits > 0)
    {
      length += rar_getbits (&ctx->bits) >> (16 - bits);

      rar_addbits (&ctx->bits, bits);
    }

    ctx->last_length = length;

    rar_copy (&ctx->w, length, dist);

    return true;
  }

  number -= 263;

  u32 dist = sddecode[number] + 1;

  const u32 bits = sdbits[number];

  if (bits > 0)
  {
    dist += rar_getbits (&ctx->bits) >> (16 - bits);

    rar_addbits (&ctx->bits, bits);
  }

  rar30_insert_old_dist (ctx, dist);

  ctx->last_length = 2;

  rar_copy (&ctx->w, 2, dist);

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
// A PPM block that opens a file has to reset its model and must not ask for an order of 1: UnRAR
// has no model to continue, refuses that order, and gives the block up either way (DecodeInit in
// model.cpp). The third test of a PPM block is not UnRAR's, which starts a model of any size up to
// 256 MiB: RAR lets a user ask for 1 to 128 MiB of model memory and writes no more than that
// (RAR30_PPM_MEM_MAX). The two tests of an LZ block are not UnRAR's either, which reads any
// pre-table: such a block cannot keep a table it does not have yet, and the 20 code lengths of
// its pre-table have to pass rar30_table_ok (). They are implemented similar to the
// check_huffman () function from John The Ripper, with permission from magnum and JtR.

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

  u8 bit_length[RAR30_BC];

  u32 bit = 2;

  for (u32 i = 0; i < RAR30_BC; i++)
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

    for (u32 j = 0; (j < zero_count + 2) && (i < RAR30_BC); j++, i++) bit_length[i] = 0;

    i--;
  }

  const bool ok = rar30_table_ok (bit_length, RAR30_BC, 2);

  return ok;
}

// Unpacks one RAR 3.0 file that does not continue a solid stream. Returns true when the stream
// reached unpack_size bytes, where UnRAR cuts it, and every one of them was handed on, with their
// CRC32 in *crc32. buffers->ppm_heap.no_memory says the stream asked for more PPM model memory
// than could be allocated.

static bool rar30_unpack_pass (rar30_buffers_t *buffers, const rar_input_t *input, const u64 unpack_size, u32 *crc32, const bool trial, bool *again)
{
  rar30_ctx_t *ctx = buffers->ctx;

  buffers->ppm_heap.no_memory = false;

  memset (ctx, 0, RAR30_CTX_CLEAR);

  ctx->ppm.trial = trial;

  *again = false;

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

  ctx->old_dist[0] = 0xffffffff;
  ctx->old_dist[1] = 0xffffffff;
  ctx->old_dist[2] = 0xffffffff;
  ctx->old_dist[3] = 0xffffffff;

  *crc32 = 0;

  bool more = rar30_read_tables (ctx);

  if (more == false) ctx->failed = true;

  while (more == true)
  {
    if (ctx->ran_off == true) break;
    if (ctx->failed  == true) break;

    // UnRAR hands on nothing past the unpacked size, so what the stream holds after it cannot
    // change the CRC32.

    if (ctx->w.produced >= ctx->w.dest_size) break;

    if (ctx->block_ppm == true)
    {
      more = rar30_step_ppm (ctx);

      // The small model of a trial ran out of room, so what it decodes from here is not what the
      // model the block asked for would.

      if (ctx->ppm.tight == true) break;
    }
    else
    {
      more = rar30_step_lz (ctx);
    }
  }

  if (ctx->ppm.tight == true)
  {
    *again = true;

    return false;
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

static bool rar30_unpack (rar30_buffers_t *buffers, const rar_input_t *input, const u64 unpack_size, u32 *crc32)
{
  bool again = false;

  bool complete = rar30_unpack_pass (buffers, input, unpack_size, crc32, true, &again);

  // Nearly always the stream of the right password, with a PPM model that filled its first MiB.
  // What the first pass read is decrypted already, so this costs the decoding and nothing else.

  if (again == true) complete = rar30_unpack_pass (buffers, input, unpack_size, crc32, false, &again);

  return complete;
}
