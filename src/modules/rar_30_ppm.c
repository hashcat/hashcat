/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 * NOTE........: the parts derived from UnRAR 7.3.2 come under UnRAR's license, paragraph 2 below
 */

// The PPM model of the RAR 3.0 decompressor: what decodes a block that RAR wrote with its text
// compression. Included by rar_30_unpack.c as part of its translation unit, nothing exported.
//
// It follows UnRAR 7.3.2: the model in model.cpp and model.hpp, its memory allocator in suballoc.cpp
// and suballoc.hpp and the range coder in coder.cpp and coder.hpp, written out in C. Those files are
// RAR's edition of PPMd var.H, which Dmitry Shkarin wrote and placed in the public domain, with the
// range coder of Dmitry Subbotin.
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
// One thing is laid out differently. UnRAR links the parts of the model with pointers. Where a
// pointer has 64 bits, a unit of its allocator is 20 bytes on x86-64, ARM64 and Windows, where
// UnRAR packs the structures (ALLOW_MISALIGNED in os.hpp), and 32 bytes elsewhere, and the model
// takes 5/3 or 8/3 of the memory the stream asks for: 427 or 683 MiB for the largest model RAR 3.0
// allows, 256 MiB. Here a link is the distance from the start of the model memory, in 32 bits, 0
// for no link. A unit is then the 12 bytes the algorithm was designed around (FIXED_UNIT_SIZE in
// suballoc.cpp), as it is in UnRAR where a pointer has 32 bits, and the model takes what the
// stream asks for. The decisions the model makes do not depend on the size of a unit, so the
// output is the same.
//
// One thing is done once where UnRAR does it at every start of a model: the values the escape
// estimators start from are worked out for the first model of a hook thread and copied for the
// later ones (rar30_ppm_restart_model_rare). A hook thread starts a model for every wrong password
// whose first block looks like a PPM block, and most of those models decode a few hundred symbols.
//
// Four smaller differences, each explained where it is: the model memory of a hook thread only
// grows and remembers the sizes it could not get (rar30_ppm_start_sub_allocator), the list head
// of GlueFreeBlocks has a unit of its own behind the model (glue_head), a range that has run down
// to nothing ends the stream instead of a division by zero (rar30_ppm_get_current_count), and a
// model that cannot get its memory fails the stream (rar30_ppm_decode_init).
//
// The includer provides rar30_ctx_t and rar30_get_char (), which is Unpack::GetChar ().

#define RAR30_PPM_MAX_O 64

#define RAR30_PPM_INT_BITS    7
#define RAR30_PPM_PERIOD_BITS 7
#define RAR30_PPM_TOT_BITS    (RAR30_PPM_INT_BITS + RAR30_PPM_PERIOD_BITS)
#define RAR30_PPM_INTERVAL    (1 << RAR30_PPM_INT_BITS)
#define RAR30_PPM_BIN_SCALE   (1 << RAR30_PPM_TOT_BITS)
#define RAR30_PPM_MAX_FREQ    124

#define RAR30_PPM_TOP (1u << 24)
#define RAR30_PPM_BOT (1u << 15)

#define RAR30_PPM_N1 4
#define RAR30_PPM_N2 4
#define RAR30_PPM_N3 4
#define RAR30_PPM_N4 ((128 + 3 - (1 * RAR30_PPM_N1) - (2 * RAR30_PPM_N2) - (3 * RAR30_PPM_N3)) / 4)

#define RAR30_PPM_N_INDEXES (RAR30_PPM_N1 + RAR30_PPM_N2 + RAR30_PPM_N3 + RAR30_PPM_N4)

#define RAR30_PPM_UNIT_SIZE       12
#define RAR30_PPM_FIXED_UNIT_SIZE 12

// SEE-contexts for PPM-contexts with masked symbols

typedef struct rar30_ppm_see2
{
  u16 summ;
  u8  shift;
  u8  count;

} rar30_ppm_see2_t;

// A link is kept as two halves, so that the structures need no padding.

typedef struct rar30_ppm_state
{
  u8  symbol;
  u8  freq;
  u16 successor_low;
  u16 successor_high;

} rar30_ppm_state_t;

typedef struct rar30_ppm_freq_data
{
  u16 summ_freq;
  u16 stats_low;
  u16 stats_high;

} rar30_ppm_freq_data_t;

typedef struct rar30_ppm_context
{
  u16 num_stats;

  union
  {
    rar30_ppm_freq_data_t u;
    rar30_ppm_state_t     one_state;

  } m;

  u32 suffix;

} rar30_ppm_context_t;

typedef struct rar30_ppm_mem_blk
{
  u16 stamp;
  u16 nu;
  u32 next;
  u32 prev;

} rar30_ppm_mem_blk_t;

typedef struct rar30_ppm_node
{
  u32 next;

} rar30_ppm_node_t;

_Static_assert (sizeof (rar30_ppm_state_t)   ==  6, "two PPM states fill one unit");
_Static_assert (sizeof (rar30_ppm_context_t) == 12, "a PPM context is one unit");
_Static_assert (sizeof (rar30_ppm_mem_blk_t) == 12, "a free PPM block header is one unit");

// The model memory, which a hook thread keeps between candidates, and the values the estimators
// of a model start from. Those are the same for every model, so they are worked out once and
// copied at each start.

typedef struct rar30_ppm_heap
{
  u8  *mem;
  u64  size;

  // Set when the model memory a stream asked for could not be allocated, which says nothing about
  // the password.

  bool no_memory;

  // The smallest model size whose allocation has failed in this run, 0 if none. A later stream that
  // asks for this size or more is refused without a retry, while a smaller one may still fit.

  u64 failed_size;

  bool start_ready;

  rar30_ppm_see2_t see2_cont[25][16];

  u16 bin_summ[128][64];

} rar30_ppm_heap_t;

typedef struct rar30_ppm
{
  // RangeCoder

  u32 low;
  u32 code;
  u32 range;

  u32 low_count;
  u32 high_count;
  u32 scale;

  rar30_ctx_t *unpack_read;

  // SubAllocator. Every position is a distance from heap_start.

  u32 sub_allocator_size;

  u8  indx2units[RAR30_PPM_N_INDEXES];
  u8  units2indx[128];
  u8  glue_count;

  u8 *heap_start;

  u32 lo_unit;
  u32 hi_unit;

  rar30_ppm_node_t free_list[RAR30_PPM_N_INDEXES];

  u32 p_text;
  u32 units_start;
  u32 heap_end;
  u32 fake_units_start;

  // The list head of GlueFreeBlocks, which UnRAR keeps on the stack. A link cannot reach it there,
  // so it has a unit of its own behind the last one of the model.

  u32 glue_head;

  rar30_ppm_heap_t *heap;

  // ModelPPM

  rar30_ppm_see2_t dummy_see2_cont;

  u32 min_context;
  u32 max_context;

  rar30_ppm_state_t *found_state;

  i32 num_masked;
  i32 init_esc;
  i32 order_fall;
  i32 max_order;
  i32 run_length;
  i32 init_rl;

  u8  char_mask[256];
  u8  ns2indx[256];
  u8  ns2bsindx[256];
  u8  hb2flag[256];

  u8  esc_count;
  u8  prev_success;
  u8  hi_bits_flag;

  // trial says the stream is unpacked in a model of at most RAR30_PPM_TRIAL_MB, cut that the model
  // of the block is smaller than the block asked for, and tight that such a model ran out of room,
  // which is where it starts to differ from the one asked for. See rar30_ppm_start_sub_allocator ().

  bool trial;
  bool cut;
  bool tight;

  // The estimators come last: a model sets every one of them when it starts, so whoever clears
  // this structure for a new stream can stop in front of them.

  rar30_ppm_see2_t see2_cont[25][16];

  u16 bin_summ[128][64];

} rar30_ppm_t;

static u8 rar30_get_char (rar30_ctx_t *ctx);

static rar30_ppm_context_t *rar30_ppm_context (const rar30_ppm_t *model, const u32 ref)
{
  return (rar30_ppm_context_t *) (model->heap_start + ref);
}

static rar30_ppm_state_t *rar30_ppm_state (const rar30_ppm_t *model, const u32 ref)
{
  return (rar30_ppm_state_t *) (model->heap_start + ref);
}

static u32 rar30_ppm_successor (const rar30_ppm_state_t *state)
{
  return (u32) state->successor_low | ((u32) state->successor_high << 16);
}

static void rar30_ppm_set_successor (rar30_ppm_state_t *state, const u32 ref)
{
  state->successor_low  = (u16) (ref >>  0);
  state->successor_high = (u16) (ref >> 16);
}

static u32 rar30_ppm_stats_ref (const rar30_ppm_context_t *pc)
{
  return (u32) pc->m.u.stats_low | ((u32) pc->m.u.stats_high << 16);
}

static rar30_ppm_state_t *rar30_ppm_stats (const rar30_ppm_t *model, const rar30_ppm_context_t *pc)
{
  return rar30_ppm_state (model, rar30_ppm_stats_ref (pc));
}

static void rar30_ppm_set_stats (rar30_ppm_context_t *pc, const u32 ref)
{
  pc->m.u.stats_low  = (u16) (ref >>  0);
  pc->m.u.stats_high = (u16) (ref >> 16);
}

// ---- coder.cpp, the range coder coder.hpp names 'Carryless rangecoder' by Dmitry Subbotin ----

static void rar30_ppm_init_decoder (rar30_ppm_t *model, rar30_ctx_t *unpack_read)
{
  model->unpack_read = unpack_read;

  model->low   = 0;
  model->code  = 0;
  model->range = 0xffffffff;

  for (u32 i = 0; i < 4; i++) model->code = (model->code << 8) | rar30_get_char (unpack_read);
}

static void rar30_ppm_ari_dec_normalize (rar30_ppm_t *model)
{
  while (1)
  {
    if ((model->low ^ (model->low + model->range)) >= RAR30_PPM_TOP)
    {
      if (model->range >= RAR30_PPM_BOT) break;

      model->range = (0 - model->low) & (RAR30_PPM_BOT - 1);
    }

    model->code = (model->code << 8) | rar30_get_char (model->unpack_read);

    model->range <<= 8;
    model->low   <<= 8;
  }
}

// UnRAR divides without asking. A range smaller than the scale is nothing a packer leaves behind,
// and dividing by what is left of it would stop the process, so such a stream gets the answer
// every caller already refuses: a count that is not below the scale.

static i32 rar30_ppm_get_current_count (rar30_ppm_t *model)
{
  model->range /= model->scale;

  if (model->range == 0) return (i32) model->scale;

  return (i32) ((model->code - model->low) / model->range);
}

static u32 rar30_ppm_get_current_shift_count (rar30_ppm_t *model, const u32 shift)
{
  model->range >>= shift;

  return (model->code - model->low) / model->range;
}

static void rar30_ppm_decode (rar30_ppm_t *model)
{
  model->low += model->range * model->low_count;

  model->range *= model->high_count - model->low_count;
}

// ---- suballoc.cpp: memory allocation routines ----

static void rar30_ppm_insert_node (rar30_ppm_t *model, const u32 p, const i32 indx)
{
  rar30_ppm_node_t *node = (rar30_ppm_node_t *) (model->heap_start + p);

  node->next = model->free_list[indx].next;

  model->free_list[indx].next = p;
}

static u32 rar30_ppm_remove_node (rar30_ppm_t *model, const i32 indx)
{
  const u32 ret_val = model->free_list[indx].next;

  const rar30_ppm_node_t *node = (const rar30_ppm_node_t *) (model->heap_start + ret_val);

  model->free_list[indx].next = node->next;

  return ret_val;
}

static u32 rar30_ppm_u2b (const i32 nu)
{
  return (u32) (RAR30_PPM_UNIT_SIZE * nu);
}

static rar30_ppm_mem_blk_t *rar30_ppm_mem_blk (const rar30_ppm_t *model, const u32 ref)
{
  return (rar30_ppm_mem_blk_t *) (model->heap_start + ref);
}

static void rar30_ppm_mem_blk_insert_at (const rar30_ppm_t *model, const u32 self, const u32 p)
{
  rar30_ppm_mem_blk_t *blk = rar30_ppm_mem_blk (model, self);
  rar30_ppm_mem_blk_t *at  = rar30_ppm_mem_blk (model, p);

  blk->prev = p;
  blk->next = at->next;

  rar30_ppm_mem_blk (model, blk->next)->prev = self;

  at->next = self;
}

static void rar30_ppm_mem_blk_remove (const rar30_ppm_t *model, const u32 self)
{
  const rar30_ppm_mem_blk_t *blk = rar30_ppm_mem_blk (model, self);

  rar30_ppm_mem_blk (model, blk->prev)->next = blk->next;
  rar30_ppm_mem_blk (model, blk->next)->prev = blk->prev;
}

static void rar30_ppm_split_block (rar30_ppm_t *model, const u32 pv, const i32 old_indx, const i32 new_indx)
{
  i32 udiff = model->indx2units[old_indx] - model->indx2units[new_indx];

  u32 p = pv + rar30_ppm_u2b (model->indx2units[new_indx]);

  i32 i = model->units2indx[udiff - 1];

  if (model->indx2units[i] != udiff)
  {
    i--;

    rar30_ppm_insert_node (model, p, i);

    i = model->indx2units[i];

    p += rar30_ppm_u2b (i);

    udiff -= i;
  }

  rar30_ppm_insert_node (model, p, model->units2indx[udiff - 1]);
}

// The model memory of a trial, in MiB, the least a block can ask for.

#define RAR30_PPM_TRIAL_MB 1

// The memory of one hook thread serves every candidate, and only grows. UnRAR frees it and takes
// it anew whenever a stream asks for another size.
//
// A wrong password asks for a model of any size up to RAR30_PPM_MEM_MAX, and its stream ends after
// a few hundred bytes. Giving each what it asks for leaves a hook thread with the largest model,
// touched all over. So a stream is first unpacked in a model of RAR30_PPM_TRIAL_MB (trial). What a
// model does depends on its size only from where it runs out of room, for units or for text, so up
// to there the small model decodes what the one asked for would. Where it gets there (tight) the
// stream is unpacked again from its start in the model it asked for, see rar30_unpack ().

static bool rar30_ppm_start_sub_allocator (rar30_ppm_t *model, rar30_ppm_heap_t *heap, const u32 sa_asked)
{
  u32 sa_size = sa_asked;

  model->cut = false;

  if ((model->trial == true) && (sa_size > RAR30_PPM_TRIAL_MB))
  {
    sa_size = RAR30_PPM_TRIAL_MB;

    model->cut = true;
  }

  const u32 t = sa_size << 20;

  // Two units more than the stream asks for: one in reserve behind heap_end, which is what the
  // checks against damaged data compare with, and one to align units_start.

  const u32 alloc_size = ((t / RAR30_PPM_FIXED_UNIT_SIZE) * RAR30_PPM_UNIT_SIZE) + (2 * RAR30_PPM_UNIT_SIZE);

  const u64 heap_size = (u64) alloc_size + RAR30_PPM_UNIT_SIZE;

  if (heap->size < heap_size)
  {
    // A model this large or larger already failed to allocate in this run. Asking again would only
    // fail and reprint, so refuse it without a retry.

    if ((heap->failed_size != 0) && (heap_size >= heap->failed_size))
    {
      heap->no_memory = true;

      return false;
    }

    hcfree (heap->mem);

    heap->mem  = (u8 *) hcmalloc (heap_size);
    heap->size = (heap->mem == NULL) ? 0 : heap_size;

    if (heap->mem == NULL)
    {
      heap->no_memory   = true;
      heap->failed_size = heap_size;

      return false;
    }
  }

  model->heap       = heap;
  model->heap_start = heap->mem;
  model->heap_end   = alloc_size - RAR30_PPM_UNIT_SIZE;
  model->glue_head  = alloc_size;

  model->sub_allocator_size = t;

  return true;
}

static void rar30_ppm_init_sub_allocator (rar30_ppm_t *model)
{
  memset (model->free_list, 0, sizeof (model->free_list));

  model->p_text = 0;

  // size2 is the room for units, 7/8 of the memory, and size1 the room for the text in front of
  // it. With a unit of FIXED_UNIT_SIZE the real sizes are the sizes the algorithm counts in, plus
  // the one unit that aligns units_start.

  const u32 size2 = RAR30_PPM_FIXED_UNIT_SIZE * (((model->sub_allocator_size / 8) / RAR30_PPM_FIXED_UNIT_SIZE) * 7);

  const u32 real_size2 = (size2 / RAR30_PPM_FIXED_UNIT_SIZE) * RAR30_PPM_UNIT_SIZE;

  const u32 size1 = model->sub_allocator_size - size2;

  const u32 real_size1 = ((size1 / RAR30_PPM_FIXED_UNIT_SIZE) * RAR30_PPM_UNIT_SIZE) + RAR30_PPM_UNIT_SIZE;

  model->units_start = real_size1;
  model->lo_unit     = real_size1;

  // The model is restarted when the text reaches this.

  model->fake_units_start = size1;

  model->hi_unit = model->lo_unit + real_size2;

  i32 i = 0;
  i32 k = 1;

  for (     ; i < RAR30_PPM_N1;                               i++, k += 1) model->indx2units[i] = (u8) k;
  for (k++; i < RAR30_PPM_N1 + RAR30_PPM_N2;                  i++, k += 2) model->indx2units[i] = (u8) k;
  for (k++; i < RAR30_PPM_N1 + RAR30_PPM_N2 + RAR30_PPM_N3;   i++, k += 3) model->indx2units[i] = (u8) k;
  for (k++; i < RAR30_PPM_N_INDEXES;                          i++, k += 4) model->indx2units[i] = (u8) k;

  model->glue_count = 0;

  for (k = 0, i = 0; k < 128; k++)
  {
    i += (model->indx2units[i] < (k + 1)) ? 1 : 0;

    model->units2indx[k] = (u8) i;
  }
}

static void rar30_ppm_glue_free_blocks (rar30_ppm_t *model)
{
  const u32 s0 = model->glue_head;

  if (model->lo_unit != model->hi_unit) model->heap_start[model->lo_unit] = 0;

  rar30_ppm_mem_blk (model, s0)->next = s0;
  rar30_ppm_mem_blk (model, s0)->prev = s0;

  for (i32 i = 0; i < RAR30_PPM_N_INDEXES; i++)
  {
    while (model->free_list[i].next != 0)
    {
      const u32 p = rar30_ppm_remove_node (model, i);

      rar30_ppm_mem_blk_insert_at (model, p, s0);

      rar30_ppm_mem_blk (model, p)->stamp = 0xffff;
      rar30_ppm_mem_blk (model, p)->nu    = model->indx2units[i];
    }
  }

  for (u32 p = rar30_ppm_mem_blk (model, s0)->next; p != s0; p = rar30_ppm_mem_blk (model, p)->next)
  {
    rar30_ppm_mem_blk_t *blk = rar30_ppm_mem_blk (model, p);

    while (1)
    {
      const u32 p1 = p + rar30_ppm_u2b (blk->nu);

      const rar30_ppm_mem_blk_t *blk1 = rar30_ppm_mem_blk (model, p1);

      if (blk1->stamp != 0xffff) break;

      if (((i32) blk->nu + (i32) blk1->nu) >= 0x10000) break;

      rar30_ppm_mem_blk_remove (model, p1);

      blk->nu = (u16) (blk->nu + blk1->nu);
    }
  }

  while (1)
  {
    u32 p = rar30_ppm_mem_blk (model, s0)->next;

    if (p == s0) break;

    rar30_ppm_mem_blk_remove (model, p);

    i32 sz = rar30_ppm_mem_blk (model, p)->nu;

    for ( ; sz > 128; sz -= 128, p += rar30_ppm_u2b (128)) rar30_ppm_insert_node (model, p, RAR30_PPM_N_INDEXES - 1);

    i32 i = model->units2indx[sz - 1];

    if (model->indx2units[i] != sz)
    {
      i--;

      const i32 k = sz - model->indx2units[i];

      rar30_ppm_insert_node (model, p + rar30_ppm_u2b (sz - k), k - 1);
    }

    rar30_ppm_insert_node (model, p, i);
  }
}

// Returns 0 when there is no memory left, as do the other functions that allocate.

static u32 rar30_ppm_alloc_units_rare (rar30_ppm_t *model, const i32 indx)
{
  // The room between the units has run out. From here on a model depends on its size.

  if (model->cut == true) model->tight = true;

  if (model->glue_count == 0)
  {
    model->glue_count = 255;

    rar30_ppm_glue_free_blocks (model);

    if (model->free_list[indx].next != 0) return rar30_ppm_remove_node (model, indx);
  }

  i32 i = indx;

  do
  {
    i++;

    if (i == RAR30_PPM_N_INDEXES)
    {
      model->glue_count--;

      const u32 real_size  = rar30_ppm_u2b (model->indx2units[indx]);
      const i64 fixed_size = (i64) RAR30_PPM_FIXED_UNIT_SIZE * model->indx2units[indx];

      if (((i64) model->fake_units_start - (i64) model->p_text) > fixed_size)
      {
        model->fake_units_start -= (u32) fixed_size;
        model->units_start      -= real_size;

        return model->units_start;
      }

      return 0;
    }
  } while (model->free_list[i].next == 0);

  const u32 ret_val = rar30_ppm_remove_node (model, i);

  rar30_ppm_split_block (model, ret_val, i, indx);

  return ret_val;
}

static u32 rar30_ppm_alloc_units (rar30_ppm_t *model, const i32 nu)
{
  const i32 indx = model->units2indx[nu - 1];

  if (model->free_list[indx].next != 0) return rar30_ppm_remove_node (model, indx);

  const u32 ret_val = model->lo_unit;

  model->lo_unit += rar30_ppm_u2b (model->indx2units[indx]);

  if (model->lo_unit <= model->hi_unit) return ret_val;

  model->lo_unit -= rar30_ppm_u2b (model->indx2units[indx]);

  return rar30_ppm_alloc_units_rare (model, indx);
}

static u32 rar30_ppm_alloc_context (rar30_ppm_t *model)
{
  if (model->hi_unit != model->lo_unit)
  {
    model->hi_unit -= RAR30_PPM_UNIT_SIZE;

    return model->hi_unit;
  }

  if (model->free_list[0].next != 0) return rar30_ppm_remove_node (model, 0);

  return rar30_ppm_alloc_units_rare (model, 0);
}

static u32 rar30_ppm_expand_units (rar30_ppm_t *model, const u32 old_ptr, const i32 old_nu)
{
  const i32 i0 = model->units2indx[old_nu - 1];
  const i32 i1 = model->units2indx[old_nu - 1 + 1];

  if (i0 == i1) return old_ptr;

  const u32 ptr = rar30_ppm_alloc_units (model, old_nu + 1);

  if (ptr != 0)
  {
    memcpy (model->heap_start + ptr, model->heap_start + old_ptr, rar30_ppm_u2b (old_nu));

    rar30_ppm_insert_node (model, old_ptr, i0);
  }

  return ptr;
}

static u32 rar30_ppm_shrink_units (rar30_ppm_t *model, const u32 old_ptr, const i32 old_nu, const i32 new_nu)
{
  const i32 i0 = model->units2indx[old_nu - 1];
  const i32 i1 = model->units2indx[new_nu - 1];

  if (i0 == i1) return old_ptr;

  if (model->free_list[i1].next != 0)
  {
    const u32 ptr = rar30_ppm_remove_node (model, i1);

    memcpy (model->heap_start + ptr, model->heap_start + old_ptr, rar30_ppm_u2b (new_nu));

    rar30_ppm_insert_node (model, old_ptr, i0);

    return ptr;
  }

  rar30_ppm_split_block (model, old_ptr, i0, i1);

  return old_ptr;
}

static void rar30_ppm_free_units (rar30_ppm_t *model, const u32 ptr, const i32 old_nu)
{
  rar30_ppm_insert_node (model, ptr, model->units2indx[old_nu - 1]);
}

// ---- model.cpp: model description and decoding routines ----

static void rar30_ppm_see2_init (rar30_ppm_see2_t *see2, const i32 init_val)
{
  see2->shift = RAR30_PPM_PERIOD_BITS - 4;
  see2->summ  = (u16) (init_val << see2->shift);
  see2->count = 4;
}

static u32 rar30_ppm_see2_get_mean (rar30_ppm_see2_t *see2)
{
  const u32 ret_val = (u32) see2->summ >> see2->shift;

  see2->summ = (u16) (see2->summ - ret_val);

  return ret_val + ((ret_val == 0) ? 1 : 0);
}

static void rar30_ppm_see2_update (rar30_ppm_see2_t *see2)
{
  if (see2->shift >= RAR30_PPM_PERIOD_BITS) return;

  see2->count--;

  if (see2->count != 0) return;

  see2->summ = (u16) (see2->summ + see2->summ);

  see2->count = (u8) (3 << see2->shift);

  see2->shift++;
}

static void rar30_ppm_state_swap (rar30_ppm_state_t *t1, rar30_ppm_state_t *t2)
{
  const rar30_ppm_state_t tmp = *t1;

  *t1 = *t2;
  *t2 = tmp;
}

static u32 rar30_ppm_create_child (rar30_ppm_t *model, const u32 parent, rar30_ppm_state_t *p_stats, const rar30_ppm_state_t *first_state)
{
  const u32 pc_ref = rar30_ppm_alloc_context (model);

  if (pc_ref != 0)
  {
    rar30_ppm_context_t *pc = rar30_ppm_context (model, pc_ref);

    pc->num_stats   = 1;
    pc->m.one_state = *first_state;
    pc->suffix      = parent;

    rar30_ppm_set_successor (p_stats, pc_ref);
  }

  return pc_ref;
}

static void rar30_ppm_restart_model_rare (rar30_ppm_t *model)
{
  static const u16 init_bin_esc[] = { 0x3cdd, 0x1f3f, 0x59bf, 0x48f3, 0x64a1, 0x5abc, 0x6632, 0x6051 };

  memset (model->char_mask, 0, sizeof (model->char_mask));

  rar30_ppm_init_sub_allocator (model);

  model->init_rl = -((model->max_order < 12) ? model->max_order : 12) - 1;

  // The smallest model has room for both of these, so neither can fail.

  model->min_context = rar30_ppm_alloc_context (model);
  model->max_context = model->min_context;

  rar30_ppm_context_t *min_context = rar30_ppm_context (model, model->min_context);

  min_context->suffix = 0;

  model->order_fall = model->max_order;

  min_context->num_stats     = 256;
  min_context->m.u.summ_freq = 256 + 1;

  const u32 stats_ref = rar30_ppm_alloc_units (model, 256 / 2);

  rar30_ppm_set_stats (min_context, stats_ref);

  rar30_ppm_state_t *stats = rar30_ppm_state (model, stats_ref);

  model->found_state = stats;

  model->run_length   = model->init_rl;
  model->prev_success = 0;

  for (i32 i = 0; i < 256; i++)
  {
    stats[i].symbol = (u8) i;
    stats[i].freq   = 1;

    rar30_ppm_set_successor (&stats[i], 0);
  }

  // UnRAR fills the estimators in here at every start. A hook thread starts a model for one
  // candidate in four, and most of those streams end within a few hundred symbols, so the filling
  // is done once and its result copied.

  rar30_ppm_heap_t *heap = model->heap;

  if (heap->start_ready == false)
  {
    for (i32 i = 0; i < 128; i++)
    {
      for (i32 k = 0; k < 8; k++)
      {
        for (i32 m = 0; m < 64; m += 8) heap->bin_summ[i][k + m] = (u16) (RAR30_PPM_BIN_SCALE - (init_bin_esc[k] / (i + 2)));
      }
    }

    for (i32 i = 0; i < 25; i++)
    {
      for (i32 k = 0; k < 16; k++) rar30_ppm_see2_init (&heap->see2_cont[i][k], (5 * i) + 10);
    }

    heap->start_ready = true;
  }

  memcpy (model->bin_summ,  heap->bin_summ,  sizeof (model->bin_summ));
  memcpy (model->see2_cont, heap->see2_cont, sizeof (model->see2_cont));
}

static void rar30_ppm_start_model_rare (rar30_ppm_t *model, const i32 max_order)
{
  model->esc_count = 1;

  model->max_order = max_order;

  rar30_ppm_restart_model_rare (model);

  model->ns2bsindx[0] = 2 * 0;
  model->ns2bsindx[1] = 2 * 1;

  memset (model->ns2bsindx +  2, 2 * 2, 9);
  memset (model->ns2bsindx + 11, 2 * 3, 256 - 11);

  i32 i = 0;

  for (i = 0; i < 3; i++) model->ns2indx[i] = (u8) i;

  i32 m    = i;
  i32 k    = 1;
  i32 step = 1;

  for ( ; i < 256; i++)
  {
    model->ns2indx[i] = (u8) m;

    k--;

    if (k == 0)
    {
      step++;

      k = step;

      m++;
    }
  }

  memset (model->hb2flag,           0, 0x40);
  memset (model->hb2flag + 0x40, 0x08, 0x100 - 0x40);

  model->dummy_see2_cont.shift = RAR30_PPM_PERIOD_BITS;
}

static void rar30_ppm_rescale (rar30_ppm_t *model, rar30_ppm_context_t *pc)
{
  const i32 old_ns = pc->num_stats;

  i32 i = pc->num_stats - 1;

  rar30_ppm_state_t *stats = rar30_ppm_stats (model, pc);

  rar30_ppm_state_t *p;

  for (p = model->found_state; p != stats; p--) rar30_ppm_state_swap (&p[0], &p[-1]);

  stats->freq = (u8) (stats->freq + 4);

  pc->m.u.summ_freq = (u16) (pc->m.u.summ_freq + 4);

  i32 esc_freq = pc->m.u.summ_freq - p->freq;

  const i32 adder = (model->order_fall != 0) ? 1 : 0;

  p->freq = (u8) ((p->freq + adder) >> 1);

  pc->m.u.summ_freq = p->freq;

  do
  {
    p++;

    esc_freq -= p->freq;

    p->freq = (u8) ((p->freq + adder) >> 1);

    pc->m.u.summ_freq = (u16) (pc->m.u.summ_freq + p->freq);

    if (p[0].freq > p[-1].freq)
    {
      rar30_ppm_state_t *p1 = p;

      const rar30_ppm_state_t tmp = *p1;

      do
      {
        p1[0] = p1[-1];

        p1--;
      } while ((p1 != stats) && (tmp.freq > p1[-1].freq));

      *p1 = tmp;
    }

    i--;
  } while (i != 0);

  if (p->freq == 0)
  {
    do
    {
      i++;

      p--;
    } while (p->freq == 0);

    esc_freq += i;

    pc->num_stats = (u16) (pc->num_stats - i);

    if (pc->num_stats == 1)
    {
      rar30_ppm_state_t tmp = *stats;

      do
      {
        tmp.freq = (u8) (tmp.freq - (tmp.freq >> 1));

        esc_freq >>= 1;
      } while (esc_freq > 1);

      rar30_ppm_free_units (model, rar30_ppm_stats_ref (pc), (old_ns + 1) >> 1);

      pc->m.one_state = tmp;

      model->found_state = &pc->m.one_state;

      return;
    }
  }

  esc_freq -= esc_freq >> 1;

  pc->m.u.summ_freq = (u16) (pc->m.u.summ_freq + esc_freq);

  const i32 n0 = (old_ns + 1) >> 1;
  const i32 n1 = (pc->num_stats + 1) >> 1;

  if (n0 != n1) rar30_ppm_set_stats (pc, rar30_ppm_shrink_units (model, rar30_ppm_stats_ref (pc), n0, n1));

  model->found_state = rar30_ppm_stats (model, pc);
}

// Returns 0 when there is no memory left for the new contexts.

static u32 rar30_ppm_create_successors (rar30_ppm_t *model, const bool skip, rar30_ppm_state_t *p1)
{
  rar30_ppm_state_t up_state;

  u32 pc_ref = model->min_context;

  rar30_ppm_context_t *pc = rar30_ppm_context (model, pc_ref);

  const u32 up_branch = rar30_ppm_successor (model->found_state);

  rar30_ppm_state_t  *p = NULL;
  rar30_ppm_state_t  *ps[RAR30_PPM_MAX_O];
  rar30_ppm_state_t **pps = ps;

  if (skip == false)
  {
    *pps++ = model->found_state;

    if (pc->suffix == 0) goto NO_LOOP;
  }

  if (p1 != NULL)
  {
    p = p1;

    pc_ref = pc->suffix;

    pc = rar30_ppm_context (model, pc_ref);

    goto LOOP_ENTRY;
  }

  do
  {
    pc_ref = pc->suffix;

    pc = rar30_ppm_context (model, pc_ref);

    if (pc->num_stats != 1)
    {
      p = rar30_ppm_stats (model, pc);

      if (p->symbol != model->found_state->symbol)
      {
        do
        {
          p++;
        } while (p->symbol != model->found_state->symbol);
      }
    }
    else
    {
      p = &pc->m.one_state;
    }

    LOOP_ENTRY:

    if (rar30_ppm_successor (p) != up_branch)
    {
      pc_ref = rar30_ppm_successor (p);

      pc = rar30_ppm_context (model, pc_ref);

      break;
    }

    // The order a stream may ask for does not exceed MAX_O, so this is for extra safety. See
    // CVE-2017-17969.

    if (pps >= ps + RAR30_PPM_MAX_O) return 0;

    *pps++ = p;
  } while (pc->suffix != 0);

  NO_LOOP:

  if (pps == ps) return pc_ref;

  up_state.symbol = model->heap_start[up_branch];

  rar30_ppm_set_successor (&up_state, up_branch + 1);

  if (pc->num_stats != 1)
  {
    if (pc_ref <= model->p_text) return 0;

    p = rar30_ppm_stats (model, pc);

    if (p->symbol != up_state.symbol)
    {
      do
      {
        p++;
      } while (p->symbol != up_state.symbol);
    }

    const u32 cf = (u32) p->freq - 1;
    const u32 s0 = (u32) pc->m.u.summ_freq - pc->num_stats - cf;

    up_state.freq = (u8) (1 + (((2 * cf) <= s0) ? (((5 * cf) > s0) ? 1 : 0) : (((2 * cf) + (3 * s0) - 1) / (2 * s0))));
  }
  else
  {
    up_state.freq = pc->m.one_state.freq;
  }

  do
  {
    pps--;

    pc_ref = rar30_ppm_create_child (model, pc_ref, *pps, &up_state);

    if (pc_ref == 0) return 0;
  } while (pps != ps);

  return pc_ref;
}

static void rar30_ppm_update_model (rar30_ppm_t *model)
{
  rar30_ppm_state_t fs = *model->found_state;

  rar30_ppm_state_t *p = NULL;

  rar30_ppm_context_t *min_context = rar30_ppm_context (model, model->min_context);

  u32 successor = 0;

  if ((fs.freq < (RAR30_PPM_MAX_FREQ / 4)) && (min_context->suffix != 0))
  {
    rar30_ppm_context_t *pc = rar30_ppm_context (model, min_context->suffix);

    if (pc->num_stats != 1)
    {
      p = rar30_ppm_stats (model, pc);

      if (p->symbol != fs.symbol)
      {
        do
        {
          p++;
        } while (p->symbol != fs.symbol);

        if (p[0].freq >= p[-1].freq)
        {
          rar30_ppm_state_swap (&p[0], &p[-1]);

          p--;
        }
      }

      if (p->freq < (RAR30_PPM_MAX_FREQ - 9))
      {
        p->freq = (u8) (p->freq + 2);

        pc->m.u.summ_freq = (u16) (pc->m.u.summ_freq + 2);
      }
    }
    else
    {
      p = &pc->m.one_state;

      p->freq = (u8) (p->freq + ((p->freq < 32) ? 1 : 0));
    }
  }

  if (model->order_fall == 0)
  {
    const u32 created = rar30_ppm_create_successors (model, true, p);

    rar30_ppm_set_successor (model->found_state, created);

    model->min_context = created;
    model->max_context = created;

    if (created == 0) goto RESTART_MODEL;

    return;
  }

  model->heap_start[model->p_text] = fs.symbol;

  model->p_text++;

  successor = model->p_text;

  if (model->p_text >= model->fake_units_start)
  {
    // The room for text has run out, which also depends on the size of the model.

    if (model->cut == true) model->tight = true;

    goto RESTART_MODEL;
  }

  if (rar30_ppm_successor (&fs) != 0)
  {
    if (rar30_ppm_successor (&fs) <= model->p_text)
    {
      const u32 created = rar30_ppm_create_successors (model, false, p);

      rar30_ppm_set_successor (&fs, created);

      if (created == 0) goto RESTART_MODEL;
    }

    model->order_fall--;

    if (model->order_fall == 0)
    {
      successor = rar30_ppm_successor (&fs);

      model->p_text -= (model->max_context != model->min_context) ? 1 : 0;
    }
  }
  else
  {
    rar30_ppm_set_successor (model->found_state, successor);

    rar30_ppm_set_successor (&fs, model->min_context);
  }

  const u32 ns = min_context->num_stats;
  const u32 s0 = (u32) min_context->m.u.summ_freq - ns - ((u32) fs.freq - 1);

  for (u32 pc_ref = model->max_context; pc_ref != model->min_context; )
  {
    rar30_ppm_context_t *pc = rar30_ppm_context (model, pc_ref);

    u32 ns1 = pc->num_stats;

    if (ns1 != 1)
    {
      if ((ns1 & 1) == 0)
      {
        const u32 expanded = rar30_ppm_expand_units (model, rar30_ppm_stats_ref (pc), (i32) (ns1 >> 1));

        rar30_ppm_set_stats (pc, expanded);

        if (expanded == 0) goto RESTART_MODEL;
      }

      pc->m.u.summ_freq = (u16) (pc->m.u.summ_freq + (((2 * ns1) < ns) ? 1 : 0) + (2 * ((((4 * ns1) <= ns) ? 1 : 0) & ((pc->m.u.summ_freq <= (8 * ns1)) ? 1 : 0))));
    }
    else
    {
      const u32 allocated = rar30_ppm_alloc_units (model, 1);

      if (allocated == 0) goto RESTART_MODEL;

      p = rar30_ppm_state (model, allocated);

      *p = pc->m.one_state;

      rar30_ppm_set_stats (pc, allocated);

      if (p->freq < ((RAR30_PPM_MAX_FREQ / 4) - 1))
      {
        p->freq = (u8) (p->freq + p->freq);
      }
      else
      {
        p->freq = RAR30_PPM_MAX_FREQ - 4;
      }

      pc->m.u.summ_freq = (u16) (p->freq + model->init_esc + ((ns > 3) ? 1 : 0));
    }

    u32 cf = 2 * (u32) fs.freq * ((u32) pc->m.u.summ_freq + 6);

    const u32 sf = s0 + pc->m.u.summ_freq;

    if (cf < (6 * sf))
    {
      cf = 1 + ((cf > sf) ? 1 : 0) + ((cf >= (4 * sf)) ? 1 : 0);

      pc->m.u.summ_freq = (u16) (pc->m.u.summ_freq + 3);
    }
    else
    {
      cf = 4 + ((cf >= (9 * sf)) ? 1 : 0) + ((cf >= (12 * sf)) ? 1 : 0) + ((cf >= (15 * sf)) ? 1 : 0);

      pc->m.u.summ_freq = (u16) (pc->m.u.summ_freq + cf);
    }

    p = rar30_ppm_stats (model, pc) + ns1;

    rar30_ppm_set_successor (p, successor);

    p->symbol = fs.symbol;
    p->freq   = (u8) cf;

    ns1++;

    pc->num_stats = (u16) ns1;

    pc_ref = pc->suffix;
  }

  model->max_context = rar30_ppm_successor (&fs);
  model->min_context = rar30_ppm_successor (&fs);

  return;

  RESTART_MODEL:

  rar30_ppm_restart_model_rare (model);

  model->esc_count = 0;
}

// Tabulated escapes for exponential symbol distribution

static const u8 rar30_ppm_exp_escape[16] = { 25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2 };

#define RAR30_PPM_GET_MEAN(summ,shift,round) (((summ) + (1 << ((shift) - (round)))) >> (shift))

static void rar30_ppm_decode_bin_symbol (rar30_ppm_t *model, rar30_ppm_context_t *pc)
{
  rar30_ppm_state_t *rs = &pc->m.one_state;

  model->hi_bits_flag = model->hb2flag[model->found_state->symbol];

  const rar30_ppm_context_t *suffix = rar30_ppm_context (model, pc->suffix);

  u16 *bs = &model->bin_summ[rs->freq - 1][model->prev_success + model->ns2bsindx[suffix->num_stats - 1] + model->hi_bits_flag + (2 * model->hb2flag[rs->symbol]) + ((model->run_length >> 26) & 0x20)];

  if (rar30_ppm_get_current_shift_count (model, RAR30_PPM_TOT_BITS) < *bs)
  {
    model->found_state = rs;

    rs->freq = (u8) (rs->freq + ((rs->freq < 128) ? 1 : 0));

    model->low_count  = 0;
    model->high_count = *bs;

    *bs = (u16) (*bs + RAR30_PPM_INTERVAL - RAR30_PPM_GET_MEAN (*bs, RAR30_PPM_PERIOD_BITS, 2));

    model->prev_success = 1;

    model->run_length++;
  }
  else
  {
    model->low_count = *bs;

    *bs = (u16) (*bs - RAR30_PPM_GET_MEAN (*bs, RAR30_PPM_PERIOD_BITS, 2));

    model->high_count = RAR30_PPM_BIN_SCALE;

    model->init_esc = rar30_ppm_exp_escape[*bs >> 10];

    model->num_masked = 1;

    model->char_mask[rs->symbol] = model->esc_count;

    model->prev_success = 0;

    model->found_state = NULL;
  }
}

static void rar30_ppm_update1 (rar30_ppm_t *model, rar30_ppm_context_t *pc, rar30_ppm_state_t *p)
{
  model->found_state = p;

  p->freq = (u8) (p->freq + 4);

  pc->m.u.summ_freq = (u16) (pc->m.u.summ_freq + 4);

  if (p[0].freq > p[-1].freq)
  {
    rar30_ppm_state_swap (&p[0], &p[-1]);

    p--;

    model->found_state = p;

    if (p->freq > RAR30_PPM_MAX_FREQ) rar30_ppm_rescale (model, pc);
  }
}

static bool rar30_ppm_decode_symbol1 (rar30_ppm_t *model, rar30_ppm_context_t *pc)
{
  model->scale = pc->m.u.summ_freq;

  rar30_ppm_state_t *p = rar30_ppm_stats (model, pc);

  const i32 count = rar30_ppm_get_current_count (model);

  if (count >= (i32) model->scale) return false;

  i32 hi_cnt = p->freq;

  if (count < hi_cnt)
  {
    model->high_count = (u32) hi_cnt;

    model->prev_success = ((2 * model->high_count) > model->scale) ? 1 : 0;

    model->run_length += model->prev_success;

    hi_cnt += 4;

    model->found_state = p;

    p->freq = (u8) hi_cnt;

    pc->m.u.summ_freq = (u16) (pc->m.u.summ_freq + 4);

    if (hi_cnt > RAR30_PPM_MAX_FREQ) rar30_ppm_rescale (model, pc);

    model->low_count = 0;

    return true;
  }

  if (model->found_state == NULL) return false;

  model->prev_success = 0;

  i32 i = pc->num_stats - 1;

  while (1)
  {
    p++;

    hi_cnt += p->freq;

    if (hi_cnt > count) break;

    i--;

    if (i == 0)
    {
      model->hi_bits_flag = model->hb2flag[model->found_state->symbol];

      model->low_count = (u32) hi_cnt;

      model->char_mask[p->symbol] = model->esc_count;

      model->num_masked = pc->num_stats;

      i = model->num_masked - 1;

      model->found_state = NULL;

      do
      {
        p--;

        model->char_mask[p->symbol] = model->esc_count;

        i--;
      } while (i != 0);

      model->high_count = model->scale;

      return true;
    }
  }

  model->high_count = (u32) hi_cnt;
  model->low_count  = (u32) hi_cnt - p->freq;

  rar30_ppm_update1 (model, pc, p);

  return true;
}

static void rar30_ppm_update2 (rar30_ppm_t *model, rar30_ppm_context_t *pc, rar30_ppm_state_t *p)
{
  model->found_state = p;

  p->freq = (u8) (p->freq + 4);

  pc->m.u.summ_freq = (u16) (pc->m.u.summ_freq + 4);

  if (p->freq > RAR30_PPM_MAX_FREQ) rar30_ppm_rescale (model, pc);

  model->esc_count++;

  model->run_length = model->init_rl;
}

static rar30_ppm_see2_t *rar30_ppm_make_esc_freq2 (rar30_ppm_t *model, const rar30_ppm_context_t *pc, const i32 diff)
{
  if (pc->num_stats != 256)
  {
    const rar30_ppm_context_t *suffix = rar30_ppm_context (model, pc->suffix);

    rar30_ppm_see2_t *psee2c = model->see2_cont[model->ns2indx[diff - 1]]
                             + ((diff < (suffix->num_stats - pc->num_stats)) ? 1 : 0)
                             + (2 * ((pc->m.u.summ_freq < (11 * pc->num_stats)) ? 1 : 0))
                             + (4 * ((model->num_masked > diff) ? 1 : 0))
                             + model->hi_bits_flag;

    model->scale = rar30_ppm_see2_get_mean (psee2c);

    return psee2c;
  }

  model->scale = 1;

  return &model->dummy_see2_cont;
}

static bool rar30_ppm_decode_symbol2 (rar30_ppm_t *model, rar30_ppm_context_t *pc)
{
  if (model->num_masked > pc->num_stats) return false;

  i32 i = pc->num_stats - model->num_masked;

  rar30_ppm_see2_t *psee2c = rar30_ppm_make_esc_freq2 (model, pc, i);

  rar30_ppm_state_t  *ps[256];
  rar30_ppm_state_t **pps = ps;

  rar30_ppm_state_t *stats = rar30_ppm_stats (model, pc);

  rar30_ppm_state_t *p = stats - 1;

  i32 hi_cnt = 0;

  do
  {
    do
    {
      p++;

      // Not past the states of this context.

      if (p >= stats + pc->num_stats) return false;
    } while (model->char_mask[p->symbol] == model->esc_count);

    hi_cnt += p->freq;

    if (pps >= ps + 256) return false;

    *pps++ = p;

    i--;
  } while (i != 0);

  model->scale += (u32) hi_cnt;

  const i32 count = rar30_ppm_get_current_count (model);

  if (count >= (i32) model->scale) return false;

  pps = ps;

  p = *pps;

  if (count < hi_cnt)
  {
    hi_cnt = 0;

    while (1)
    {
      hi_cnt += p->freq;

      if (hi_cnt > count) break;

      pps++;

      if (pps >= ps + 256) return false;

      p = *pps;
    }

    model->high_count = (u32) hi_cnt;
    model->low_count  = (u32) hi_cnt - p->freq;

    rar30_ppm_see2_update (psee2c);

    rar30_ppm_update2 (model, pc, p);
  }
  else
  {
    model->low_count  = (u32) hi_cnt;
    model->high_count = model->scale;

    i = pc->num_stats - model->num_masked;

    do
    {
      if (pps >= ps + 256) return false;

      model->char_mask[(*pps)->symbol] = model->esc_count;

      pps++;

      i--;
    } while (i != 0);

    psee2c->summ = (u16) (psee2c->summ + model->scale);

    model->num_masked = pc->num_stats;
  }

  return true;
}

static void rar30_ppm_clear_mask (rar30_ppm_t *model)
{
  model->esc_count = 1;

  memset (model->char_mask, 0, sizeof (model->char_mask));
}

// Reads the head of a PPM block and, when the block asks for it, starts a new model. Returns false
// for a block that cannot be decoded: one that continues a model where there is none, or one that
// asks for an order of 1.

static bool rar30_ppm_decode_init (rar30_ppm_t *model, rar30_ppm_heap_t *heap, rar30_ctx_t *unpack_read, u32 *esc_char)
{
  i32 max_order = rar30_get_char (unpack_read);

  const bool reset = ((max_order & 0x20) != 0);

  u32 max_mb = 0;

  if (reset == true)
  {
    max_mb = rar30_get_char (unpack_read);
  }
  else
  {
    if (model->sub_allocator_size == 0) return false;
  }

  if ((max_order & 0x40) != 0) *esc_char = rar30_get_char (unpack_read);

  rar30_ppm_init_decoder (model, unpack_read);

  if (reset == true)
  {
    max_order = (max_order & 0x1f) + 1;

    if (max_order > 16) max_order = 16 + ((max_order - 16) * 3);

    if (max_order == 1)
    {
      model->sub_allocator_size = 0;

      return false;
    }

    if (rar30_ppm_start_sub_allocator (model, heap, max_mb + 1) == false)
    {
      model->sub_allocator_size = 0;

      return false;
    }

    rar30_ppm_start_model_rare (model, max_order);
  }

  const bool started = (model->min_context != 0);

  return started;
}

// The next byte of the block, or -1 for a stream that is damaged.

static i32 rar30_ppm_decode_char (rar30_ppm_t *model)
{
  if ((model->min_context <= model->p_text) || (model->min_context > model->heap_end)) return -1;

  rar30_ppm_context_t *min_context = rar30_ppm_context (model, model->min_context);

  if (min_context->num_stats != 1)
  {
    const u32 stats_ref = rar30_ppm_stats_ref (min_context);

    if ((stats_ref <= model->p_text) || (stats_ref > model->heap_end)) return -1;

    if (rar30_ppm_decode_symbol1 (model, min_context) == false) return -1;
  }
  else
  {
    rar30_ppm_decode_bin_symbol (model, min_context);
  }

  rar30_ppm_decode (model);

  while (model->found_state == NULL)
  {
    rar30_ppm_ari_dec_normalize (model);

    do
    {
      model->order_fall++;

      model->min_context = min_context->suffix;

      if ((model->min_context <= model->p_text) || (model->min_context > model->heap_end)) return -1;

      min_context = rar30_ppm_context (model, model->min_context);
    } while (min_context->num_stats == model->num_masked);

    if (rar30_ppm_decode_symbol2 (model, min_context) == false) return -1;

    rar30_ppm_decode (model);
  }

  const i32 symbol = model->found_state->symbol;

  if ((model->order_fall == 0) && (rar30_ppm_successor (model->found_state) > model->p_text))
  {
    model->min_context = rar30_ppm_successor (model->found_state);
    model->max_context = model->min_context;
  }
  else
  {
    rar30_ppm_update_model (model);

    if (model->esc_count == 0) rar30_ppm_clear_mask (model);
  }

  rar30_ppm_ari_dec_normalize (model);

  return symbol;
}
