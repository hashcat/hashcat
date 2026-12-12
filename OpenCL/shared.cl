/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_shared.h)
#endif

DECLSPEC void gpu_decompress_entry (GLOBAL_AS pw_idx_t *pws_idx, GLOBAL_AS u32 *pws_comp, PRIVATE_AS pw_t *buf, const u64 gid)
{
  const u32 off = pws_idx[gid].off;
  const u32 cnt = pws_idx[gid].cnt;
  const u32 len = pws_idx[gid].len;

  pw_t pw;

  pw.i[ 0] = 0;
  pw.i[ 1] = 0;
  pw.i[ 2] = 0;
  pw.i[ 3] = 0;
  pw.i[ 4] = 0;
  pw.i[ 5] = 0;
  pw.i[ 6] = 0;
  pw.i[ 7] = 0;
  pw.i[ 8] = 0;
  pw.i[ 9] = 0;
  pw.i[10] = 0;
  pw.i[11] = 0;
  pw.i[12] = 0;
  pw.i[13] = 0;
  pw.i[14] = 0;
  pw.i[15] = 0;
  pw.i[16] = 0;
  pw.i[17] = 0;
  pw.i[18] = 0;
  pw.i[19] = 0;
  pw.i[20] = 0;
  pw.i[21] = 0;
  pw.i[22] = 0;
  pw.i[23] = 0;
  pw.i[24] = 0;
  pw.i[25] = 0;
  pw.i[26] = 0;
  pw.i[27] = 0;
  pw.i[28] = 0;
  pw.i[29] = 0;
  pw.i[30] = 0;
  pw.i[31] = 0;
  pw.i[32] = 0;
  pw.i[33] = 0;
  pw.i[34] = 0;
  pw.i[35] = 0;
  pw.i[36] = 0;
  pw.i[37] = 0;
  pw.i[38] = 0;
  pw.i[39] = 0;
  pw.i[40] = 0;
  pw.i[41] = 0;
  pw.i[42] = 0;
  pw.i[43] = 0;
  pw.i[44] = 0;
  pw.i[45] = 0;
  pw.i[46] = 0;
  pw.i[47] = 0;
  pw.i[48] = 0;
  pw.i[49] = 0;
  pw.i[50] = 0;
  pw.i[51] = 0;
  pw.i[52] = 0;
  pw.i[53] = 0;
  pw.i[54] = 0;
  pw.i[55] = 0;
  pw.i[56] = 0;
  pw.i[57] = 0;
  pw.i[58] = 0;
  pw.i[59] = 0;
  pw.i[60] = 0;
  pw.i[61] = 0;
  pw.i[62] = 0;
  pw.i[63] = 0;

  pw.pw_len = len;

  for (u32 i = 0, j = off; i < cnt; i++, j++)
  {
    pw.i[i] = pws_comp[j];
  }

  *buf = pw;
}

KERNEL_FQ KERNEL_FA void gpu_decompress (KERN_ATTR_GPU_DECOMPRESS)
{
  const u64 gid = get_global_id (0);

  if (gid >= gid_max) return;

  pw_t pw;

  gpu_decompress_entry (pws_idx, pws_comp, &pw, gid);

  pws_buf[gid] = pw;
}

// hcwl: decode a batch of front-coded wordlist container blocks into pw_t. One thread per staged block.
// The three pw_idx fields are repurposed: off = this block's byte offset into the staged stream
// (pws_comp), cnt = words in the block, len = the staged word index of the block's first word (words
// numbered from the first staged block). gid_max = staged block count.
//
// A device is assigned the word window [emit_lo, emit_lo + emit_cnt) within the staged set. Every block
// is decoded in full to carry the front-coding prefix chain, but a word is written to pws_buf only when
// it falls inside that window, so an edge block shared with the neighbouring device is re-decoded but
// never emitted twice. Output pw_t land at pws_buf[staged_index - emit_lo].
//
// Packed encoding only (the compiler default): one control byte (lcp<<4)|slen when both < 15, else 0xFF
// then lcp and slen bytes, then slen suffix bytes. Mirrors include/hcwl_format.h. This is the simple
// strided decode; a coalesced-write variant is the throughput optimization.

KERNEL_FQ KERNEL_FA void gpu_decompress_fc (KERN_ATTR_GPU_DECOMPRESS_FC)
{
  const u64 block = get_global_id (0);

  if (block >= gid_max) return;

  GLOBAL_AS const u8 *stream = (GLOBAL_AS const u8 *) pws_comp;

  u32 off   = pws_idx[block].off;
  u32 cnt   = pws_idx[block].cnt;
  u32 wbase = pws_idx[block].len;

  u8  prev[256];
  u32 prevlen = 0;

  for (u32 w = 0; w < cnt; w++)
  {
    // The .hcwl container is untrusted (the feed validates only the envelope, not the stream body), so
    // decode defensively, exactly as the host decoder hcwl_decode_word does: read control bytes only within
    // the stream, clamp lcp to the previous word's length so the prefix copy reads only decoded bytes,
    // advance off by the suffix the stream carries (keeping the cursor aligned for the next word), and clamp
    // the copy into the fixed cur[]/prev[] buffers separately.

    if (off >= comp_bytes) break;

    const u32 c = stream[off + 0];

    u32 lcp;
    u32 slen;

    if (c == 0xFF)
    {
      if ((comp_bytes - off) < 3) break;

      lcp  = stream[off + 1];
      slen = stream[off + 2];
      off += 3;
    }
    else
    {
      lcp  = c >> 4;
      slen = c & 0x0F;
      off += 1;
    }

    if (lcp  > prevlen)            lcp  = prevlen;                  // no stale/uninitialized prev read
    if (slen > (comp_bytes - off)) slen = (u32) (comp_bytes - off); // stream clamp; off advances by this

    u32 slen_cpy = slen;

    if (slen_cpy > 255 - lcp) slen_cpy = 255 - lcp;                 // cur[]/prev[] buffer clamp (copy only)

    u8 cur[256];

    for (u32 i = 0; i < lcp;      i++) cur[i]       = prev[i];
    for (u32 i = 0; i < slen_cpy; i++) cur[lcp + i] = stream[off + i];

    off += slen;   // advance by the stream suffix, keeping the cursor aligned for the next word

    const u32 pw_len = lcp + slen_cpy;

    for (u32 i = 0; i < pw_len; i++) prev[i] = cur[i];

    prevlen = pw_len;

    const u64 staged = (u64) wbase + w;

    if ((staged < emit_lo) || (staged >= (emit_lo + emit_cnt))) continue;

    const u64 out = staged - emit_lo;

    // A word longer than the hash mode's pw_max is not a valid candidate; the host feed rejects it, and an
    // optimized kernel reads pw_len into fixed buffers. The bulk gate keeps honest containers off this path,
    // so this clamp only guards a header that understated its longest word. The front-coding chain above
    // kept the full length; only the emitted candidate is capped.

    u32 emit_len = pw_len;

    if (emit_len > pw_max) emit_len = (u32) pw_max;

    pw_t pw;

    for (u32 i = 0; i < 64; i++) pw.i[i] = 0;

    for (u32 i = 0; i < emit_len; i++) pw.i[i / 4] |= ((u32) cur[i]) << ((i & 3) * 8);

    pw.pw_len = emit_len;

    pws_buf[out] = pw;
  }
}

// hcwl: coalesced-write front-coded decode (the throughput path). One workgroup is one warp of FCWL_WS
// lanes handling FCWL_WS blocks of FCWL_K words. Phase 1: each lane decodes its block into shared memory.
// Phase 2: the lanes cooperatively write each block's pw_t, one lane per u32 slot, so the stores to a pw_t
// are coalesced across the warp -- the fix for the uncoalesced 256-byte stores that cap the strided kernel.
// Handles blocks of up to FCWL_K words and words no longer than FCWL_MAXW; the dispatcher routes only
// block_size <= FCWL_K (and max_word_len <= FCWL_MAXW) here, larger blocks take the strided kernel. Emits
// only the assigned window, as the strided one does.

KERNEL_FQ KERNEL_FA void gpu_decompress_fc_co (KERN_ATTR_GPU_DECOMPRESS_FC)
{
  // Local memory: s_words[FCWL_WS * FCWL_K * FCWL_MAXW] (32 * 32 * 30 = 30720 B) + s_lens[FCWL_WS * FCWL_K]
  // (1024 B) = 31744 B, under the 32768 B floor hashcat requires of every device (src/backend.c skips a
  // device below that and clamps Apple-AMD GPUs to exactly it). FCWL_MAXW is 30 rather than 32 so the total
  // stays under the floor once s_lens is counted; a block larger than FCWL_K or a word longer than FCWL_MAXW
  // (both gated in src/dispatch.c) takes the strided kernel instead.
  #define FCWL_K    32
  #define FCWL_WS   32
  #define FCWL_MAXW 30

  const u64 lid   = get_local_id (0);
  const u64 wg    = get_group_id (0);
  const u64 block = wg * FCWL_WS + lid;

  LOCAL_VK u8 s_words[FCWL_WS * FCWL_K * FCWL_MAXW];
  LOCAL_VK u8 s_lens [FCWL_WS * FCWL_K];

  for (u32 k = 0; k < FCWL_K; k++) s_lens[lid * FCWL_K + k] = 0;

  if (block < gid_max)
  {
    GLOBAL_AS const u8 *stream = (GLOBAL_AS const u8 *) pws_comp;

    u32 off  = pws_idx[block].off;
    u32 bcnt = pws_idx[block].cnt;

    u8  prev[FCWL_MAXW];
    u32 prevlen = 0;

    for (u32 w = 0; w < bcnt; w++)
    {
      // The .hcwl container is untrusted. The _co kernel is selected only when the header claims
      // max_word_len <= 32, but that header is attacker-settable, so decode defensively as hcwl_decode_word
      // does: clamp lcp to the previous word's length, advance off by the suffix the stream carries (so the
      // cursor stays aligned even if a word overflows the FCWL_MAXW slot), and clamp the copy to the slot.

      if (off >= comp_bytes) break;

      const u32 c = stream[off++];

      u32 lcp;
      u32 slen;

      if (c == 0xFF)
      {
        if ((comp_bytes - off) < 2) break;

        lcp = stream[off++]; slen = stream[off++];
      }
      else { lcp = c >> 4; slen = c & 0x0F; }

      if (lcp  > prevlen)            lcp  = prevlen;                  // no stale/uninitialized prev read
      if (slen > (comp_bytes - off)) slen = (u32) (comp_bytes - off); // stream clamp; off advances by this

      u32 slen_cpy = slen;

      if (slen_cpy > FCWL_MAXW - lcp) slen_cpy = FCWL_MAXW - lcp;     // s_words slot clamp (copy only)

      const u32 sbase = (lid * FCWL_K + w) * FCWL_MAXW;

      for (u32 i = 0; i < lcp;      i++) s_words[sbase + i]       = prev[i];
      for (u32 i = 0; i < slen_cpy; i++) s_words[sbase + lcp + i] = stream[off + i];

      off += slen;   // advance by the stream suffix, keeping the cursor aligned for the next word

      const u32 pw_len = lcp + slen_cpy;

      s_lens[lid * FCWL_K + w] = (u8) pw_len;

      for (u32 i = 0; i < pw_len; i++) prev[i] = s_words[sbase + i];

      prevlen = pw_len;
    }
  }

  SYNC_THREADS ();

  for (u32 blk = 0; blk < FCWL_WS; blk++)
  {
    const u64 gblock = wg * FCWL_WS + blk;

    if (gblock >= gid_max) break;

    const u32 wbase = pws_idx[gblock].len;
    const u32 bcnt  = pws_idx[gblock].cnt;

    for (u32 loc = 0; loc < bcnt; loc++)
    {
      const u64 staged = (u64) wbase + loc;

      if ((staged < emit_lo) || (staged >= (emit_lo + emit_cnt))) continue;

      const u64 out = staged - emit_lo;

      u32 wl = s_lens[blk * FCWL_K + loc];

      if (wl > pw_max) wl = (u32) pw_max;   // match host pw_max; an optimized kernel reads pw_len into fixed buffers

      const u32 sbase = (blk * FCWL_K + loc) * FCWL_MAXW;
      const u32 bo    = (u32) lid * 4;

      u32 v = 0;

      if (bo < wl)
      {
        v = s_words[sbase + bo];
        if (bo + 1 < wl) v |= ((u32) s_words[sbase + bo + 1]) <<  8;
        if (bo + 2 < wl) v |= ((u32) s_words[sbase + bo + 2]) << 16;
        if (bo + 3 < wl) v |= ((u32) s_words[sbase + bo + 3]) << 24;
      }

      pws_buf[out].i[lid]      = v;
      pws_buf[out].i[lid + 32] = 0;

      if (lid == 0) pws_buf[out].pw_len = wl;
    }
  }

  #undef FCWL_K
  #undef FCWL_WS
  #undef FCWL_MAXW
}

KERNEL_FQ KERNEL_FA void gpu_memset (KERN_ATTR_GPU_MEMSET)
{
  const u64 gid = get_global_id (0);

  if (gid >= gid_max) return;

  uint4 r;

  #if   defined IS_NATIVE
  r = value;
  #elif defined IS_OPENCL
  r = (uint4) (value);
  #elif defined IS_CUDA
  r.x = value;
  r.y = value;
  r.z = value;
  r.w = value;
  #elif defined IS_HIP
  r.x = value;
  r.y = value;
  r.z = value;
  r.w = value;
  #elif defined IS_METAL
  r.x = value;
  r.y = value;
  r.z = value;
  r.w = value;
  #endif

  buf[gid] = r;
}

KERNEL_FQ KERNEL_FA void gpu_bzero (KERN_ATTR_GPU_BZERO)
{
  const u64 gid = get_global_id (0);

  if (gid >= gid_max) return;

  uint4 r;

  #if   defined IS_NATIVE
  r = 0;
  #elif defined IS_OPENCL
  r = (uint4) (0);
  #elif defined IS_CUDA
  r.x = 0;
  r.y = 0;
  r.z = 0;
  r.w = 0;
  #elif defined IS_HIP
  r.x = 0;
  r.y = 0;
  r.z = 0;
  r.w = 0;
  #elif defined IS_METAL
  r.x = 0;
  r.y = 0;
  r.z = 0;
  r.w = 0;
  #endif

  buf[gid] = r;
}

KERNEL_FQ KERNEL_FA void gpu_atinit (KERN_ATTR_GPU_ATINIT)
{
  const u64 gid = get_global_id (0);

  if (gid >= gid_max) return;

  const u32 l32 = l32_from_64_S (gid);
  const u32 h32 = h32_from_64_S (gid);

  pw_t pw;

  pw.i[ 0] = 0x5c5c5c5c ^ l32;
  pw.i[ 1] = 0x36363636 ^ h32;
  pw.i[ 2] = 0;
  pw.i[ 3] = 0;
  pw.i[ 4] = 0;
  pw.i[ 5] = 0;
  pw.i[ 6] = 0;
  pw.i[ 7] = 0;
  pw.i[ 8] = 0;
  pw.i[ 9] = 0;
  pw.i[10] = 0;
  pw.i[11] = 0;
  pw.i[12] = 0;
  pw.i[13] = 0;
  pw.i[14] = 0;
  pw.i[15] = 0;
  pw.i[16] = 0;
  pw.i[17] = 0;
  pw.i[18] = 0;
  pw.i[19] = 0;
  pw.i[20] = 0;
  pw.i[21] = 0;
  pw.i[22] = 0;
  pw.i[23] = 0;
  pw.i[24] = 0;
  pw.i[25] = 0;
  pw.i[26] = 0;
  pw.i[27] = 0;
  pw.i[28] = 0;
  pw.i[29] = 0;
  pw.i[30] = 0;
  pw.i[31] = 0;
  pw.i[32] = 0;
  pw.i[33] = 0;
  pw.i[34] = 0;
  pw.i[35] = 0;
  pw.i[36] = 0;
  pw.i[37] = 0;
  pw.i[38] = 0;
  pw.i[39] = 0;
  pw.i[40] = 0;
  pw.i[41] = 0;
  pw.i[42] = 0;
  pw.i[43] = 0;
  pw.i[44] = 0;
  pw.i[45] = 0;
  pw.i[46] = 0;
  pw.i[47] = 0;
  pw.i[48] = 0;
  pw.i[49] = 0;
  pw.i[50] = 0;
  pw.i[51] = 0;
  pw.i[52] = 0;
  pw.i[53] = 0;
  pw.i[54] = 0;
  pw.i[55] = 0;
  pw.i[56] = 0;
  pw.i[57] = 0;
  pw.i[58] = 0;
  pw.i[59] = 0;
  pw.i[60] = 0;
  pw.i[61] = 0;
  pw.i[62] = 0;
  pw.i[63] = 0; // yep that's faster

  //pw.pw_len = 1 + (l32 & 15);
  pw.pw_len = 7; // some algorithms are very sensible on this (example: 12500)

  buf[gid] = pw;
}

KERNEL_FQ KERNEL_FA void gpu_utf8_to_utf16 (KERN_ATTR_GPU_UTF8_TO_UTF16)
{
  const u64 gid = get_global_id (0);

  if (gid >= gid_max) return;

  pw_t pw_in = pws_buf[gid];

  pw_t pw_out;

  for (int i = 0; i < 64; i++) pw_out.i[i] = 0;

  hc_enc_t hc_enc;

  hc_enc_init (&hc_enc);

  // note that this can result in pw_len = -1
  // need to check for pw_len in kernel

  pw_out.pw_len = hc_enc_next (&hc_enc, pw_in.i, pw_in.pw_len, 256, pw_out.i, 256);

  pws_buf[gid] = pw_out;
}
