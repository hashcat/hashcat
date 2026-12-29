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
#include M2S(INCLUDE_PATH/inc_rp_optimized.h)
#include M2S(INCLUDE_PATH/inc_rp_optimized.cl)
#include M2S(INCLUDE_PATH/inc_simd.cl)
#include M2S(INCLUDE_PATH/inc_hash_md4.cl)
#endif

KERNEL_FQ KERNEL_FA void m01000_m04 (KERN_ATTR_RULES ())
{
  /**
   * modifier
   */

  const u64 lid = get_local_id (0);

  /**
   * base
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  u32 pw_buf0[4];
  u32 pw_buf1[4];

  pw_buf0[0] = pws[gid].i[0];
  pw_buf0[1] = pws[gid].i[1];
  pw_buf0[2] = pws[gid].i[2];
  pw_buf0[3] = pws[gid].i[3];
  pw_buf1[0] = pws[gid].i[4];
  pw_buf1[1] = pws[gid].i[5];
  pw_buf1[2] = pws[gid].i[6];
  pw_buf1[3] = pws[gid].i[7];

  const u32 pw_len = pws[gid].pw_len & 63;

  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32x w0[4] = { 0 };
    u32x w1[4] = { 0 };
    u32x w2[4] = { 0 };
    u32x w3[4] = { 0 };

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    append_0x80_2x4_VV (w0, w1, out_len);

    make_utf16le (w1, w2, w3);
    make_utf16le (w0, w0, w1);

    w3[2] = out_len * 8 * 2;
    w3[3] = 0;

    u32x a = MD4M_A;
    u32x b = MD4M_B;
    u32x c = MD4M_C;
    u32x d = MD4M_D;

    MD4_STEP (MD4_Fo, a, b, c, d, w0[0], MD4C00, MD4S00);
    MD4_STEP (MD4_Fo, d, a, b, c, w0[1], MD4C00, MD4S01);
    MD4_STEP (MD4_Fo, c, d, a, b, w0[2], MD4C00, MD4S02);
    MD4_STEP (MD4_Fo, b, c, d, a, w0[3], MD4C00, MD4S03);
    MD4_STEP (MD4_Fo, a, b, c, d, w1[0], MD4C00, MD4S00);
    MD4_STEP (MD4_Fo, d, a, b, c, w1[1], MD4C00, MD4S01);
    MD4_STEP (MD4_Fo, c, d, a, b, w1[2], MD4C00, MD4S02);
    MD4_STEP (MD4_Fo, b, c, d, a, w1[3], MD4C00, MD4S03);
    MD4_STEP (MD4_Fo, a, b, c, d, w2[0], MD4C00, MD4S00);
    MD4_STEP (MD4_Fo, d, a, b, c, w2[1], MD4C00, MD4S01);
    MD4_STEP (MD4_Fo, c, d, a, b, w2[2], MD4C00, MD4S02);
    MD4_STEP (MD4_Fo, b, c, d, a, w2[3], MD4C00, MD4S03);
    MD4_STEP (MD4_Fo, a, b, c, d, w3[0], MD4C00, MD4S00);
    MD4_STEP (MD4_Fo, d, a, b, c, w3[1], MD4C00, MD4S01);
    MD4_STEP (MD4_Fo, c, d, a, b, w3[2], MD4C00, MD4S02);
    MD4_STEP (MD4_Fo, b, c, d, a, w3[3], MD4C00, MD4S03);

    MD4_STEP (MD4_Go, a, b, c, d, w0[0], MD4C01, MD4S10);
    MD4_STEP (MD4_Go, d, a, b, c, w1[0], MD4C01, MD4S11);
    MD4_STEP (MD4_Go, c, d, a, b, w2[0], MD4C01, MD4S12);
    MD4_STEP (MD4_Go, b, c, d, a, w3[0], MD4C01, MD4S13);
    MD4_STEP (MD4_Go, a, b, c, d, w0[1], MD4C01, MD4S10);
    MD4_STEP (MD4_Go, d, a, b, c, w1[1], MD4C01, MD4S11);
    MD4_STEP (MD4_Go, c, d, a, b, w2[1], MD4C01, MD4S12);
    MD4_STEP (MD4_Go, b, c, d, a, w3[1], MD4C01, MD4S13);
    MD4_STEP (MD4_Go, a, b, c, d, w0[2], MD4C01, MD4S10);
    MD4_STEP (MD4_Go, d, a, b, c, w1[2], MD4C01, MD4S11);
    MD4_STEP (MD4_Go, c, d, a, b, w2[2], MD4C01, MD4S12);
    MD4_STEP (MD4_Go, b, c, d, a, w3[2], MD4C01, MD4S13);
    MD4_STEP (MD4_Go, a, b, c, d, w0[3], MD4C01, MD4S10);
    MD4_STEP (MD4_Go, d, a, b, c, w1[3], MD4C01, MD4S11);
    MD4_STEP (MD4_Go, c, d, a, b, w2[3], MD4C01, MD4S12);
    MD4_STEP (MD4_Go, b, c, d, a, w3[3], MD4C01, MD4S13);

    MD4_STEP (MD4_H , a, b, c, d, w0[0], MD4C02, MD4S20);
    MD4_STEP (MD4_H , d, a, b, c, w2[0], MD4C02, MD4S21);
    MD4_STEP (MD4_H , c, d, a, b, w1[0], MD4C02, MD4S22);
    MD4_STEP (MD4_H , b, c, d, a, w3[0], MD4C02, MD4S23);
    MD4_STEP (MD4_H , a, b, c, d, w0[2], MD4C02, MD4S20);
    MD4_STEP (MD4_H , d, a, b, c, w2[2], MD4C02, MD4S21);
    MD4_STEP (MD4_H , c, d, a, b, w1[2], MD4C02, MD4S22);
    MD4_STEP (MD4_H , b, c, d, a, w3[2], MD4C02, MD4S23);
    MD4_STEP (MD4_H , a, b, c, d, w0[1], MD4C02, MD4S20);
    MD4_STEP (MD4_H , d, a, b, c, w2[1], MD4C02, MD4S21);
    MD4_STEP (MD4_H , c, d, a, b, w1[1], MD4C02, MD4S22);
    MD4_STEP (MD4_H , b, c, d, a, w3[1], MD4C02, MD4S23);
    MD4_STEP (MD4_H , a, b, c, d, w0[3], MD4C02, MD4S20);
    MD4_STEP (MD4_H , d, a, b, c, w2[3], MD4C02, MD4S21);
    MD4_STEP (MD4_H , c, d, a, b, w1[3], MD4C02, MD4S22);
    MD4_STEP (MD4_H , b, c, d, a, w3[3], MD4C02, MD4S23);

    COMPARE_M_SIMD (a, d, c, b);
  }
}

KERNEL_FQ KERNEL_FA void m01000_m08 (KERN_ATTR_RULES ())
{
}

KERNEL_FQ KERNEL_FA void m01000_m16 (KERN_ATTR_RULES ())
{
}

KERNEL_FQ KERNEL_FA void m01000_s04 (KERN_ATTR_RULES ())
{
  /**
   * modifier
   */

  const u64 lid = get_local_id (0);

  /**
   * base
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  u32 pw_buf0[4];
  u32 pw_buf1[4];

  pw_buf0[0] = pws[gid].i[0];
  pw_buf0[1] = pws[gid].i[1];
  pw_buf0[2] = pws[gid].i[2];
  pw_buf0[3] = pws[gid].i[3];
  pw_buf1[0] = pws[gid].i[4];
  pw_buf1[1] = pws[gid].i[5];
  pw_buf1[2] = pws[gid].i[6];
  pw_buf1[3] = pws[gid].i[7];

  const u32 pw_len = pws[gid].pw_len & 63;

  /**
   * digest
   */

  const u32 search[4] =
  {
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R0],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R1],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R2],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R3]
  };

  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32x w0[4] = { 0 };
    u32x w1[4] = { 0 };
    u32x w2[4] = { 0 };
    u32x w3[4] = { 0 };

    const u32x out_len = apply_rules_vect_optimized (pw_buf0, pw_buf1, pw_len, rules_buf, il_pos, w0, w1);

    append_0x80_2x4_VV (w0, w1, out_len);

    make_utf16le (w1, w2, w3);
    make_utf16le (w0, w0, w1);

    w3[2] = out_len * 8 * 2;
    w3[3] = 0;

    u32x a = MD4M_A;
    u32x b = MD4M_B;
    u32x c = MD4M_C;
    u32x d = MD4M_D;

    MD4_STEP (MD4_Fo, a, b, c, d, w0[0], MD4C00, MD4S00);
    MD4_STEP (MD4_Fo, d, a, b, c, w0[1], MD4C00, MD4S01);
    MD4_STEP (MD4_Fo, c, d, a, b, w0[2], MD4C00, MD4S02);
    MD4_STEP (MD4_Fo, b, c, d, a, w0[3], MD4C00, MD4S03);
    MD4_STEP (MD4_Fo, a, b, c, d, w1[0], MD4C00, MD4S00);
    MD4_STEP (MD4_Fo, d, a, b, c, w1[1], MD4C00, MD4S01);
    MD4_STEP (MD4_Fo, c, d, a, b, w1[2], MD4C00, MD4S02);
    MD4_STEP (MD4_Fo, b, c, d, a, w1[3], MD4C00, MD4S03);
    MD4_STEP (MD4_Fo, a, b, c, d, w2[0], MD4C00, MD4S00);
    MD4_STEP (MD4_Fo, d, a, b, c, w2[1], MD4C00, MD4S01);
    MD4_STEP (MD4_Fo, c, d, a, b, w2[2], MD4C00, MD4S02);
    MD4_STEP (MD4_Fo, b, c, d, a, w2[3], MD4C00, MD4S03);
    MD4_STEP (MD4_Fo, a, b, c, d, w3[0], MD4C00, MD4S00);
    MD4_STEP (MD4_Fo, d, a, b, c, w3[1], MD4C00, MD4S01);
    MD4_STEP (MD4_Fo, c, d, a, b, w3[2], MD4C00, MD4S02);
    MD4_STEP (MD4_Fo, b, c, d, a, w3[3], MD4C00, MD4S03);

    MD4_STEP (MD4_Go, a, b, c, d, w0[0], MD4C01, MD4S10);
    MD4_STEP (MD4_Go, d, a, b, c, w1[0], MD4C01, MD4S11);
    MD4_STEP (MD4_Go, c, d, a, b, w2[0], MD4C01, MD4S12);
    MD4_STEP (MD4_Go, b, c, d, a, w3[0], MD4C01, MD4S13);
    MD4_STEP (MD4_Go, a, b, c, d, w0[1], MD4C01, MD4S10);
    MD4_STEP (MD4_Go, d, a, b, c, w1[1], MD4C01, MD4S11);
    MD4_STEP (MD4_Go, c, d, a, b, w2[1], MD4C01, MD4S12);
    MD4_STEP (MD4_Go, b, c, d, a, w3[1], MD4C01, MD4S13);
    MD4_STEP (MD4_Go, a, b, c, d, w0[2], MD4C01, MD4S10);
    MD4_STEP (MD4_Go, d, a, b, c, w1[2], MD4C01, MD4S11);
    MD4_STEP (MD4_Go, c, d, a, b, w2[2], MD4C01, MD4S12);
    MD4_STEP (MD4_Go, b, c, d, a, w3[2], MD4C01, MD4S13);
    MD4_STEP (MD4_Go, a, b, c, d, w0[3], MD4C01, MD4S10);
    MD4_STEP (MD4_Go, d, a, b, c, w1[3], MD4C01, MD4S11);
    MD4_STEP (MD4_Go, c, d, a, b, w2[3], MD4C01, MD4S12);
    MD4_STEP (MD4_Go, b, c, d, a, w3[3], MD4C01, MD4S13);

    MD4_STEP (MD4_H , a, b, c, d, w0[0], MD4C02, MD4S20);
    MD4_STEP (MD4_H , d, a, b, c, w2[0], MD4C02, MD4S21);
    MD4_STEP (MD4_H , c, d, a, b, w1[0], MD4C02, MD4S22);
    MD4_STEP (MD4_H , b, c, d, a, w3[0], MD4C02, MD4S23);
    MD4_STEP (MD4_H , a, b, c, d, w0[2], MD4C02, MD4S20);
    MD4_STEP (MD4_H , d, a, b, c, w2[2], MD4C02, MD4S21);
    MD4_STEP (MD4_H , c, d, a, b, w1[2], MD4C02, MD4S22);
    MD4_STEP (MD4_H , b, c, d, a, w3[2], MD4C02, MD4S23);
    MD4_STEP (MD4_H , a, b, c, d, w0[1], MD4C02, MD4S20);
    MD4_STEP (MD4_H , d, a, b, c, w2[1], MD4C02, MD4S21);
    MD4_STEP (MD4_H , c, d, a, b, w1[1], MD4C02, MD4S22);
    MD4_STEP (MD4_H , b, c, d, a, w3[1], MD4C02, MD4S23);
    MD4_STEP (MD4_H , a, b, c, d, w0[3], MD4C02, MD4S20);

    if (MATCHES_NONE_VS (a, search[0])) continue;

    MD4_STEP (MD4_H , d, a, b, c, w2[3], MD4C02, MD4S21);
    MD4_STEP (MD4_H , c, d, a, b, w1[3], MD4C02, MD4S22);
    MD4_STEP (MD4_H , b, c, d, a, w3[3], MD4C02, MD4S23);

    COMPARE_S_SIMD (a, d, c, b);
  }
}

KERNEL_FQ KERNEL_FA void m01000_s08 (KERN_ATTR_RULES ())
{
}

KERNEL_FQ KERNEL_FA void m01000_s16 (KERN_ATTR_RULES ())
{
}

// FCWL fusion for NTLM: one thread per staged front-coded block decodes its words and hashes them inline
// as NTLM (MD4 of UTF-16LE), with no pw_t materialized. This kernel is the device-side destination of an .hcwl
// container on a straight -a 0 -O run. Mirrors m04000_fcwl (the recipe fused kernel): fcwl_stream and
// fcwl_dir carry the container (bound by run_fcwl_fused), words outside [emit_lo, emit_lo + emit_cnt) are
// decoded to carry the front-coding prefix but not hashed, and a crack records the launch-local index
// cand (the host rebuilds the plaintext from the container via gidd_to_pw_t_hcwl in backend.c). No rules:
// the dispatch selects this kernel only when there are none, so -r / -g NTLM takes the device decode path.
// Words are decoded with the same 255-byte clamp and comp_bytes read-bound as the other decoders (safe
// against a crafted container; feed_hcwl validates only the envelope, not the stream body). A decoded word
// longer than 27 (the NTLM single-MD4-block limit) is SKIPPED unhashed, matching the normal -O path's
// too_long rejection; it is not truncated, which would fabricate a crack with an unverifiable plaintext.

// NTLM hashes words of at most 27 bytes; a longer word is skipped below. A word this kernel hashes shares
// at most its own length with the word before it, so an in-range word never needs more than the first
// bytes of any earlier word, even across longer words in a block, whose tails only feed other long words
// that are themselves skipped. A decode window sized to the kernel's own limit (rounded up to 32) therefore
// reconstructs every word this kernel will hash, and stays in registers. Sizing prev/cur to the container
// format's 255-byte maximum instead spilled them to local memory and cost about 20x throughput.

#define FCWL_NT_MAXW 32

KERNEL_FQ KERNEL_FA void m01000_fcwl (KERN_ATTR_FCWL ())
{
  const u64 block = get_global_id (0);

  // SALT_POS_HOST / DIGESTS_OFFSET_HOST expand to reference gid under ATTACK_MODE 9 (association). This
  // kernel runs only for -a 0, so that path never executes, but it must still compile when the a0 program
  // is built for an -a 9 run. Alias gid to the block id so those macros resolve.
  MAYBE_UNUSED const u64 gid = block;

  if (block >= GID_CNT) return;

  GLOBAL_AS const u8 *stream = (GLOBAL_AS const u8 *) fcwl_stream;

  const u64 emit_lo    = kernel_param->hcwl_emit_lo;
  const u64 emit_cnt   = kernel_param->hcwl_emit_cnt;
  const u64 comp_bytes = kernel_param->hcwl_comp_bytes;

  u32 off   = fcwl_dir[block].off;
  u32 cnt   = fcwl_dir[block].cnt;
  u32 wbase = fcwl_dir[block].len;

  u8  prev[FCWL_NT_MAXW];
  u32 prevlen = 0;

  for (u32 wi = 0; wi < cnt; wi++)
  {
    if (off >= comp_bytes) break;

    const u32 ctrl = stream[off];

    u32 lcp;
    u32 slen;

    if (ctrl == 0xFF)
    {
      if ((comp_bytes - off) < 3) break;

      lcp  = stream[off + 1];
      slen = stream[off + 2];
      off += 3;
    }
    else
    {
      lcp  = ctrl >> 4;
      slen = ctrl & 0x0F;
      off += 1;
    }

    if (lcp  > prevlen)            lcp  = prevlen;                  // only copy bytes prev actually holds
    if (slen > (comp_bytes - off)) slen = (u32) (comp_bytes - off); // stream clamp; off advances by slen

    u8 cur[FCWL_NT_MAXW];

    // Reconstruct only the first FCWL_NT_MAXW bytes of the word: the shared-prefix copy and the new-suffix
    // copy are each bounded by the window, and the remainder of a long suffix is walked over in the stream
    // (off below) without being stored. pw_len stays the word's true length, so the skip test and the
    // word's keyspace position are unchanged by the window.

    const u32 cp_lcp = (lcp < FCWL_NT_MAXW) ? lcp : FCWL_NT_MAXW;

    for (u32 i = 0; i < cp_lcp; i++) cur[i] = prev[i];

    if (lcp < FCWL_NT_MAXW)
    {
      const u32 room = FCWL_NT_MAXW - lcp;
      const u32 take = (slen < room) ? slen : room;

      for (u32 i = 0; i < take; i++) cur[lcp + i] = stream[off + i];
    }

    off += slen;

    const u32 pw_len = lcp + slen;

    const u32 cp = (pw_len < FCWL_NT_MAXW) ? pw_len : FCWL_NT_MAXW;

    for (u32 i = 0; i < cp; i++) prev[i] = cur[i];

    prevlen = cp;

    const u64 staged = (u64) wbase + wi;

    if ((staged < emit_lo) || (staged >= (emit_lo + emit_cnt))) continue;

    const u64 cand = staged - emit_lo;

    // A word longer than the NTLM single-MD4-block limit (27 bytes) cannot be represented in w[16] and is
    // rejected as too long by the normal -O path, so skip it rather than hash a truncated prefix (which
    // would record a crack at a word that does not NTLM to the matched digest).

    if (pw_len > 27) { hc_atomic_inc (&d_return_buf[1]); continue; }   // count the skip; run_fcwl_fused books d_return_buf[1] under Rejected

    // NTLM = MD4 (UTF-16LE (pw)). Build the single MD4 message block straight from the decoded bytes.

    u32 w[16];

    for (int i = 0; i < 16; i++) w[i] = 0;

    for (u32 i = 0; i < pw_len; i++)
    {
      const u32 p2 = i * 2;   // UTF-16LE: byte i lands at position 2i, its high byte stays 0

      w[p2 >> 2] |= ((u32) cur[i]) << ((p2 & 3) * 8);
    }

    const u32 ulen = pw_len * 2;

    w[ulen >> 2] |= 0x80u << ((ulen & 3) * 8);

    w[14] = ulen * 8;

    u32 a = MD4M_A;
    u32 b = MD4M_B;
    u32 c = MD4M_C;
    u32 d = MD4M_D;

    MD4_STEP_S (MD4_Fo, a, b, c, d, w[ 0], MD4C00, MD4S00);
    MD4_STEP_S (MD4_Fo, d, a, b, c, w[ 1], MD4C00, MD4S01);
    MD4_STEP_S (MD4_Fo, c, d, a, b, w[ 2], MD4C00, MD4S02);
    MD4_STEP_S (MD4_Fo, b, c, d, a, w[ 3], MD4C00, MD4S03);
    MD4_STEP_S (MD4_Fo, a, b, c, d, w[ 4], MD4C00, MD4S00);
    MD4_STEP_S (MD4_Fo, d, a, b, c, w[ 5], MD4C00, MD4S01);
    MD4_STEP_S (MD4_Fo, c, d, a, b, w[ 6], MD4C00, MD4S02);
    MD4_STEP_S (MD4_Fo, b, c, d, a, w[ 7], MD4C00, MD4S03);
    MD4_STEP_S (MD4_Fo, a, b, c, d, w[ 8], MD4C00, MD4S00);
    MD4_STEP_S (MD4_Fo, d, a, b, c, w[ 9], MD4C00, MD4S01);
    MD4_STEP_S (MD4_Fo, c, d, a, b, w[10], MD4C00, MD4S02);
    MD4_STEP_S (MD4_Fo, b, c, d, a, w[11], MD4C00, MD4S03);
    MD4_STEP_S (MD4_Fo, a, b, c, d, w[12], MD4C00, MD4S00);
    MD4_STEP_S (MD4_Fo, d, a, b, c, w[13], MD4C00, MD4S01);
    MD4_STEP_S (MD4_Fo, c, d, a, b, w[14], MD4C00, MD4S02);
    MD4_STEP_S (MD4_Fo, b, c, d, a, w[15], MD4C00, MD4S03);

    MD4_STEP_S (MD4_Go, a, b, c, d, w[ 0], MD4C01, MD4S10);
    MD4_STEP_S (MD4_Go, d, a, b, c, w[ 4], MD4C01, MD4S11);
    MD4_STEP_S (MD4_Go, c, d, a, b, w[ 8], MD4C01, MD4S12);
    MD4_STEP_S (MD4_Go, b, c, d, a, w[12], MD4C01, MD4S13);
    MD4_STEP_S (MD4_Go, a, b, c, d, w[ 1], MD4C01, MD4S10);
    MD4_STEP_S (MD4_Go, d, a, b, c, w[ 5], MD4C01, MD4S11);
    MD4_STEP_S (MD4_Go, c, d, a, b, w[ 9], MD4C01, MD4S12);
    MD4_STEP_S (MD4_Go, b, c, d, a, w[13], MD4C01, MD4S13);
    MD4_STEP_S (MD4_Go, a, b, c, d, w[ 2], MD4C01, MD4S10);
    MD4_STEP_S (MD4_Go, d, a, b, c, w[ 6], MD4C01, MD4S11);
    MD4_STEP_S (MD4_Go, c, d, a, b, w[10], MD4C01, MD4S12);
    MD4_STEP_S (MD4_Go, b, c, d, a, w[14], MD4C01, MD4S13);
    MD4_STEP_S (MD4_Go, a, b, c, d, w[ 3], MD4C01, MD4S10);
    MD4_STEP_S (MD4_Go, d, a, b, c, w[ 7], MD4C01, MD4S11);
    MD4_STEP_S (MD4_Go, c, d, a, b, w[11], MD4C01, MD4S12);
    MD4_STEP_S (MD4_Go, b, c, d, a, w[15], MD4C01, MD4S13);

    MD4_STEP_S (MD4_H , a, b, c, d, w[ 0], MD4C02, MD4S20);
    MD4_STEP_S (MD4_H , d, a, b, c, w[ 8], MD4C02, MD4S21);
    MD4_STEP_S (MD4_H , c, d, a, b, w[ 4], MD4C02, MD4S22);
    MD4_STEP_S (MD4_H , b, c, d, a, w[12], MD4C02, MD4S23);
    MD4_STEP_S (MD4_H , a, b, c, d, w[ 2], MD4C02, MD4S20);
    MD4_STEP_S (MD4_H , d, a, b, c, w[10], MD4C02, MD4S21);
    MD4_STEP_S (MD4_H , c, d, a, b, w[ 6], MD4C02, MD4S22);
    MD4_STEP_S (MD4_H , b, c, d, a, w[14], MD4C02, MD4S23);
    MD4_STEP_S (MD4_H , a, b, c, d, w[ 1], MD4C02, MD4S20);
    MD4_STEP_S (MD4_H , d, a, b, c, w[ 9], MD4C02, MD4S21);
    MD4_STEP_S (MD4_H , c, d, a, b, w[ 5], MD4C02, MD4S22);
    MD4_STEP_S (MD4_H , b, c, d, a, w[13], MD4C02, MD4S23);
    MD4_STEP_S (MD4_H , a, b, c, d, w[ 3], MD4C02, MD4S20);
    MD4_STEP_S (MD4_H , d, a, b, c, w[11], MD4C02, MD4S21);
    MD4_STEP_S (MD4_H , c, d, a, b, w[ 7], MD4C02, MD4S22);
    MD4_STEP_S (MD4_H , b, c, d, a, w[15], MD4C02, MD4S23);

    const u32 dgst[4] = { a, d, c, b };

    if (check (dgst,
               bitmaps_buf_s1_a, bitmaps_buf_s1_b, bitmaps_buf_s1_c, bitmaps_buf_s1_d,
               bitmaps_buf_s2_a, bitmaps_buf_s2_b, bitmaps_buf_s2_c, bitmaps_buf_s2_d,
               BITMAP_MASK))
    {
      const u32 digest_pos = find_hash (dgst, DIGESTS_CNT, &digests_buf[DIGESTS_OFFSET_HOST]);

      if (digest_pos != (u32) -1)
      {
        const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

        if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
        {
          mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, cand, 0, 0, 0);
        }
      }
    }
  }
}
