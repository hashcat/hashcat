/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_rp.h)
#include M2S(INCLUDE_PATH/inc_rp.cl)
#include M2S(INCLUDE_PATH/inc_scalar.cl)
#include M2S(INCLUDE_PATH/inc_hash_md4.cl)
#include M2S(INCLUDE_PATH/inc_hash_md5.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha1.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha224.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha384.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha512.cl)
#include M2S(INCLUDE_PATH/inc_hash_ripemd160.cl)
#ifdef RECIPE_RMD320
#include M2S(INCLUDE_PATH/inc_hash_ripemd320.cl)
#endif
#ifdef RECIPE_RMD128
#include M2S(INCLUDE_PATH/inc_hash_ripemd128.cl)
#endif
#ifdef RECIPE_RMD256
#include M2S(INCLUDE_PATH/inc_hash_ripemd256.cl)
#endif
#ifdef RECIPE_MD2
#include M2S(INCLUDE_PATH/inc_hash_md2.cl)
#endif
#ifdef RECIPE_SHA0
#include M2S(INCLUDE_PATH/inc_hash_sha0.cl)
#endif
#ifdef RECIPE_SNEFRU
#include M2S(INCLUDE_PATH/inc_hash_snefru.cl)
#endif
#ifdef RECIPE_SKEIN512
#include M2S(INCLUDE_PATH/inc_hash_skein512.cl)
#endif
#ifdef RECIPE_PANAMA
#include M2S(INCLUDE_PATH/inc_hash_panama.cl)
#endif
#ifdef RECIPE_BLAKE
#include M2S(INCLUDE_PATH/inc_hash_blake.cl)
#endif
#ifdef RECIPE_BMW
#include M2S(INCLUDE_PATH/inc_hash_bmw.cl)
#endif
#ifdef RECIPE_CUBEHASH
#include M2S(INCLUDE_PATH/inc_hash_cubehash.cl)
#endif
#ifdef RECIPE_ECHO
#include M2S(INCLUDE_PATH/inc_hash_echo.cl)
#endif
#ifdef RECIPE_FUGUE
#include M2S(INCLUDE_PATH/inc_hash_fugue.cl)
#endif
#ifdef RECIPE_GROESTL
#include M2S(INCLUDE_PATH/inc_hash_groestl.cl)
#endif
#ifdef RECIPE_HAMSI
#include M2S(INCLUDE_PATH/inc_hash_hamsi.cl)
#endif
#ifdef RECIPE_JH
#include M2S(INCLUDE_PATH/inc_hash_jh.cl)
#endif
#ifdef RECIPE_LUFFA
#include M2S(INCLUDE_PATH/inc_hash_luffa.cl)
#endif
#ifdef RECIPE_SHABAL
#include M2S(INCLUDE_PATH/inc_hash_shabal.cl)
#endif
#ifdef RECIPE_SHAVITE
#include M2S(INCLUDE_PATH/inc_hash_shavite.cl)
#endif
#ifdef RECIPE_SIMD
#include M2S(INCLUDE_PATH/inc_hash_simd.cl)
#endif
#ifdef RECIPE_HAS160
#include M2S(INCLUDE_PATH/inc_hash_has160.cl)
#endif
#ifdef RECIPE_EDONR
#include M2S(INCLUDE_PATH/inc_hash_edonr.cl)
#endif
#ifdef RECIPE_MD6
#include M2S(INCLUDE_PATH/inc_hash_md6.cl)
#endif
#ifdef RECIPE_RADIOGATUN
#include M2S(INCLUDE_PATH/inc_hash_radiogatun.cl)
#endif
#ifdef RECIPE_RIPEMD
#include M2S(INCLUDE_PATH/inc_hash_ripemd.cl)
#endif
#ifdef RECIPE_WRL01
#include M2S(INCLUDE_PATH/inc_hash_whirlpool01.cl)
#endif
#ifdef RECIPE_MYSQL323
#include M2S(INCLUDE_PATH/inc_hash_mysql323.cl)
#endif
#ifdef RECIPE_XXHASH
#include M2S(INCLUDE_PATH/inc_hash_xxhash.cl)
#endif
#ifdef RECIPE_LOOKUP8
#include M2S(INCLUDE_PATH/inc_hash_lookup8.cl)
#endif
#ifdef RECIPE_DES
#include M2S(INCLUDE_PATH/inc_cipher_des.cl)
#endif
#ifdef RECIPE_LM
#include M2S(INCLUDE_PATH/inc_hash_lm.cl)
#endif
#ifdef RECIPE_MDC2
#include M2S(INCLUDE_PATH/inc_hash_mdc2.cl)
#endif
#ifdef RECIPE_HAVAL
#include M2S(INCLUDE_PATH/inc_hash_haval.cl)
#endif
#ifdef RECIPE_TIGER
#include M2S(INCLUDE_PATH/inc_hash_tiger.cl)
#endif
#include M2S(INCLUDE_PATH/inc_hash_blake2b.cl)
#include M2S(INCLUDE_PATH/inc_hash_blake2s.cl)
#include M2S(INCLUDE_PATH/inc_hash_sm3.cl)
#ifdef RECIPE_WRL
#include M2S(INCLUDE_PATH/inc_hash_whirlpool.cl)
#endif
#ifdef RECIPE_SHA3
#include M2S(INCLUDE_PATH/inc_hash_sha3.cl)
#endif
#ifdef RECIPE_SBOG256
#undef BOX
#undef BOX_S
#include M2S(INCLUDE_PATH/inc_hash_streebog256.cl)
#endif
#ifdef RECIPE_SBOG512
#undef BOX
#undef BOX_S
#include M2S(INCLUDE_PATH/inc_hash_streebog512.cl)
#endif
#if defined RECIPE_GOST94 || defined RECIPE_GOST94_CP
#undef BOX
#include M2S(INCLUDE_PATH/inc_hash_gost94.cl)
#endif
#if defined RECIPE_AES || defined RECIPE_ECHO || defined RECIPE_SHAVITE
#ifndef RECIPE_AES
#define AES_TE0_TE3_ONLY
#endif
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#endif
#ifdef RECIPE_AES
#include M2S(INCLUDE_PATH/inc_cipher_aes-modes.cl)
#endif
#include M2S(INCLUDE_PATH/inc_recipe.cl)
#endif

// A session runs one of these 2 kernels: m04000_sxx for a single hash, or m04000_mxx otherwise.
// hashcat selects it with RECIPE_SXX_ONLY or RECIPE_MXX_ONLY, so the unused kernel is not built.

#ifndef RECIPE_SXX_ONLY

KERNEL_FQ KERNEL_FA void m04000_mxx (KERN_ATTR_RULES ())
{
  /**
   * modifier
   */

  const u64 lid = get_local_id (0);
  const u64 gid = get_global_id (0);

  RECIPE_SHM_DECL

  if (gid >= GID_CNT) return;

  /**
   * base
   */

  COPY_PW (pws[gid]);

  const u32 salt_len = salt_bufs[SALT_POS_HOST].salt_len;

  u32 s[64] = { 0 };

  for (u32 i = 0, idx = 0; i < salt_len; i += 4, idx += 1)
  {
    s[idx] = salt_bufs[SALT_POS_HOST].salt_buf[idx];
  }

  // Prepare work independent of the candidate once per salt.

  recipe_state_t st;

  RECIPE_SHM_BIND (&st)

  RECIPE_SALTD_BIND (&st, salt_bufs[SALT_POS_HOST])
  RECIPE_FIELDS_BIND (&st, salt_bufs[SALT_POS_HOST])
  RECIPE_GATE_BIND (&st, salt_bufs[SALT_POS_HOST])

  recipe_prep (&st, s, salt_len);

  // A candidate that fits one block of the recipe's hash is hashed as that block, see RECIPE_OB in
  // inc_recipe.cl. The rule engine leaves the buffer zero past the candidate.

  #if defined RECIPE_OB && (RECIPE_OB > 1)
  u32 ob_salt[RECIPE_OB_WORDS];

  recipe_ob_prep (ob_salt, s, salt_len);
  #elif defined RECIPE_OB
  PRIVATE_AS const u32 *ob_salt = s;
  #endif

  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos++)
  {
    pw_t tmp = PASTE_PW;

    tmp.pw_len = apply_rules (rules_buf[il_pos].cmds, tmp.i, tmp.pw_len);

    u32 r[16];

    #ifdef RECIPE_OB
    const bool ob = recipe_ob_eval (ob_salt, tmp.i, 64, tmp.pw_len, salt_len, r);

    if (ob == false) recipe_eval (&st, tmp.i, tmp.i, tmp.pw_len, s, salt_len, r);
    #else
    recipe_eval (&st, tmp.i, tmp.i, tmp.pw_len, s, salt_len, r);
    #endif

    const u32 r0 = r[DGST_R0];
    const u32 r1 = r[DGST_R1];
    const u32 r2 = r[DGST_R2];
    const u32 r3 = r[DGST_R3];

    COMPARE_M_SCALAR (r0, r1, r2, r3);
  }
}

#endif

#ifndef RECIPE_MXX_ONLY

KERNEL_FQ KERNEL_FA void m04000_sxx (KERN_ATTR_RULES ())
{
  /**
   * modifier
   */

  const u64 lid = get_local_id (0);
  const u64 gid = get_global_id (0);

  RECIPE_SHM_DECL

  if (gid >= GID_CNT) return;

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
   * base
   */

  COPY_PW (pws[gid]);

  const u32 salt_len = salt_bufs[SALT_POS_HOST].salt_len;

  u32 s[64] = { 0 };

  for (u32 i = 0, idx = 0; i < salt_len; i += 4, idx += 1)
  {
    s[idx] = salt_bufs[SALT_POS_HOST].salt_buf[idx];
  }

  // Prepare work independent of the candidate once per salt.

  recipe_state_t st;

  RECIPE_SHM_BIND (&st)

  RECIPE_SALTD_BIND (&st, salt_bufs[SALT_POS_HOST])
  RECIPE_FIELDS_BIND (&st, salt_bufs[SALT_POS_HOST])
  RECIPE_GATE_BIND (&st, salt_bufs[SALT_POS_HOST])

  recipe_prep (&st, s, salt_len);

  // A candidate that fits one block of the recipe's hash is hashed as that block, see RECIPE_OB in
  // inc_recipe.cl. The rule engine leaves the buffer zero past the candidate.

  #if defined RECIPE_OB && (RECIPE_OB > 1)
  u32 ob_salt[RECIPE_OB_WORDS];

  recipe_ob_prep (ob_salt, s, salt_len);
  #elif defined RECIPE_OB
  PRIVATE_AS const u32 *ob_salt = s;
  #endif

  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos++)
  {
    pw_t tmp = PASTE_PW;

    tmp.pw_len = apply_rules (rules_buf[il_pos].cmds, tmp.i, tmp.pw_len);

    u32 r[16];

    #ifdef RECIPE_OB
    const bool ob = recipe_ob_eval (ob_salt, tmp.i, 64, tmp.pw_len, salt_len, r);

    if (ob == false) recipe_eval (&st, tmp.i, tmp.i, tmp.pw_len, s, salt_len, r);
    #else
    recipe_eval (&st, tmp.i, tmp.i, tmp.pw_len, s, salt_len, r);
    #endif

    const u32 r0 = r[DGST_R0];
    const u32 r1 = r[DGST_R1];
    const u32 r2 = r[DGST_R2];
    const u32 r3 = r[DGST_R3];

    COMPARE_S_SCALAR (r0, r1, r2, r3);
  }
}

#endif

// m04000_fcwl: the fused recipe decode-and-hash kernel, the device-side destination of an .hcwl
// container on a straight attack. One thread owns one staged front-coded block: it decodes the block's
// words in place, applies the rules, runs the recipe inline and compares, so each candidate is hashed
// where it is decoded. No pw_t are staged for these words and run_cracker never runs over them.
//
// The container arrives in two dedicated arguments bound by run_fcwl_fused: fcwl_stream is the staged
// compressed byte stream, fcwl_dir the per-block directory as pw_idx_t (off = the block's byte offset
// into the stream, cnt = words in the block, len = the staged word index of the block's first word).
// The launch sets gid_max to the staged block count, pws_pos to the global word index of the first
// emitted word, and hcwl_emit_lo / hcwl_emit_cnt to the staged-word window this device emits.
//
// Every block is decoded in full to carry the front-coding prefix chain, but a word is hashed only when
// it falls inside [emit_lo, emit_lo + emit_cnt), so an edge block shared with a neighbouring device is
// re-decoded but never hashed twice. Mirrors m04000_mxx above and the strided gpu_decompress_fc in
// shared.cl; packed encoding only, which the dispatcher verifies.

#ifndef RECIPE_SXX_ONLY

KERNEL_FQ KERNEL_FA void m04000_fcwl (KERN_ATTR_FCWL ())
{
  const u64 lid   = get_local_id (0);
  const u64 block = get_global_id (0);

  // SALT_POS_HOST / DIGESTS_OFFSET_HOST expand to reference gid under ATTACK_MODE 9 (association). This
  // kernel runs only for -a 0, so that path never executes, but it must still compile when the a0 program
  // is built for an -a 9 run. Alias gid to the block id so those macros resolve.
  MAYBE_UNUSED const u64 gid = block;

  RECIPE_SHM_DECL

  if (block >= GID_CNT) return;

  /**
   * recipe setup, once per block (mirrors m04000_mxx)
   */

  const u32 salt_len = salt_bufs[SALT_POS_HOST].salt_len;

  u32 s[64] = { 0 };

  for (u32 i = 0, idx = 0; i < salt_len; i += 4, idx += 1)
  {
    s[idx] = salt_bufs[SALT_POS_HOST].salt_buf[idx];
  }

  recipe_state_t st;

  RECIPE_SHM_BIND (&st)

  RECIPE_SALTD_BIND (&st, salt_bufs[SALT_POS_HOST])
  RECIPE_FIELDS_BIND (&st, salt_bufs[SALT_POS_HOST])
  RECIPE_GATE_BIND (&st, salt_bufs[SALT_POS_HOST])

  recipe_prep (&st, s, salt_len);

  #if defined RECIPE_OB && (RECIPE_OB > 1)
  u32 ob_salt[RECIPE_OB_WORDS];

  recipe_ob_prep (ob_salt, s, salt_len);
  #elif defined RECIPE_OB
  PRIVATE_AS const u32 *ob_salt = s;
  #endif

  /**
   * decode the block and hash every emitted word
   */

  GLOBAL_AS const u8 *stream = (GLOBAL_AS const u8 *) fcwl_stream;

  const u64 emit_lo    = kernel_param->hcwl_emit_lo;
  const u64 emit_cnt   = kernel_param->hcwl_emit_cnt;
  const u64 comp_bytes = kernel_param->hcwl_comp_bytes;

  u32 off   = fcwl_dir[block].off;
  u32 cnt   = fcwl_dir[block].cnt;
  u32 wbase = fcwl_dir[block].len;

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

    // The candidate's index within this launch's emitted window, matching where the device decode path
    // stages its pw_t. It is the position mark_hash records (the host adds the batch's pws_pos for the
    // global position) and the slot in pws this kernel stages the base word into on a crack.

    const u64 cand = staged - emit_lo;

    // A word longer than the recipe's pw_max is rejected by the normal path (the host feed drops it before
    // upload), so skip it rather than rule-and-hash it, which would record a crack the plaintext run never
    // produces. d_return_buf[1] is the device reject counter run_fcwl_fused books under Rejected.

    if (pw_len > kernel_param->hcwl_pw_max) { hc_atomic_inc (&d_return_buf[1]); continue; }

    pw_t word;

    for (u32 i = 0; i < 64; i++) word.i[i] = 0;

    for (u32 i = 0; i < pw_len; i++) word.i[i / 4] |= ((u32) cur[i]) << ((i & 3) * 8);

    word.pw_len = pw_len;

    for (u32 il_pos = 0; il_pos < IL_CNT; il_pos++)
    {
      pw_t tmp = word;

      tmp.pw_len = apply_rules (rules_buf[il_pos].cmds, tmp.i, tmp.pw_len);

      u32 r[16];

      #ifdef RECIPE_OB
      const bool ob = recipe_ob_eval (ob_salt, tmp.i, 64, tmp.pw_len, salt_len, r);

      if (ob == false) recipe_eval (&st, tmp.i, tmp.i, tmp.pw_len, s, salt_len, r);
      #else
      recipe_eval (&st, tmp.i, tmp.i, tmp.pw_len, s, salt_len, r);
      #endif

      // Manual compare. COMPARE_M_SCALAR cannot be used here: it records get_global_id () as the crack
      // position, but one thread emits many words and the position is cand. The crack is recorded at
      // cand; the host rebuilds the plaintext by decoding word cand from the staged container
      // (gidd_to_pw_t_hcwl in backend.c), so this kernel never writes pws, which is what keeps the fused
      // path off the pw_t write bottleneck that caps the device decode kernels.

      const u32 digest_fc[4] = { r[DGST_R0], r[DGST_R1], r[DGST_R2], r[DGST_R3] };

      if (check (digest_fc,
                 bitmaps_buf_s1_a, bitmaps_buf_s1_b, bitmaps_buf_s1_c, bitmaps_buf_s1_d,
                 bitmaps_buf_s2_a, bitmaps_buf_s2_b, bitmaps_buf_s2_c, bitmaps_buf_s2_d,
                 BITMAP_MASK))
      {
        const u32 digest_pos = find_hash (digest_fc, DIGESTS_CNT, &digests_buf[DIGESTS_OFFSET_HOST]);

        if (digest_pos != (u32) -1)
        {
          const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

          if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
          {
            mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, cand, il_pos, 0, 0);
          }
        }
      }
    }
  }
}

#endif
