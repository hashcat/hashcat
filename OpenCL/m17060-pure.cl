/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 *
 * GPG symmetrically encrypted message: iterated and salted SHA-1 S2K, AES-256 in CFB128,
 * verified by the SHA-1 MDC that RFC 4880 5.13 puts at the end of the plaintext.
 *
 * SHA-1 gives 20 of the 32 key bytes, so the S2K runs twice and the C module asks for that
 * with salt_repeats = 1. SALT_REPEAT is the pass, and a pass starts on that many 0x00 bytes.
 *
 * CFB starts on a zero IV. The random prefix of the plaintext is what the IV would otherwise
 * be, and the message carries no IV field of its own.
 */

//#define NEW_SIMD_CODE

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha1.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#endif

// Mirrors GPG_DATA_MAX in src/modules/module_17060.c. The two have to move together.

#define GPG_DATA_MAX 1536

typedef struct gpg
{
  u32 cipher_algo;
  u32 iv[4];
  u32 modulus_size;
  u32 encrypted_data[GPG_DATA_MAX / 4];
  u32 encrypted_data_size;

} gpg_t;

typedef struct gpg_tmp
{
  u32 salted_pw_block[80];

  u32 salted_pw_block_len;

  // h[0..4] is the first S2K pass, h[5..9] the second

  u32 h[10];

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  u32 len;

} gpg_tmp_t;

DECLSPEC void memcat_le_S (PRIVATE_AS u32 *block, const u32 offset, PRIVATE_AS const u32 *append, u32 len)
{
  const u32 start_index = (offset - 1) >> 2;
  const u32 count = ((offset + len + 3) >> 2) - start_index;
  const int off_mod_4 = offset & 3;
  const int off_minus_4 = 4 - off_mod_4;

  block[start_index] |= hc_bytealign_be_S (append[0], 0, off_minus_4);

  for (u32 idx = 1; idx < count; idx++)
  {
    block[start_index + idx] = hc_bytealign_be_S (append[idx], append[idx - 1], off_minus_4);
  }
}

DECLSPEC void memzero_le_S (PRIVATE_AS u32 *block, const u32 start_offset, const u32 end_offset)
{
  const u32 start_idx = start_offset / 4;

  block[start_idx] &= ~(0xffffffff << ((start_offset & 3) * 8));

  const u32 end_idx = (end_offset + 3) / 4;

  for (u32 i = start_idx + 1; i < end_idx; i++)
  {
    block[i] = 0;
  }
}

DECLSPEC void memzero_be_S (PRIVATE_AS u32 *block, const u32 start_offset, const u32 end_offset)
{
  const u32 start_idx = start_offset / 4;

  block[start_idx] &= ~(0xffffffff >> ((start_offset & 3) * 8));

  const u32 end_idx = (end_offset + 3) / 4;

  for (u32 i = start_idx + 1; i < end_idx; i++)
  {
    block[i] = 0;
  }
}

#if ((ATTACK_KERN == 0) || (ATTACK_KERN == 3)) && (ATTACK_MODE != 9)

// The 64 bytes of the S2K message that begin at byte stream_pos of the repeated salt||pw. Its
// caller needs it once per launch, so it reads the stream out of global memory rather than copying.

DECLSPEC void s2k_window_global (PRIVATE_AS u32 *w0, PRIVATE_AS u32 *w1, PRIVATE_AS u32 *w2, PRIVATE_AS u32 *w3, GLOBAL_AS const u32 *stream, const u32 stream_pos)
{
  const u32 idx = stream_pos / 4;
  const int off = stream_pos & 3;
  const u32 nxt = idx + ((off == 0) ? 0 : 1);

  for (int i = 0; i < 4; i++) w0[i] = hc_bytealign_be_S (stream[idx + i +  0], stream[nxt + i +  0], 4 - off);
  for (int i = 0; i < 4; i++) w1[i] = hc_bytealign_be_S (stream[idx + i +  4], stream[nxt + i +  4], 4 - off);
  for (int i = 0; i < 4; i++) w2[i] = hc_bytealign_be_S (stream[idx + i +  8], stream[nxt + i +  8], 4 - off);
  for (int i = 0; i < 4; i++) w3[i] = hc_bytealign_be_S (stream[idx + i + 12], stream[nxt + i + 12], 4 - off);
}

#endif

DECLSPEC void aes256_decrypt_cfb (GLOBAL_AS const u32 *encrypted_data, int data_len, PRIVATE_AS const u32 *iv, PRIVATE_AS const u32 *key, PRIVATE_AS u32 *decrypted_data,
                                  SHM_TYPE u32 *s_te0, SHM_TYPE u32 *s_te1, SHM_TYPE u32 *s_te2, SHM_TYPE u32 *s_te3, SHM_TYPE u32 *s_te4)
{
  u32 ks[60];
  u32 essiv[4];

  essiv[0] = iv[0];
  essiv[1] = iv[1];
  essiv[2] = iv[2];
  essiv[3] = iv[3];

  aes256_set_encrypt_key (ks, key, s_te0, s_te1, s_te2, s_te3);

  for (u32 i = 0; i < (u32) (data_len + 3) / 4; i += 4)
  {
    aes256_encrypt (ks, essiv, decrypted_data + i, s_te0, s_te1, s_te2, s_te3, s_te4);

    decrypted_data[i + 0] ^= encrypted_data[i + 0];
    decrypted_data[i + 1] ^= encrypted_data[i + 1];
    decrypted_data[i + 2] ^= encrypted_data[i + 2];
    decrypted_data[i + 3] ^= encrypted_data[i + 3];

    essiv[0] = encrypted_data[i + 0];
    essiv[1] = encrypted_data[i + 1];
    essiv[2] = encrypted_data[i + 2];
    essiv[3] = encrypted_data[i + 3];
  }
}

DECLSPEC int check_decoded_data (PRIVATE_AS u32 *decoded_data, const u32 decoded_data_size)
{
  const u32 sha1_byte_off = (decoded_data_size - 20);
  const u32 sha1_u32_off  = sha1_byte_off / 4;

  u32 expected_sha1[5];

  expected_sha1[0] = hc_bytealign_be_S (decoded_data[sha1_u32_off + 1], decoded_data[sha1_u32_off + 0], sha1_byte_off);
  expected_sha1[1] = hc_bytealign_be_S (decoded_data[sha1_u32_off + 2], decoded_data[sha1_u32_off + 1], sha1_byte_off);
  expected_sha1[2] = hc_bytealign_be_S (decoded_data[sha1_u32_off + 3], decoded_data[sha1_u32_off + 2], sha1_byte_off);
  expected_sha1[3] = hc_bytealign_be_S (decoded_data[sha1_u32_off + 4], decoded_data[sha1_u32_off + 3], sha1_byte_off);
  expected_sha1[4] = hc_bytealign_be_S (decoded_data[sha1_u32_off + 5], decoded_data[sha1_u32_off + 4], sha1_byte_off);

  memzero_le_S (decoded_data, sha1_byte_off, GPG_DATA_MAX);

  sha1_ctx_t ctx;

  sha1_init (&ctx);

  sha1_update_swap (&ctx, decoded_data, sha1_byte_off);

  sha1_final (&ctx);

  return (expected_sha1[0] == hc_swap32_S (ctx.h[0]))
      && (expected_sha1[1] == hc_swap32_S (ctx.h[1]))
      && (expected_sha1[2] == hc_swap32_S (ctx.h[2]))
      && (expected_sha1[3] == hc_swap32_S (ctx.h[3]))
      && (expected_sha1[4] == hc_swap32_S (ctx.h[4]));
}

KERNEL_FQ KERNEL_FA void m17060_init (KERN_ATTR_TMPS_ESALT (gpg_tmp_t, gpg_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 pw_len        = pws[gid].pw_len;
  const u32 salted_pw_len = (salt_bufs[SALT_POS_HOST].salt_len + pw_len);

  u32 salted_pw_block[80];

  // the salt is always 8 bytes, and the password follows it

  salted_pw_block[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  salted_pw_block[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];

  for (u32 idx = 0; idx < 64; idx++) salted_pw_block[idx + 2] = pws[gid].i[idx];

  for (u32 idx = 66; idx < 80; idx++) salted_pw_block[idx] = 0;

  // a number of copies, for efficiency

  const u32 copies = 80 * sizeof (u32) / salted_pw_len;

  for (u32 idx = 1; idx < copies; idx++)
  {
    memcat_le_S (salted_pw_block, idx * salted_pw_len, salted_pw_block, salted_pw_len);
  }

  const u32 salted_pw_block_len = copies * salted_pw_len;

  // memcat_le_S() copies whole u32 words, so the word that straddles the end of the last
  // copy comes out holding the next bytes of the repeated salt||pw stream instead of zero.
  // Everything from salted_pw_block_len on has to read as zero: sha1_update_padded() always
  // pulls a full 64 byte tail window and ORs it into the running context, and sha1_final()
  // ORs its 0x80 padding byte into whatever is left sitting there. Leave the slack dirty and
  // the S2K key comes out wrong whenever the truncated last repetition of salt||pw is
  // shorter than it, which is why some (iteration count, password length) pairs never
  // cracked.

  if (salted_pw_block_len < sizeof (salted_pw_block))
  {
    memzero_le_S (salted_pw_block, salted_pw_block_len, sizeof (salted_pw_block));
  }

  for (u32 idx = 0; idx < 80; idx++)
  {
    tmps[gid].salted_pw_block[idx] = hc_swap32_S (salted_pw_block[idx]);
  }

  tmps[gid].salted_pw_block_len = salted_pw_block_len;

  tmps[gid].h[0] = SHA1M_A;
  tmps[gid].h[1] = SHA1M_B;
  tmps[gid].h[2] = SHA1M_C;
  tmps[gid].h[3] = SHA1M_D;
  tmps[gid].h[4] = SHA1M_E;
  tmps[gid].h[5] = SHA1M_A;
  tmps[gid].h[6] = SHA1M_B;
  tmps[gid].h[7] = SHA1M_C;
  tmps[gid].h[8] = SHA1M_D;
  tmps[gid].h[9] = SHA1M_E;
}

KERNEL_FQ KERNEL_FA void m17060_loop_prepare (KERN_ATTR_TMPS_ESALT (gpg_tmp_t, gpg_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  tmps[gid].w0[0] = 0;
  tmps[gid].w0[1] = 0;
  tmps[gid].w0[2] = 0;
  tmps[gid].w0[3] = 0;
  tmps[gid].w1[0] = 0;
  tmps[gid].w1[1] = 0;
  tmps[gid].w1[2] = 0;
  tmps[gid].w1[3] = 0;
  tmps[gid].w2[0] = 0;
  tmps[gid].w2[1] = 0;
  tmps[gid].w2[2] = 0;
  tmps[gid].w2[3] = 0;
  tmps[gid].w3[0] = 0;
  tmps[gid].w3[1] = 0;
  tmps[gid].w3[2] = 0;
  tmps[gid].w3[3] = 0;

  // the w buffer is zero and len is the pass number, which is the count of leading 0x00
  // bytes RFC 4880 3.7.1.3 puts in front of pass SALT_REPEAT

  tmps[gid].len = SALT_REPEAT;
}

KERNEL_FQ KERNEL_FA void m17060_loop (KERN_ATTR_TMPS_ESALT (gpg_tmp_t, gpg_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 salted_pw_block_len = tmps[gid].salted_pw_block_len;

  // zero only if salt_len + pw_len exceeds the buffer, which pw_max keeps out of reach
  if (salted_pw_block_len == 0) return;

  // Only for the attacks whose launch holds one password length, which are a mask and a length
  // sorted straight run. With lengths mixed, a warp runs this body and the one below it, which
  // measured 27 percent off a combinator run and 30 off a straight one with the sort turned off.
  // ATTACK_KERN 0 is straight and 3 is brute force. Attack mode 9 is association, which is a
  // straight kern that length_sort_possible () in src/backend.c refuses to sort, so it is out too.

  #if ((ATTACK_KERN == 0) || (ATTACK_KERN == 3)) && (ATTACK_MODE != 9)

  // When salted_pw_len divides 64, block k of the pass begins at the same stream position for
  // every k from 1 on, so one block serves the whole pass, and a block that does not change is
  // what lets the compiler lift the SHA-1 message schedule out of the loop. Block 0 differs only
  // in the bytes the 0x00 prefix of RFC 4880 3.7.1.3 covers, which fit in its first word.

  const u32 salted_pw_len = salt_bufs[SALT_POS_HOST].salt_len + pws[gid].pw_len;

  if (((64 % salted_pw_len) == 0) && (SALT_REPEAT < 2))
  {
    const u32 salt_iter = salt_bufs[SALT_POS_HOST].salt_iter;

    const u32 sha_offset = SALT_REPEAT * 5;

    u32 h[5];

    for (int i = 0; i < 5; i++) h[i] = tmps[gid].h[sha_offset + i];

    const u32 msg_len    = SALT_REPEAT + salt_iter;
    const u32 msg_blocks = msg_len / 64;

    // a block belongs to the chunk its first byte falls in, so any split of the loop works

    u32 block_pos = (LOOP_POS == 0) ? 0 : (LOOP_POS + SALT_REPEAT + 63) / 64;

    const u32 block_last = (LOOP_POS + LOOP_CNT + SALT_REPEAT + 63) / 64;
    const u32 block_end  = (block_last < msg_blocks) ? block_last : msg_blocks;

    u32 w0[4];
    u32 w1[4];
    u32 w2[4];
    u32 w3[4];

    s2k_window_global (w0, w1, w2, w3, tmps[gid].salted_pw_block, (salted_pw_len - SALT_REPEAT) % salted_pw_len);

    const u32 head = w0[0];
    const u32 mask = 0xffffffff >> (SALT_REPEAT * 8);

    if ((block_pos == 0) && (block_end > 0))
    {
      w0[0] = head & mask;

      sha1_transform (w0, w1, w2, w3, h);

      w0[0] = head;

      block_pos = 1;
    }

    for (u32 blk = block_pos; blk < block_end; blk++)
    {
      sha1_transform (w0, w1, w2, w3, h);
    }

    if ((LOOP_POS + LOOP_CNT) == salt_iter)
    {
      // what the last whole block left over, then the tail. A count below one block leaves none,
      // and then this one block is block 0 and carries the prefix.

      if (msg_blocks == 0) w0[0] = head & mask;

      truncate_block_16x4_be_S (w0, w1, w2, w3, msg_len & 63);

      sha1_ctx_t ctx;

      for (int i = 0; i < 5; i++) ctx.h[i]  = h[i];
      for (int i = 0; i < 4; i++) ctx.w0[i] = w0[i];
      for (int i = 0; i < 4; i++) ctx.w1[i] = w1[i];
      for (int i = 0; i < 4; i++) ctx.w2[i] = w2[i];
      for (int i = 0; i < 4; i++) ctx.w3[i] = w3[i];

      ctx.len = msg_len;

      sha1_final (&ctx);

      for (int i = 0; i < 5; i++) h[i] = ctx.h[i];
    }

    for (int i = 0; i < 5; i++) tmps[gid].h[sha_offset + i] = h[i];

    return;
  }

  #endif

  u32 salted_pw_block[80];

  for (int i = 0; i < 80; i++) salted_pw_block[i] = tmps[gid].salted_pw_block[i];

  sha1_ctx_t ctx;

  const u32 sha_offset = SALT_REPEAT * 5;

  for (int i = 0; i < 5; i++) ctx.h[i] = tmps[gid].h[sha_offset + i];

  for (int i = 0; i < 4; i++) ctx.w0[i] = tmps[gid].w0[i];
  for (int i = 0; i < 4; i++) ctx.w1[i] = tmps[gid].w1[i];
  for (int i = 0; i < 4; i++) ctx.w2[i] = tmps[gid].w2[i];
  for (int i = 0; i < 4; i++) ctx.w3[i] = tmps[gid].w3[i];

  ctx.len = tmps[gid].len;

  const u32 salt_iter = salt_bufs[SALT_POS_HOST].salt_iter;

  const u32 salted_pw_block_pos = LOOP_POS % salted_pw_block_len;
  const u32 rounds = (LOOP_CNT + salted_pw_block_pos) / salted_pw_block_len;

  for (u32 i = 0; i < rounds; i++)
  {
    sha1_update_padded (&ctx, salted_pw_block, salted_pw_block_len);
  }

  if ((LOOP_POS + LOOP_CNT) == salt_iter)
  {
    const u32 remaining_bytes = salt_iter % salted_pw_block_len;

    if (remaining_bytes)
    {
      memzero_be_S (salted_pw_block, remaining_bytes, salted_pw_block_len);

      sha1_update_padded (&ctx, salted_pw_block, remaining_bytes);
    }

    sha1_final (&ctx);
  }

  for (int i = 0; i < 5; i++) tmps[gid].h[sha_offset + i] = ctx.h[i];

  for (int i = 0; i < 4; i++) tmps[gid].w0[i] = ctx.w0[i];
  for (int i = 0; i < 4; i++) tmps[gid].w1[i] = ctx.w1[i];
  for (int i = 0; i < 4; i++) tmps[gid].w2[i] = ctx.w2[i];
  for (int i = 0; i < 4; i++) tmps[gid].w3[i] = ctx.w3[i];

  tmps[gid].len = ctx.len;
}

KERNEL_FQ KERNEL_FA void m17060_comp (KERN_ATTR_TMPS_ESALT (gpg_tmp_t, gpg_t))
{
  // not in use, the mode decides a candidate in its deep comp kernel
}

KERNEL_FQ KERNEL_FA void m17060_aux1 (KERN_ATTR_TMPS_ESALT (gpg_tmp_t, gpg_t))
{
  const u64 lid = get_local_id (0);
  const u64 gid = get_global_id (0);
  const u64 lsz = get_local_size (0);

  #ifdef REAL_SHM

  LOCAL_VK u32 s_te0[256];
  LOCAL_VK u32 s_te1[256];
  LOCAL_VK u32 s_te2[256];
  LOCAL_VK u32 s_te3[256];
  LOCAL_VK u32 s_te4[256];

  for (u32 i = lid; i < 256; i += lsz)
  {
    s_te0[i] = te0[i];
    s_te1[i] = te1[i];
    s_te2[i] = te2[i];
    s_te3[i] = te3[i];
    s_te4[i] = te4[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_te0 = te0;
  CONSTANT_AS u32a *s_te1 = te1;
  CONSTANT_AS u32a *s_te2 = te2;
  CONSTANT_AS u32a *s_te3 = te3;
  CONSTANT_AS u32a *s_te4 = te4;

  #endif

  if (gid >= GID_CNT) return;

  // key[0..19] is the first S2K pass, key[20..31] the first 12 bytes of the second

  u32 aes_key[8];

  for (int i = 0; i < 8; i++) aes_key[i] = hc_swap32_S (tmps[gid].h[i]);

  u32 iv[4] = { 0, 0, 0, 0 };

  // one word past the message, because check_decoded_data () reads six words from the start
  // of the last whole word of the payload, and at the maximum message size the sixth is one
  // past what the payload itself occupies. aes256_decrypt_cfb () writes only as far as the
  // message reaches, so that word is zeroed here rather than left for an uninitialized read.

  u32 decoded_data[(GPG_DATA_MAX / 4) + 1];

  decoded_data[GPG_DATA_MAX / 4] = 0;

  const u32 digest_pos = LOOP_POS;

  const u32 digest_cur = DIGESTS_OFFSET_HOST + digest_pos;

  const u32 enc_data_size = esalt_bufs[digest_cur].encrypted_data_size;

  aes256_decrypt_cfb (esalt_bufs[digest_cur].encrypted_data, enc_data_size, iv, aes_key, decoded_data, s_te0, s_te1, s_te2, s_te3, s_te4);

  if (check_decoded_data (decoded_data, enc_data_size))
  {
    if (hc_atomic_inc (&hashes_shown[digest_cur]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, digest_cur, gid, 0, 0, 0);
    }
  }
}
