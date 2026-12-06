/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_blake2b.cl)
#include M2S(INCLUDE_PATH/inc_hash_argon2.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes-gcm.cl)
#include M2S(INCLUDE_PATH/inc_auth_poly1305.cl)
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

typedef struct argon2_tmp
{
  u32 state[4];

} argon2_tmp_t;

// MUST match module_23422.c field for field

typedef struct bitwarden_pin_envelope
{
  u32 aad_buf[68];
  u32 aad_len;

  u32 prot_len;
  u32 nonce_len;

} bitwarden_pin_envelope_t;

typedef struct merged_options
{
  argon2_options_t argon2_options;

  bitwarden_pin_envelope_t bitwarden_pin_envelope;

} merged_options_t;

#define BW_ENV_AEAD_XCHACHA20_POLY1305 0
#define BW_ENV_AEAD_AES256_GCM         1

// positions in salt_buf_pc, after m and p

#define BW_ENV_PC_AEAD_POS  2
#define BW_ENV_PC_NONCE_POS 3
#define BW_ENV_PC_CT_POS    9

#define BW_ENV_AAD_WORDS 68
#define BW_ENV_CT_WORDS  48

#define BW_QR(a,b,c,d)                                \
{                                                     \
  x[a] += x[b]; x[d] = hc_rotl32_S (x[d] ^ x[a], 16); \
  x[c] += x[d]; x[b] = hc_rotl32_S (x[b] ^ x[c], 12); \
  x[a] += x[b]; x[d] = hc_rotl32_S (x[d] ^ x[a],  8); \
  x[c] += x[d]; x[b] = hc_rotl32_S (x[b] ^ x[c],  7); \
}

DECLSPEC void bw_chacha20_rounds (PRIVATE_AS u32 *x)
{
  for (u32 i = 0; i < 10; i++)
  {
    BW_QR (0, 4,  8, 12);
    BW_QR (1, 5,  9, 13);
    BW_QR (2, 6, 10, 14);
    BW_QR (3, 7, 11, 15);

    BW_QR (0, 5, 10, 15);
    BW_QR (1, 6, 11, 12);
    BW_QR (2, 7,  8, 13);
    BW_QR (3, 4,  9, 14);
  }
}

// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03): HChaCha20 over the key and the first 16 nonce
// bytes gives the ChaCha20 key, the nonce is four zero bytes and the last 8 nonce bytes, and the
// Poly1305 key is the first half of the block at counter 0. All words are little endian.

DECLSPEC void bw_xchacha20_poly1305_key_gen (PRIVATE_AS const u32 *key, PRIVATE_AS const u32 *nonce, PRIVATE_AS u32 *poly_key)
{
  u32 x[16];

  x[ 0] = 0x61707865;
  x[ 1] = 0x3320646e;
  x[ 2] = 0x79622d32;
  x[ 3] = 0x6b206574;
  x[ 4] = key[0];
  x[ 5] = key[1];
  x[ 6] = key[2];
  x[ 7] = key[3];
  x[ 8] = key[4];
  x[ 9] = key[5];
  x[10] = key[6];
  x[11] = key[7];
  x[12] = nonce[0];
  x[13] = nonce[1];
  x[14] = nonce[2];
  x[15] = nonce[3];

  bw_chacha20_rounds (x);

  // HChaCha20 keeps the first and the last row and skips the final addition

  u32 state[16];

  state[ 0] = 0x61707865;
  state[ 1] = 0x3320646e;
  state[ 2] = 0x79622d32;
  state[ 3] = 0x6b206574;
  state[ 4] = x[ 0];
  state[ 5] = x[ 1];
  state[ 6] = x[ 2];
  state[ 7] = x[ 3];
  state[ 8] = x[12];
  state[ 9] = x[13];
  state[10] = x[14];
  state[11] = x[15];
  state[12] = 0;
  state[13] = 0;
  state[14] = nonce[4];
  state[15] = nonce[5];

  for (u32 i = 0; i < 16; i++) x[i] = state[i];

  bw_chacha20_rounds (x);

  for (u32 i = 0; i < 8; i++) poly_key[i] = x[i] + state[i];
}

KERNEL_FQ KERNEL_FA void m23422_init (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 gd4 = gid / 4;
  const u32 gm4 = gid % 4;

  GLOBAL_AS void *V;

  switch (gm4)
  {
    case 0: V = d_extra0_buf; break;
    case 1: V = d_extra1_buf; break;
    case 2: V = d_extra2_buf; break;
    case 3: V = d_extra3_buf; break;
  }

  const argon2_options_t argon2_options = esalt_bufs[DIGESTS_OFFSET_HOST].argon2_options;

  GLOBAL_AS argon2_block_t *argon2_block = get_argon2_block (&argon2_options, V, gd4);

  argon2_init_gg (&pws[gid], &salt_bufs[SALT_POS_HOST], &argon2_options, argon2_block);
}

KERNEL_FQ KERNEL_FA void m23422_loop (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
{
  const u64 gid = get_global_id (0);
  const u64 bid = get_group_id (0);
  const u64 lid = get_local_id (1);
  const u64 lsz = get_local_size (1);

  if (bid >= GID_CNT) return;

  const u32 argon2_thread = get_local_id (0);
  const u32 argon2_lsz = get_local_size (0);

  #ifdef ARGON2_PARALLELISM
  LOCAL_VK u64 shuffle_bufs[ARGON2_PARALLELISM][32];
  #else
  LOCAL_VK u64 shuffle_bufs[32][32];
  #endif

  LOCAL_AS u64 *shuffle_buf = shuffle_bufs[lid];

  SYNC_THREADS();

  const u32 bd4 = bid / 4;
  const u32 bm4 = bid % 4;

  GLOBAL_AS void *V;

  switch (bm4)
  {
    case 0: V = d_extra0_buf; break;
    case 1: V = d_extra1_buf; break;
    case 2: V = d_extra2_buf; break;
    case 3: V = d_extra3_buf; break;
  }

  argon2_options_t argon2_options = esalt_bufs[DIGESTS_OFFSET_HOST_BID].argon2_options;

  #ifdef IS_APPLE
  // it doesn't work on Apple, so we won't set it up
  #else
  #ifdef ARGON2_PARALLELISM
  argon2_options.parallelism = ARGON2_PARALLELISM;
  #endif
  #endif

  GLOBAL_AS argon2_block_t *argon2_block = get_argon2_block (&argon2_options, V, bd4);

  argon2_pos_t pos;

  pos.pass   = (LOOP_POS / ARGON2_SYNC_POINTS);
  pos.slice  = (LOOP_POS % ARGON2_SYNC_POINTS);

  const u32 lanes = argon2_lane_limit (argon2_options.parallelism, lsz);

  for (u32 i = 0; i < LOOP_CNT; i++)
  {
    for (pos.lane = lid; pos.lane < lanes; pos.lane += lsz)
    {
      argon2_fill_segment (argon2_block, &argon2_options, &pos, shuffle_buf, argon2_thread, argon2_lsz);
    }

    SYNC_THREADS ();

    pos.slice++;

    if (pos.slice == ARGON2_SYNC_POINTS)
    {
      pos.slice = 0;
      pos.pass++;
    }
  }
}

KERNEL_FQ KERNEL_FA void m23422_comp (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * aes shared, filled before the gid check so that every thread reaches SYNC_THREADS
   */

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

  const u32 gd4 = gid / 4;
  const u32 gm4 = gid % 4;

  GLOBAL_AS void *V;

  switch (gm4)
  {
    case 0: V = d_extra0_buf; break;
    case 1: V = d_extra1_buf; break;
    case 2: V = d_extra2_buf; break;
    case 3: V = d_extra3_buf; break;
  }

  const argon2_options_t argon2_options = esalt_bufs[DIGESTS_OFFSET_HOST].argon2_options;

  GLOBAL_AS argon2_block_t *argon2_block = get_argon2_block (&argon2_options, V, gd4);

  // the Argon2id output is the AEAD key, as little endian words

  u32 out[8];

  argon2_final (argon2_block, &argon2_options, out);

  GLOBAL_AS const bitwarden_pin_envelope_t *bitwarden_pin_envelope = &esalt_bufs[DIGESTS_OFFSET_HOST].bitwarden_pin_envelope;

  GLOBAL_AS const u32 *salt_buf_pc = salt_bufs[SALT_POS_HOST].salt_buf_pc;

  const u32 aead = salt_buf_pc[BW_ENV_PC_AEAD_POS];

  const u32 aad_len = bitwarden_pin_envelope->aad_len;

  const u32 ct_len = salt_bufs[SALT_POS_HOST].salt_len_pc;

  u32 r0 = 0;
  u32 r1 = 0;
  u32 r2 = 0;
  u32 r3 = 0;

  if (aead == BW_ENV_AEAD_AES256_GCM)
  {
    u32 ukey[8];

    ukey[0] = hc_swap32_S (out[0]);
    ukey[1] = hc_swap32_S (out[1]);
    ukey[2] = hc_swap32_S (out[2]);
    ukey[3] = hc_swap32_S (out[3]);
    ukey[4] = hc_swap32_S (out[4]);
    ukey[5] = hc_swap32_S (out[5]);
    ukey[6] = hc_swap32_S (out[6]);
    ukey[7] = hc_swap32_S (out[7]);

    u32 key[60] = { 0 };
    u32 subKey[4] = { 0 };

    AES_GCM_Init (ukey, 256, key, subKey, s_te0, s_te1, s_te2, s_te3, s_te4);

    u32 iv[4];

    iv[0] = hc_swap32_S (salt_buf_pc[BW_ENV_PC_NONCE_POS + 0]);
    iv[1] = hc_swap32_S (salt_buf_pc[BW_ENV_PC_NONCE_POS + 1]);
    iv[2] = hc_swap32_S (salt_buf_pc[BW_ENV_PC_NONCE_POS + 2]);
    iv[3] = 0;

    u32 J0[4] = { 0 };

    AES_GCM_Prepare_J0 (iv, 12, subKey, J0);

    // GHASH reads big endian words, the module stores the bytes as they are. The bytes past the
    // end of the data are zero, which GHASH needs for its padding

    u32 aad[BW_ENV_AAD_WORDS];

    for (u32 i = 0; i < BW_ENV_AAD_WORDS; i++) aad[i] = hc_swap32_S (bitwarden_pin_envelope->aad_buf[i]);

    u32 ct[BW_ENV_CT_WORDS];

    for (u32 i = 0; i < BW_ENV_CT_WORDS; i++) ct[i] = hc_swap32_S (salt_buf_pc[BW_ENV_PC_CT_POS + i]);

    u32 S[4] = { 0 };

    AES_GCM_GHASH (subKey, aad, aad_len, ct, ct_len, S);

    u32 T[4] = { 0 };

    AES_GCM_GCTR (key, 256, J0, S, 16, T, s_te0, s_te1, s_te2, s_te3, s_te4);

    r0 = T[0];
    r1 = T[1];
    r2 = T[2];
    r3 = T[3];
  }
  else
  {
    u32 nonce[6];

    nonce[0] = salt_buf_pc[BW_ENV_PC_NONCE_POS + 0];
    nonce[1] = salt_buf_pc[BW_ENV_PC_NONCE_POS + 1];
    nonce[2] = salt_buf_pc[BW_ENV_PC_NONCE_POS + 2];
    nonce[3] = salt_buf_pc[BW_ENV_PC_NONCE_POS + 3];
    nonce[4] = salt_buf_pc[BW_ENV_PC_NONCE_POS + 4];
    nonce[5] = salt_buf_pc[BW_ENV_PC_NONCE_POS + 5];

    u32 poly_key[8];

    bw_xchacha20_poly1305_key_gen (out, nonce, poly_key);

    // RFC 8439 2.8: AAD, padding, ciphertext, padding, then both lengths as 64 bit little endian

    poly1305_ctx_t poly1305_ctx;

    poly1305_init (&poly1305_ctx, poly_key);

    poly1305_update_global (&poly1305_ctx, bitwarden_pin_envelope->aad_buf, aad_len);

    poly1305_update_pad (&poly1305_ctx, aad_len);

    poly1305_update_global (&poly1305_ctx, &salt_buf_pc[BW_ENV_PC_CT_POS], ct_len);

    poly1305_update_pad (&poly1305_ctx, ct_len);

    u32 lens[4];

    lens[0] = aad_len;
    lens[1] = 0;
    lens[2] = ct_len;
    lens[3] = 0;

    poly1305_update_private (&poly1305_ctx, lens, 16);

    u32 T[4];

    poly1305_final (&poly1305_ctx, T);

    r0 = T[0];
    r1 = T[1];
    r2 = T[2];
    r3 = T[3];
  }

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
