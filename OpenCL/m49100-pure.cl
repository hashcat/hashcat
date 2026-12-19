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
#include M2S(INCLUDE_PATH/inc_auth_poly1305.cl)
#endif

#define SN_AD_MAX 2048

typedef struct argon2_tmp
{
  u32 state[4];

} argon2_tmp_t;

typedef struct standardnotes
{
  u32 nonce[6];
  u32 ct[16];
  u32 ad[SN_AD_MAX / 4];
  u32 ad_len;

} standardnotes_t;

typedef struct merged_options
{
  argon2_options_t argon2_options;
  standardnotes_t  sn;

} merged_options_t;

#define SN_QR(a,b,c,d)                                \
{                                                     \
  x[a] += x[b]; x[d] = hc_rotl32_S (x[d] ^ x[a], 16); \
  x[c] += x[d]; x[b] = hc_rotl32_S (x[b] ^ x[c], 12); \
  x[a] += x[b]; x[d] = hc_rotl32_S (x[d] ^ x[a],  8); \
  x[c] += x[d]; x[b] = hc_rotl32_S (x[b] ^ x[c],  7); \
}

DECLSPEC void sn_chacha20_rounds (PRIVATE_AS u32 *x)
{
  for (u32 i = 0; i < 10; i++)
  {
    SN_QR (0, 4,  8, 12);
    SN_QR (1, 5,  9, 13);
    SN_QR (2, 6, 10, 14);
    SN_QR (3, 7, 11, 15);

    SN_QR (0, 5, 10, 15);
    SN_QR (1, 6, 11, 12);
    SN_QR (2, 7,  8, 13);
    SN_QR (3, 4,  9, 14);
  }
}

// one ChaCha20 block of the IETF variant: a 32 bit counter, then the 12 byte nonce, which
// XChaCha20 makes four zero bytes and the last 8 bytes of its own nonce

DECLSPEC void sn_chacha20_block (PRIVATE_AS const u32 *subkey, const u32 counter, const u32 n4, const u32 n5, PRIVATE_AS u32 *out)
{
  u32 state[16];

  state[ 0] = 0x61707865;
  state[ 1] = 0x3320646e;
  state[ 2] = 0x79622d32;
  state[ 3] = 0x6b206574;
  state[ 4] = subkey[0];
  state[ 5] = subkey[1];
  state[ 6] = subkey[2];
  state[ 7] = subkey[3];
  state[ 8] = subkey[4];
  state[ 9] = subkey[5];
  state[10] = subkey[6];
  state[11] = subkey[7];
  state[12] = counter;
  state[13] = 0;
  state[14] = n4;
  state[15] = n5;

  for (u32 i = 0; i < 16; i++) out[i] = state[i];

  sn_chacha20_rounds (out);

  for (u32 i = 0; i < 16; i++) out[i] += state[i];
}

DECLSPEC bool sn_is_hex_byte (const u32 c)
{
  if ((c >= '0') && (c <= '9')) return true;
  if ((c >= 'a') && (c <= 'f')) return true;
  if ((c >= 'A') && (c <= 'F')) return true;

  return false;
}

KERNEL_FQ KERNEL_FA void m49100_init (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

KERNEL_FQ KERNEL_FA void m49100_loop (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

  SYNC_THREADS ();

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

  pos.pass  = (LOOP_POS / ARGON2_SYNC_POINTS);
  pos.slice = (LOOP_POS % ARGON2_SYNC_POINTS);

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

KERNEL_FQ KERNEL_FA void m49100_comp (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

  GLOBAL_AS const standardnotes_t *sn = &esalt_bufs[DIGESTS_OFFSET_HOST].sn;

  // the 64 byte Argon2 output in memory byte order. The masterKey is its first 32 bytes.

  u32 dk[16];

  argon2_final (argon2_block, &argon2_options, dk);

  // HChaCha20 over the first 16 nonce bytes gives the subkey

  u32 x[16];

  x[ 0] = 0x61707865;
  x[ 1] = 0x3320646e;
  x[ 2] = 0x79622d32;
  x[ 3] = 0x6b206574;
  x[ 4] = dk[0];
  x[ 5] = dk[1];
  x[ 6] = dk[2];
  x[ 7] = dk[3];
  x[ 8] = dk[4];
  x[ 9] = dk[5];
  x[10] = dk[6];
  x[11] = dk[7];
  x[12] = sn->nonce[0];
  x[13] = sn->nonce[1];
  x[14] = sn->nonce[2];
  x[15] = sn->nonce[3];

  sn_chacha20_rounds (x);

  u32 subkey[8];

  subkey[0] = x[ 0];
  subkey[1] = x[ 1];
  subkey[2] = x[ 2];
  subkey[3] = x[ 3];
  subkey[4] = x[12];
  subkey[5] = x[13];
  subkey[6] = x[14];
  subkey[7] = x[15];

  const u32 n4 = sn->nonce[4];
  const u32 n5 = sn->nonce[5];

  // The plaintext is the content key of the items key payload, 64 hex characters, so block 1
  // covers all of it. A wrong key fails this test with near certainty, before any Poly1305 work.

  u32 ks[16];

  sn_chacha20_block (subkey, 1, n4, n5, ks);

  for (u32 i = 0; i < 16; i++)
  {
    const u32 pt = sn->ct[i] ^ ks[i];

    if (sn_is_hex_byte ((pt >>  0) & 0xff) == false) return;
    if (sn_is_hex_byte ((pt >>  8) & 0xff) == false) return;
    if (sn_is_hex_byte ((pt >> 16) & 0xff) == false) return;
    if (sn_is_hex_byte ((pt >> 24) & 0xff) == false) return;
  }

  // the Poly1305 key is the first 32 bytes of block 0

  u32 pk[16];

  sn_chacha20_block (subkey, 0, n4, n5, pk);

  const u32 ad_len = sn->ad_len;

  poly1305_ctx_t poly1305_ctx;

  poly1305_init (&poly1305_ctx, pk);

  poly1305_update_global (&poly1305_ctx, sn->ad, ad_len);

  poly1305_update_pad (&poly1305_ctx, ad_len);

  poly1305_update_global (&poly1305_ctx, sn->ct, 64);

  // the AD and ciphertext lengths as two 64 bit little-endian numbers

  u32 lens[4];

  lens[0] = ad_len;
  lens[1] = 0;
  lens[2] = 64;
  lens[3] = 0;

  poly1305_update_private (&poly1305_ctx, lens, 16);

  u32 T[4];

  poly1305_final (&poly1305_ctx, T);

  if (T[0] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R0]) return;
  if (T[1] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R1]) return;
  if (T[2] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R2]) return;
  if (T[3] != digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R3]) return;

  if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
  {
    mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
  }
}
