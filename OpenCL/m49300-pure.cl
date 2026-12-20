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

#define WIRE_CHUNK_MAX 4096

#define WIRE_LAYOUT_WEB_LEGACY 1

typedef struct argon2_tmp
{
  u32 state[4];

} argon2_tmp_t;

typedef struct wire
{
  u32 layout;
  u32 mem_limit;
  u32 hashed_user_id[8];
  u32 ss_header[6];
  u32 ad[16];
  u32 ad_len;
  u32 ad_total;
  u32 ct_tag;
  u32 ct[WIRE_CHUNK_MAX / 4];
  u32 ct_len;

} wire_t;

typedef struct merged_options
{
  argon2_options_t argon2_options;
  wire_t           wire;

} merged_options_t;

#define WIRE_QR(a,b,c,d)                              \
{                                                     \
  x[a] += x[b]; x[d] = hc_rotl32_S (x[d] ^ x[a], 16); \
  x[c] += x[d]; x[b] = hc_rotl32_S (x[b] ^ x[c], 12); \
  x[a] += x[b]; x[d] = hc_rotl32_S (x[d] ^ x[a],  8); \
  x[c] += x[d]; x[b] = hc_rotl32_S (x[b] ^ x[c],  7); \
}

DECLSPEC void wire_chacha20_rounds (PRIVATE_AS u32 *x)
{
  for (u32 i = 0; i < 10; i++)
  {
    WIRE_QR (0, 4,  8, 12);
    WIRE_QR (1, 5,  9, 13);
    WIRE_QR (2, 6, 10, 14);
    WIRE_QR (3, 7, 11, 15);

    WIRE_QR (0, 5, 10, 15);
    WIRE_QR (1, 6, 11, 12);
    WIRE_QR (2, 7,  8, 13);
    WIRE_QR (3, 4,  9, 14);
  }
}

// One ChaCha20 block of the IETF variant. The secretstream nonce is its own 32 bit message counter,
// 1 for the first message, then the last 8 bytes of the secretstream header.

DECLSPEC void wire_chacha20_block (PRIVATE_AS const u32 *subkey, const u32 counter, const u32 n1, const u32 n2, PRIVATE_AS u32 *out)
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
  state[13] = 1;
  state[14] = n1;
  state[15] = n2;

  for (u32 i = 0; i < 16; i++) out[i] = state[i];

  wire_chacha20_rounds (out);

  for (u32 i = 0; i < 16; i++) out[i] += state[i];
}

KERNEL_FQ KERNEL_FA void m49300_init (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

KERNEL_FQ KERNEL_FA void m49300_loop (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

KERNEL_FQ KERNEL_FA void m49300_comp (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

  GLOBAL_AS const wire_t *wire = &esalt_bufs[DIGESTS_OFFSET_HOST].wire;

  u32 key[8];

  argon2_final (argon2_block, &argon2_options, key);

  // HChaCha20 over the first 16 bytes of the secretstream header gives the subkey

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
  x[12] = wire->ss_header[0];
  x[13] = wire->ss_header[1];
  x[14] = wire->ss_header[2];
  x[15] = wire->ss_header[3];

  wire_chacha20_rounds (x);

  u32 subkey[8];

  subkey[0] = x[ 0];
  subkey[1] = x[ 1];
  subkey[2] = x[ 2];
  subkey[3] = x[ 3];
  subkey[4] = x[12];
  subkey[5] = x[13];
  subkey[6] = x[14];
  subkey[7] = x[15];

  const u32 n1 = wire->ss_header[4];
  const u32 n2 = wire->ss_header[5];

  // block 1 encrypts the tag byte in its first byte

  u32 ks1[16];

  wire_chacha20_block (subkey, 1, n1, n2, ks1);

  if (wire->layout == WIRE_LAYOUT_WEB_LEGACY)
  {
    // The web legacy backup is one message over the whole ZIP, too large to authenticate here. Its
    // tag is TAG_MESSAGE (0) and JSZip, which wrote the ZIP, starts it with a local file header
    // whose version, flags and method are fixed and whose extra field is empty for an ASCII name.
    // That is 13 known bytes.

    u32 ks2[16];

    wire_chacha20_block (subkey, 2, n1, n2, ks2);

    const u32 tag = (wire->ct_tag ^ ks1[0]) & 0xff;

    if (tag != 0) return;

    if ((wire->ct[0] ^ ks2[0]) != 0x04034b50) return;
    if ((wire->ct[1] ^ ks2[1]) != 0x0000000a) return;

    if (((wire->ct[2] ^ ks2[2]) & 0x0000ffff) != 0x00000008) return;
    if (((wire->ct[7] ^ ks2[7]) & 0x0000ffff) != 0x00000000) return;

    if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
    }

    return;
  }

  // the Poly1305 key is the first 32 bytes of block 0

  u32 pk[16];

  wire_chacha20_block (subkey, 0, n1, n2, pk);

  poly1305_ctx_t poly1305_ctx;

  poly1305_init (&poly1305_ctx, pk);

  // The AD is the stored prefix followed by zero bytes up to ad_total. For the cross-platform
  // backup that is the 1024 byte header, whose fields fill 64 bytes and whose rest is zero.

  u32 zeros[4] = { 0 };

  const u32 ad_len   = wire->ad_len;
  const u32 ad_total = wire->ad_total;

  poly1305_update_global (&poly1305_ctx, wire->ad, ad_len);

  for (u32 i = ad_len; i < ad_total; i += 16)
  {
    poly1305_update_private (&poly1305_ctx, zeros, 16);
  }

  poly1305_update_pad (&poly1305_ctx, ad_total);

  // the 64 byte block whose first byte is the encrypted tag

  ks1[0] = (ks1[0] & 0xffffff00) | (wire->ct_tag & 0xff);

  poly1305_update_private (&poly1305_ctx, ks1, 64);

  const u32 ct_len = wire->ct_len;

  poly1305_update_global (&poly1305_ctx, wire->ct, ct_len);

  // libsodium pads with (0x10 - 64 + mlen) & 0xf zero bytes here, which is mlen % 16

  poly1305_update_private (&poly1305_ctx, zeros, ct_len & 15);

  // the AD length and the length of the tag block plus ciphertext, as 64 bit little-endian numbers

  u32 lens[4];

  lens[0] = ad_total;
  lens[1] = 0;
  lens[2] = 64 + ct_len;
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
