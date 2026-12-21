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
#include M2S(INCLUDE_PATH/inc_hash_sha3.cl)
#endif

#define PICOCRYPT_FORM_V1        1
#define PICOCRYPT_FORM_V2        2
#define PICOCRYPT_FORM_DENIABLE  3

#define PICOCRYPT_MSG_MAX 100136

typedef struct argon2_tmp
{
  u32 state[4];

} argon2_tmp_t;

typedef struct picocrypt
{
  u32 form;
  u32 version[2];
  u32 hkdf_sha3_512;
  u32 hkdf_salt[8];
  u32 nonce[6];
  u32 ct[4];
  u32 msg_len;
  u32 msg[PICOCRYPT_MSG_MAX / 4];

} picocrypt_t;

typedef struct merged_options
{
  argon2_options_t argon2_options;
  picocrypt_t      picocrypt;

} merged_options_t;

// The parity rows of the Reed-Solomon code that encodes a 5 byte header field into 15 bytes: GF(2^8)
// with the polynomial 0x11d, systematic, the 5 data bytes first.

CONSTANT_VK u32a picocrypt_rs5[10][5] =
{
  { 0x54, 0x74, 0xe7, 0xd8, 0x1e },
  { 0x02, 0xb1, 0xa1, 0x82, 0x91 },
  { 0x2a, 0xff, 0x7e, 0x70, 0xda },
  { 0xc0, 0xa8, 0x10, 0x50, 0x29 },
  { 0x5c, 0xd5, 0x95, 0x44, 0x59 },
  { 0x1f, 0xac, 0xf0, 0xc6, 0x84 },
  { 0x07, 0x55, 0xe9, 0xbf, 0x05 },
  { 0x1e, 0xb9, 0x09, 0x76, 0xd9 },
  { 0x08, 0x34, 0x62, 0x52, 0x0d },
  { 0x8b, 0x3e, 0x03, 0x73, 0xc4 },
};

DECLSPEC u32 picocrypt_gf_mul (u32 a, u32 b)
{
  u32 r = 0;

  for (u32 i = 0; i < 8; i++)
  {
    if ((b & 1) == 1) r ^= a;

    b >>= 1;
    a <<= 1;

    if ((a & 0x100) == 0x100) a ^= 0x11d;
  }

  return r;
}

// HMAC over SHA-3. Every key used here is at most 64 bytes, shorter than the rate of SHA3-256 and
// SHA3-512, so it is only zero padded. k holds 16 words, zero beyond the key.

DECLSPEC void picocrypt_hmac_sha3_init (PRIVATE_AS sha3_ctx_t *ictx, PRIVATE_AS sha3_ctx_t *octx, const int dlen, PRIVATE_AS const u32 *k)
{
  sha3_init (ictx, dlen, SHA3_PAD_SHA3);
  sha3_init (octx, dlen, SHA3_PAD_SHA3);

  const u32 words = ictx->rate / 4;

  for (u32 i = 0; i < words; i++)
  {
    const u32 w = (i < 16) ? k[i] : 0;

    sha3_absorb (ictx, w ^ 0x36363636, 4);
    sha3_absorb (octx, w ^ 0x5c5c5c5c, 4);
  }
}

DECLSPEC void picocrypt_sha3_digest (PRIVATE_AS const sha3_ctx_t *ctx, PRIVATE_AS u32 *out)
{
  const u32 words = ctx->dlen / 4;

  for (u32 i = 0; i < words; i++)
  {
    const u64 lane = ctx->st[i / 2];

    out[i] = (u32) (lane >> ((i & 1) * 32));
  }
}

DECLSPEC void picocrypt_hmac_sha3_final (PRIVATE_AS sha3_ctx_t *ictx, PRIVATE_AS sha3_ctx_t *octx, PRIVATE_AS u32 *out)
{
  u32 inner[16];

  sha3_final (ictx);

  picocrypt_sha3_digest (ictx, inner);

  sha3_update (octx, inner, ictx->dlen);

  sha3_final (octx);

  picocrypt_sha3_digest (octx, out);
}

DECLSPEC void picocrypt_hmac_sha3 (const int dlen, PRIVATE_AS const u32 *k, PRIVATE_AS const u32 *m, const int mlen, PRIVATE_AS u32 *out)
{
  sha3_ctx_t ictx;
  sha3_ctx_t octx;

  picocrypt_hmac_sha3_init (&ictx, &octx, dlen, k);

  sha3_update (&ictx, m, mlen);

  picocrypt_hmac_sha3_final (&ictx, &octx, out);
}

// The 64 byte subkey that keys the header MAC of a Picocrypt-NG v2 volume: the first output bytes of
// HKDF over the Argon2id key with the header's HKDF salt and no info. Picocrypt-NG 2.00 used
// HKDF-SHA3-512 for it, 2.01 and later use HKDF-SHA3-256. 2.00 to 2.02 all write "v2.00".

DECLSPEC void picocrypt_header_subkey (PRIVATE_AS const u32 *key, GLOBAL_AS const picocrypt_t *pc, const u32 use_sha3_512, PRIVATE_AS u32 *subkey)
{
  u32 salt[16];

  for (u32 i = 0; i <  8; i++) salt[i] = pc->hkdf_salt[i];
  for (u32 i = 8; i < 16; i++) salt[i] = 0;

  u32 prk[16];

  for (u32 i = 0; i < 16; i++) prk[i] = 0;

  u32 t[9];

  if (use_sha3_512 == 1)
  {
    picocrypt_hmac_sha3 (64, salt, key, 32, prk);

    t[0] = 0x01;

    picocrypt_hmac_sha3 (64, prk, t, 1, subkey);

    return;
  }

  picocrypt_hmac_sha3 (32, salt, key, 32, prk);

  t[0] = 0x01;

  picocrypt_hmac_sha3 (32, prk, t, 1, subkey);

  for (u32 i = 0; i < 8; i++) t[i] = subkey[i];

  t[8] = 0x02;

  u32 t2[8];

  picocrypt_hmac_sha3 (32, prk, t, 33, t2);

  for (u32 i = 0; i < 8; i++) subkey[8 + i] = t2[i];
}

DECLSPEC void picocrypt_header_mac (PRIVATE_AS const u32 *subkey, GLOBAL_AS const picocrypt_t *pc, PRIVATE_AS u32 *mac)
{
  sha3_ctx_t ictx;
  sha3_ctx_t octx;

  picocrypt_hmac_sha3_init (&ictx, &octx, 64, subkey);

  sha3_update_global (&ictx, pc->msg, pc->msg_len);

  picocrypt_hmac_sha3_final (&ictx, &octx, mac);
}

#define PICOCRYPT_QR(a,b,c,d)                         \
{                                                     \
  x[a] += x[b]; x[d] = hc_rotl32_S (x[d] ^ x[a], 16); \
  x[c] += x[d]; x[b] = hc_rotl32_S (x[b] ^ x[c], 12); \
  x[a] += x[b]; x[d] = hc_rotl32_S (x[d] ^ x[a],  8); \
  x[c] += x[d]; x[b] = hc_rotl32_S (x[b] ^ x[c],  7); \
}

DECLSPEC void picocrypt_chacha20_rounds (PRIVATE_AS u32 *x)
{
  for (u32 i = 0; i < 10; i++)
  {
    PICOCRYPT_QR (0, 4,  8, 12);
    PICOCRYPT_QR (1, 5,  9, 13);
    PICOCRYPT_QR (2, 6, 10, 14);
    PICOCRYPT_QR (3, 7, 11, 15);

    PICOCRYPT_QR (0, 5, 10, 15);
    PICOCRYPT_QR (1, 6, 11, 12);
    PICOCRYPT_QR (2, 7,  8, 13);
    PICOCRYPT_QR (3, 4,  9, 14);
  }
}

// A deniable volume is XChaCha20 over a whole volume, so the first 15 bytes are the Reed-Solomon
// encoded version string "vN.NN". The check is the version syntax and the 10 parity bytes.

DECLSPEC u32 picocrypt_deniable_check (PRIVATE_AS const u32 *key, GLOBAL_AS const picocrypt_t *pc)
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
  x[12] = pc->nonce[0];
  x[13] = pc->nonce[1];
  x[14] = pc->nonce[2];
  x[15] = pc->nonce[3];

  picocrypt_chacha20_rounds (x);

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
  state[14] = pc->nonce[4];
  state[15] = pc->nonce[5];

  u32 ks[16];

  for (u32 i = 0; i < 16; i++) ks[i] = state[i];

  picocrypt_chacha20_rounds (ks);

  for (u32 i = 0; i < 4; i++) ks[i] += state[i];

  u32 pt[4];

  for (u32 i = 0; i < 4; i++) pt[i] = pc->ct[i] ^ ks[i];

  u32 b[15];

  for (u32 i = 0; i < 15; i++) b[i] = (pt[i / 4] >> ((i & 3) * 8)) & 0xff;

  if (b[0] != 'v') return 0;
  if (b[2] != '.') return 0;

  if ((b[1] < '0') || (b[1] > '9')) return 0;
  if ((b[3] < '0') || (b[3] > '9')) return 0;
  if ((b[4] < '0') || (b[4] > '9')) return 0;

  for (u32 r = 0; r < 10; r++)
  {
    u32 acc = 0;

    for (u32 j = 0; j < 5; j++) acc ^= picocrypt_gf_mul (picocrypt_rs5[r][j], b[j]);

    if (acc != b[5 + r]) return 0;
  }

  return 1;
}

KERNEL_FQ KERNEL_FA void m49600_init (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

KERNEL_FQ KERNEL_FA void m49600_loop (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

KERNEL_FQ KERNEL_FA void m49600_comp (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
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

  GLOBAL_AS const picocrypt_t *pc = &esalt_bufs[DIGESTS_OFFSET_HOST].picocrypt;

  u32 key[16];

  argon2_final (argon2_block, &argon2_options, key);

  for (u32 i = 8; i < 16; i++) key[i] = 0;

  const u32 form = pc->form;

  if (form == PICOCRYPT_FORM_DENIABLE)
  {
    if (picocrypt_deniable_check (key, pc) == 0) return;

    if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
    }

    return;
  }

  const u32 d0 = digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R0];
  const u32 d1 = digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R1];
  const u32 d2 = digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R2];
  const u32 d3 = digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R3];

  u32 out[16];

  if (form == PICOCRYPT_FORM_V1)
  {
    // the header keeps SHA3-512 of the Argon2id key, taken before any keyfile is mixed in

    sha3_ctx_t ctx;

    sha3_init (&ctx, 64, SHA3_PAD_SHA3);

    sha3_update (&ctx, key, 32);

    sha3_final (&ctx);

    picocrypt_sha3_digest (&ctx, out);
  }
  else
  {
    u32 subkey[16];

    picocrypt_header_subkey (key, pc, 0, subkey);

    picocrypt_header_mac (subkey, pc, out);

    const u32 hit = ((out[0] == d0) && (out[1] == d1) && (out[2] == d2) && (out[3] == d3)) ? 1 : 0;

    if ((hit == 0) && (pc->hkdf_sha3_512 == 1))
    {
      picocrypt_header_subkey (key, pc, 1, subkey);

      picocrypt_header_mac (subkey, pc, out);
    }
  }

  if (out[0] != d0) return;
  if (out[1] != d1) return;
  if (out[2] != d2) return;
  if (out[3] != d3) return;

  if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
  {
    mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
  }
}
