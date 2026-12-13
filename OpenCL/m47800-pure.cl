/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_scrypt.cl)
#include M2S(INCLUDE_PATH/inc_auth_poly1305.cl)
#endif

// the 16 byte file key as the scrypt stanza seals it, the tag is the digest

typedef struct age
{
  u32 ct[4];

} age_t;

// ChaCha20 block, RFC 8439 2.3

DECLSPEC void chacha20_block (PRIVATE_AS const u32 *state, PRIVATE_AS u32 *out)
{
  u32 x[16];

  for (u32 i = 0; i < 16; i++) x[i] = state[i];

  for (u32 i = 0; i < 10; i++)
  {
    x[ 0] += x[ 4]; x[12] = hc_rotl32_S (x[12] ^ x[ 0], 16);
    x[ 8] += x[12]; x[ 4] = hc_rotl32_S (x[ 4] ^ x[ 8], 12);
    x[ 0] += x[ 4]; x[12] = hc_rotl32_S (x[12] ^ x[ 0],  8);
    x[ 8] += x[12]; x[ 4] = hc_rotl32_S (x[ 4] ^ x[ 8],  7);

    x[ 1] += x[ 5]; x[13] = hc_rotl32_S (x[13] ^ x[ 1], 16);
    x[ 9] += x[13]; x[ 5] = hc_rotl32_S (x[ 5] ^ x[ 9], 12);
    x[ 1] += x[ 5]; x[13] = hc_rotl32_S (x[13] ^ x[ 1],  8);
    x[ 9] += x[13]; x[ 5] = hc_rotl32_S (x[ 5] ^ x[ 9],  7);

    x[ 2] += x[ 6]; x[14] = hc_rotl32_S (x[14] ^ x[ 2], 16);
    x[10] += x[14]; x[ 6] = hc_rotl32_S (x[ 6] ^ x[10], 12);
    x[ 2] += x[ 6]; x[14] = hc_rotl32_S (x[14] ^ x[ 2],  8);
    x[10] += x[14]; x[ 6] = hc_rotl32_S (x[ 6] ^ x[10],  7);

    x[ 3] += x[ 7]; x[15] = hc_rotl32_S (x[15] ^ x[ 3], 16);
    x[11] += x[15]; x[ 7] = hc_rotl32_S (x[ 7] ^ x[11], 12);
    x[ 3] += x[ 7]; x[15] = hc_rotl32_S (x[15] ^ x[ 3],  8);
    x[11] += x[15]; x[ 7] = hc_rotl32_S (x[ 7] ^ x[11],  7);

    x[ 0] += x[ 5]; x[15] = hc_rotl32_S (x[15] ^ x[ 0], 16);
    x[10] += x[15]; x[ 5] = hc_rotl32_S (x[ 5] ^ x[10], 12);
    x[ 0] += x[ 5]; x[15] = hc_rotl32_S (x[15] ^ x[ 0],  8);
    x[10] += x[15]; x[ 5] = hc_rotl32_S (x[ 5] ^ x[10],  7);

    x[ 1] += x[ 6]; x[12] = hc_rotl32_S (x[12] ^ x[ 1], 16);
    x[11] += x[12]; x[ 6] = hc_rotl32_S (x[ 6] ^ x[11], 12);
    x[ 1] += x[ 6]; x[12] = hc_rotl32_S (x[12] ^ x[ 1],  8);
    x[11] += x[12]; x[ 6] = hc_rotl32_S (x[ 6] ^ x[11],  7);

    x[ 2] += x[ 7]; x[13] = hc_rotl32_S (x[13] ^ x[ 2], 16);
    x[ 8] += x[13]; x[ 7] = hc_rotl32_S (x[ 7] ^ x[ 8], 12);
    x[ 2] += x[ 7]; x[13] = hc_rotl32_S (x[13] ^ x[ 2],  8);
    x[ 8] += x[13]; x[ 7] = hc_rotl32_S (x[ 7] ^ x[ 8],  7);

    x[ 3] += x[ 4]; x[14] = hc_rotl32_S (x[14] ^ x[ 3], 16);
    x[ 9] += x[14]; x[ 4] = hc_rotl32_S (x[ 4] ^ x[ 9], 12);
    x[ 3] += x[ 4]; x[14] = hc_rotl32_S (x[14] ^ x[ 3],  8);
    x[ 9] += x[14]; x[ 4] = hc_rotl32_S (x[ 4] ^ x[ 9],  7);
  }

  for (u32 i = 0; i < 16; i++) out[i] = x[i] + state[i];
}

KERNEL_FQ KERNEL_FA void m47800_init (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, age_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  scrypt_pbkdf2_ggg (pws[gid].i, pws[gid].pw_len, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len, tmps[gid].in, SCRYPT_SZ);

  scrypt_blockmix_in (tmps[gid].in, tmps[gid].out, SCRYPT_SZ);
}

KERNEL_FQ KERNEL_FA void m47800_loop_prepare (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, age_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_init_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE);
}

KERNEL_FQ KERNEL_FA void m47800_loop (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, age_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_loop_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE, LOOP_CNT);
}

KERNEL_FQ KERNEL_FA void m47800_comp (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, age_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  scrypt_blockmix_out (tmps[gid].out, tmps[gid].in, SCRYPT_SZ);

  // the 32 byte wrap key, in memory byte order as ChaCha20 takes its key words

  u32 key[8];

  scrypt_pbkdf2_ggp (pws[gid].i, pws[gid].pw_len, tmps[gid].in, SCRYPT_SZ, key, 32);

  // ChaCha20-Poly1305 with an all-zero nonce and no associated data. The Poly1305 key is the first
  // 32 bytes of the ChaCha20 block at counter 0.

  u32 state[16];

  state[0] = 0x61707865;
  state[1] = 0x3320646e;
  state[2] = 0x79622d32;
  state[3] = 0x6b206574;

  for (u32 i = 0; i < 8; i++) state[4 + i] = key[i];

  state[12] = 0;
  state[13] = 0;
  state[14] = 0;
  state[15] = 0;

  u32 block[16];

  chacha20_block (state, block);

  // the AAD and ciphertext lengths as two 64 bit little endian numbers, 0 and 16

  u32 lens[4];

  lens[0] =  0;
  lens[1] =  0;
  lens[2] = 16;
  lens[3] =  0;

  // hashes that share a salt each carry their own sealed file key and tag

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    poly1305_ctx_t poly1305_ctx;

    poly1305_init (&poly1305_ctx, block);

    poly1305_update_global (&poly1305_ctx, esalt_bufs[final_hash_pos].ct, 16);

    poly1305_update_private (&poly1305_ctx, lens, 16);

    u32 T[4];

    poly1305_final (&poly1305_ctx, T);

    if (T[0] != digests_buf[final_hash_pos].digest_buf[DGST_R0]) continue;
    if (T[1] != digests_buf[final_hash_pos].digest_buf[DGST_R1]) continue;
    if (T[2] != digests_buf[final_hash_pos].digest_buf[DGST_R2]) continue;
    if (T[3] != digests_buf[final_hash_pos].digest_buf[DGST_R3]) continue;

    if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
    }
  }
}
