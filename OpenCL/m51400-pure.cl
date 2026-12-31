/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

//#define NEW_SIMD_CODE

#define SECP256K1_TMPS_TYPE PRIVATE_AS

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha512.cl)
#include M2S(INCLUDE_PATH/inc_hash_ripemd160.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#include M2S(INCLUDE_PATH/inc_bitcoin_address.cl)
#include M2S(INCLUDE_PATH/inc_ecc_secp256k1.cl)
#endif

// The low byte of module_tune, see armory_tune_variants () in the module. The table keeps every
// (1 << tmto)th entry, and the entries between are hashed again from the one before them.

#define ARMORY_TUNE_TMTO(tune) ((tune) & 0xff)

#define ARMORY_SEED_LEN 32

typedef struct armory_tmp
{
  u64 x[8];

} armory_tmp_t;

typedef struct armory
{
  u32 iv[4];
  u32 ct[8];

} armory_t;

// SHA-512 of one 64 byte message, the only shape the KDF has behind the first hash

DECLSPEC void armory_sha512 (PRIVATE_AS const u64 *in, PRIVATE_AS u64 *out)
{
  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];
  u32 w4[4];
  u32 w5[4];
  u32 w6[4];
  u32 w7[4];

  w0[0] = h32_from_64_S (in[0]);
  w0[1] = l32_from_64_S (in[0]);
  w0[2] = h32_from_64_S (in[1]);
  w0[3] = l32_from_64_S (in[1]);
  w1[0] = h32_from_64_S (in[2]);
  w1[1] = l32_from_64_S (in[2]);
  w1[2] = h32_from_64_S (in[3]);
  w1[3] = l32_from_64_S (in[3]);
  w2[0] = h32_from_64_S (in[4]);
  w2[1] = l32_from_64_S (in[4]);
  w2[2] = h32_from_64_S (in[5]);
  w2[3] = l32_from_64_S (in[5]);
  w3[0] = h32_from_64_S (in[6]);
  w3[1] = l32_from_64_S (in[6]);
  w3[2] = h32_from_64_S (in[7]);
  w3[3] = l32_from_64_S (in[7]);
  w4[0] = 0x80000000;
  w4[1] = 0;
  w4[2] = 0;
  w4[3] = 0;
  w5[0] = 0;
  w5[1] = 0;
  w5[2] = 0;
  w5[3] = 0;
  w6[0] = 0;
  w6[1] = 0;
  w6[2] = 0;
  w6[3] = 0;
  w7[0] = 0;
  w7[1] = 0;
  w7[2] = 0;
  w7[3] = 64 * 8;

  out[0] = SHA512M_A;
  out[1] = SHA512M_B;
  out[2] = SHA512M_C;
  out[3] = SHA512M_D;
  out[4] = SHA512M_E;
  out[5] = SHA512M_F;
  out[6] = SHA512M_G;
  out[7] = SHA512M_H;

  sha512_transform (w0, w1, w2, w3, w4, w5, w6, w7, out);
}

// a small table can have fewer entries than the stride autotune picked for the device

DECLSPEC u32 armory_tmto (const u32 tune, const u32 n)
{
  u32 tmto = ARMORY_TUNE_TMTO (tune);

  while ((n >> tmto) == 0) tmto--;

  return tmto;
}

// candidate c has its table in extra buffer c & 3

DECLSPEC GLOBAL_AS u64 *armory_table (GLOBAL_AS void *V0, GLOBAL_AS void *V1, GLOBAL_AS void *V2, GLOBAL_AS void *V3, const u64 c, const u32 entries)
{
  GLOBAL_AS u64 *V = (GLOBAL_AS u64 *) V0;

  switch (c & 3)
  {
    case 1: V = (GLOBAL_AS u64 *) V1; break;
    case 2: V = (GLOBAL_AS u64 *) V2; break;
    case 3: V = (GLOBAL_AS u64 *) V3; break;
  }

  GLOBAL_AS u64 *table = V + ((c >> 2) * entries * 8);

  return table;
}

// the table index is the little-endian word in the last four bytes of the state

DECLSPEC u32 armory_index (PRIVATE_AS const u64 *x, const u32 n)
{
  const u32 index = hc_swap32_S (l32_from_64_S (x[7])) & (n - 1);

  return index;
}

KERNEL_FQ KERNEL_FA void m51400_init (KERN_ATTR_TMPS_ESALT (armory_tmp_t, armory_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  sha512_ctx_t ctx;

  sha512_init (&ctx);

  sha512_update_global_swap (&ctx, pws[gid].i, pws[gid].pw_len);

  sha512_update_global_swap (&ctx, salt_bufs[SALT_POS_HOST].salt_buf, ARMORY_SEED_LEN);

  sha512_final (&ctx);

  for (u32 i = 0; i < 8; i++) tmps[gid].x[i] = ctx.h[i];
}

// Fills the table. salt_iter is half the entry count, so one loop here is two entries.

KERNEL_FQ KERNEL_FA void m51400_loop_prepare (KERN_ATTR_TMPS_ESALT (armory_tmp_t, armory_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 n = salt_bufs[SALT_POS_HOST].salt_iter * 2;

  const u32 tmto = armory_tmto (MODULE_TUNE, n);

  const u32 mask = (1u << tmto) - 1;

  GLOBAL_AS u64 *table = armory_table (d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, n >> tmto);

  u64 x[8];

  for (u32 i = 0; i < 8; i++) x[i] = tmps[gid].x[i];

  // the first hash of a later pass takes the key of the pass before it and the seed

  if ((SALT_REPEAT > 0) && (LOOP_POS == 0))
  {
    u64 in[8];

    in[0] = x[0];
    in[1] = x[1];
    in[2] = x[2];
    in[3] = x[3];

    for (u32 i = 0, j = 0; i < 4; i += 1, j += 2)
    {
      const u32 h = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf[j + 0]);
      const u32 l = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf[j + 1]);

      in[4 + i] = hl32_to_64_S (h, l);
    }

    armory_sha512 (in, x);
  }

  // autotune can ask for more loops than a small table has entries

  const u32 entry_from = LOOP_POS * 2;
  const u32 entry_max  = (LOOP_POS + LOOP_CNT) * 2;
  const u32 entry_to   = (entry_max > n) ? n : entry_max;

  for (u32 entry = entry_from; entry < entry_to; entry++)
  {
    if (entry > 0)
    {
      u64 in[8];

      for (u32 i = 0; i < 8; i++) in[i] = x[i];

      armory_sha512 (in, x);
    }

    if ((entry & mask) != 0) continue;

    const u64 off = (u64) (entry >> tmto) * 8;

    for (u32 i = 0; i < 8; i++) table[off + i] = x[i];
  }

  for (u32 i = 0; i < 8; i++) tmps[gid].x[i] = x[i];
}

// One loop is one table lookup. Each turn of the while loop does exactly one SHA-512, either on the
// way to a missing table entry or for the state itself. The work items of a wave need a different
// number of hashes for one lookup, and this way none of them waits for the others at every lookup.

KERNEL_FQ KERNEL_FA void m51400_loop (KERN_ATTR_TMPS_ESALT (armory_tmp_t, armory_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 n = salt_bufs[SALT_POS_HOST].salt_iter * 2;

  const u32 tmto = armory_tmto (MODULE_TUNE, n);

  const u32 mask = (1u << tmto) - 1;

  GLOBAL_AS const u64 *table = armory_table (d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, n >> tmto);

  u64 x[8];

  for (u32 i = 0; i < 8; i++) x[i] = tmps[gid].x[i];

  u32 index = armory_index (x, n);

  u32 missing = index & mask;

  u64 v[8];

  for (u32 i = 0; i < 8; i++) v[i] = table[((u64) (index >> tmto) * 8) + i];

  u32 lookups = LOOP_CNT;

  while (lookups > 0)
  {
    u64 in[8];
    u64 out[8];

    for (u32 i = 0; i < 8; i++) in[i] = (missing > 0) ? v[i] : (x[i] ^ v[i]);

    armory_sha512 (in, out);

    if (missing > 0)
    {
      for (u32 i = 0; i < 8; i++) v[i] = out[i];

      missing--;
    }
    else
    {
      for (u32 i = 0; i < 8; i++) x[i] = out[i];

      lookups--;

      index = armory_index (x, n);

      missing = index & mask;

      for (u32 i = 0; i < 8; i++) v[i] = table[((u64) (index >> tmto) * 8) + i];
    }
  }

  for (u32 i = 0; i < 8; i++) tmps[gid].x[i] = x[i];
}

KERNEL_FQ KERNEL_FA void m51400_comp (KERN_ATTR_TMPS_ESALT (armory_tmp_t, armory_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  // AES tables, shared by the work group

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

  u32 ukey[8];

  for (u32 i = 0, j = 0; i < 4; i += 1, j += 2)
  {
    ukey[j + 0] = h32_from_64_S (tmps[gid].x[i]);
    ukey[j + 1] = l32_from_64_S (tmps[gid].x[i]);
  }

  u32 ks[60];

  AES256_set_encrypt_key (ks, ukey, s_te0, s_te1, s_te2, s_te3);

  secp256k1_t preG;

  set_precomputed_basepoint_g (&preG);

  // the addresses of one wallet share the KDF parameters, each has its own IV and private key

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    if (hashes_shown[final_hash_pos] > 0) continue;

    GLOBAL_AS const armory_t *armory = &esalt_bufs[final_hash_pos];

    // CFB with 128 bit feedback: the keystream is AES (iv) and AES (first ciphertext block)

    u32 in0[4];
    u32 in1[4];

    for (u32 i = 0; i < 4; i++) in0[i] = armory->iv[i];
    for (u32 i = 0; i < 4; i++) in1[i] = armory->ct[i];

    u32 out0[4];
    u32 out1[4];

    AES256_encrypt (ks, in0, out0, s_te0, s_te1, s_te2, s_te3, s_te4);
    AES256_encrypt (ks, in1, out1, s_te0, s_te1, s_te2, s_te3, s_te4);

    // the private key is a big-endian number, the curve code takes the lowest word first

    u32 prv_key[8];

    for (u32 i = 0; i < 4; i++) prv_key[7 - i] = out0[i] ^ armory->ct[0 + i];
    for (u32 i = 0; i < 4; i++) prv_key[3 - i] = out1[i] ^ armory->ct[4 + i];

    // point_mul_xy () takes zero for one, and a key above the group order gives the point of the
    // reduced one. Neither is a key Armory can have stored.

    u32 any = 0;

    for (u32 i = 0; i < 8; i++) any |= prv_key[i];

    if (any == 0) continue;

    const u32 order[8] = { SECP256K1_N0, SECP256K1_N1, SECP256K1_N2, SECP256K1_N3, SECP256K1_N4, SECP256K1_N5, SECP256K1_N6, SECP256K1_N7 };

    bool below = false;

    for (u32 i = 8; i > 0; i--)
    {
      if (prv_key[i - 1] == order[i - 1]) continue;

      below = (prv_key[i - 1] < order[i - 1]);

      break;
    }

    if (below == false) continue;

    u32 x[8];
    u32 y[8];

    point_mul_xy (x, y, prv_key, &preG);

    u32 hash160[5];

    hash160_pubkey_uncompressed (hash160, x, y);

    // the first four digest words carry the ciphertext too, see module_hash_decode ()

    if ((hash160[0] ^ armory->ct[0]) != digests_buf[final_hash_pos].digest_buf[0]) continue;
    if ((hash160[1] ^ armory->ct[1]) != digests_buf[final_hash_pos].digest_buf[1]) continue;
    if ((hash160[2] ^ armory->ct[2]) != digests_buf[final_hash_pos].digest_buf[2]) continue;
    if ((hash160[3] ^ armory->ct[3]) != digests_buf[final_hash_pos].digest_buf[3]) continue;
    if ((hash160[4]                ) != digests_buf[final_hash_pos].digest_buf[4]) continue;

    if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
    }
  }
}
