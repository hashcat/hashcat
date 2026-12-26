/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

//#define NEW_SIMD_CODE

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_ecc_secp256r1.cl)
#endif

// The password element PT is SSWU (u1) + SSWU (u2). Neither point is computed: SSWU gives each u two
// possible x, n_a / d and n_b / d, and a password matches when one pair of them, x1 = n1 / d1 and
// x2 = n2 / d2, and x = PT.x are the x coordinates of points with P1 +- P2 = +-PT. That is when
// Semaev's third summation polynomial vanishes (Semaev, ePrint 2004/031), which with a = -3 and the
// denominators multiplied out reads (e2 + 3 d1 d2)^2 = 4 e1 (e3 + b d1 d2), where
// e1 = n1 d2 + n2 d1 + x d1 d2, e2 = n1 n2 + x (n1 d2 + n2 d1) and e3 = x n1 n2. All 4 pairs are
// tested, so which x SSWU took is never needed: the pairs with an x off the curve can only add false
// matches, and those are negligible.

typedef struct sae_h2e_s3_terms
{
  u32 d1d2[8];
  u32 d1d2_times_3[8];
  u32 b_d1d2[8];
  u32 n1d2[2][8];
  u32 n2d1[2][8];
  u32 n1n2[4][8];

} sae_h2e_s3_terms_t;

// u = HKDF-Expand (pwd_seed, "SAE Hash to Element u1 P1", 48) mod p, or the same with u2 P2 for
// u_index 2, from the HMAC states of pwd_seed

DECLSPEC void sae_h2e_derive_u (PRIVATE_AS const u32 *ipad, PRIVATE_AS const u32 *opad, const u32 u_index, PRIVATE_AS u32 *u)
{
  // the label's sixth word is "u1 P" or "u2 P", and it ends in the digit again

  const u32 label5 = 0x75302050 | (u_index << 16);
  const u32 digit  = 0x30 + u_index;

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  // T1 = HMAC (pwd_seed, label . 0x01): the 26 bytes and their padding fill one block

  w0[0] = 0x53414520;
  w0[1] = 0x48617368;
  w0[2] = 0x20746f20;
  w0[3] = 0x456c656d;
  w1[0] = 0x656e7420;
  w1[1] = label5;
  w1[2] = (digit << 24) | 0x00018000;
  w1[3] = 0;
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = (64 + 26) * 8;

  u32 inner[8];

  for (u32 i = 0; i < 8; i++) inner[i] = ipad[i];

  sha256_transform (w0, w1, w2, w3, inner);

  w0[0] = inner[0];
  w0[1] = inner[1];
  w0[2] = inner[2];
  w0[3] = inner[3];
  w1[0] = inner[4];
  w1[1] = inner[5];
  w1[2] = inner[6];
  w1[3] = inner[7];
  w2[0] = 0x80000000;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = (64 + 32) * 8;

  u32 t1[8];

  for (u32 i = 0; i < 8; i++) t1[i] = opad[i];

  sha256_transform (w0, w1, w2, w3, t1);

  // T2 = HMAC (pwd_seed, T1 . label . 0x02): 58 bytes, so the length takes a second block

  w0[0] = t1[0];
  w0[1] = t1[1];
  w0[2] = t1[2];
  w0[3] = t1[3];
  w1[0] = t1[4];
  w1[1] = t1[5];
  w1[2] = t1[6];
  w1[3] = t1[7];
  w2[0] = 0x53414520;
  w2[1] = 0x48617368;
  w2[2] = 0x20746f20;
  w2[3] = 0x456c656d;
  w3[0] = 0x656e7420;
  w3[1] = label5;
  w3[2] = (digit << 24) | 0x00028000;
  w3[3] = 0;

  for (u32 i = 0; i < 8; i++) inner[i] = ipad[i];

  sha256_transform (w0, w1, w2, w3, inner);

  w0[0] = 0;
  w0[1] = 0;
  w0[2] = 0;
  w0[3] = 0;
  w1[0] = 0;
  w1[1] = 0;
  w1[2] = 0;
  w1[3] = 0;
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = (64 + 58) * 8;

  sha256_transform (w0, w1, w2, w3, inner);

  w0[0] = inner[0];
  w0[1] = inner[1];
  w0[2] = inner[2];
  w0[3] = inner[3];
  w1[0] = inner[4];
  w1[1] = inner[5];
  w1[2] = inner[6];
  w1[3] = inner[7];
  w2[0] = 0x80000000;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = (64 + 32) * 8;

  u32 t2[8];

  for (u32 i = 0; i < 8; i++) t2[i] = opad[i];

  sha256_transform (w0, w1, w2, w3, t2);

  // The 48 bytes T1 . T2 as a number, least significant limb first

  u32 t1_t2[16];

  t1_t2[ 0] = t2[3];
  t1_t2[ 1] = t2[2];
  t1_t2[ 2] = t2[1];
  t1_t2[ 3] = t2[0];
  t1_t2[ 4] = t1[7];
  t1_t2[ 5] = t1[6];
  t1_t2[ 6] = t1[5];
  t1_t2[ 7] = t1[4];
  t1_t2[ 8] = t1[3];
  t1_t2[ 9] = t1[2];
  t1_t2[10] = t1[1];
  t1_t2[11] = t1[0];
  t1_t2[12] = 0;
  t1_t2[13] = 0;
  t1_t2[14] = 0;
  t1_t2[15] = 0;

  secp256r1_reduce (u, t1_t2);
}

// t = z u^2 with z = -10, w = t^2 + t. Then n_a = b (w + 1), n_b = t n_a and d = 3w, as -b / a = b / 3.
// For w = 0 SSWU takes x = b / (z a), which only changes d, to z a = 30.

DECLSPEC void sae_h2e_sswu_x_fractions (PRIVATE_AS const u32 *u, PRIVATE_AS u32 *n_a, PRIVATE_AS u32 *n_b, PRIVATE_AS u32 *d)
{
  u32 u_squared[8];

  secp256r1_mul_mod (u_squared, u, u);

  u32 u_squared_times_2[8];
  u32 u_squared_times_8[8];

  secp256r1_add_mod (u_squared_times_2, u_squared, u_squared);
  secp256r1_add_mod (u_squared_times_8, u_squared_times_2, u_squared_times_2);
  secp256r1_add_mod (u_squared_times_8, u_squared_times_8, u_squared_times_8);

  const u32 zero[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };

  u32 t[8];

  secp256r1_add_mod (t, u_squared_times_8, u_squared_times_2);
  secp256r1_sub_mod (t, zero, t);

  u32 w[8];

  secp256r1_mul_mod (w, t, t);
  secp256r1_add_mod (w, w, t);

  const u32 one[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };

  u32 w_plus_1[8];

  secp256r1_add_mod (w_plus_1, w, one);

  const u32 b[8] = { SECP256R1_B0, SECP256R1_B1, SECP256R1_B2, SECP256R1_B3, SECP256R1_B4, SECP256R1_B5, SECP256R1_B6, SECP256R1_B7 };

  secp256r1_mul_mod (n_a, b, w_plus_1);
  secp256r1_mul_mod (n_b, t, n_a);

  secp256r1_add_mod (d, w, w);
  secp256r1_add_mod (d, d, w);

  if (secp256r1_is_equal (w, zero) == true) d[0] = 30;
}

DECLSPEC void sae_h2e_derive_s3_terms (PRIVATE_AS const u32 *pwd_seed, PRIVATE_AS sae_h2e_s3_terms_t *terms)
{
  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = pwd_seed[0];
  w0[1] = pwd_seed[1];
  w0[2] = pwd_seed[2];
  w0[3] = pwd_seed[3];
  w1[0] = pwd_seed[4];
  w1[1] = pwd_seed[5];
  w1[2] = pwd_seed[6];
  w1[3] = pwd_seed[7];
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  sha256_hmac_ctx_t ctx_expand;

  sha256_hmac_init_64 (&ctx_expand, w0, w1, w2, w3);

  u32 u1[8];
  u32 u2[8];

  sae_h2e_derive_u (ctx_expand.ipad.h, ctx_expand.opad.h, 1, u1);
  sae_h2e_derive_u (ctx_expand.ipad.h, ctx_expand.opad.h, 2, u2);

  u32 n1[2][8];
  u32 n2[2][8];
  u32 d1[8];
  u32 d2[8];

  sae_h2e_sswu_x_fractions (u1, n1[0], n1[1], d1);
  sae_h2e_sswu_x_fractions (u2, n2[0], n2[1], d2);

  secp256r1_mul_mod (terms->d1d2, d1, d2);

  secp256r1_add_mod (terms->d1d2_times_3, terms->d1d2, terms->d1d2);
  secp256r1_add_mod (terms->d1d2_times_3, terms->d1d2_times_3, terms->d1d2);

  const u32 b[8] = { SECP256R1_B0, SECP256R1_B1, SECP256R1_B2, SECP256R1_B3, SECP256R1_B4, SECP256R1_B5, SECP256R1_B6, SECP256R1_B7 };

  secp256r1_mul_mod (terms->b_d1d2, b, terms->d1d2);

  for (u32 i = 0; i < 2; i++)
  {
    secp256r1_mul_mod (terms->n1d2[i], n1[i], d2);
    secp256r1_mul_mod (terms->n2d1[i], n2[i], d1);
  }

  for (u32 i = 0; i < 2; i++)
  {
    for (u32 j = 0; j < 2; j++) secp256r1_mul_mod (terms->n1n2[(i * 2) + j], n1[i], n2[j]);
  }
}

DECLSPEC bool sae_h2e_pt_x_matches (PRIVATE_AS const sae_h2e_s3_terms_t *terms, PRIVATE_AS const u32 *x)
{
  u32 x_d1d2[8];

  secp256r1_mul_mod (x_d1d2, x, terms->d1d2);

  u32 x_n1d2[2][8];
  u32 x_n2d1[2][8];

  for (u32 i = 0; i < 2; i++)
  {
    secp256r1_mul_mod (x_n1d2[i], x, terms->n1d2[i]);
    secp256r1_mul_mod (x_n2d1[i], x, terms->n2d1[i]);
  }

  for (u32 i = 0; i < 2; i++)
  {
    for (u32 j = 0; j < 2; j++)
    {
      u32 e1[8];
      u32 e2[8];
      u32 e3[8];

      secp256r1_add_mod (e1, terms->n1d2[i], terms->n2d1[j]);
      secp256r1_add_mod (e1, e1, x_d1d2);

      secp256r1_add_mod (e2, terms->n1n2[(i * 2) + j], x_n1d2[i]);
      secp256r1_add_mod (e2, e2, x_n2d1[j]);

      secp256r1_mul_mod (e3, x, terms->n1n2[(i * 2) + j]);

      u32 lhs[8];

      secp256r1_add_mod (lhs, e2, terms->d1d2_times_3);
      secp256r1_mul_mod (lhs, lhs, lhs);

      u32 rhs[8];

      secp256r1_add_mod (rhs, e3, terms->b_d1d2);
      secp256r1_mul_mod (rhs, rhs, e1);
      secp256r1_add_mod (rhs, rhs, rhs);
      secp256r1_add_mod (rhs, rhs, rhs);

      if (secp256r1_is_equal (lhs, rhs) == true) return true;
    }
  }

  return false;
}

KERNEL_FQ KERNEL_FA void m51200_mxx (KERN_ATTR_BASIC ())
{
  const u64 lid = get_local_id (0);
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  sha256_hmac_ctx_t ctx_essid;

  sha256_hmac_init_global_swap (&ctx_essid, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len);

  const u32 pw_len = pws[gid].pw_len;

  u32 w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = hc_swap32_S (pws[gid].i[idx]);
  }

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos++)
  {
    u32 c[64];

    const u32 c_len = combs_assemble_1x64_be_S (combs_buf, il_pos, COMBS_MODE, w, pw_len, c);

    if (c_len > 256) continue;

    // pwd_seed = HKDF-Extract (ESSID, password . identifier)

    sha256_hmac_ctx_t ctx_pwd_seed = ctx_essid;

    sha256_hmac_update (&ctx_pwd_seed, c, c_len);

    sha256_hmac_update_global_swap (&ctx_pwd_seed, salt_bufs[SALT_POS_HOST].salt_buf_pc, salt_bufs[SALT_POS_HOST].salt_len_pc);

    sha256_hmac_final (&ctx_pwd_seed);

    sae_h2e_s3_terms_t terms;

    sae_h2e_derive_s3_terms (ctx_pwd_seed.opad.h, &terms);

    // The check needs each pt_x itself, so the digests are tested in turn, not looked up

    for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
    {
      const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

      u32 x[8];

      x[0] = digests_buf[final_hash_pos].digest_buf[7];
      x[1] = digests_buf[final_hash_pos].digest_buf[6];
      x[2] = digests_buf[final_hash_pos].digest_buf[5];
      x[3] = digests_buf[final_hash_pos].digest_buf[4];
      x[4] = digests_buf[final_hash_pos].digest_buf[3];
      x[5] = digests_buf[final_hash_pos].digest_buf[2];
      x[6] = digests_buf[final_hash_pos].digest_buf[1];
      x[7] = digests_buf[final_hash_pos].digest_buf[0];

      if (sae_h2e_pt_x_matches (&terms, x) == false) continue;

      if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
      {
        mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, il_pos, 0, 0);
      }
    }
  }
}

KERNEL_FQ KERNEL_FA void m51200_sxx (KERN_ATTR_BASIC ())
{
  const u64 lid = get_local_id (0);
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  sha256_hmac_ctx_t ctx_essid;

  sha256_hmac_init_global_swap (&ctx_essid, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len);

  // pt_x, least significant limb first

  const u32 x[8] =
  {
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[7],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[6],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[5],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[4],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[3],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[2],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[1],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[0]
  };

  const u32 pw_len = pws[gid].pw_len;

  u32 w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = hc_swap32_S (pws[gid].i[idx]);
  }

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos++)
  {
    u32 c[64];

    const u32 c_len = combs_assemble_1x64_be_S (combs_buf, il_pos, COMBS_MODE, w, pw_len, c);

    if (c_len > 256) continue;

    // pwd_seed = HKDF-Extract (ESSID, password . identifier)

    sha256_hmac_ctx_t ctx_pwd_seed = ctx_essid;

    sha256_hmac_update (&ctx_pwd_seed, c, c_len);

    sha256_hmac_update_global_swap (&ctx_pwd_seed, salt_bufs[SALT_POS_HOST].salt_buf_pc, salt_bufs[SALT_POS_HOST].salt_len_pc);

    sha256_hmac_final (&ctx_pwd_seed);

    sae_h2e_s3_terms_t terms;

    sae_h2e_derive_s3_terms (ctx_pwd_seed.opad.h, &terms);

    if (sae_h2e_pt_x_matches (&terms, x) == false) continue;

    if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, il_pos, 0, 0);
    }
  }
}
