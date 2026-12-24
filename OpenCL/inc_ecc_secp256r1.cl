/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "inc_vendor.h"
#include "inc_types.h"
#include "inc_platform.h"
#include "inc_common.h"
#include "inc_ecc_secp256r1.h"

DECLSPEC u32 secp256r1_add (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b)
{
  u64 t = 0;

  for (u32 i = 0; i < 8; i++)
  {
    t += (u64) a[i] + (u64) b[i];

    r[i] = (u32) t;

    t >>= 32;
  }

  const u32 carry = (u32) t;

  return carry;
}

DECLSPEC u32 secp256r1_sub (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b)
{
  u32 borrow = 0;

  for (u32 i = 0; i < 8; i++)
  {
    const u64 d = (u64) a[i] - (u64) b[i] - (u64) borrow;

    r[i] = (u32) d;

    borrow = (u32) (d >> 63);
  }

  return borrow;
}

// a and b below p

DECLSPEC void secp256r1_add_mod (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b)
{
  const u32 p[8] = { SECP256R1_P0, SECP256R1_P1, SECP256R1_P2, SECP256R1_P3, SECP256R1_P4, SECP256R1_P5, SECP256R1_P6, SECP256R1_P7 };

  u32 sum_minus_p[8];

  const u32 carry  = secp256r1_add (r, a, b);
  const u32 borrow = secp256r1_sub (sum_minus_p, r, p);

  // a + b stays when a + b - p is negative: no carry out of the sum and a borrow from the subtraction

  if ((carry == 0) && (borrow == 1)) return;

  for (u32 i = 0; i < 8; i++) r[i] = sum_minus_p[i];
}

// a and b below p

DECLSPEC void secp256r1_sub_mod (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b)
{
  const u32 borrow = secp256r1_sub (r, a, b);

  if (borrow == 0) return;

  const u32 p[8] = { SECP256R1_P0, SECP256R1_P1, SECP256R1_P2, SECP256R1_P3, SECP256R1_P4, SECP256R1_P5, SECP256R1_P6, SECP256R1_P7 };

  secp256r1_add (r, r, p);
}

// x >> 32 for a 64-bit two's complement x, keeping its sign

DECLSPEC u64 secp256r1_signed_carry (const u64 x)
{
  const u64 sign = 0 - (x >> 63);

  const u64 carry = (x >> 32) | (sign << 32);

  return carry;
}

// r = c mod p for any 512-bit c, the words c[0] to c[15], by the reduction of FIPS 186-4 D.2.3:
// c = T + 2 S1 + 2 S2 + S3 + S4 - D1 - D2 - D3 - D4 mod p, where each term is 8 of the 16 words. The
// sum is taken one limb at a time with signed carries.

DECLSPEC void secp256r1_reduce (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *c)
{
  const u64 c0  = c[ 0];
  const u64 c1  = c[ 1];
  const u64 c2  = c[ 2];
  const u64 c3  = c[ 3];
  const u64 c4  = c[ 4];
  const u64 c5  = c[ 5];
  const u64 c6  = c[ 6];
  const u64 c7  = c[ 7];
  const u64 c8  = c[ 8];
  const u64 c9  = c[ 9];
  const u64 c10 = c[10];
  const u64 c11 = c[11];
  const u64 c12 = c[12];
  const u64 c13 = c[13];
  const u64 c14 = c[14];
  const u64 c15 = c[15];

  u64 limb_sum = c0 + c8 + c9 - c11 - c12 - c13 - c14;

  r[0] = (u32) limb_sum;

  limb_sum = secp256r1_signed_carry (limb_sum) + c1 + c9 + c10 - c12 - c13 - c14 - c15;

  r[1] = (u32) limb_sum;

  limb_sum = secp256r1_signed_carry (limb_sum) + c2 + c10 + c11 - c13 - c14 - c15;

  r[2] = (u32) limb_sum;

  limb_sum = secp256r1_signed_carry (limb_sum) + c3 + (2 * c11) + (2 * c12) + c13 - c15 - c8 - c9;

  r[3] = (u32) limb_sum;

  limb_sum = secp256r1_signed_carry (limb_sum) + c4 + (2 * c12) + (2 * c13) + c14 - c9 - c10;

  r[4] = (u32) limb_sum;

  limb_sum = secp256r1_signed_carry (limb_sum) + c5 + (2 * c13) + (2 * c14) + c15 - c10 - c11;

  r[5] = (u32) limb_sum;

  limb_sum = secp256r1_signed_carry (limb_sum) + c6 + (3 * c14) + (2 * c15) + c13 - c8 - c9;

  r[6] = (u32) limb_sum;

  limb_sum = secp256r1_signed_carry (limb_sum) + c7 + (3 * c15) + c8 - c10 - c11 - c12 - c13;

  r[7] = (u32) limb_sum;

  // c = r + top * 2^256 with top from -4 to 6, and 2^256 = 2^224 - 2^192 - 2^96 + 1 mod p. Folding
  // top in leaves a top of -1, 0 or 1, and folding that in leaves 0.

  u64 top = secp256r1_signed_carry (limb_sum);

  for (u32 fold = 0; fold < 2; fold++)
  {
    limb_sum = (u64) r[0] + top;

    r[0] = (u32) limb_sum;

    limb_sum = secp256r1_signed_carry (limb_sum) + r[1];

    r[1] = (u32) limb_sum;

    limb_sum = secp256r1_signed_carry (limb_sum) + r[2];

    r[2] = (u32) limb_sum;

    limb_sum = secp256r1_signed_carry (limb_sum) + r[3] - top;

    r[3] = (u32) limb_sum;

    limb_sum = secp256r1_signed_carry (limb_sum) + r[4];

    r[4] = (u32) limb_sum;

    limb_sum = secp256r1_signed_carry (limb_sum) + r[5];

    r[5] = (u32) limb_sum;

    limb_sum = secp256r1_signed_carry (limb_sum) + r[6] - top;

    r[6] = (u32) limb_sum;

    limb_sum = secp256r1_signed_carry (limb_sum) + r[7] + top;

    r[7] = (u32) limb_sum;

    top = secp256r1_signed_carry (limb_sum);
  }

  // r < 2^256 < 2p, so r - p is the result unless it borrows

  const u32 p[8] = { SECP256R1_P0, SECP256R1_P1, SECP256R1_P2, SECP256R1_P3, SECP256R1_P4, SECP256R1_P5, SECP256R1_P6, SECP256R1_P7 };

  u32 r_minus_p[8];

  const u32 borrow = secp256r1_sub (r_minus_p, r, p);

  if (borrow == 1) return;

  for (u32 i = 0; i < 8; i++) r[i] = r_minus_p[i];
}

DECLSPEC void secp256r1_mul_mod (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b)
{
  u32 product[16] = { 0 };

  for (u32 i = 0; i < 8; i++)
  {
    u64 carry = 0;

    for (u32 j = 0; j < 8; j++)
    {
      carry += ((u64) a[j] * b[i]) + product[i + j];

      product[i + j] = (u32) carry;

      carry >>= 32;
    }

    product[i + 8] = (u32) carry;
  }

  secp256r1_reduce (r, product);
}

DECLSPEC bool secp256r1_is_equal (PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b)
{
  u32 diff = 0;

  for (u32 i = 0; i < 8; i++) diff |= a[i] ^ b[i];

  const bool is_equal = (diff == 0);

  return is_equal;
}
