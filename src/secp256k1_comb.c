/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "types.h"
#include "common.h"
#include "memory.h"

#include "emu_inc_ecc_secp256k1.h"

#include "secp256k1_comb.h"

// Builds the fixed-base comb table on the host with the emulated copy of the
// device arithmetic (emu_inc_ecc_secp256k1), so the table is produced by the
// same field code the kernels run. Caller hcfree()s the result.

u32 *secp256k1_comb_table_build (void)
{
  u32 *table = (u32 *) hcmalloc (SECP256K1_COMB_TABLE_U32 * sizeof (u32));

  secp256k1_t preG;

  set_precomputed_basepoint_g (&preG);

  for (u32 c = 0; c < SECP256K1_COMB_COLS; c++)
  {
    // base of this column: 2^(W*c) * G

    u32 k[8] = { 0 };

    k[(c * SECP256K1_COMB_W) >> 5] = 1u << ((c * SECP256K1_COMB_W) & 31);

    u32 bx[8];
    u32 by[8];

    point_mul_xy (bx, by, k, &preG);

    // running point in jacobian coordinates, converted to affine per row

    u32 px[8];
    u32 py[8];
    u32 pz[8] = { 0 };

    for (u32 m = 1; m <= SECP256K1_COMB_ROWS; m++)
    {
      if (m == 1)
      {
        for (u32 i = 0; i < 8; i++)
        {
          px[i] = bx[i];
          py[i] = by[i];
        }

        pz[0] = 1;
      }
      else if (m == 2)
      {
        // mixed point_add () assumes x1 != x2, so 2 * base comes from point_double ()

        point_double (px, py, pz);
      }
      else
      {
        point_add (px, py, pz, bx, by);
      }

      u32 ax[8];
      u32 ay[8];
      u32 az[8];

      for (u32 i = 0; i < 8; i++)
      {
        ax[i] = px[i];
        ay[i] = py[i];
        az[i] = pz[i];
      }

      point_to_affine (ax, ay, az);

      u32 *row = table + ((c * SECP256K1_COMB_ROWS + (m - 1)) * 16);

      for (u32 i = 0; i < 8; i++)
      {
        row[i    ] = ax[i];
        row[8 + i] = ay[i];
      }
    }
  }

  return table;
}
