/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifndef HC_SECP256K1_COMB_H
#define HC_SECP256K1_COMB_H

#include "types.h"

// window size of the fixed-base comb table for secp256k1 point_mul_g ().
// Selectable at compile time: rebuild with CFLAGS="-DSECP256K1_COMB_W=16"
// (or 4) to change both this host table and the -D the modules pass to the
// kernel build. w=8 is the default: 32 columns x 255 points = 510 KiB,
// comfortably inside L2 of current GPUs. w=16 trades 64 MiB of device
// memory for fewer point additions.

#ifndef SECP256K1_COMB_W
#define SECP256K1_COMB_W 8
#endif

// comb_g_digit () reads one limb past the scalar when the window does not divide 256

#if (256 % SECP256K1_COMB_W) != 0
#error SECP256K1_COMB_W must divide 256
#endif

#define SECP256K1_COMB_COLS ((256 + SECP256K1_COMB_W - 1) / SECP256K1_COMB_W)
#define SECP256K1_COMB_ROWS ((1u << SECP256K1_COMB_W) - 1)

// one entry = affine (x, y) as 16 little-endian u32; entry (c, m) at
// [(c * ROWS + (m - 1)) * 16] holds the point m * 2^(W*c) * G

#define SECP256K1_COMB_TABLE_U32 (SECP256K1_COMB_COLS * SECP256K1_COMB_ROWS * 16)

u32 *secp256k1_comb_table_build (void);

#endif // HC_SECP256K1_COMB_H
