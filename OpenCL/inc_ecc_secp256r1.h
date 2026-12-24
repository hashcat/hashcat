/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifndef INC_ECC_SECP256R1_H
#define INC_ECC_SECP256R1_H

// NIST P-256: y^2 = x^3 - 3x + b mod p. Field elements are u32[8], least significant limb first.

// p = FFFFFFFF 00000001 00000000 00000000 00000000 FFFFFFFF FFFFFFFF FFFFFFFF
#define SECP256R1_P0 0xffffffff
#define SECP256R1_P1 0xffffffff
#define SECP256R1_P2 0xffffffff
#define SECP256R1_P3 0x00000000
#define SECP256R1_P4 0x00000000
#define SECP256R1_P5 0x00000000
#define SECP256R1_P6 0x00000001
#define SECP256R1_P7 0xffffffff

// b = 5AC635D8 AA3A93E7 B3EBBD55 769886BC 651D06B0 CC53B0F6 3BCE3C3E 27D2604B
#define SECP256R1_B0 0x27d2604b
#define SECP256R1_B1 0x3bce3c3e
#define SECP256R1_B2 0xcc53b0f6
#define SECP256R1_B3 0x651d06b0
#define SECP256R1_B4 0x769886bc
#define SECP256R1_B5 0xb3ebbd55
#define SECP256R1_B6 0xaa3a93e7
#define SECP256R1_B7 0x5ac635d8

DECLSPEC u32  secp256r1_add          (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b);
DECLSPEC u32  secp256r1_sub          (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b);
DECLSPEC void secp256r1_add_mod      (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b);
DECLSPEC void secp256r1_sub_mod      (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b);
DECLSPEC u64  secp256r1_signed_carry (const u64 x);
DECLSPEC void secp256r1_reduce       (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *c);
DECLSPEC void secp256r1_mul_mod      (PRIVATE_AS u32 *r, PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b);
DECLSPEC bool secp256r1_is_equal     (PRIVATE_AS const u32 *a, PRIVATE_AS const u32 *b);

#endif // INC_ECC_SECP256R1_H
