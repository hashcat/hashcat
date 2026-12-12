/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 * NOTE........: the parts derived from UnRAR 7.3.2 come under UnRAR's license, paragraph 2 below
 *             : rar_crc32_clmul follows Chromium's zlib, under the BSD license quoted at it
 */

// What the RAR modules 46500, 46600, 46700 and 46800 share: the CRC32 and AES-CBC the hooks spend
// their time in when an entry is large, the Huffman code, the bit input and the window of the
// decoders, the filters RAR 3.0 and RAR 5.0 both have, the room a hash gets for its entry and the
// bookkeeping of the hook threads. Included by the decoder file of each version, as one translation
// unit, nothing exported.
//
// Derived from UnRAR 7.3.2: the Huffman code (MakeDecodeTables in unpack.cpp, DecodeNumber in
// unpackinline.cpp, the DecodeTable structure in unpack.hpp, the table sizes in compress.hpp),
// the bit input (getbits and addbits in getbits.hpp), the CRC32 tables (InitCRC32 and InitTables
// in crc.cpp, here 8 tables where UnRAR has 16), the match copy (CopyString in unpackinline.cpp)
// and the filters (ExecuteStandardFilter in rarvm.cpp, ApplyFilter in unpack50.cpp). The rest of
// the window, the AES-CBC source, the room of a hash and the bookkeeping of the hook threads are
// written for hashcat.
//
// UnRAR's license, paragraph 2, which has to accompany code derived from its source:
//
//   UnRAR source code may be used in any software to handle
//   RAR archives without limitations free of charge, but cannot be
//   used to develop RAR (WinRAR) compatible archiver and to
//   re-create RAR compression algorithm, which is proprietary.
//   Distribution of modified UnRAR source code in separate form
//   or as a part of other software is permitted, provided that
//   full text of this paragraph, starting from "UnRAR source code"
//   words, is included in license, or in documentation if license
//   is not available, and in source code comments of resulting package.
//
// The full license is in docs/license_libs/UNRAR_LICENSE.txt.

#include "emu_inc_cipher_aes.h"

// The end of every RAR hash line.

static const char *SIGNATURE_RAR_STOP = "$/rar$";

// ---- what the processor has ----

// Found out once by rar_cpu_init (), which the module calls from module_init (), so a hook pays
// for no cpuid, which a virtual machine traps. cpuid.h comes with gcc and clang alike, MinGW and
// Apple's included, where __builtin_cpu_supports () needs a runtime library that not every one of
// them links.

static bool rar_cpu_aes   = false;
static bool rar_cpu_clmul = false;

#if defined (__x86_64__) && (defined (__GNUC__) || defined (__clang__))

#include <cpuid.h>

static void rar_cpu_init (void)
{
  u32 eax = 0;
  u32 ebx = 0;
  u32 ecx = 0;
  u32 edx = 0;

  if (__get_cpuid (1, &eax, &ebx, &ecx, &edx) == 0) return;

  // Leaf 1, ECX: bit 1 PCLMULQDQ, bit 19 SSE4.1, bit 25 AES.

  const bool pclmul = ((ecx & (1u <<  1)) != 0);
  const bool sse41  = ((ecx & (1u << 19)) != 0);
  const bool aes    = ((ecx & (1u << 25)) != 0);

  rar_cpu_clmul = ((pclmul == true) && (sse41 == true));
  rar_cpu_aes   = aes;
}

#else

static void rar_cpu_init (void)
{
}

#endif

// ---- CRC32, eight bytes a step ----

static u32 rar_crc32tab[8][256];

// The module calls this from module_init (), before any parser or hook thread can read the tables.

static void rar_crc32_init (void)
{
  for (u32 i = 0; i < 256; i++)
  {
    u32 c = i;

    for (u32 j = 0; j < 8; j++) c = ((c & 1) != 0) ? ((c >> 1) ^ 0xedb88320) : (c >> 1);

    rar_crc32tab[0][i] = c;
  }

  for (u32 i = 0; i < 256; i++)
  {
    u32 c = rar_crc32tab[0][i];

    for (u32 t = 1; t < 8; t++)
    {
      c = rar_crc32tab[0][c & 0xff] ^ (c >> 8);

      rar_crc32tab[t][i] = c;
    }
  }
}

// The running CRC32, without the inversion at either end. rar_crc32_init has to have run.

static u32 rar_crc32_tables (const u32 crc_in, const u8 *buf, const u64 len)
{
  u32 crc = crc_in;

  u64 pos = 0;

  while (pos + 8 <= len)
  {
    const u32 lo = crc ^ ((u32) buf[pos + 0] | ((u32) buf[pos + 1] << 8) | ((u32) buf[pos + 2] << 16) | ((u32) buf[pos + 3] << 24));
    const u32 hi =       ((u32) buf[pos + 4] | ((u32) buf[pos + 5] << 8) | ((u32) buf[pos + 6] << 16) | ((u32) buf[pos + 7] << 24));

    crc = rar_crc32tab[7][(lo >>  0) & 0xff]
        ^ rar_crc32tab[6][(lo >>  8) & 0xff]
        ^ rar_crc32tab[5][(lo >> 16) & 0xff]
        ^ rar_crc32tab[4][(lo >> 24) & 0xff]
        ^ rar_crc32tab[3][(hi >>  0) & 0xff]
        ^ rar_crc32tab[2][(hi >>  8) & 0xff]
        ^ rar_crc32tab[1][(hi >> 16) & 0xff]
        ^ rar_crc32tab[0][(hi >> 24) & 0xff];

    pos += 8;
  }

  while (pos < len)
  {
    crc = (crc >> 8) ^ rar_crc32tab[0][(crc ^ buf[pos]) & 0xff];

    pos++;
  }

  return crc;
}

// ---- CRC32 with carry-less multiplication ----

#if defined (__x86_64__) && (defined (__GNUC__) || defined (__clang__))

#include <emmintrin.h>
#include <smmintrin.h>
#include <wmmintrin.h>

#define RAR_CLMUL_TARGET __attribute__ ((target ("pclmul,sse4.1")))

// Folds 64 bytes a step, the way "Fast CRC Computation for Generic Polynomials Using PCLMULQDQ
// Instruction" (Gopal et al., Intel, 2009) lays it out for the reflected polynomial 0xedb88320.
// The constants are x^n mod P for the fold distances, then P and its inverse for the last
// reduction. len is at least 64 and a multiple of 16.
//
// The code follows crc32_sse42_simd_ () in third_party/zlib/crc32_simd.c of Chromium, which comes
// under Chromium's license, also in docs/license_libs/CHROMIUM_LICENSE.txt:
//
//   Copyright 2017 The Chromium Authors
//   Use of this source code is governed by a BSD-style license that can be
//   found in the Chromium source repository LICENSE file.
//
//   Redistribution and use in source and binary forms, with or without
//   modification, are permitted provided that the following conditions are
//   met:
//
//      * Redistributions of source code must retain the above copyright
//   notice, this list of conditions and the following disclaimer.
//      * Redistributions in binary form must reproduce the above
//   copyright notice, this list of conditions and the following disclaimer
//   in the documentation and/or other materials provided with the
//   distribution.
//      * Neither the name of Google LLC nor the names of its
//   contributors may be used to endorse or promote products derived from
//   this software without specific prior written permission.
//
//   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
//   "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
//   LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
//   A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
//   OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
//   SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
//   LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
//   DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
//   THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
//   (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
//   OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

RAR_CLMUL_TARGET static u32 rar_crc32_clmul (const u32 crc, const u8 *buf, const u64 len)
{
  const __m128i k1k2 = _mm_set_epi64x (0x01c6e41596, 0x0154442bd4);
  const __m128i k3k4 = _mm_set_epi64x (0x00ccaa009e, 0x01751997d0);
  const __m128i k5k0 = _mm_set_epi64x (0x0000000000, 0x0163cd6124);
  const __m128i poly = _mm_set_epi64x (0x01f7011641, 0x01db710641);

  __m128i x1 = _mm_loadu_si128 ((const __m128i *) &buf[ 0]);
  __m128i x2 = _mm_loadu_si128 ((const __m128i *) &buf[16]);
  __m128i x3 = _mm_loadu_si128 ((const __m128i *) &buf[32]);
  __m128i x4 = _mm_loadu_si128 ((const __m128i *) &buf[48]);

  x1 = _mm_xor_si128 (x1, _mm_cvtsi32_si128 ((int) crc));

  u64 pos = 64;

  while (pos + 64 <= len)
  {
    const __m128i lo1 = _mm_clmulepi64_si128 (x1, k1k2, 0x00);
    const __m128i lo2 = _mm_clmulepi64_si128 (x2, k1k2, 0x00);
    const __m128i lo3 = _mm_clmulepi64_si128 (x3, k1k2, 0x00);
    const __m128i lo4 = _mm_clmulepi64_si128 (x4, k1k2, 0x00);

    x1 = _mm_clmulepi64_si128 (x1, k1k2, 0x11);
    x2 = _mm_clmulepi64_si128 (x2, k1k2, 0x11);
    x3 = _mm_clmulepi64_si128 (x3, k1k2, 0x11);
    x4 = _mm_clmulepi64_si128 (x4, k1k2, 0x11);

    x1 = _mm_xor_si128 (_mm_xor_si128 (x1, lo1), _mm_loadu_si128 ((const __m128i *) &buf[pos +  0]));
    x2 = _mm_xor_si128 (_mm_xor_si128 (x2, lo2), _mm_loadu_si128 ((const __m128i *) &buf[pos + 16]));
    x3 = _mm_xor_si128 (_mm_xor_si128 (x3, lo3), _mm_loadu_si128 ((const __m128i *) &buf[pos + 32]));
    x4 = _mm_xor_si128 (_mm_xor_si128 (x4, lo4), _mm_loadu_si128 ((const __m128i *) &buf[pos + 48]));

    pos += 64;
  }

  // The four lanes into one.

  __m128i lo = _mm_clmulepi64_si128 (x1, k3k4, 0x00);

  x1 = _mm_clmulepi64_si128 (x1, k3k4, 0x11);
  x1 = _mm_xor_si128 (_mm_xor_si128 (x1, x2), lo);

  lo = _mm_clmulepi64_si128 (x1, k3k4, 0x00);

  x1 = _mm_clmulepi64_si128 (x1, k3k4, 0x11);
  x1 = _mm_xor_si128 (_mm_xor_si128 (x1, x3), lo);

  lo = _mm_clmulepi64_si128 (x1, k3k4, 0x00);

  x1 = _mm_clmulepi64_si128 (x1, k3k4, 0x11);
  x1 = _mm_xor_si128 (_mm_xor_si128 (x1, x4), lo);

  // What is left, 16 bytes a step.

  while (pos + 16 <= len)
  {
    lo = _mm_clmulepi64_si128 (x1, k3k4, 0x00);

    x1 = _mm_clmulepi64_si128 (x1, k3k4, 0x11);
    x1 = _mm_xor_si128 (_mm_xor_si128 (x1, _mm_loadu_si128 ((const __m128i *) &buf[pos])), lo);

    pos += 16;
  }

  // 128 bits to 64, then the Barrett reduction to 32.

  const __m128i mask = _mm_setr_epi32 (~0, 0, ~0, 0);

  __m128i t = _mm_clmulepi64_si128 (x1, k3k4, 0x10);

  x1 = _mm_xor_si128 (_mm_srli_si128 (x1, 8), t);

  t = _mm_srli_si128 (x1, 4);

  x1 = _mm_and_si128 (x1, mask);
  x1 = _mm_clmulepi64_si128 (x1, k5k0, 0x00);
  x1 = _mm_xor_si128 (x1, t);

  t = _mm_and_si128 (x1, mask);
  t = _mm_clmulepi64_si128 (t, poly, 0x10);
  t = _mm_and_si128 (t, mask);
  t = _mm_clmulepi64_si128 (t, poly, 0x00);

  x1 = _mm_xor_si128 (x1, t);

  const u32 folded = (u32) _mm_extract_epi32 (x1, 1);

  return folded;
}

#else

static u32 rar_crc32_clmul (const u32 crc, MAYBE_UNUSED const u8 *buf, MAYBE_UNUSED const u64 len)
{
  return crc;
}

#endif

// The running CRC32 of a large buffer: carry-less multiplication over the whole 16 byte blocks
// where the processor has it, the tables for the rest and everywhere else.

static u32 rar_crc32 (const u32 crc_in, const u8 *buf, const u64 len)
{
  if ((len < 64) || (rar_cpu_clmul == false))
  {
    const u32 crc = rar_crc32_tables (crc_in, buf, len);

    return crc;
  }

  const u64 whole = len & ~15ull;

  const u32 folded = rar_crc32_clmul (crc_in, buf, whole);

  const u32 crc = rar_crc32_tables (folded, &buf[whole], len - whole);

  return crc;
}

// ---- AES-CBC decryption with the AES instructions ----

// Laid out as in Intel's white paper "Intel Advanced Encryption Standard (AES) New Instructions
// Set" (Shay Gueron, 2010, 323641-001): the key expansion as AES_128_ASSIST of its Figure 24 and
// KEY_256_ASSIST_1 and KEY_256_ASSIST_2 of its Figure 26, here with the shifts applied to the
// running key, and the decryption four blocks at a time as its Figure 36.

#if defined (__x86_64__) && (defined (__GNUC__) || defined (__clang__))

#define RAR_AES_TARGET __attribute__ ((target ("aes,sse2")))

// One step of the AES-128 key expansion. assist comes from _mm_aeskeygenassist_si128, which wants
// its round constant as a literal, so the caller spells each round out.

RAR_AES_TARGET static __m128i rar_aes_expand128 (const __m128i key_in, const __m128i assist_in)
{
  const __m128i assist = _mm_shuffle_epi32 (assist_in, 0xff);

  __m128i key = key_in;

  key = _mm_xor_si128 (key, _mm_slli_si128 (key, 4));
  key = _mm_xor_si128 (key, _mm_slli_si128 (key, 4));
  key = _mm_xor_si128 (key, _mm_slli_si128 (key, 4));
  key = _mm_xor_si128 (key, assist);

  return key;
}

// The two halves of an AES-256 expansion step. The second takes its assist from the half just
// made, with round constant 0, and uses another word of it.

RAR_AES_TARGET static __m128i rar_aes_expand256_hi (const __m128i key_in, const __m128i lo)
{
  const __m128i assist = _mm_shuffle_epi32 (_mm_aeskeygenassist_si128 (lo, 0), 0xaa);

  __m128i key = key_in;

  key = _mm_xor_si128 (key, _mm_slli_si128 (key, 4));
  key = _mm_xor_si128 (key, _mm_slli_si128 (key, 4));
  key = _mm_xor_si128 (key, _mm_slli_si128 (key, 4));
  key = _mm_xor_si128 (key, assist);

  return key;
}

// The round keys for encryption, rounds + 1 of them. key_bytes is 16 or 32.

RAR_AES_TARGET static void rar_aes_expand (const u8 *key, const u32 key_bytes, __m128i *rk)
{
  rk[0] = _mm_loadu_si128 ((const __m128i *) &key[0]);

  if (key_bytes == 16)
  {
    rk[ 1] = rar_aes_expand128 (rk[0], _mm_aeskeygenassist_si128 (rk[0], 0x01));
    rk[ 2] = rar_aes_expand128 (rk[1], _mm_aeskeygenassist_si128 (rk[1], 0x02));
    rk[ 3] = rar_aes_expand128 (rk[2], _mm_aeskeygenassist_si128 (rk[2], 0x04));
    rk[ 4] = rar_aes_expand128 (rk[3], _mm_aeskeygenassist_si128 (rk[3], 0x08));
    rk[ 5] = rar_aes_expand128 (rk[4], _mm_aeskeygenassist_si128 (rk[4], 0x10));
    rk[ 6] = rar_aes_expand128 (rk[5], _mm_aeskeygenassist_si128 (rk[5], 0x20));
    rk[ 7] = rar_aes_expand128 (rk[6], _mm_aeskeygenassist_si128 (rk[6], 0x40));
    rk[ 8] = rar_aes_expand128 (rk[7], _mm_aeskeygenassist_si128 (rk[7], 0x80));
    rk[ 9] = rar_aes_expand128 (rk[8], _mm_aeskeygenassist_si128 (rk[8], 0x1b));
    rk[10] = rar_aes_expand128 (rk[9], _mm_aeskeygenassist_si128 (rk[9], 0x36));

    return;
  }

  rk[1] = _mm_loadu_si128 ((const __m128i *) &key[16]);

  rk[ 2] = rar_aes_expand128    (rk[ 0], _mm_aeskeygenassist_si128 (rk[ 1], 0x01));
  rk[ 3] = rar_aes_expand256_hi (rk[ 1], rk[ 2]);
  rk[ 4] = rar_aes_expand128    (rk[ 2], _mm_aeskeygenassist_si128 (rk[ 3], 0x02));
  rk[ 5] = rar_aes_expand256_hi (rk[ 3], rk[ 4]);
  rk[ 6] = rar_aes_expand128    (rk[ 4], _mm_aeskeygenassist_si128 (rk[ 5], 0x04));
  rk[ 7] = rar_aes_expand256_hi (rk[ 5], rk[ 6]);
  rk[ 8] = rar_aes_expand128    (rk[ 6], _mm_aeskeygenassist_si128 (rk[ 7], 0x08));
  rk[ 9] = rar_aes_expand256_hi (rk[ 7], rk[ 8]);
  rk[10] = rar_aes_expand128    (rk[ 8], _mm_aeskeygenassist_si128 (rk[ 9], 0x10));
  rk[11] = rar_aes_expand256_hi (rk[ 9], rk[10]);
  rk[12] = rar_aes_expand128    (rk[10], _mm_aeskeygenassist_si128 (rk[11], 0x20));
  rk[13] = rar_aes_expand256_hi (rk[11], rk[12]);
  rk[14] = rar_aes_expand128    (rk[12], _mm_aeskeygenassist_si128 (rk[13], 0x40));
}

RAR_AES_TARGET static void rar_cbc_decrypt_aesni (const u8 *key, const u32 key_bytes, u8 *chain, const u8 *in, u8 *out, const u32 len)
{
  const u32 rounds = (key_bytes == 16) ? 10 : 14;

  __m128i rk[15];
  __m128i dk[15];

  rar_aes_expand (key, key_bytes, rk);

  // The round keys for decryption: the same ones backwards, the inner ones through InvMixColumns.

  dk[0] = rk[rounds];

  for (u32 i = 1; i < rounds; i++) dk[i] = _mm_aesimc_si128 (rk[rounds - i]);

  dk[rounds] = rk[0];

  __m128i prev = _mm_loadu_si128 ((const __m128i *) chain);

  u32 off = 0;

  // Four blocks at a time: decryption of one block does not wait for the one before it.

  while (off + 64 <= len)
  {
    const __m128i c0 = _mm_loadu_si128 ((const __m128i *) &in[off +  0]);
    const __m128i c1 = _mm_loadu_si128 ((const __m128i *) &in[off + 16]);
    const __m128i c2 = _mm_loadu_si128 ((const __m128i *) &in[off + 32]);
    const __m128i c3 = _mm_loadu_si128 ((const __m128i *) &in[off + 48]);

    __m128i b0 = _mm_xor_si128 (c0, dk[0]);
    __m128i b1 = _mm_xor_si128 (c1, dk[0]);
    __m128i b2 = _mm_xor_si128 (c2, dk[0]);
    __m128i b3 = _mm_xor_si128 (c3, dk[0]);

    for (u32 i = 1; i < rounds; i++)
    {
      b0 = _mm_aesdec_si128 (b0, dk[i]);
      b1 = _mm_aesdec_si128 (b1, dk[i]);
      b2 = _mm_aesdec_si128 (b2, dk[i]);
      b3 = _mm_aesdec_si128 (b3, dk[i]);
    }

    b0 = _mm_aesdeclast_si128 (b0, dk[rounds]);
    b1 = _mm_aesdeclast_si128 (b1, dk[rounds]);
    b2 = _mm_aesdeclast_si128 (b2, dk[rounds]);
    b3 = _mm_aesdeclast_si128 (b3, dk[rounds]);

    _mm_storeu_si128 ((__m128i *) &out[off +  0], _mm_xor_si128 (b0, prev));
    _mm_storeu_si128 ((__m128i *) &out[off + 16], _mm_xor_si128 (b1, c0));
    _mm_storeu_si128 ((__m128i *) &out[off + 32], _mm_xor_si128 (b2, c1));
    _mm_storeu_si128 ((__m128i *) &out[off + 48], _mm_xor_si128 (b3, c2));

    prev = c3;

    off += 64;
  }

  while (off + 16 <= len)
  {
    const __m128i c0 = _mm_loadu_si128 ((const __m128i *) &in[off]);

    __m128i b0 = _mm_xor_si128 (c0, dk[0]);

    for (u32 i = 1; i < rounds; i++) b0 = _mm_aesdec_si128 (b0, dk[i]);

    b0 = _mm_aesdeclast_si128 (b0, dk[rounds]);

    _mm_storeu_si128 ((__m128i *) &out[off], _mm_xor_si128 (b0, prev));

    prev = c0;

    off += 16;
  }

  _mm_storeu_si128 ((__m128i *) chain, prev);
}

#else

static void rar_cbc_decrypt_aesni (MAYBE_UNUSED const u8 *key, MAYBE_UNUSED const u32 key_bytes, MAYBE_UNUSED u8 *chain, MAYBE_UNUSED const u8 *in, MAYBE_UNUSED u8 *out, MAYBE_UNUSED const u32 len)
{
}

#endif

// ---- AES-CBC decryption ----

// The key of a candidate, 16 bytes for RAR 3.0 and 32 for RAR 5.0. The round keys of the table AES
// are made the first time it is needed, so a processor with the AES instructions never pays for
// them, and an entry decrypted in pieces pays for them once.

typedef struct rar_aes
{
  u8  key[32];
  u32 key_bytes;

  u32  ks[60];
  bool ks_ready;

} rar_aes_t;

MAYBE_UNUSED static void rar_aes_init (rar_aes_t *aes, const u8 *key, const u32 key_bytes)
{
  memcpy (aes->key, key, key_bytes);

  aes->key_bytes = key_bytes;
  aes->ks_ready  = false;
}

// AES-CBC over whole blocks, in and out not overlapping. chain is the 16 byte block before the
// first one, the IV at the start, and is left at the last ciphertext block, so a stream can be
// decrypted in pieces. The AES instructions where the processor has them, the table AES otherwise.

MAYBE_UNUSED static void rar_cbc_decrypt (rar_aes_t *aes, u32 *chain, const u8 *in, u8 *out, const u32 len)
{
  if (rar_cpu_aes == true)
  {
    rar_cbc_decrypt_aesni (aes->key, aes->key_bytes, (u8 *) chain, in, out, len);

    return;
  }

  if (aes->ks_ready == false)
  {
    u32 key[8];

    memcpy (key, aes->key, aes->key_bytes);

    if (aes->key_bytes == 16)
    {
      aes128_set_decrypt_key (aes->ks, key, (u32 *) te0, (u32 *) te1, (u32 *) te2, (u32 *) te3, (u32 *) td0, (u32 *) td1, (u32 *) td2, (u32 *) td3);
    }
    else
    {
      aes256_set_decrypt_key (aes->ks, key, (u32 *) te0, (u32 *) te1, (u32 *) te2, (u32 *) te3, (u32 *) td0, (u32 *) td1, (u32 *) td2, (u32 *) td3);
    }

    aes->ks_ready = true;
  }

  for (u32 off = 0; off + 16 <= len; off += 16)
  {
    u32 ct[4];
    u32 pt[4];

    memcpy (ct, &in[off], 16);

    if (aes->key_bytes == 16)
    {
      aes128_decrypt (aes->ks, ct, pt, (u32 *) td0, (u32 *) td1, (u32 *) td2, (u32 *) td3, (u32 *) td4);
    }
    else
    {
      aes256_decrypt (aes->ks, ct, pt, (u32 *) td0, (u32 *) td1, (u32 *) td2, (u32 *) td3, (u32 *) td4);
    }

    pt[0] ^= chain[0];
    pt[1] ^= chain[1];
    pt[2] ^= chain[2];
    pt[3] ^= chain[3];

    chain[0] = ct[0];
    chain[1] = ct[1];
    chain[2] = ct[2];
    chain[3] = ct[3];

    memcpy (&out[off], pt, 16);
  }
}

// The CRC32 of the first unpack_size bytes of a stored entry of size bytes, which nothing but a
// decryption of all of them and a sum over them can check. The entry is decrypted piece by piece
// into the front of buf, which has room for a piece: megabytes written out for every candidate
// and read back for the sum go through the memory of the machine, a piece stays in the cache of
// the processor. What stands behind unpack_size is padding and is not decrypted.

#define RAR_STORED_PIECE 0x10000

MAYBE_UNUSED static u32 rar_cbc_crc32 (rar_aes_t *aes, u32 *chain, const u8 *data, const u64 size, const u64 unpack_size, u8 *buf)
{
  u32 crc = 0xffffffff;

  u64 left = unpack_size;

  for (u64 off = 0; (off < size) && (left > 0); off += RAR_STORED_PIECE)
  {
    const u32 len = (u32) MIN ((u64) RAR_STORED_PIECE, size - off);

    rar_cbc_decrypt (aes, chain, &data[off], buf, len);

    const u64 take = MIN (left, (u64) len);

    crc = rar_crc32 (crc, buf, take);

    left -= take;
  }

  return crc ^ 0xffffffff;
}

// An encrypted entry that is decrypted as the decoder reads on, through rar_cbc_more (). data is
// the entry, size bytes of it, a multiple of 16. plain is where it is decrypted to, and done says
// how much of it is decrypted, the first block at least.

typedef struct rar_cbc_source
{
  rar_aes_t *aes;
  const u8  *data;
  u8        *plain;
  u64        size;
  u64        done;

} rar_cbc_source_t;

// The least rar_cbc_more () decrypts at once, which is about what the stream of a wrong password
// takes before the decoder gives it up.

#define RAR_CBC_FIRST_CHUNK 512

// The more () of a stream that is decrypted on demand, see rar_bits_t: decrypts on to byte want or
// further, at least twice what is there, and answers how far plain is decrypted. Nothing is
// decrypted twice, so a second pass over the same entry costs nothing more.

MAYBE_UNUSED static u64 rar_cbc_more (void *arg, MAYBE_UNUSED const u64 have, const u64 want)
{
  rar_cbc_source_t *source = (rar_cbc_source_t *) arg;

  if (want <= source->done) return source->done;

  u64 upto = MAX (want, source->done * 2);

  upto = MAX (upto, RAR_CBC_FIRST_CHUNK);
  upto = (upto + 15) & ~15ull;
  upto = MIN (upto, source->size);

  // In CBC a block is chained to the encrypted block in front of it.

  u32 chain[4];

  memcpy (chain, &source->data[source->done - 16], 16);

  rar_cbc_decrypt (source->aes, chain, &source->data[source->done], &source->plain[source->done], (u32) (upto - source->done));

  source->done = upto;

  return upto;
}

// ---- Huffman code ----

// The most compressed bits a symbol may have to be found in the quick tables, and the largest
// alphabet of any RAR version (the literals and match codes of RAR 5.0).

#define RAR_HUFF_QUICK_BITS_MAX 9
#define RAR_HUFF_TABLE_SIZE_MAX 306

// The alphabets that get the full quick table: literals and match codes of RAR 5.0, 2.0 and 3.0.

#define RAR_HUFF_NC   306
#define RAR_HUFF_NC20 298
#define RAR_HUFF_NC30 299

typedef struct rar_huff
{
  // the size of the alphabet

  u32 max_num;

  // decode_len[n] is the first code, left aligned in 16 bits, that is longer than n bits.
  // decode_pos[n] is where the codes of n bits start in decode_num, which lists the alphabet in
  // the order of the codes.

  u32 decode_len[16];
  u32 decode_pos[16];

  // The first quick_bits bits of the input pick the length and the symbol of a short code directly.

  u32 quick_bits;

  u8  quick_len[1 << RAR_HUFF_QUICK_BITS_MAX];
  u16 quick_num[1 << RAR_HUFF_QUICK_BITS_MAX];

  u16 decode_num[RAR_HUFF_TABLE_SIZE_MAX];

} rar_huff_t;

// length_table holds the code length of every symbol of an alphabet of size symbols.

static void rar_huff_make_tables (const u8 *length_table, rar_huff_t *dec, const u32 size)
{
  dec->max_num = size;

  u32 length_count[16];

  memset (length_count, 0, sizeof (length_count));

  for (u32 i = 0; i < size; i++) length_count[length_table[i] & 0xf]++;

  // Symbols without a code are not counted.

  length_count[0] = 0;

  memset (dec->decode_num, 0, size * sizeof (dec->decode_num[0]));

  dec->decode_pos[0] = 0;
  dec->decode_len[0] = 0;

  u32 upper_limit = 0;

  for (u32 i = 1; i < 16; i++)
  {
    upper_limit += length_count[i];

    const u32 left_aligned = upper_limit << (16 - i);

    upper_limit *= 2;

    dec->decode_len[i] = left_aligned;

    dec->decode_pos[i] = dec->decode_pos[i - 1] + length_count[i - 1];
  }

  u32 copy_decode_pos[16];

  memcpy (copy_decode_pos, dec->decode_pos, sizeof (copy_decode_pos));

  for (u32 i = 0; i < size; i++)
  {
    const u32 cur_bit_length = length_table[i] & 0xf;

    if (cur_bit_length == 0) continue;

    const u32 last_pos = copy_decode_pos[cur_bit_length];

    dec->decode_num[last_pos] = (u16) i;

    copy_decode_pos[cur_bit_length]++;
  }

  // The large alphabets get more quick bits: more of their codes are found in one step, at the
  // price of a larger table to fill.

  switch (size)
  {
    case RAR_HUFF_NC:
    case RAR_HUFF_NC20:
    case RAR_HUFF_NC30:
      dec->quick_bits = RAR_HUFF_QUICK_BITS_MAX;
      break;

    default:
      dec->quick_bits = RAR_HUFF_QUICK_BITS_MAX - 3;
      break;
  }

  const u32 quick_data_size = 1u << dec->quick_bits;

  // Starts at 1 and not at 0, so that a table without any code still moves the input on.

  u32 cur_bit_length = 1;

  for (u32 code = 0; code < quick_data_size; code++)
  {
    const u32 bit_field = code << (16 - dec->quick_bits);

    while ((cur_bit_length < 16) && (bit_field >= dec->decode_len[cur_bit_length])) cur_bit_length++;

    dec->quick_len[code] = (u8) cur_bit_length;

    u32 dist = bit_field - dec->decode_len[cur_bit_length - 1];

    dist >>= (16 - cur_bit_length);

    // 0 for a table that holds no code at all.

    dec->quick_num[code] = 0;

    if (cur_bit_length < 16)
    {
      const u32 pos = dec->decode_pos[cur_bit_length] + dist;

      if (pos < size) dec->quick_num[code] = dec->decode_num[pos];
    }
  }
}

// The symbol the next bits stand for. bit_field is the next 16 bits of the input, *bits becomes
// the number of bits the symbol took.

static u32 rar_huff_decode (const rar_huff_t *dec, const u32 bit_field16, u32 *bits)
{
  // 15 bits is the longest code.

  const u32 bit_field = bit_field16 & 0xfffe;

  if (bit_field < dec->decode_len[dec->quick_bits])
  {
    const u32 code = bit_field >> (16 - dec->quick_bits);

    *bits = dec->quick_len[code];

    return dec->quick_num[code];
  }

  u32 length = 15;

  for (u32 i = dec->quick_bits + 1; i < 15; i++)
  {
    if (bit_field < dec->decode_len[i])
    {
      length = i;

      break;
    }
  }

  *bits = length;

  u32 dist = bit_field - dec->decode_len[length - 1];

  dist >>= (16 - length);

  u32 pos = dec->decode_pos[length] + dist;

  // Only a damaged stream gets here.

  if (pos >= dec->max_num) pos = 0;

  return dec->decode_num[pos];
}

// Not part of UnRAR, which builds its tables from any set of code lengths. A set that claims more
// of the code space than there is describes no Huffman code, and no packer writes one. Most sets a
// wrong key brings claim more, so it is the cheapest way to turn a candidate down before anything
// is unpacked.

MAYBE_UNUSED static bool rar_huff_fits (const u8 *lengths, const u32 size)
{
  u32 used = 0;

  for (u32 i = 0; i < size; i++)
  {
    const u32 length = lengths[i] & 0xf;

    if (length != 0) used += 0x8000 >> length;
  }

  const bool fits = (used <= 0x8000);

  return fits;
}

// ---- bit input ----

// A packed stream as a decoder reads it. in holds have bytes of a stream of in_bits bits. Where
// more is set, it is asked for the rest when the decoder gets there: it is told how many bytes are
// there and up to which byte the decoder wants to read, brings at least that much, and answers how
// many bytes are there then. So a stream that ends after a few hundred bytes, as the stream of a
// wrong password does, costs the decryption of a few hundred bytes, whatever the size of the
// entry. overrun is the flag of the decoder that reading past the end sets.

typedef struct rar_bits
{
  const u8 *in;
  u64       have;
  u64       in_bits;
  u64       bit;

  u64 (*more) (void *arg, const u64 have, const u64 want);

  void *more_arg;

  bool *overrun;

} rar_bits_t;

// Where a packed stream comes from. buf has room for all size bytes of it and holds the first have
// of them, and more () brings the rest when the decoder gets there. A caller that has the whole
// stream sets have to size, and more () is never called.

typedef struct rar_input
{
  const u8 *buf;
  u64       have;
  u64       size;

  u64 (*more) (void *arg, const u64 have, const u64 want);

  void *arg;

} rar_input_t;

static void rar_bits_init (rar_bits_t *b, const rar_input_t *input, bool *overrun)
{
  b->in       = input->buf;
  b->have     = input->have;
  b->in_bits  = input->size * 8;
  b->bit      = 0;
  b->more     = input->more;
  b->more_arg = input->arg;
  b->overrun  = overrun;
}

// An input for an entry that is decrypted as the decoder reads on. The caller has decrypted the
// first block into plain already.

MAYBE_UNUSED static void rar_cbc_input (rar_input_t *input, rar_cbc_source_t *source, rar_aes_t *aes, const u8 *data, u8 *plain, const u64 size)
{
  source->aes   = aes;
  source->data  = data;
  source->plain = plain;
  source->size  = size;
  source->done  = 16;

  input->buf  = plain;
  input->have = 16;
  input->size = size;
  input->more = rar_cbc_more;
  input->arg  = source;
}

// Has the stream brought up to byte upto, or to its end, when the buffer does not reach that far.

static void rar_bits_more (rar_bits_t *b, const u64 upto)
{
  const u64 size = b->in_bits >> 3;

  if ((b->more == NULL) || (b->have >= size)) return;

  b->have = b->more (b->more_arg, b->have, MIN (upto, size));
}

// rar_getbits () where the three bytes it reads are not all in the buffer: brings more of the
// stream, and reads zeros past its end.

static u32 rar_getbits_tail (rar_bits_t *b)
{
  const u64 byte = b->bit >> 3;

  rar_bits_more (b, byte + 3);

  const u64 have = b->have;

  u32 v = 0;

  if (byte + 0 < have) v |= (u32) b->in[byte + 0] << 16;
  if (byte + 1 < have) v |= (u32) b->in[byte + 1] <<  8;
  if (byte + 2 < have) v |= (u32) b->in[byte + 2] <<  0;

  const u32 bits = (v >> (8 - (b->bit & 7))) & 0xffff;

  return bits;
}

// The next 16 bits, zero filled past the end of the input.

static u32 rar_getbits (rar_bits_t *b)
{
  const u64 byte = b->bit >> 3;

  if (byte + 3 > b->have) return rar_getbits_tail (b);

  const u8 *p = &b->in[byte];

  const u32 v = ((u32) p[0] << 16) | ((u32) p[1] << 8) | (u32) p[2];

  const u32 bits = (v >> (8 - (b->bit & 7))) & 0xffff;

  return bits;
}

// A stream that asks for more bits than the entry holds was not written by RAR.

static void rar_addbits (rar_bits_t *b, const u32 count)
{
  b->bit += count;

  if (b->bit > b->in_bits) *b->overrun = true;
}

static u32 rar_decode_number (rar_bits_t *b, const rar_huff_t *dec)
{
  u32 bits = 0;

  const u32 number = rar_huff_decode (dec, rar_getbits (b), &bits);

  rar_addbits (b, bits);

  return number;
}

// ---- the window ----

// The bytes a decoder has unpacked, in a window of mask + 1 bytes. produced counts the bytes
// unpacked into it, written those of them that were handed on. flush () hands on what it can of the
// rest, through the filters of the version, and the window asks for it before it overwrites a byte
// that was not handed on yet.
//
// The window of RAR 1.5, 2.0 and 3.0 is as long as their largest dictionary, so a match that
// reaches further back is a stream RAR did not write, and reads zeros. The window of RAR 5.0 is
// sized to the file and can be shorter than the dictionary the archive was packed with
// (short_window): such a match, and a filter block longer than the window, is a stream the hook
// cannot unpack, and counts as unsupported.

typedef struct rar_window
{
  u8  *buf;
  u64  mask;

  u64  produced;
  u64  written;
  u64  dest_size;

  // Where produced has to stop before the next byte: at dest_size, or where the window is full of
  // bytes not handed on. Only ever too early, since a flush moves written on and never back, so it
  // starts at 0 and each byte costs one comparison.

  u64  stop;

  void (*flush) (void *arg);

  void *flush_arg;

  bool  short_window;
  bool *failed;
  bool *unsupported;

} rar_window_t;

// Whether the next byte may go into the window, making room by handing bytes on where it is full.
// UnRAR cuts the file at its unpacked size, so bytes past it are not kept. A window held full by
// bytes that cannot be handed on yet fails the stream.

static bool rar_window_room (rar_window_t *w)
{
  if (w->produced >= w->dest_size) return false;

  if (w->produced - w->written > w->mask)
  {
    w->flush (w->flush_arg);

    if (w->produced - w->written > w->mask)
    {
      if (w->short_window == true) *w->unsupported = true;

      *w->failed = true;

      return false;
    }
  }

  w->stop = MIN (w->dest_size, w->written + w->mask + 1);

  return true;
}

static void rar_emit (rar_window_t *w, const u8 byte)
{
  if ((w->produced >= w->stop) && (rar_window_room (w) == false)) return;

  w->buf[w->produced & w->mask] = byte;

  w->produced++;
}

// A match that reaches before the first byte of the file reads zeros, as UnRAR does for a file
// that does not continue a solid stream.

static void rar_copy (rar_window_t *w, const u32 length, const u64 dist)
{
  const bool beyond = ((dist != 0) && (dist <= w->produced) && (dist > w->mask + 1));

  if ((beyond == true) && (w->short_window == true))
  {
    *w->unsupported = true;
    *w->failed      = true;

    return;
  }

  const bool before = ((dist == 0) || (dist > w->produced) || (beyond == true));

  u8 *buf = w->buf;

  const u64 mask = w->mask;

  u32 todo = length;

  // In pieces up to the stop, where rar_emit () would make room or end the file.

  while ((todo > 0) && (*w->failed == false))
  {
    if ((w->produced >= w->stop) && (rar_window_room (w) == false)) return;

    const u32 piece = (u32) MIN ((u64) todo, w->stop - w->produced);

    u64 pos = w->produced;

    if (before == true)
    {
      for (u32 i = 0; i < piece; i++, pos++) buf[pos & mask] = 0;
    }
    else
    {
      for (u32 i = 0; i < piece; i++, pos++) buf[pos & mask] = buf[(pos - dist) & mask];
    }

    w->produced = pos;

    todo -= piece;
  }
}

// Hands the window bytes from position from to position to on to sum (), in two pieces where the
// window wraps.

static void rar_window_sum (const rar_window_t *w, const u64 from, const u64 to, void (*sum) (void *arg, const u8 *buf, const u64 len), void *arg)
{
  u64 at = from;

  while (at < to)
  {
    const u64 off  = at & w->mask;
    const u64 take = MIN (to - at, (w->mask + 1) - off);

    sum (arg, &w->buf[off], take);

    at += take;
  }
}

// A sum () for rar_window_sum () that runs a CRC32 over the bytes.

MAYBE_UNUSED static void rar_window_crc32 (void *arg, const u8 *buf, const u64 len)
{
  u32 *crc = (u32 *) arg;

  *crc = rar_crc32 (*crc, buf, len);
}

// ---- the audio predictors of RAR 2.0 and RAR 3.0 ----

// The magnitude of a prediction error, which both predictors sum to pick their next coefficients.

MAYBE_UNUSED static u32 rar_abs (const i32 v)
{
  const u32 magnitude = (v >= 0) ? (u32) v : (u32) (0 - v);

  return magnitude;
}

// ---- the filters RAR 3.0 and RAR 5.0 both have ----

// The targets of x86 CALL instructions, and of JMP for E8E9, back from absolute to relative. RAR
// 3.0 takes the position in the file as it is and RAR 5.0 modulo 16 MiB, so offset_mask is
// 0xffffffff or 0xffffff.

MAYBE_UNUSED static void rar_filter_e8 (u8 *data, const u32 size, const u32 file_offset, const bool e8e9, const u32 offset_mask)
{
  const u32 file_size = 0x1000000;

  const u8 cmp2 = (e8e9 == true) ? 0xe9 : 0xe8;

  for (u32 cur = 0; cur + 4 < size; )
  {
    const u8 byte = data[cur];

    cur++;

    if ((byte != 0xe8) && (byte != cmp2)) continue;

    const u32 offset = (cur + file_offset) & offset_mask;

    u8 *p = &data[cur];

    const u32 addr = (u32) p[0] | ((u32) p[1] << 8) | ((u32) p[2] << 16) | ((u32) p[3] << 24);

    u32  put   = addr;
    bool write = false;

    if ((addr & 0x80000000) != 0)
    {
      if (((addr + offset) & 0x80000000) == 0)
      {
        put   = addr + file_size;
        write = true;
      }
    }
    else if (((addr - file_size) & 0x80000000) != 0)
    {
      put   = addr - offset;
      write = true;
    }

    if (write == true)
    {
      p[0] = (u8) (put >>  0);
      p[1] = (u8) (put >>  8);
      p[2] = (u8) (put >> 16);
      p[3] = (u8) (put >> 24);
    }

    cur += 4;
  }
}

// Each channel was stored as the differences of its bytes, the channels one after another. src and
// dst do not overlap.

MAYBE_UNUSED static void rar_filter_delta (const u8 *src, u8 *dst, const u32 size, const u32 channels)
{
  u32 src_pos = 0;

  for (u32 channel = 0; channel < channels; channel++)
  {
    u8 prev = 0;

    for (u32 dest_pos = channel; dest_pos < size; dest_pos += channels, src_pos++)
    {
      prev = (u8) (prev - src[src_pos]);

      dst[dest_pos] = prev;
    }
  }
}

// ---- the room a hash gets for its entry ----

// The entry lives in the hook salt of the hash and nowhere else. hashcat allocates a hook salt for
// every line it parses and frees it with the hash, in the loader, the potfile, the outfile check
// and the self-test alike, so a parser that keeps the entry there allocates nothing and has nothing
// to free. The price is that every hook salt of a run has one size, and a line may carry megabytes
// where most carry a few bytes or none. So the size is taken from the lines of this run: the
// longest of them bounds what any of them can carry.

// Enough for the example hash of every RAR mode, whatever the lines of the run look like.

#define RAR_ROOM_MIN 256

// How long the longest line of the run is and how many lines there are. Returns false when there
// is no hash to go by: a benchmark, or a list of the hash-modes.

static bool rar_scan_lines (const user_options_extra_t *user_options_extra, u64 *longest_out, u64 *lines_out)
{
  const char *hc_hash = user_options_extra->hc_hash;

  if (hc_hash == NULL) return false;

  // The hash itself, unless it names a file of them.

  u64 longest = strlen (hc_hash);
  u64 lines   = 1;

  HCFILE fp;

  if (hc_fopen (&fp, hc_hash, "rb") == true)
  {
    longest = 0;
    lines   = 0;

    u64 cur = 0;

    char buf[4096];

    while (true)
    {
      const size_t nread = hc_fread (buf, 1, sizeof (buf), &fp);

      // (size_t) -1 is a compressed file that stops decoding, which the loader reports.

      if ((nread == 0) || (nread == (size_t) -1)) break;

      for (size_t i = 0; i < nread; i++)
      {
        if (buf[i] == '\n')
        {
          longest = MAX (longest, cur);

          lines++;

          cur = 0;
        }
        else
        {
          cur++;
        }
      }
    }

    longest = MAX (longest, cur);

    if (cur > 0) lines++;

    hc_fclose (&fp);
  }

  *longest_out = longest;
  *lines_out   = MAX (lines, 1);

  return true;
}

// hashcat clears a slot for every line it reads and holds every slot twice while it loads them,
// once per line and once per salt. A room that would take more than the share of the free host
// memory for that is cut down to what fits, and a line that carries more than the cut room is then
// refused by its parser, which hashcat reports for that line. A run whose lines fit is never cut.

static u64 rar_room_cap (const u64 room, const u64 lines, const u64 share)
{
  u64 free_mem = 0;

  if (get_free_memory (&free_mem) == false) return room;

  const u64 cap = (free_mem / share) / (lines * 2);

  if (room <= cap) return room;

  u64 capped = cap & ~15ull;

  capped = MAX (capped, RAR_ROOM_MIN);

  return capped;
}

// Whether a line of the run carries one of the marks, which name the lines that need the host hook.
// The hook stage is not free for the others: on every launch the hook buffer of the whole batch
// goes to the host and comes back, read or not. hashcat asks which kernels a mode runs before it
// loads the lines, so the lines are looked at here. Without a hash to go by, a benchmark, which
// runs the example hash, or a list of the hash-modes, the answer is no.

#define RAR_MARK_MAX 16

MAYBE_UNUSED static bool rar_lines_have (const user_options_extra_t *user_options_extra, const char **marks, const u32 marks_cnt)
{
  const char *hc_hash = user_options_extra->hc_hash;

  if (hc_hash == NULL) return false;

  HCFILE fp;

  // The hash itself, unless it names a file of them.

  if (hc_fopen (&fp, hc_hash, "rb") == false)
  {
    for (u32 m = 0; m < marks_cnt; m++)
    {
      if (strstr (hc_hash, marks[m]) != NULL) return true;
    }

    return false;
  }

  // A mark may lie across two reads, so the end of one is kept in front of the next.

  char buf[RAR_MARK_MAX + 4096];

  size_t kept = 0;

  bool found = false;

  while (found == false)
  {
    const size_t nread = hc_fread (&buf[kept], 1, sizeof (buf) - RAR_MARK_MAX, &fp);

    if ((nread == 0) || (nread == (size_t) -1)) break;

    const size_t len = kept + nread;

    for (u32 m = 0; (m < marks_cnt) && (found == false); m++)
    {
      const size_t mark_len = strlen (marks[m]);

      for (size_t i = 0; i + mark_len <= len; i++)
      {
        if (buf[i] != marks[m][0]) continue;

        if (memcmp (&buf[i], marks[m], mark_len) != 0) continue;

        found = true;

        break;
      }
    }

    kept = MIN (len, RAR_MARK_MAX - 1);

    memmove (buf, &buf[len - kept], kept);
  }

  hc_fclose (&fp);

  return found;
}

// data_max is the most a line of the mode may carry at all.

static u64 rar_data_room (const user_options_extra_t *user_options_extra, const u64 data_max)
{
  u64 longest = 0;
  u64 lines   = 0;

  if (rar_scan_lines (user_options_extra, &longest, &lines) == false) return data_max;

  // Two characters of a line make one byte, and the ciphers work on blocks of 16.

  u64 room = ((longest / 2) + 15) & ~15ull;

  room = MAX (room, RAR_ROOM_MIN);
  room = MIN (room, data_max);

  // Half of the free memory for the hook salts.

  room = rar_room_cap (room, lines, 2);

  return room;
}

// ---- the hook threads ----

// What a hook thread keeps between candidates: the decrypted entry, and how many candidates it
// could not test, for either reason.

typedef struct rar_work
{
  u8  *plain;
  bool plain_tried;

  u64 unsupported_cnt;
  u64 no_memory_cnt;

} rar_work_t;

// The decrypted entry, which every candidate needs, allocated once. If that failed, it is not
// retried and reprinted, and the candidate is counted as not tested.

static u8 *rar_work_plain (rar_work_t *work, const u64 size)
{
  if ((work->plain == NULL) && (work->plain_tried == false))
  {
    work->plain       = (u8 *) hcmalloc (size);
    work->plain_tried = true;
  }

  if (work->plain == NULL) work->no_memory_cnt++;

  return work->plain;
}

static u64 rar_unsupported_total = 0;
static u64 rar_no_memory_total   = 0;
static u32 rar_term_calls        = 0;

// Frees what a hook thread kept, and adds up what it could not test.

static void rar_work_term (rar_work_t *work)
{
  hcfree (work->plain);

  work->plain       = NULL;
  work->plain_tried = false;

  rar_unsupported_total += work->unsupported_cnt;
  rar_no_memory_total   += work->no_memory_cnt;

  work->unsupported_cnt = 0;
  work->no_memory_cnt   = 0;
}

// Called once for every hook thread at the end of a run, after rar_work_term (). The last call says
// how many candidates were not tested: they never produced a checksum to compare, and saying
// nothing would look like Exhausted. name is the RAR version, as the user knows it.

static void rar_work_report (hashcat_ctx_t *hashcat_ctx, const user_options_t *user_options, const char *name)
{
  rar_term_calls++;

  if (rar_term_calls < user_options->hook_threads) return;

  if (rar_unsupported_total > 0)
  {
    event_log_warning (hashcat_ctx, "hashcat could not decode part of a %s stream in this run.", name);
    event_log_warning (hashcat_ctx, "Candidates that reached it and could not be tested: %" PRIu64, rar_unsupported_total);
    event_log_warning (hashcat_ctx, "A correct password among them would not have been reported, so this result is");
    event_log_warning (hashcat_ctx, "incomplete rather than negative.");
    event_log_warning (hashcat_ctx, NULL);
  }

  if (rar_no_memory_total > 0)
  {
    event_log_warning (hashcat_ctx, "hashcat could not allocate the memory to test some %s candidates in this run.", name);
    event_log_warning (hashcat_ctx, "Candidates not tested for lack of memory: %" PRIu64, rar_no_memory_total);
    event_log_warning (hashcat_ctx, "A correct password among them would not have been reported, so this result is");
    event_log_warning (hashcat_ctx, "incomplete rather than negative. Fewer --hook-threads need less memory.");
    event_log_warning (hashcat_ctx, NULL);
  }

  rar_unsupported_total = 0;
  rar_no_memory_total   = 0;
  rar_term_calls        = 0;
}
