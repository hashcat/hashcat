/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// What the RAR modules 46500, 46600, 46700 and 46800 share: the CRC32 and AES-CBC the hooks spend
// their time in when an entry is large, the Huffman code, the bit input and the window of the
// decoders, the filters RAR 3.0 and RAR 5.0 both have, the room a hash gets for its entry and the
// bookkeeping of the hook threads. Included by the decoder file of each version, as one translation
// unit, nothing exported.
//
// The Huffman code and the filters follow the format as https://github.com/bitplane/rar-research
// describes it (HUFFMAN_CONSTRUCTION.md, FILTER_TRANSFORMS.md).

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

// The constants of rar_crc32_clmul, two for a fold over 512 bits and two for one over 128.

static u64 rar_crc32_fold_k[4];

// x^n mod P for the CRC32 polynomial P = 0x104c11db7, bit reversed into the top 32 of 64 bits, the
// order rar_crc32_clmul multiplies in.

static u64 rar_crc32_xpow (const u32 n)
{
  u64 r = 1;

  for (u32 i = 0; i < n; i++)
  {
    r <<= 1;

    if ((r >> 32) != 0) r ^= 0x104c11db7ull;
  }

  u64 out = 0;

  for (u32 i = 0; i < 32; i++) out |= ((r >> i) & 1) << (63 - i);

  return out;
}

// The module calls this from module_init (), before any parser or hook thread can read the tables.
// Table 0 is the CRC32 of each byte value with the reflected polynomial 0xedb88320. Table t is that
// CRC carried on through t zero bytes, so eight lookups take eight bytes at once.

static void rar_crc32_init (void)
{
  for (u32 n = 0; n < 256; n++)
  {
    u32 r = n;

    for (u32 k = 0; k < 8; k++) r = (r >> 1) ^ (0xedb88320 & (0 - (r & 1)));

    rar_crc32tab[0][n] = r;
  }

  for (u32 t = 1; t < 8; t++)
  {
    for (u32 n = 0; n < 256; n++)
    {
      const u32 prev = rar_crc32tab[t - 1][n];

      rar_crc32tab[t][n] = (prev >> 8) ^ rar_crc32tab[0][prev & 0xff];
    }
  }

  rar_crc32_fold_k[0] = rar_crc32_xpow (512 + 64 - 1);
  rar_crc32_fold_k[1] = rar_crc32_xpow (512 - 1);
  rar_crc32_fold_k[2] = rar_crc32_xpow (128 + 64 - 1);
  rar_crc32_fold_k[3] = rar_crc32_xpow (128 - 1);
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

// The register after a message M, from 0, is M (x) x^32 mod P (x), where the first bit of M is its
// highest power. Messages whose polynomials agree mod P leave the same register, so a block X of 128
// bits followed by 128 bits more can be replaced by X x^128 mod P added onto those. Split into its
// halves, X = L x^64 + H, and X x^128 = L x^192 + H x^128, where each half times x^n mod P, a
// constant of 32 bits, fits in 128 bits again: one carry-less multiplication a half. Four lanes go
// 512 bits on a step, then join, and the tables sum the last 16 bytes.
//
// Bit i of a block as loaded is the coefficient of x^(127 - i). A product of two such halves comes
// out one power of x short, so the constants are x^(n - 1) mod P, from rar_crc32_init.

#if defined (__x86_64__) && (defined (__GNUC__) || defined (__clang__))

#include <emmintrin.h>
#include <smmintrin.h>
#include <wmmintrin.h>

#define RAR_CLMUL_TARGET __attribute__ ((target ("pclmul,sse4.1")))

#define RAR_CLMUL_LANES 4

// A block moved on by the distance whose constants k holds, still to be added onto what follows.

RAR_CLMUL_TARGET static __m128i rar_crc32_fold (const __m128i x, const __m128i k)
{
  const __m128i lo = _mm_clmulepi64_si128 (x, k, 0x00);
  const __m128i hi = _mm_clmulepi64_si128 (x, k, 0x11);

  return _mm_xor_si128 (lo, hi);
}

// len is at least 64 and a multiple of 16.

RAR_CLMUL_TARGET static u32 rar_crc32_clmul (const u32 crc, const u8 *buf, const u64 len)
{
  const __m128i k512 = _mm_loadu_si128 ((const __m128i *) &rar_crc32_fold_k[0]);
  const __m128i k128 = _mm_loadu_si128 ((const __m128i *) &rar_crc32_fold_k[2]);

  __m128i x[RAR_CLMUL_LANES];

  #pragma GCC unroll 4
  for (u32 l = 0; l < RAR_CLMUL_LANES; l++) x[l] = _mm_loadu_si128 ((const __m128i *) &buf[16 * l]);

  // A register to carry on from is the same as those bits added onto the first 32 of the message.

  x[0] = _mm_xor_si128 (x[0], _mm_cvtsi32_si128 ((int) crc));

  u64 pos = 16 * RAR_CLMUL_LANES;

  while ((pos + (16 * RAR_CLMUL_LANES)) <= len)
  {
    #pragma GCC unroll 4
    for (u32 l = 0; l < RAR_CLMUL_LANES; l++)
    {
      x[l] = _mm_xor_si128 (rar_crc32_fold (x[l], k512), _mm_loadu_si128 ((const __m128i *) &buf[pos + (16 * l)]));
    }

    pos += 16 * RAR_CLMUL_LANES;
  }

  __m128i acc = x[0];

  for (u32 l = 1; l < RAR_CLMUL_LANES; l++) acc = _mm_xor_si128 (rar_crc32_fold (acc, k128), x[l]);

  for (; (pos + 16) <= len; pos += 16)
  {
    acc = _mm_xor_si128 (rar_crc32_fold (acc, k128), _mm_loadu_si128 ((const __m128i *) &buf[pos]));
  }

  u8 last[16];

  _mm_storeu_si128 ((__m128i *) last, acc);

  const u32 out = rar_crc32_tables (0, last, 16);

  return out;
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

// The round keys come from hashcat's AES key schedule, as for the table AES below. The instructions
// run the equivalent inverse cipher of FIPS-197 (5.3.5), whose round keys are the encryption ones
// in reverse order, those between the first and the last through InvMixColumns (AESIMC).

#if defined (__x86_64__) && (defined (__GNUC__) || defined (__clang__))

#define RAR_AES_TARGET __attribute__ ((target ("aes,sse2")))

// A CBC block needs the one before it only for its last XOR, and AESDEC takes several cycles
// before its result can be used, so blocks go through the rounds side by side. The loops over them
// are unrolled: without that, gcc 14 at -O2 decrypts at less than a third of the speed.

#define RAR_AES_LANES 4

// The round keys for decryption, rounds + 1 blocks of 16 bytes, into dk. key_bytes is 16 or 32.

RAR_AES_TARGET static void rar_aesni_decrypt_keys (u32 *dk, const u32 *key, const u32 key_bytes)
{
  const u32 rounds = (key_bytes == 16) ? 10 : 14;

  u32 ek[60];

  if (key_bytes == 16)
  {
    aes128_set_encrypt_key (ek, key, (u32 *) te0, (u32 *) te1, (u32 *) te2, (u32 *) te3);
  }
  else
  {
    aes256_set_encrypt_key (ek, key, (u32 *) te0, (u32 *) te1, (u32 *) te2, (u32 *) te3);
  }

  // The schedule keeps the first byte of a word in its top bits, the instructions take the bytes in
  // the order of the key.

  for (u32 i = 0; i < 4 * (rounds + 1); i++) ek[i] = byte_swap_32 (ek[i]);

  for (u32 r = 0; r <= rounds; r++)
  {
    __m128i k = _mm_loadu_si128 ((const __m128i *) &ek[4 * (rounds - r)]);

    if ((r > 0) && (r < rounds)) k = _mm_aesimc_si128 (k);

    _mm_storeu_si128 ((__m128i *) &dk[4 * r], k);
  }
}

RAR_AES_TARGET static void rar_cbc_decrypt_aesni (const u32 *dk, const u32 key_bytes, u8 *chain, const u8 *in, u8 *out, const u32 len)
{
  const u32 rounds = (key_bytes == 16) ? 10 : 14;

  __m128i k[15];

  for (u32 r = 0; r <= rounds; r++) k[r] = _mm_loadu_si128 ((const __m128i *) &dk[4 * r]);

  __m128i prev = _mm_loadu_si128 ((const __m128i *) chain);

  u32 off = 0;

  while ((off + (16 * RAR_AES_LANES)) <= len)
  {
    __m128i c[RAR_AES_LANES];
    __m128i b[RAR_AES_LANES];

    #pragma GCC unroll 4
    for (u32 l = 0; l < RAR_AES_LANES; l++)
    {
      c[l] = _mm_loadu_si128 ((const __m128i *) &in[off + (16 * l)]);
      b[l] = _mm_xor_si128 (c[l], k[0]);
    }

    for (u32 r = 1; r < rounds; r++)
    {
      #pragma GCC unroll 4
      for (u32 l = 0; l < RAR_AES_LANES; l++) b[l] = _mm_aesdec_si128 (b[l], k[r]);
    }

    #pragma GCC unroll 4
    for (u32 l = 0; l < RAR_AES_LANES; l++)
    {
      b[l] = _mm_aesdeclast_si128 (b[l], k[rounds]);

      _mm_storeu_si128 ((__m128i *) &out[off + (16 * l)], _mm_xor_si128 (b[l], prev));

      prev = c[l];
    }

    off += 16 * RAR_AES_LANES;
  }

  for (; (off + 16) <= len; off += 16)
  {
    const __m128i c = _mm_loadu_si128 ((const __m128i *) &in[off]);

    __m128i b = _mm_xor_si128 (c, k[0]);

    for (u32 r = 1; r < rounds; r++) b = _mm_aesdec_si128 (b, k[r]);

    b = _mm_aesdeclast_si128 (b, k[rounds]);

    _mm_storeu_si128 ((__m128i *) &out[off], _mm_xor_si128 (b, prev));

    prev = c;
  }

  _mm_storeu_si128 ((__m128i *) chain, prev);
}

#else

static void rar_aesni_decrypt_keys (MAYBE_UNUSED u32 *dk, MAYBE_UNUSED const u32 *key, MAYBE_UNUSED const u32 key_bytes)
{
}

static void rar_cbc_decrypt_aesni (MAYBE_UNUSED const u32 *dk, MAYBE_UNUSED const u32 key_bytes, MAYBE_UNUSED u8 *chain, MAYBE_UNUSED const u8 *in, MAYBE_UNUSED u8 *out, MAYBE_UNUSED const u32 len)
{
}

#endif

// ---- AES-CBC decryption ----

// The key of a candidate, 16 bytes for RAR 3.0 and 32 for RAR 5.0. The round keys are made the
// first time they are needed, so an entry decrypted in pieces pays for them once: those of the
// table AES, or with the AES instructions those of the equivalent inverse cipher, which fit in ks
// as well.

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
  if (aes->ks_ready == false)
  {
    u32 key[8];

    memcpy (key, aes->key, aes->key_bytes);

    if (rar_cpu_aes == true)
    {
      rar_aesni_decrypt_keys (aes->ks, key, aes->key_bytes);
    }
    else if (aes->key_bytes == 16)
    {
      aes128_set_decrypt_key (aes->ks, key, (u32 *) te0, (u32 *) te1, (u32 *) te2, (u32 *) te3, (u32 *) td0, (u32 *) td1, (u32 *) td2, (u32 *) td3);
    }
    else
    {
      aes256_set_decrypt_key (aes->ks, key, (u32 *) te0, (u32 *) te1, (u32 *) te2, (u32 *) te3, (u32 *) td0, (u32 *) td1, (u32 *) td2, (u32 *) td3);
    }

    aes->ks_ready = true;
  }

  if (rar_cpu_aes == true)
  {
    rar_cbc_decrypt_aesni (aes->ks, aes->key_bytes, (u8 *) chain, in, out, len);

    return;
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

// A canonical Huffman code, as every RAR version since 2.0 writes its tables: only the code lengths
// are stored, the codes of one length are consecutive and come in the order of their symbols, and
// the first code of n bits follows the last one of n - 1 bits, shifted left by one. A code of up to
// fast_bits bits is found with one lookup of the next bits of the input, a longer one length by
// length from where the lookup says it can start. The largest alphabet is that of the literals and
// match codes of RAR 5.0. Of 8 to 11 lookup bits, 10 unpacked the RAR 2.0 and RAR 5.0 test streams
// fastest.

#define RAR_HUFF_FAST_BITS 10
#define RAR_HUFF_SYMS_MAX 306

typedef struct rar_huff
{
  // the number of symbols of the alphabet

  u32 syms;

  // The codes of n bits are the count[n] numbers from first[n] on, as n-bit numbers, and the code c
  // of n bits stands for sorted[c + offset[n]]. sorted lists the symbols that have a code by code
  // length, then by symbol. end is where the codes stop, left aligned in 16 bits: 0x10000 when
  // they fill the code space.

  u32 count[16];
  u32 first[16];
  u32 offset[16];
  u32 end;

  u16 sorted[RAR_HUFF_SYMS_MAX];

  // For each value of the next fast_bits bits of the input: the length and symbol of the code it
  // starts with, or for a longer code 16 plus the shortest length it can have.

  u32 fast_bits;

  u8  fast_len[1 << RAR_HUFF_FAST_BITS];
  u16 fast_sym[1 << RAR_HUFF_FAST_BITS];

} rar_huff_t;

// lengths holds the code length of every symbol of an alphabet of syms symbols, 0 for a symbol
// without a code. A set of lengths that does not fill the code space, or claims more of it than
// there is, still gives a table: the bits past the last code decode to the symbols the formulas
// below give, which only a damaged stream or a wrong key reaches.

static void rar_huff_make_tables (const u8 *lengths, rar_huff_t *dec, const u32 syms)
{
  u32 count[16] = { 0 };

  for (u32 sym = 0; sym < syms; sym++)
  {
    const u32 n = lengths[sym] & 0xf;

    if (n != 0) count[n]++;
  }

  // place[n] is where the symbols of n bits go in sorted.

  u32 place[16];

  u32 code  = 0;
  u32 index = 0;

  for (u32 n = 1; n < 16; n++)
  {
    dec->count[n]  = count[n];
    dec->first[n]  = code;
    dec->offset[n] = index - code;

    place[n] = index;

    index += count[n];

    code = (code + count[n]) << 1;
  }

  dec->end = code;

  for (u32 sym = 0; sym < syms; sym++)
  {
    const u32 n = lengths[sym] & 0xf;

    if (n != 0) dec->sorted[place[n]++] = (u16) sym;
  }

  // index is the number of symbols with a code. The positions past them read as symbol 0.

  memset (&dec->sorted[index], 0, (syms - index) * sizeof (dec->sorted[0]));

  // The literal and match alphabets, the only ones of more than 256 symbols, get the wide lookup.
  // The others are small enough that a narrow one finds most of their codes, and costs a table
  // an eighth the size to fill for every block.

  const u32 fast_bits = (syms > 256) ? RAR_HUFF_FAST_BITS : (RAR_HUFF_FAST_BITS - 3);

  const u32 slots = 1u << fast_bits;

  dec->syms      = syms;
  dec->fast_bits = fast_bits;

  // The codes of each length take the slots that follow those of the length before. A code of n
  // bits up to fast_bits fills the 2^(fast_bits - n) slots it starts. Past fast_bits the slots,
  // which the codes of n bits start or reach into, get n as their hint, and the rest 15, which is
  // also where the bits past the codes of a table that does not fill the code space go.

  u32 from = 0;

  for (u32 n = 1; (n < 16) && (from < slots); n++)
  {
    const u32 stop = dec->first[n] + dec->count[n];

    u32 to = slots;

    if (n <= fast_bits)
    {
      to = MIN (slots, stop << (fast_bits - n));
    }
    else if (n < 15)
    {
      const u32 step = n - fast_bits;

      to = MIN (slots, (stop + (1u << step) - 1) >> step);
    }

    for (u32 i = from; i < to; i++)
    {
      if (n <= fast_bits)
      {
        dec->fast_len[i] = (u8) n;
        dec->fast_sym[i] = dec->sorted[place[n] - count[n] + ((i - from) >> (fast_bits - n))];
      }
      else
      {
        dec->fast_len[i] = (u8) (16 + n);
        dec->fast_sym[i] = 0;
      }
    }

    from = MAX (from, to);
  }
}

// The symbol the next bits stand for. next16 is the next 16 bits of the input, *bits becomes the
// number of bits the symbol took.

static u32 rar_huff_decode (const rar_huff_t *dec, const u32 next16, u32 *bits)
{
  const u32 slot = next16 >> (16 - dec->fast_bits);

  const u32 hint = dec->fast_len[slot];

  if (hint < 16)
  {
    *bits = hint;

    return dec->fast_sym[slot];
  }

  // From the hint on, the input is never below the first code of the length it is tried at, so
  // the first length whose codes take it is that of the code. No code is longer than 15 bits.

  u32 n    = hint - 16;
  u32 code = next16 >> (16 - n);

  while ((n < 15) && ((code - dec->first[n]) >= dec->count[n]))
  {
    n++;

    code = next16 >> (16 - n);
  }

  *bits = n;

  const u32 at = code + dec->offset[n];

  // Only a damaged stream points past the symbols of the table.

  const u32 sym = (at < dec->syms) ? dec->sorted[at] : dec->sorted[0];

  return sym;
}

// A set of code lengths that claims more of the code space than there is describes no Huffman code,
// and no packer writes one. Most sets a wrong key brings claim more, so it is the cheapest way to
// turn a candidate down before anything is unpacked.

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

// RAR packs its bits from the most significant bit of each byte down. The decoders look at the
// next 16 bits of the stream and then say how many of them they used.
//
// rar_bits_peek () where the bytes it needs are not all in the buffer: asks for more of the stream,
// and takes zeros past its end.

static u32 rar_bits_peek_tail (rar_bits_t *b)
{
  const u64 at = b->bit >> 3;

  rar_bits_more (b, at + 3);

  u32 window = 0;

  for (u64 i = at; i < at + 3; i++) window = (window << 8) | ((i < b->have) ? b->in[i] : 0);

  return ((window << (b->bit & 7)) >> 8) & 0xffff;
}

// The next 16 bits, zero filled past the end of the input.

static u32 rar_bits_peek (rar_bits_t *b)
{
  const u64 at = b->bit >> 3;

  if (at + 3 > b->have) return rar_bits_peek_tail (b);

  const u32 window = ((u32) b->in[at] << 16) | ((u32) b->in[at + 1] << 8) | b->in[at + 2];

  return ((window << (b->bit & 7)) >> 8) & 0xffff;
}

// Uses count bits. A stream that uses more bits than the entry holds was not written by RAR.

static void rar_bits_skip (rar_bits_t *b, const u32 count)
{
  b->bit += count;

  if (b->bit > b->in_bits) *b->overrun = true;
}

// The next symbol of code dec, and the bits it took.

static u32 rar_huff_read (rar_bits_t *b, const rar_huff_t *dec)
{
  u32 used = 0;

  const u32 sym = rar_huff_decode (dec, rar_bits_peek (b), &used);

  rar_bits_skip (b, used);

  return sym;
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
// The file ends at its unpacked size, so bytes past it are not kept. A window held full by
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

// A match of length bytes, dist bytes back. One that reaches before the first byte of the file
// gives zeros, as the format has it for a file that is not solid, and so does one that reaches
// further back than the window of RAR 1.5, 2.0 or 3.0 is long, which no packer writes. A window of
// RAR 5.0 sized to the file cannot give such a match the bytes it asks for, which makes the stream
// unsupported.

static void rar_copy (rar_window_t *w, const u32 length, const u64 dist)
{
  const bool too_far = (dist > w->mask + 1);

  if ((too_far == true) && (dist <= w->produced) && (w->short_window == true))
  {
    *w->unsupported = true;
    *w->failed      = true;

    return;
  }

  const bool zeros = ((dist == 0) || (dist > w->produced) || (too_far == true));

  u32 left = length;

  while ((left > 0) && (*w->failed == false))
  {
    // In runs up to the stop, where the window has to make room or the file ends.

    if ((w->produced >= w->stop) && (rar_window_room (w) == false)) return;

    const u64 room = w->stop - w->produced;

    const u32 run = (left < room) ? left : (u32) room;

    const u64 end = w->produced + run;

    if (zeros == true)
    {
      for (u64 at = w->produced; at < end; at++) w->buf[at & w->mask] = 0;
    }
    else
    {
      for (u64 at = w->produced; at < end; at++) w->buf[at & w->mask] = w->buf[(at - dist) & w->mask];
    }

    w->produced = end;

    left -= run;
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

// The x86 filters. The packer made the 32-bit address behind each E8 byte (CALL), and each E9
// byte (JMP) for E8E9, absolute by adding the position of the address in the file, under a model
// of the file as 16 MiB long. This takes it back. RAR 3.0 takes the position as it is and RAR 5.0
// modulo 16 MiB, so offset_mask is 0xffffffff or 0xffffff. The packer only writes an address into
// the two ranges tested here, so one it left alone is left alone.

MAYBE_UNUSED static void rar_filter_e8 (u8 *data, const u32 size, const u32 file_offset, const bool e8e9, const u32 offset_mask)
{
  const u32 model = 0x1000000;

  const u8 opcode_mask = (e8e9 == true) ? 0xfe : 0xff;

  u32 at = 0;

  while (at + 5 <= size)
  {
    if ((data[at] & opcode_mask) != 0xe8)
    {
      at++;

      continue;
    }

    u8 *field = &data[at + 1];

    const u32 offset = (file_offset + at + 1) & offset_mask;

    const u32 addr = (u32) field[0] | ((u32) field[1] << 8) | ((u32) field[2] << 16) | ((u32) field[3] << 24);

    // As 32-bit signed numbers: an address of 0 to the model was moved up by offset, and a
    // negative one that offset makes positive again was moved down by the model.

    u32 put = addr;

    if (addr < model)
    {
      put = addr - offset;
    }
    else if ((addr >= 0x80000000) && ((addr + offset) < 0x80000000))
    {
      put = addr + model;
    }

    field[0] = (u8) (put >>  0);
    field[1] = (u8) (put >>  8);
    field[2] = (u8) (put >> 16);
    field[3] = (u8) (put >> 24);

    // The next opcode is looked for behind the address, never inside it.

    at += 5;
  }
}

// The delta filter: the block holds the bytes of each of channels interleaved channels, channel
// after channel, each stored as the negated differences of its bytes. src and dst do not overlap.

MAYBE_UNUSED static void rar_filter_delta (const u8 *src, u8 *dst, const u32 size, const u32 channels)
{
  const u8 *in = src;

  for (u32 c = 0; c < channels; c++)
  {
    u8 acc = 0;

    for (u32 at = c; at < size; at += channels)
    {
      acc = (u8) (acc - *in++);

      dst[at] = acc;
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
