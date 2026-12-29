/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifndef HC_HCWL_FORMAT_H
#define HC_HCWL_FORMAT_H

#include <stdint.h>
#include <string.h>

// Shared on-disk layout of the front-coded wordlist container (.hcwl). This header is the single
// source of truth for the format so the offline compiler (tools/hcwl.c) and the in-tree reader
// (src/feeds/feed_hcwl.c) cannot drift. The full layout is documented in tools/hcwl.c; in brief:
//
//   header (48 bytes, little-endian) | block directory (u64 x (num_blocks+1)) | front-coded stream
//   | per-block max word length (u8 x num_blocks)
//
// The trailer after the stream holds, per block, the longest word that block decodes to. It is host
// routing metadata and is not uploaded to the device: the dispatcher sends a block whose longest word
// exceeds the mode's pw_max to the host feed, which rejects it per word, and device-decodes the rest.
//
// Each block holds block_size words; the first word of a block is stored whole (lcp 0), the rest as
// a shared-prefix length plus the differing suffix. Blocks are independently decodable, which is
// what lets the GPU decode them in parallel and what makes them restore/seek checkpoints.
//
// Integers are stored in native little-endian order; hashcat's backends are little-endian and the
// compiler runs on the same class of host, so no byte swapping is performed.

#define HCWL_MAGIC        "HCWL"
#define HCWL_VERSION      2u     // v2 appends a per-block max-length trailer (see layout above)
#define HCWL_MAXW         255u   // longest word kept; lcp and slen each fit in one byte

#define HCWL_ENC_2BYTE    0u     // per word: [lcp:u8][slen:u8][suffix]
#define HCWL_ENC_PACKED   1u     // per word: [(lcp<<4)|slen:u8] if both <15, else [0xFF][lcp:u8][slen:u8]; then suffix

typedef struct hcwl_header
{
  char     magic[4];
  uint32_t version;
  uint32_t block_size;    // K, words per block
  uint32_t max_word_len;  // longest word kept at compile time (<= HCWL_MAXW)
  uint32_t encoding;      // HCWL_ENC_*
  uint32_t flags;         // reserved (0)
  uint64_t num_blocks;
  uint64_t num_words;
  uint64_t stream_bytes;
} hcwl_header_t;

// Decode one front-coded word from the stream at byte offset off; stream_bytes is the stream length.
// prev/prevlen hold the previous word in the block (prevlen 0 at a block start, where lcp is 0). Writes
// the decoded bytes into cur (caller supplies at least HCWL_MAXW+1 bytes), null-terminates it, sets
// *cur_len, updates prev for the next call, and returns the advanced stream offset. packed is non-zero
// for HCWL_ENC_PACKED.
//
// A container is untrusted input. lcp and slen are read straight from the stream (0..255 each), so they
// are clamped here: the sum can never exceed HCWL_MAXW, which keeps every write inside the caller's
// HCWL_MAXW+1 buffers, and the suffix read is clamped to what remains of the stream. A word that runs
// off the end decodes to as much as fits and the returned offset is stream_bytes, so the caller stops.
// Callers must pass off <= stream_bytes.
static inline uint64_t hcwl_decode_word (const uint8_t *stream, uint64_t off, const uint64_t stream_bytes,
                                         const int packed, uint8_t *prev, uint32_t *prevlen,
                                         uint8_t *cur, uint32_t *cur_len)
{
  uint32_t lcp = 0, slen = 0;

  if (packed)
  {
    if (off >= stream_bytes) { cur[0] = 0; *cur_len = 0; return stream_bytes; }

    const uint32_t c = stream[off++];

    if (c == 0xFF)
    {
      if ((stream_bytes - off) < 2) { cur[0] = 0; *cur_len = 0; return stream_bytes; }

      lcp  = stream[off++];
      slen = stream[off++];
    }
    else
    {
      lcp  = c >> 4;
      slen = c & 0x0F;
    }
  }
  else
  {
    if ((stream_bytes - off) < 2) { cur[0] = 0; *cur_len = 0; return stream_bytes; }

    lcp  = stream[off++];
    slen = stream[off++];
  }

  // lcp cannot exceed the previous word's length: the prefix is copied from prev[], of which only
  // *prevlen bytes are initialized (0 at a block start). An untrusted container claiming a larger lcp
  // would copy stale or uninitialized bytes into the candidate, which gidd_to_pw_t_hcwl () reports as a
  // crack's plaintext. Clamp to *prevlen, which is written every call and was otherwise never read.

  if (lcp > *prevlen) lcp = *prevlen;

  // slen is the suffix the stream carries. off advances by it below so the cursor stays aligned with the
  // next word even when the word does not fit cur[]/prev[]; the copy into cur[] is clamped separately.

  if (slen > stream_bytes - off) slen = (uint32_t) (stream_bytes - off);

  uint32_t slen_cpy = slen;

  if (slen_cpy > HCWL_MAXW - lcp) slen_cpy = HCWL_MAXW - lcp;

  for (uint32_t i = 0; i < lcp;      i++) cur[i]       = prev[i];
  for (uint32_t i = 0; i < slen_cpy; i++) cur[lcp + i] = stream[off + i];

  off += slen;

  const uint32_t len = lcp + slen_cpy;

  cur[len] = 0;

  memcpy (prev, cur, len);

  *prevlen = len;
  *cur_len = len;

  return off;
}

#endif // HC_HCWL_FORMAT_H
