/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// hcwl - front-coded wordlist container compiler for hashcat.
//
// Compiles a plaintext wordlist into a .hcwl container that hashcat can decode
// on the GPU, removing the single-host-producer-thread wall that caps fast-hash
// straight-dict cracking. The container stores candidates front-coded (each word
// as a shared-prefix length + the differing suffix) in independent blocks, so the
// GPU can decode blocks in parallel and the host only ships compressed bytes.
//
// This tool is intentionally C (not a tools/*.py script): it must stream
// multi-billion-word, tens-of-GB corpora, which an interpreted implementation
// cannot do in acceptable time. It streams the input in file order and never
// holds a per-word array, so it scales to arbitrarily large inputs. Sorting, if
// desired, is a preprocessing step (LC_ALL=C sort): a sorted input front-codes
// a little smaller, but real popularity-ordered lists already share prefixes locally
// and preserving order keeps time-to-first-crack priority.
//
// Build:
//   gcc -O3 -o hcwl tools/hcwl.c            # portable (any arch)
//   gcc -O3 -mavx2 -o hcwl tools/hcwl.c     # x86 fast path (AVX2 scan + masked LCP)
// Usage:
//   hcwl build  <wordlist> <out.hcwl> [raw]   # 'raw' => 2-byte encoding (default: packed)
//   hcwl dump   <out.hcwl> [N]                 # decode + print first N words, self-check count
//   hcwl verify <wordlist> <out.hcwl>          # re-stream input, assert every word round-trips
// Env:
//   HCWL_K=<n>   # words per block (default 32, a good all-round size; HCWL_K=256 squeezes more from fused-only runs).
//
// Container layout (all integers little-endian):
//   header (48 bytes) | block directory (u64 x (num_blocks+1)) | front-coded stream
//   | per-block max word length (u8 x num_blocks)
//
//   header:
//     char magic[4]      "HCWL"
//     u32  version       = 2
//     u32  block_size    K (words per block)
//     u32  max_word_len  longest word kept (words longer were skipped); <= 255
//     u32  encoding      0 = HCWL_ENC_2BYTE, 1 = HCWL_ENC_PACKED
//     u32  flags         reserved (0)
//     u64  num_blocks
//     u64  num_words
//     u64  stream_bytes
//
//   block directory: num_blocks+1 byte offsets into the stream (relative to stream
//   start); entry i is where block i begins, the final entry is the stream length.
//   Blocks are independently decodable and double as restore/seek checkpoints.
//
//   per-block max word length: num_blocks bytes, one per block, giving that block's longest decoded
//   word. Host routing metadata (not uploaded): a block whose longest word exceeds the mode's pw_max
//   is fed on the host, which rejects it per word, and the rest device-decode.
//
//   stream, per block of K words (first word in a block has lcp = 0, stored whole):
//     HCWL_ENC_2BYTE : [lcp:u8][slen:u8][suffix: slen bytes]
//     HCWL_ENC_PACKED: if lcp < 15 and slen < 15: [(lcp<<4)|slen : u8]
//                      else:                       [0xFF][lcp:u8][slen:u8]
//                      then [suffix: slen bytes]
//   lcp is the byte-length of the common prefix with the previous word in the block;
//   slen is the length of the differing suffix; the word is prev[0..lcp) ++ suffix.

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#endif

#if defined(__AVX2__)
#include <immintrin.h>
#endif

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;

// Shared on-disk layout + decoder, so the compiler here and the in-tree reader (src/feeds/feed_hcwl.c)
// cannot drift. Resolves relative to this file: tools/ -> ../include/.
#include "../include/hcwl_format.h"

// ---- hex helpers, matching src/convert.c is_hexify / exec_unhexify ----

static inline int hex_nib (const u8 c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int is_valid_hex (const u8 *p, const size_t n)
{
  for (size_t i = 0; i < n; i++) if (hex_nib (p[i]) < 0) return 0;
  return 1;
}

// true if buf is a $HEX[...] wrapper (same test as hashcat's is_hexify)
static int is_hexify (const u8 *buf, const size_t len)
{
  if (len < 6) return 0;             // "$HEX[]" = 6
  if ((len & 1) == 1) return 0;      // overall length must be even
  if (memcmp (buf, "$HEX", 4) != 0) return 0;
  if (buf[4]       != '[') return 0;
  if (buf[len - 1] != ']') return 0;
  return is_valid_hex (buf + 5, len - 6);
}

// decode $HEX[...] body into out (out must hold (len-6)/2 bytes); returns decoded length
static size_t unhexify (const u8 *buf, const size_t len, u8 *out)
{
  size_t i = 0;
  for (size_t j = 5; j + 1 < len; j += 2) out[i++] = (u8) ((hex_nib (buf[j]) << 4) | hex_nib (buf[j + 1]));
  return i;
}

// ---- file mapping ----

// Map a file read-only for streaming. mmap on POSIX, a CreateFileMapping view on Windows; both let the
// OS page a tens-of-GB input in on demand rather than loading it into RAM. unmap_file () releases it.
#if defined(_WIN32)
static const u8 *map_file (const char *path, size_t *sz)
{
  HANDLE fh = CreateFileA (path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
  if (fh == INVALID_HANDLE_VALUE) { fprintf (stderr, "open %s failed\n", path); exit (1); }
  LARGE_INTEGER fsz;
  if (GetFileSizeEx (fh, &fsz) == 0) { fprintf (stderr, "GetFileSizeEx failed\n"); exit (1); }
  *sz = (size_t) fsz.QuadPart;
  if (*sz == 0) { CloseHandle (fh); return NULL; }
  HANDLE mh = CreateFileMappingA (fh, NULL, PAGE_READONLY, 0, 0, NULL);
  CloseHandle (fh);   // the mapping keeps the file alive
  if (mh == NULL) { fprintf (stderr, "CreateFileMapping failed\n"); exit (1); }
  const u8 *p = (const u8 *) MapViewOfFile (mh, FILE_MAP_READ, 0, 0, 0);
  CloseHandle (mh);   // the view keeps the mapping alive
  if (p == NULL) { fprintf (stderr, "MapViewOfFile failed\n"); exit (1); }
  return p;
}
static void unmap_file (const u8 *p, size_t sz) { (void) sz; if (p != NULL) UnmapViewOfFile ((void *) p); }
#else
static const u8 *map_file (const char *path, size_t *sz)
{
  int fd = open (path, O_RDONLY);
  if (fd < 0) { perror ("open"); exit (1); }
  struct stat st;
  if (fstat (fd, &st) != 0) { perror ("fstat"); exit (1); }
  *sz = (size_t) st.st_size;
  if (*sz == 0) { close (fd); return NULL; }
  const u8 *p = mmap (NULL, *sz, PROT_READ, MAP_PRIVATE, fd, 0);
  if (p == MAP_FAILED) { perror ("mmap"); exit (1); }
  madvise ((void *) p, *sz, MADV_SEQUENTIAL);
  close (fd);
  return p;
}
static void unmap_file (const u8 *p, size_t sz) { if (p != NULL) munmap ((void *) p, sz); }
#endif

// 64-bit file seek: the output container's directory can push the stream start past 2 GB.
#if defined(_WIN32)
static int hcwl_fseek (FILE *f, long long off, int whence) { return _fseeki64 (f, off, whence); }
#else
static int hcwl_fseek (FILE *f, long long off, int whence) { return fseeko (f, (off_t) off, whence); }
#endif

// Resolve one input line [s,we) to a candidate: decode $HEX in place into scratch.
// Returns pointer to candidate bytes (either into the mapping or scratch) and its length.
// A leading UTF-8 BOM is not part of the first word; hashcat strips it. Returns the start past any BOM.
static const u8 *skip_bom (const u8 *p, size_t sz)
{
  if (sz >= 3 && p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF) return p + 3;
  return p;
}

static const u8 *resolve_word (const u8 *s, const u8 *we, u8 *scratch, size_t *out_len)
{
  if (we > s && we[-1] == '\r') we--;   // match hashcat: a trailing CR (CRLF line ending) is not word data
  size_t L = (size_t) (we - s);
  // Gate the $HEX test on the first byte so the common (non-$HEX) word skips the is_hexify() call entirely.
  if (L >= 6 && s[0] == '$' && is_hexify (s, L))
  {
    // The $HEX[...] body decodes to (L-6)/2 bytes, written straight into the caller's HCWL_MAXW+1 scratch.
    // The caller's length guard runs only after we return, so bound it HERE: a word that would decode past
    // the buffer is over-length anyway, so report its decoded length (the caller skips and warns on it) and
    // do NOT decode: otherwise a crafted "$HEX[<512+ hex chars>]" in an untrusted wordlist overflows scratch.
    const size_t dlen = (L - 6) / 2;
    if (dlen > HCWL_MAXW) { *out_len = dlen; return s; }
    *out_len = unhexify (s, L, scratch);
    return scratch;
  }
  *out_len = L;
  return s;
}

// ---- front-coding longest-common-prefix ----
//
// SWAR (8 bytes at a time) is the portable default and is overread-safe: it only reads bytes in [0,m),
// i.e. within each word's own bytes. With -mavx2 a 32-byte masked compare is used when both operands have
// >=32 readable bytes before the mapping end (the `wide` flag); otherwise it falls back to SWAR. Result is
// identical to the scalar byte-compare the original used.
static inline u32 fc_lcp (const u8 *a, const u8 *b, u32 m, int wide)
{
#if defined(__AVX2__)
  if (wide)
  {
    u32 i = 0;
    for (; i + 32 <= m; i += 32)
    {
      __m256i va = _mm256_loadu_si256 ((const __m256i *) (a + i));
      __m256i vb = _mm256_loadu_si256 ((const __m256i *) (b + i));
      u32 neq = ~(u32) _mm256_movemask_epi8 (_mm256_cmpeq_epi8 (va, vb));
      if (neq) return i + (u32) __builtin_ctz (neq);
    }
    if (i < m)
    {
      __m256i va = _mm256_loadu_si256 ((const __m256i *) (a + i));
      __m256i vb = _mm256_loadu_si256 ((const __m256i *) (b + i));
      u32 neq = ~(u32) _mm256_movemask_epi8 (_mm256_cmpeq_epi8 (va, vb));
      u32 rem = m - i;
      neq &= (rem >= 32) ? 0xFFFFFFFFu : ((1u << rem) - 1);
      return neq ? i + (u32) __builtin_ctz (neq) : m;
    }
    return i;
  }
#else
  (void) wide;
#endif
  u32 i = 0;
  for (; i + 8 <= m; i += 8)
  {
    u64 ya, yb;
    memcpy (&ya, a + i, 8);
    memcpy (&yb, b + i, 8);
    u64 x = ya ^ yb;
    if (x) return i + ((u32) __builtin_ctzll (x) >> 3);
  }
  for (; i < m; i++) if (a[i] != b[i]) break;
  return i;
}

// ---- build ----

// Per-build state kept in registers across the hot loop (fields the original tracked in locals).
typedef struct
{
  FILE   *f;
  u8     *obuf;
  size_t  opos;
  u64    *dir;
  u64     bidx;
  u64     stream_len;
  u64     widx;
  u32     incnt;
  u32     K;
  u32     maxw;
  int     packed;
  const u8 *prev;
  u32     prevlen;
  int     prev_is_buf;
  const u8 *mapend;
  u8     *scratch;
  u8     *blk_maxlen;   // per-block longest word, written as the v2 trailer
  u8      prevbuf[HCWL_MAXW + 1];
} bstate_t;

#define OBUF_SIZE (1u << 20)

static inline void fc_flush (bstate_t *S)
{
  if (S->opos) { fwrite (S->obuf, 1, S->opos, S->f); S->opos = 0; }
}

// Encode one resolved word (L <= HCWL_MAXW guaranteed by the caller) into the stream.
static inline void fc_encode (bstate_t *S, const u8 *w, u32 L)
{
  u32 lcp;
  if (S->incnt == 0) { S->dir[S->bidx++] = S->stream_len; lcp = 0; }   // block start: whole word
  else
  {
    u32 m = (L < S->prevlen) ? L : S->prevlen;
    int wide = 0;
#if defined(__AVX2__)
    // The masked compare reads a[i..i+31] in 32-byte steps, so it may touch up to m rounded up to a
    // multiple of 32 bytes of each operand. Only take the wide path when that many bytes are readable
    // before the mapping end, else fall back to SWAR. (scratch/prevbuf are HCWL_MAXW+1 = 256 bytes, already
    // >= the largest rounded m, so they are always safe.)
    u32 mr = (m + 31u) & ~31u;
    int w_safe = (w == S->scratch) || (w + mr <= S->mapend);
    int p_safe = S->prev_is_buf       || (S->prev + mr <= S->mapend);
    wide = w_safe && p_safe;
#endif
    lcp = fc_lcp (S->prev, w, m, wide);
  }
  u32 slen = L - lcp;

  if (S->opos + (HCWL_MAXW + 8) > OBUF_SIZE) fc_flush (S);
  u8 *o = S->obuf + S->opos;
  if (S->packed)
  {
    if (lcp < 15 && slen < 15) { *o++ = (u8) ((lcp << 4) | slen); S->stream_len += 1; }
    else                       { *o++ = 0xFF; *o++ = (u8) lcp; *o++ = (u8) slen; S->stream_len += 3; }
  }
  else { *o++ = (u8) lcp; *o++ = (u8) slen; S->stream_len += 2; }
  memcpy (o, w + lcp, slen);        // bulk suffix copy (replaces the per-byte PUT macro)
  S->opos = (size_t) (o - S->obuf) + slen;
  S->stream_len += slen;

  // prev-as-pointer: point at the word's bytes in the mapping (no per-word copy); only the rare $HEX
  // word lives in the reused scratch buffer and must be copied so the next word can still read it.
  if (w == S->scratch) { memcpy (S->prevbuf, w, L); S->prev = S->prevbuf; S->prev_is_buf = 1; }
  else                 { S->prev = w;               S->prev_is_buf = 0; }
  S->prevlen = L;
  if (L > S->maxw) S->maxw = L;
  if ((u8) L > S->blk_maxlen[S->bidx - 1]) S->blk_maxlen[S->bidx - 1] = (u8) L;   // bidx-1 is this word's block
  S->widx++;
  if (++S->incnt == S->K) S->incnt = 0;
}

static int build (const char *in, const char *out, u32 encoding)
{
  // K=32 is the balanced default: it is the largest block the coalesced decode kernel accepts, so a
  // non-fused mode can take that kernel where it is the faster one on the GPU (which decode kernel wins is
  // hardware-dependent), while keeping the fused kernels near their peak. A run cracking only a fused mode
  // (NTLM with -O, or a multi-hash recipe) can rebuild at HCWL_K=256, which the fused kernels prefer; the
  // gain is GPU-dependent, roughly 10% on an RTX 4090 and little on others, and it forces every non-fused
  // mode onto the strided kernel. The directory is staged one batch at a time, so K only trades container
  // file size, not device memory.

  u32 K = 32u;
  const char *e = getenv ("HCWL_K");
  if (e) { int kk = atoi (e); if (kk >= 1 && kk <= 65535) K = (u32) kk; }

  size_t sz;
  const u8 *p = map_file (in, &sz);
  if (p == NULL) { fprintf (stderr, "empty input\n"); return 1; }
  const u8 *end = p + sz;
  const u8 *p0  = skip_bom (p, sz);   // strip a leading UTF-8 BOM, matching hashcat

  // pass 1: count words (len 0..HCWL_MAXW, after CR-strip + $HEX decode). Empty lines are kept, as hashcat
  // feeds them, and keeping them aligns container positions with the plaintext list for --skip/--restore.
  u64 nwords = 0, skipped = 0;
  u8 scratch1[HCWL_MAXW + 1];
  for (const u8 *s = p0; s < end; )
  {
    const u8 *nl = memchr (s, '\n', (size_t) (end - s));
    const u8 *we = nl ? nl : end;
    size_t L;
    (void) resolve_word (s, we, scratch1, &L);
    if (L <= HCWL_MAXW) nwords++;
    else skipped++;
    s = nl ? nl + 1 : end;
  }
  if (nwords == 0) { fprintf (stderr, "no words <= %u bytes to store\n", HCWL_MAXW); return 1; }

  u64 nblocks   = (nwords + K - 1) / K;
  u64 dir_bytes = (nblocks + 1) * sizeof (u64);
  u64 stream_start = sizeof (hcwl_header_t) + dir_bytes;

  FILE *f = fopen (out, "wb+");
  if (!f) { perror ("fopen out"); return 1; }
  if (hcwl_fseek (f, (long long) stream_start, SEEK_SET) != 0) { perror ("seek"); return 1; }

  u64 *dir = malloc (dir_bytes);
  if (!dir) { fprintf (stderr, "oom dir\n"); return 1; }

  u8 *obuf = malloc (OBUF_SIZE);
  if (!obuf) { fprintf (stderr, "oom obuf\n"); return 1; }

  u8 *blk_maxlen = calloc (nblocks, 1);
  if (!blk_maxlen) { fprintf (stderr, "oom blk_maxlen\n"); return 1; }

  bstate_t S;
  memset (&S, 0, sizeof S);
  S.f = f; S.obuf = obuf; S.dir = dir; S.K = K; S.blk_maxlen = blk_maxlen;
  S.packed = (encoding == HCWL_ENC_PACKED);
  S.mapend = end;
  u8 scratch2[HCWL_MAXW + 1];
  S.scratch = scratch2;

  // pass 2: encode. The newline scan differs by target (AVX2 window vs memchr); the per-word work is
  // fc_encode() either way.
#if defined(__AVX2__)
  {
    const __m256i vnl = _mm256_set1_epi8 ('\n');
    const u8 *ws = p0, *cur = p0;
    for (; cur + 64 <= end; cur += 64)
    {
      u64 m0 = (u32) _mm256_movemask_epi8 (_mm256_cmpeq_epi8 (_mm256_loadu_si256 ((const __m256i *) cur), vnl));
      u64 m1 = (u32) _mm256_movemask_epi8 (_mm256_cmpeq_epi8 (_mm256_loadu_si256 ((const __m256i *) (cur + 32)), vnl));
      u64 mask = m0 | (m1 << 32);
      while (mask)
      {
        int j = __builtin_ctzll (mask);
        size_t L;
        const u8 *w = resolve_word (ws, cur + j, S.scratch, &L);
        if (L <= HCWL_MAXW) fc_encode (&S, w, (u32) L);
        ws = cur + j + 1;
        mask &= mask - 1;
      }
    }
    for (; cur < end; cur++) if (*cur == '\n')
    {
      size_t L;
      const u8 *w = resolve_word (ws, cur, S.scratch, &L);
      if (L <= HCWL_MAXW) fc_encode (&S, w, (u32) L);
      ws = cur + 1;
    }
    if (ws < end)
    {
      size_t L;
      const u8 *w = resolve_word (ws, end, S.scratch, &L);
      if (L <= HCWL_MAXW) fc_encode (&S, w, (u32) L);
    }
  }
#else
  for (const u8 *s = p0; s < end; )
  {
    const u8 *nl = memchr (s, '\n', (size_t) (end - s));
    const u8 *we = nl ? nl : end;
    size_t L;
    const u8 *w = resolve_word (s, we, S.scratch, &L);
    if (L <= HCWL_MAXW) fc_encode (&S, w, (u32) L);
    s = nl ? nl + 1 : end;
  }
#endif
  fc_flush (&S);
  dir[S.bidx] = S.stream_len;   // sentinel; S.bidx must now equal nblocks

  // v2 trailer: per-block longest word. The file position is already at the end of the stream, so write
  // it here before the header and directory go in at the front.
  fwrite (blk_maxlen, 1, nblocks, f);

  hcwl_header_t h;
  memset (&h, 0, sizeof h);
  memcpy (h.magic, HCWL_MAGIC, 4);
  h.version      = HCWL_VERSION;
  h.block_size   = K;
  h.max_word_len = S.maxw;
  h.encoding     = encoding;
  h.flags        = 0;
  h.num_blocks   = nblocks;
  h.num_words    = S.widx;
  h.stream_bytes = S.stream_len;

  if (hcwl_fseek (f, 0, SEEK_SET) != 0) { perror ("seek"); return 1; }
  fwrite (&h, sizeof h, 1, f);
  fwrite (dir, 1, dir_bytes, f);
  fclose (f);
  free (dir);
  free (blk_maxlen);
  free (obuf);
  unmap_file (p, sz);

  double bpw_stream = (double) S.stream_len / S.widx;
  double bpw_total  = (double) (S.stream_len + dir_bytes) / S.widx;
  printf ("built %s (encoding=%s, K=%u)\n", out, encoding == HCWL_ENC_PACKED ? "packed" : "2-byte", K);
  printf ("  words=%llu  blocks=%llu  skipped(>%u bytes)=%llu\n",
          (unsigned long long) S.widx, (unsigned long long) nblocks, HCWL_MAXW, (unsigned long long) skipped);
  printf ("  stream=%llu B  dir=%llu B\n", (unsigned long long) S.stream_len, (unsigned long long) dir_bytes);
  printf ("  bytes/word: stream=%.3f  stream+dir=%.3f\n", bpw_stream, bpw_total);

  // A word longer than HCWL_MAXW cannot be represented (the packed suffix length is one byte), so it is
  // dropped. A plaintext wordlist would still try these, so warn loudly rather than let a container silently
  // miss cracks the list would get.

  if (skipped > 0)
  {
    fprintf (stderr, "WARNING: dropped %llu word(s) longer than %u bytes (the .hcwl format caps word length at %u). "
                     "A plaintext wordlist would still try them; this container will miss any cracks they would produce.\n",
             (unsigned long long) skipped, HCWL_MAXW, HCWL_MAXW);
  }

  return 0;
}

// ---- open + validate a container for reading ----

typedef struct
{
  const u8     *base;
  size_t        sz;
  hcwl_header_t h;
  const u64    *dir;
  const u8     *stream;
} hcwl_reader_t;

static int hcwl_open (const char *path, hcwl_reader_t *r)
{
  r->base = map_file (path, &r->sz);
  if (r->base == NULL || r->sz < sizeof (hcwl_header_t)) { fprintf (stderr, "truncated container\n"); return 1; }
  memcpy (&r->h, r->base, sizeof (hcwl_header_t));
  if (memcmp (r->h.magic, HCWL_MAGIC, 4) != 0) { fprintf (stderr, "bad magic\n"); return 1; }
  if (r->h.version != HCWL_VERSION) { fprintf (stderr, "unsupported version %u\n", r->h.version); return 1; }
  u64 dir_bytes = (r->h.num_blocks + 1) * sizeof (u64);
  if (sizeof (hcwl_header_t) + dir_bytes + r->h.stream_bytes > r->sz) { fprintf (stderr, "size mismatch\n"); return 1; }
  r->dir    = (const u64 *) (r->base + sizeof (hcwl_header_t));
  r->stream = r->base + sizeof (hcwl_header_t) + dir_bytes;
  return 0;
}

// Decode block b into out_words. Calls cb(word, len, idx, ctx) for each word.
// Returns number of words decoded in the block.
static u64 decode_block (const hcwl_reader_t *r, u64 b, u64 word_base,
                         void (*cb) (const u8 *, u32, u64, void *), void *ctx)
{
  int packed = (r->h.encoding == HCWL_ENC_PACKED);
  u64 off = r->dir[b], e = r->dir[b + 1];
  u8 prev[HCWL_MAXW + 1]; u32 prevlen = 0;
  u64 n = 0;
  while (off < e)
  {
    u8  cur[HCWL_MAXW + 1];
    u32 L;
    off = hcwl_decode_word (r->stream, off, r->h.stream_bytes, packed, prev, &prevlen, cur, &L);
    if (cb) cb (cur, L, word_base + n, ctx);
    n++;
  }
  return n;
}

// ---- dump ----

typedef struct { long limit; u64 shown; } dump_ctx_t;

static void dump_cb (const u8 *w, u32 len, u64 idx, void *vctx)
{
  dump_ctx_t *c = vctx;
  if ((long) c->shown < c->limit)
  {
    printf ("  [%llu] ", (unsigned long long) idx);
    fwrite (w, 1, len, stdout);
    putchar ('\n');
    c->shown++;
  }
}

static int dump (const char *path, long N)
{
  hcwl_reader_t r;
  if (hcwl_open (path, &r)) return 1;
  printf ("encoding=%s  K=%u  maxw=%u\n",
          r.h.encoding == HCWL_ENC_PACKED ? "packed" : "2-byte", r.h.block_size, r.h.max_word_len);
  printf ("blocks=%llu  words=%llu  stream=%llu B\n",
          (unsigned long long) r.h.num_blocks, (unsigned long long) r.h.num_words,
          (unsigned long long) r.h.stream_bytes);
  dump_ctx_t c = { N, 0 };
  u64 total = 0;
  for (u64 b = 0; b < r.h.num_blocks; b++) total += decode_block (&r, b, total, dump_cb, &c);
  printf ("decoded total words=%llu (header says %llu) %s\n",
          (unsigned long long) total, (unsigned long long) r.h.num_words,
          total == r.h.num_words ? "OK" : "MISMATCH");
  return total == r.h.num_words ? 0 : 1;
}

// ---- verify: re-stream the original input and assert every word matches ----

typedef struct { const u8 *p, *end; u8 scratch[HCWL_MAXW + 1]; u64 mism; u32 maxw; } verify_ctx_t;

// advance to the next valid input word; returns pointer+len or NULL at end
static const u8 *next_input_word (verify_ctx_t *v, size_t *out_len)
{
  while (v->p < v->end)
  {
    const u8 *nl = memchr (v->p, '\n', (size_t) (v->end - v->p));
    const u8 *we = nl ? nl : v->end;
    size_t L;
    const u8 *w = resolve_word (v->p, we, v->scratch, &L);
    v->p = nl ? nl + 1 : v->end;
    if (L <= HCWL_MAXW) { *out_len = L; return w; }
  }
  return NULL;
}

static void verify_cb (const u8 *w, u32 len, u64 idx, void *vctx)
{
  verify_ctx_t *v = vctx;
  if (len > v->maxw) v->maxw = len;
  size_t ilen;
  const u8 *iw = next_input_word (v, &ilen);
  if (iw == NULL) { v->mism++; return; }
  if (ilen != len || memcmp (iw, w, len) != 0)
  {
    if (v->mism < 10)
    {
      fprintf (stderr, "MISMATCH @%llu: container='", (unsigned long long) idx);
      fwrite (w, 1, len, stderr); fprintf (stderr, "' input='"); fwrite (iw, 1, ilen, stderr); fprintf (stderr, "'\n");
    }
    v->mism++;
  }
}

static int verify (const char *in, const char *out)
{
  hcwl_reader_t r;
  if (hcwl_open (out, &r)) return 1;
  size_t isz;
  const u8 *ip = map_file (in, &isz);
  verify_ctx_t v = { ip ? skip_bom (ip, isz) : NULL, ip ? ip + isz : NULL, {0}, 0, 0 };
  // Each block must decode to exactly K words (the last to the remainder). The device decoders read the
  // cnt the directory gives per block, while the host feed and this walk stop at the block's byte
  // boundary, so a block whose byte range holds a different number of words decodes differently on the
  // two. Audit the per-block count here, where the whole container is already being decoded.

  int       blocks_ok = 1;
  const u64 K         = r.h.block_size;
  const u64 last_words = r.h.num_words - (r.h.num_blocks - 1) * K;

  u64 total = 0;

  for (u64 b = 0; b < r.h.num_blocks; b++)
  {
    const u64 got  = decode_block (&r, b, total, verify_cb, &v);
    const u64 want = (b == (r.h.num_blocks - 1)) ? last_words : K;

    if (got != want)
    {
      if (blocks_ok) fprintf (stderr, "block %llu holds %llu words, expected %llu (device reads cnt per block; a mismatch decodes differently on host and device)\n", (unsigned long long) b, (unsigned long long) got, (unsigned long long) want);

      blocks_ok = 0;
    }

    total += got;
  }

  // input must now be exhausted too
  size_t tail;
  const u8 *extra = next_input_word (&v, &tail);

  // The header's max_word_len is trusted at load (hashcat bounds and clamps rather than rescanning), so
  // audit it here: the true longest decoded word must equal the declared maximum.
  int maxw_ok = (v.maxw == r.h.max_word_len);

  int ok = (v.mism == 0) && (extra == NULL) && (total == r.h.num_words) && maxw_ok && blocks_ok;
  printf ("verify %s vs %s: words=%llu mismatches=%llu maxw=%u declared=%u blocks=%s %s\n",
          in, out, (unsigned long long) total, (unsigned long long) v.mism, v.maxw, r.h.max_word_len, blocks_ok ? "ok" : "BAD", ok ? "OK" : "FAIL");
  if (maxw_ok == 0) fprintf (stderr, "max_word_len mismatch: longest decoded word is %u, header declares %u\n", v.maxw, r.h.max_word_len);
  return ok ? 0 : 1;
}

int main (int argc, char **argv)
{
  if (argc >= 4 && strcmp (argv[1], "build") == 0)
  {
    u32 enc = (argc >= 5 && strcmp (argv[4], "raw") == 0) ? HCWL_ENC_2BYTE : HCWL_ENC_PACKED;
    return build (argv[2], argv[3], enc);
  }
  if (argc >= 3 && strcmp (argv[1], "dump") == 0)   return dump (argv[2], argc > 3 ? atol (argv[3]) : 10);
  if (argc >= 4 && strcmp (argv[1], "verify") == 0) return verify (argv[2], argv[3]);

  fprintf (stderr,
    "usage:\n"
    "  %s build  <wordlist> <out.hcwl> [raw]\n"
    "  %s dump   <out.hcwl> [N]\n"
    "  %s verify <wordlist> <out.hcwl>\n"
    "env: HCWL_K=<n> words per block (default 32; 256 for fused-only runs)\n",
    argv[0], argv[0], argv[0]);
  return 1;
}
