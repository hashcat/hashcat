/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// The hcwl feed: a front-coded wordlist container (.hcwl, built by tools/hcwl.c) read as attack mode
// 0. This phase decodes on the host, one word per thread_next (), which is correct but no faster than
// a plain wordlist: the win comes later, when the dispatcher ships the compressed blocks to the device
// and a kernel decodes them. Keeping this host path is what gives the device path a reference to check
// itself against, and it is what a run falls back to where the device path cannot apply.
//
// Keyspace is the word count from the header, so --skip, --limit, --restore and the multi-GPU split
// all work with nothing added: they are positions in that count, and the core slices them. A seek maps
// a word position to its block (every block but the last holds exactly block_size words) and decodes
// forward within the block to the word, which is bounded by block_size.

#include "common.h"
#include "types.h"
#include "memory.h"
#include "filehandling.h"
#include "event.h"
#include "feed.h"
#include "feed_error.h"
#include "hcwl_format.h"

#include <sys/stat.h>

#if defined (_WIN)
#include "mmap_windows.c"
#else
#include <sys/mman.h>
#endif

// Feed-global state: the mapped container and the pointers into it. Shared read-only across device
// threads, so it holds no cursor.

typedef struct hcwl_global
{
  HCFILE               hcfile;
  bool                 file_open;

  u8                  *base;
  size_t               map_len;

  const hcwl_header_t *h;
  const u64           *dir;
  const u8            *stream;
  int                  packed;

} hcwl_global_t;

// Per-thread decode cursor: the next word to emit and the state the front-coding needs to spell it.

typedef struct hcwl_thread
{
  u64 word_idx;   // global index of the next word thread_next () will return
  u64 block_idx;  // block that word lives in
  u64 stream_off; // byte offset of that word in the stream

  u32 prevlen;
  u8  prev[HCWL_MAXW + 1];

} hcwl_thread_t;

const int GENERIC_PLUGIN_VERSION = FEEDS_INTERFACE_VERSION_CURRENT;

// The container holds finished candidate bytes ($HEX was decoded at compile time), so no autohex or
// iconv here. Rules still apply to the words the host path produces.

const int GENERIC_PLUGIN_OPTIONS = GENERIC_PLUGIN_OPTIONS_RULES;

bool global_init (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t **thread_ctx, MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx)
{
  // A .hcwl container holds final candidate bytes. --encoding-from/--encoding-to convert a wordlist's bytes
  // before hashing, which the container cannot reproduce (the decode emits the stored bytes as-is), so a
  // conversion would silently hash different candidates than the plaintext list would. Refuse rather than
  // diverge; convert the source wordlist before compiling the container.

  if (strcmp (hashcat_ctx->user_options->encoding_from, hashcat_ctx->user_options->encoding_to) != 0)
  {
    error_set (global_ctx, "a .hcwl container cannot apply --encoding-from / --encoding-to; convert the wordlist before compiling it");

    return false;
  }

  hcwl_global_t *g = hcmalloc (sizeof (hcwl_global_t));

  global_ctx->gbldata = g;

  if (global_ctx->workc < 2)
  {
    error_set (global_ctx, "Invalid parameter count: %d. Expected the plugin name and one .hcwl file.", global_ctx->workc);

    return false;
  }

  const char *path = global_ctx->workv[1];

  if (hc_fopen (&g->hcfile, path, "rb") == false)
  {
    error_set (global_ctx, "%s: cannot open", path);

    return false;
  }

  g->file_open = true;

  struct stat st;

  if (hc_fstat (&g->hcfile, &st) != 0)
  {
    error_set (global_ctx, "%s: fstat failed", path);

    return false;
  }

  g->map_len = (size_t) st.st_size;

  if (g->map_len < sizeof (hcwl_header_t))
  {
    error_set (global_ctx, "%s: truncated container", path);

    return false;
  }

  g->base = (u8 *) mmap (NULL, g->map_len, PROT_READ, MAP_PRIVATE, g->hcfile.fd, 0);

  if (g->base == MAP_FAILED)
  {
    g->base = NULL;

    error_set (global_ctx, "%s: mmap failed", path);

    return false;
  }

  g->h = (const hcwl_header_t *) g->base;

  if (memcmp (g->h->magic, HCWL_MAGIC, 4) != 0)
  {
    error_set (global_ctx, "%s: not a .hcwl container (bad magic)", path);

    return false;
  }

  if (g->h->version != HCWL_VERSION)
  {
    error_set (global_ctx, "%s: unsupported container version %u", path, g->h->version);

    return false;
  }

  const u64 K          = g->h->block_size;
  const u64 num_blocks = g->h->num_blocks;
  const u64 num_words  = g->h->num_words;
  const u64 stream_len = g->h->stream_bytes;

  // A container is untrusted input: validate every field the reader will trust before using it.

  if (K == 0)
  {
    error_set (global_ctx, "%s: invalid container (block_size is zero)", path);

    return false;
  }

  if (num_blocks == 0 || num_words == 0)
  {
    error_set (global_ctx, "%s: empty container", path);

    return false;
  }

  // Structural size, by subtraction so a hostile num_blocks or stream_bytes cannot wrap the sum.
  // map_len >= sizeof (hcwl_header_t) was checked above.

  if (num_blocks > (UINT64_MAX / sizeof (u64)) - 1)
  {
    error_set (global_ctx, "%s: invalid container (num_blocks too large)", path);

    return false;
  }

  const u64 dir_bytes = (num_blocks + 1) * sizeof (u64);

  u64 avail = g->map_len - sizeof (hcwl_header_t);

  if (dir_bytes > avail)
  {
    error_set (global_ctx, "%s: container directory exceeds file", path);

    return false;
  }

  avail -= dir_bytes;

  if (stream_len > avail)
  {
    error_set (global_ctx, "%s: container stream exceeds file", path);

    return false;
  }

  g->dir    = (const u64 *) (g->base + sizeof (hcwl_header_t));
  g->stream = g->base + sizeof (hcwl_header_t) + dir_bytes;
  g->packed = (g->h->encoding == HCWL_ENC_PACKED);

  // Directory: offsets into the stream that start at 0, never decrease, and end at stream_bytes. This
  // bounds every dir[] read and the byte range of every block to the stream. O(num_blocks).

  if (g->dir[0] != 0 || g->dir[num_blocks] != stream_len)
  {
    error_set (global_ctx, "%s: container directory endpoints invalid", path);

    return false;
  }

  u64 max_block_bytes = 0;

  for (u64 b = 0; b < num_blocks; b++)
  {
    if (g->dir[b + 1] < g->dir[b] || g->dir[b + 1] > stream_len)
    {
      error_set (global_ctx, "%s: container directory not monotonic", path);

      return false;
    }

    const u64 block_bytes = g->dir[b + 1] - g->dir[b];

    if (block_bytes > max_block_bytes) max_block_bytes = block_bytes;
  }

  // Word count vs blocks: blocks 0..n-2 hold exactly K words and the last holds 1..K, so
  // (num_blocks-1)*K < num_words <= num_blocks*K. This keeps block = offset/K inside [0, num_blocks)
  // for every offset the feed is seeked to. Guarded against u64 overflow of num_blocks*K.

  if (num_blocks <= UINT64_MAX / K)
  {
    const u64 max_words = num_blocks * K;

    if (num_words > max_words || num_words <= (max_words - K))
    {
      error_set (global_ctx, "%s: container word count inconsistent with block count", path);

      return false;
    }
  }

  // Expose the layout for the dispatcher's on-device bulk decode. The kernel handles the packed
  // encoding only, so a 2-byte container stays on the host decode path (bulk_ready left false).

  if (g->packed == 1)
  {
    // A container is untrusted input. An understated max_word_len would route over-long words onto the
    // device decode path, where the decoders clamp the emitted candidate to the mode's pw_max while
    // gidd_to_pw_t_hcwl () reconstructs the full decoded word -- so a crack would report a plaintext that
    // does not hash to its digest. Decode every word once here and refuse a container whose longest word
    // exceeds the declared maximum. O(words), at load only; blocks are independent, so prevlen resets at
    // each block start, matching the device decoders and the host recovery.

    {
      u8  vprev[HCWL_MAXW + 1];
      u8  vcur[HCWL_MAXW + 1];
      u64 vmax = 0;

      for (u64 b = 0; b < num_blocks; b++)
      {
        u64 voff = g->dir[b];
        u32 vpl  = 0;

        while (voff < g->dir[b + 1])
        {
          u32 vlen;

          voff = hcwl_decode_word (g->stream, voff, stream_len, 1, vprev, &vpl, vcur, &vlen);

          if (vlen > vmax) vmax = vlen;
        }
      }

      if (vmax > g->h->max_word_len)
      {
        error_set (global_ctx, "%s: a container word is %llu bytes, over the declared max_word_len %u", path, (unsigned long long) vmax, g->h->max_word_len);

        return false;
      }
    }

    global_ctx->bulk_ready      = true;
    global_ctx->bulk_stream     = g->stream;
    global_ctx->bulk_dir        = g->dir;
    global_ctx->bulk_block_size   = g->h->block_size;
    global_ctx->bulk_num_blocks   = g->h->num_blocks;
    global_ctx->bulk_num_words    = g->h->num_words;
    global_ctx->bulk_max_word_len = g->h->max_word_len;
    global_ctx->bulk_max_block_bytes = max_block_bytes;
  }

  return true;
}

void global_term (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t **thread_ctx, MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx)
{
  hcwl_global_t *g = global_ctx->gbldata;

  if (g == NULL) return;

  if (g->base != NULL) munmap (g->base, g->map_len);

  if (g->file_open == true) hc_fclose (&g->hcfile);

  hcfree (g);

  global_ctx->gbldata = NULL;
}

u64 global_keyspace (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t **thread_ctx, MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx)
{
  const hcwl_global_t *g = global_ctx->gbldata;

  return g->h->num_words;
}

bool thread_init (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t *thread_ctx)
{
  const hcwl_global_t *g = global_ctx->gbldata;

  hcwl_thread_t *t = hcmalloc (sizeof (hcwl_thread_t));

  t->word_idx   = 0;
  t->block_idx  = 0;
  t->stream_off = g->dir[0];
  t->prevlen    = 0;

  thread_ctx->thrdata = t;

  return true;
}

void thread_term (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t *thread_ctx)
{
  hcfree (thread_ctx->thrdata);

  thread_ctx->thrdata = NULL;
}

int thread_next (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t *thread_ctx, u8 *out_buf, const int out_size)
{
  const hcwl_global_t *g = global_ctx->gbldata;
  hcwl_thread_t       *t = thread_ctx->thrdata;

  if (t->word_idx >= g->h->num_words) return GENERIC_RC_EOF;

  // Defense in depth: never index the directory past its end even if num_words overstated the stream.

  if (t->block_idx >= g->h->num_blocks) return GENERIC_RC_EOF;

  // The previous word was the last of its block: step to the next one, where the first word is whole.

  if (t->stream_off >= g->dir[t->block_idx + 1])
  {
    t->block_idx++;
    t->prevlen = 0;

    if (t->block_idx >= g->h->num_blocks) return GENERIC_RC_EOF;
  }

  u8  cur[HCWL_MAXW + 1];
  u32 len;

  t->stream_off = hcwl_decode_word (g->stream, t->stream_off, g->h->stream_bytes, g->packed, t->prev, &t->prevlen, cur, &len);

  t->word_idx++;

  int out_len = (int) len;

  if (out_len > out_size) out_len = out_size;

  memcpy (out_buf, cur, (size_t) out_len);

  return out_len;
}

bool thread_seek (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t *thread_ctx, const u64 offset)
{
  const hcwl_global_t *g = global_ctx->gbldata;
  hcwl_thread_t       *t = thread_ctx->thrdata;

  const u64 K = g->h->block_size;

  if (offset >= g->h->num_words)
  {
    // Past the end: the next thread_next () reports EOF.

    t->word_idx = g->h->num_words;

    return true;
  }

  // Every block but the last holds exactly K words, so the block is a division and the remainder is
  // how far into it the target word sits. Decode forward over that remainder to rebuild the prefix
  // state the target word is front-coded against.

  const u64 block = offset / K;
  const u64 win   = offset - (block * K);

  t->block_idx  = block;
  t->stream_off = g->dir[block];
  t->prevlen    = 0;

  u8  cur[HCWL_MAXW + 1];
  u32 len;

  for (u64 i = 0; i < win; i++)
  {
    t->stream_off = hcwl_decode_word (g->stream, t->stream_off, g->h->stream_bytes, g->packed, t->prev, &t->prevlen, cur, &len);
  }

  t->word_idx = offset;

  return true;
}
