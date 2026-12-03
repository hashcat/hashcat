/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// The table attack. A wordlist plus a table file that maps a source token to a set of replacement
// tokens, where every token position of a word expands independently and the attack emits the cross
// product. hashcat-legacy ran this as attack mode 5 and it was dropped in 3.00 as something a GPU
// could not be given, because a word's candidate count is a product over its own characters and no
// two words agree on it.
//
// The wordlist half is wordlist.c, unchanged and shared with the wordlist feed. What is here is the
// table, the reading of it over a word, and the odometer that walks what that produced.

#include "wordlist.c"

// How long a source token may be. Longest match probes every length down from here at every position
// of every word, so this is a cost as well as a limit.

#define TABLE_SRC_MAX 32

// How long a replacement may be. The kernel writes a candidate of at most PCFG_DEV_MAXBYTE bytes, so
// nothing longer can appear in one, and the byte that carries an entry length in a slot descriptor
// stops at 255 either way.

#define TABLE_ENT_MAX 255

// A run of a word the table said nothing about. It is not a bucket, it is the word's own bytes.

#define TABLE_TOK_LITERAL 0xffffffff

// One replacement, as a span of the arena rather than a pointer, because the arena moves as it grows.

typedef struct table_ent
{
  u32 off;
  u32 len;

} table_ent_t;

typedef struct table_bucket
{
  u32 src_off;
  u32 src_len;

  table_ent_t *ent;
  u32          ent_cnt;
  u32          ent_alloc;

  // What the pool build settled. pool_off is what goes in a slot descriptor and it means two
  // different things depending on varlen: the byte offset of the first entry when every entry is the
  // same length, and the u32 index of the bucket's offset table when they are not.

  u32 pool_off;
  u32 ent_len;

  // the shortest and longest entries the bucket holds, which is what a candidate's length is bounded
  // with

  u32 ent_min;
  u32 ent_max;

} table_bucket_t;

typedef struct table
{
  u8 *arena;
  u64 arena_len;
  u64 arena_alloc;

  table_bucket_t *bucket;
  u32             bucket_cnt;
  u32             bucket_alloc;

  // Which bucket a source already has. Reading a table looks every line's source up, so a walk over
  // the buckets would cost what the table holds squared. Open addressing, a slot holding the bucket
  // index one higher than it is so that zero can mean empty.

  u32 *hmap;
  u32  hmap_size;

  // Longest match, by first byte. A position takes the longest source that matches there, so the walk
  // asks the hash index above for one length at a time, longest first, and stops at the first answer.
  // These are the lengths worth asking about: the source lengths that first byte has at all, and a
  // source is at most TABLE_SRC_MAX bytes, so the list is short whatever the table holds.
  //
  // Walking every source that shares a first byte instead is the same work for a leetspeak or case
  // table, which names a handful of them, and quite another thing for a table that names things. Cars,
  // clubs or cities put thousands of sources under one letter, and a pass over a wordlist multiplies
  // that by every position of every word.
  //
  // A bucket that varies not at all is left out. Its only entry is the identity, so it varies nothing,
  // and leaving it in would spend a slot of the cell on a token that never changes.

  u8  *flen[256];
  u32  flen_cnt[256];

  u32  src_max;

  // Whether any bucket holds entries of more than one length, which decides how the kernel reaches an
  // entry. It reaches the kernel as a build option, so it is a property of the whole run rather than
  // of a bucket. Multibyte alone does not set it: a bucket of ss, 55 and $$ is uniform.

  bool varlen;

  // whether a source is an alternative to itself, which is what tells a bucket of one entry from a
  // token that never changes

  bool identity;

  // Where that choice sits in a bucket. First by default, so the first candidate for a word is the
  // word itself and an attack mode 5 run contains a straight wordlist run. Last under template=1,
  // which is what lets the input word be dropped by counting one fewer rather than by skipping an
  // index the kernel would have to be taught about.

  bool identity_last;

  // How many replacements one source may carry, 0 for no limit. Nothing in a table file bounds this,
  // and a harvested table can hold thousands for one source while the median holds a handful. That is
  // what makes such a table's keyspace enormous rather than the number of sources in it, so the cap
  // is the one knob that reaches it. The replacements kept are the first the files give, because a
  // table line carries no count to rank them by.

  u32 cap;

  // how many lines the cap turned away, for the line the startup prints

  u64 cap_dropped;

  // What the merged table is, as one number. Everything that changes a candidate or its place in the
  // run goes into it: the sources and their replacements, in order, and whether a token is an
  // alternative to itself. It is what names the keyspace index on disk.

  u64 ident;

  u32 *pool;
  u64  pool_cnt;

} table_t;

// One stretch of a word: which bytes it covers, and the bucket that expands it. A literal run covers
// bytes the table had nothing to say about and carries TABLE_TOK_LITERAL.

typedef struct table_tok
{
  u32 off;
  u32 len;

  u32 bucket;

} table_tok_t;

void table_free (table_t *tb);

static void table_err (char *err_buf, const size_t err_size, const char *fmt, ...)
{
  if (err_buf == NULL) return;

  va_list ap;

  va_start (ap, fmt);

  vsnprintf (err_buf, err_size, fmt, ap);

  va_end (ap);
}

// The bytes go in at the arena's current length, which the caller reads first as their offset.

static bool table_arena_add (table_t *tb, const u8 *buf, const u32 len)
{
  if ((tb->arena_len + len) > tb->arena_alloc)
  {
    u64 want = (tb->arena_alloc == 0) ? 4096 : (tb->arena_alloc * 2);

    want = MAX (want, tb->arena_len + len);

    u8 *arena = (u8 *) hcrealloc (tb->arena, tb->arena_alloc, want - tb->arena_alloc);

    if (arena == NULL) return false;

    tb->arena       = arena;
    tb->arena_alloc = want;
  }

  const u32 off = (u32) tb->arena_len;

  for (u32 i = 0; i < len; i++) tb->arena[off + i] = buf[i];

  tb->arena_len += len;

  return true;
}

static bool table_span_eq (const table_t *tb, const u32 off, const u32 len, const u8 *buf, const u32 buf_len)
{
  if (len != buf_len) return false;

  for (u32 i = 0; i < len; i++)
  {
    if (tb->arena[off + i] != buf[i]) return false;
  }

  return true;
}

static u32 table_hash (const u8 *src, const u32 src_len)
{
  u32 h = 2166136261U;

  for (u32 i = 0; i < src_len; i++)
  {
    h ^= src[i];
    h *= 16777619U;
  }

  return h;
}

// The arena moves as it grows, so a slot holds a bucket index and the bytes are read through it.

static void table_index_put (table_t *tb, const u32 idx)
{
  const table_bucket_t *b = &tb->bucket[idx];

  u32 at = table_hash (&tb->arena[b->src_off], b->src_len) & (tb->hmap_size - 1);

  while (tb->hmap[at] != 0) at = (at + 1) & (tb->hmap_size - 1);

  tb->hmap[at] = idx + 1;
}

// Kept under three quarters full, because open addressing walks a long way once a table fills up.

static void table_index_fit (table_t *tb)
{
  if ((tb->hmap_size > 0) && (((tb->bucket_cnt + 1) * 4) < (tb->hmap_size * 3))) return;

  const u32 want = (tb->hmap_size == 0) ? 1024 : (tb->hmap_size * 2);

  hcfree (tb->hmap);

  tb->hmap      = (u32 *) hccalloc (want, sizeof (u32));
  tb->hmap_size = want;

  for (u32 i = 0; i < tb->bucket_cnt; i++) table_index_put (tb, i);
}

static u32 table_bucket_find (const table_t *tb, const u8 *src, const u32 src_len)
{
  if (tb->hmap_size == 0) return TABLE_TOK_LITERAL;

  u32 at = table_hash (src, src_len) & (tb->hmap_size - 1);

  while (tb->hmap[at] != 0)
  {
    const u32 idx = tb->hmap[at] - 1;

    const table_bucket_t *b = &tb->bucket[idx];

    if (table_span_eq (tb, b->src_off, b->src_len, src, src_len) == true) return idx;

    at = (at + 1) & (tb->hmap_size - 1);
  }

  return TABLE_TOK_LITERAL;
}

// An exact repeat of a replacement already in the bucket is dropped rather than kept, because the two
// would only produce the same candidate twice.

static bool table_ent_add (table_t *tb, const u32 idx, const u8 *ent, const u32 ent_len)
{
  table_bucket_t *b = &tb->bucket[idx];

  for (u32 i = 0; i < b->ent_cnt; i++)
  {
    if (table_span_eq (tb, b->ent[i].off, b->ent[i].len, ent, ent_len) == true) return true;
  }

  if (b->ent_cnt == b->ent_alloc)
  {
    const u32 want = (b->ent_alloc == 0) ? 8 : (b->ent_alloc * 2);

    table_ent_t *ent_new = (table_ent_t *) hcrealloc (b->ent, b->ent_alloc * sizeof (table_ent_t), (want - b->ent_alloc) * sizeof (table_ent_t));

    if (ent_new == NULL) return false;

    b->ent       = ent_new;
    b->ent_alloc = want;
  }

  const u32 off = (u32) tb->arena_len;

  if (table_arena_add (tb, ent, ent_len) == false) return false;

  b->ent[b->ent_cnt].off = off;
  b->ent[b->ent_cnt].len = ent_len;

  b->ent_cnt++;

  return true;
}

// A bucket is seeded with its own source, so leaving a token alone is one of its choices. Digit zero of
// every slot is then the token the word already had, the all zero odometer reproduces the word, and the
// attack contains attack mode 0 at index 0 of each word.
//
// It is implicit because a table cannot be asked to spell it out for characters nobody thought of. A
// table covering one language's letters would otherwise force a conversion on every letter it happens
// to name and leave every other letter alone, and the two would not compose.
//
// identity=0 takes it away, for a table that converts rather than varies. A keyboard layout map is the
// case: it wants the whole word converted, and the choice at every position turns that into every
// mixture of converted and not.

static u32 table_bucket_add (table_t *tb, const u8 *src, const u32 src_len)
{
  if (tb->bucket_cnt == tb->bucket_alloc)
  {
    const u32 want = (tb->bucket_alloc == 0) ? 64 : (tb->bucket_alloc * 2);

    table_bucket_t *bucket = (table_bucket_t *) hcrealloc (tb->bucket, tb->bucket_alloc * sizeof (table_bucket_t), (want - tb->bucket_alloc) * sizeof (table_bucket_t));

    if (bucket == NULL) return TABLE_TOK_LITERAL;

    tb->bucket       = bucket;
    tb->bucket_alloc = want;
  }

  const u32 idx = tb->bucket_cnt;

  table_bucket_t *b = &tb->bucket[idx];

  b->src_off = (u32) tb->arena_len;
  b->src_len = src_len;

  if (table_arena_add (tb, src, src_len) == false) return TABLE_TOK_LITERAL;

  b->ent       = NULL;
  b->ent_cnt   = 0;
  b->ent_alloc = 0;

  b->pool_off = 0;
  b->ent_len  = 0;

  // Sized before the count goes up, so the rehash covers the buckets already there and this one is
  // put in once rather than twice.

  table_index_fit (tb);

  tb->bucket_cnt++;

  table_index_put (tb, idx);

  if ((tb->identity == true) && (tb->identity_last == false))
  {
    if (table_ent_add (tb, idx, src, src_len) == false) return TABLE_TOK_LITERAL;
  }

  return idx;
}

// $HEX[..] wrapping the whole side, and nothing else. It is what writes a # in the first column, a
// newline, and the empty replacement that deletes the token.

static int table_decode (const u8 *in, const u32 in_len, u8 *out, const u32 out_max)
{
  if (is_hexify (in, in_len) == true)
  {
    const u32 len = (in_len - 6) / 2;

    if (len > out_max) return -1;

    for (u32 i = 0; i < len; i++) out[i] = hex_to_u8 (&in[5 + (i * 2)]);

    return (int) len;
  }

  if (in_len > out_max) return -1;

  for (u32 i = 0; i < in_len; i++) out[i] = in[i];

  return (int) in_len;
}

static u8 *table_slurp (const char *path, u64 *out_len, char *err_buf, const size_t err_size)
{
  HCFILE fp;

  if (hc_fopen (&fp, path, "rb") == false)
  {
    table_err (err_buf, err_size, "%s: %s", path, hc_fopen_strerror ());

    return NULL;
  }

  u8 *buf = NULL;

  u64 len   = 0;
  u64 alloc = 0;

  while (true)
  {
    if (len == alloc)
    {
      const u64 want = (alloc == 0) ? 65536 : (alloc * 2);

      u8 *buf_new = (u8 *) hcrealloc (buf, alloc, want - alloc);

      if (buf_new == NULL)
      {
        table_err (err_buf, err_size, "%s: out of memory", path);

        hcfree (buf);

        hc_fclose (&fp);

        return NULL;
      }

      buf   = buf_new;
      alloc = want;
    }

    const size_t got = hc_fread (&buf[len], 1, alloc - len, &fp);

    // A read error is (size_t) -1 rather than 0, and treating it as a short read would take len
    // backwards past the end of the buffer and never terminate.

    if (got == 0) break;
    if (got == (size_t) -1) break;

    len += got;
  }

  hc_fclose (&fp);

  out_len[0] = len;

  return buf;
}

// A bucket that leaves every word it matches exactly as it was, which is one holding nothing but the
// source itself. It costs a slot and reaches one candidate, so the tokenizer passes over it and the
// bytes fall into a literal run instead.

static bool table_bucket_idle (const table_t *tb, const u32 idx)
{
  const table_bucket_t *b = &tb->bucket[idx];

  if (b->ent_cnt == 0) return true;
  if (b->ent_cnt > 1) return false;

  const bool same = table_span_eq (tb, b->ent[0].off, b->ent[0].len, &tb->arena[b->src_off], b->src_len);

  return same;
}

// The lengths longest match asks about, one list per first byte, each ordered longest first.
//
// Nothing is sorted. TABLE_SRC_MAX bounds a source length, so one pass over the buckets marks which
// lengths a first byte has and the list is written out of the marks, longest first.

static void table_index_build (table_t *tb)
{
  for (u32 i = 0; i < 256; i++)
  {
    tb->flen[i]     = NULL;
    tb->flen_cnt[i] = 0;
  }

  // A source is at least one byte, because a line whose source has none is dropped when it is read,
  // and at most TABLE_SRC_MAX, because a longer one is an error there.

  const u32 lanes = TABLE_SRC_MAX + 1;

  u8 *seen = (u8 *) hccalloc (256 * lanes, sizeof (u8));

  for (u32 i = 0; i < tb->bucket_cnt; i++)
  {
    if (table_bucket_idle (tb, i) == true) continue;

    const u32 c = tb->arena[tb->bucket[i].src_off];

    seen[(c * lanes) + tb->bucket[i].src_len] = 1;
  }

  for (u32 i = 0; i < 256; i++)
  {
    u32 n = 0;

    for (u32 len = TABLE_SRC_MAX; len > 0; len--) n += seen[(i * lanes) + len];

    if (n == 0) continue;

    tb->flen[i] = (u8 *) hcmalloc (n * sizeof (u8));

    u32 at = 0;

    for (u32 len = TABLE_SRC_MAX; len > 0; len--)
    {
      if (seen[(i * lanes) + len] == 0) continue;

      tb->flen[i][at] = (u8) len;

      at++;
    }

    tb->flen_cnt[i] = n;
  }

  hcfree (seen);
}

// The pool the device reads, in the two shapes the kernel is built for. With entries of one length a
// slot names the byte offset of its first entry and multiplies; with entries of several it names the
// u32 index of an offset table, and an entry's length is the difference to the next offset, which is
// what the sentinel at the end of each bucket is for.

// The pool is handed to the device rather than copied where the device can read the host's own bytes,
// and both Metal and OpenCL ask for a page aligned pointer a whole number of pages long before they
// will. It is zeroed here because the guard word and the padding are read as pool bytes.

static u32 *table_pool_alloc (u64 words)
{
  const u64 bytes = ((words * 4) + (PCFG_POOL_ALIGN - 1)) & ~((u64) (PCFG_POOL_ALIGN - 1));

  u32 *p = (u32 *) hc_alloc_aligned (PCFG_POOL_ALIGN, bytes);

  if (p == NULL) return NULL;

  memset (p, 0, bytes);

  return p;
}

// Every offset into the pool is a u32, in the cells the device reads and in the byte reads the kernel
// makes, while the pool is sized from a u64. A table whose entries sum past 4 GiB would have those
// offsets wrap, and the run would read the wrong bytes rather than fail, so it is refused instead. No
// table anyone writes by hand comes near it; a generated one could.

static bool table_pool_build (table_t *tb, char *err_buf, const size_t err_size)
{
  if (tb->varlen == true)
  {
    u64 idx_cnt = 1;

    for (u32 i = 0; i < tb->bucket_cnt; i++) idx_cnt += tb->bucket[i].ent_cnt + 1;

    u64 bytes = 0;

    for (u32 i = 0; i < tb->bucket_cnt; i++)
    {
      const table_bucket_t *b = &tb->bucket[i];

      for (u32 j = 0; j < b->ent_cnt; j++) bytes += b->ent[j].len;
    }

    if ((tb->pool_cnt = idx_cnt + ((bytes + 3) / 4)) > (0xffffffffULL / 4))
    {
      table_err (err_buf, err_size, "the table needs a pool of %" PRIu64 " bytes and an offset into it is a 32 bit number, so it cannot be addressed", tb->pool_cnt * 4);

      return false;
    }

    tb->pool = table_pool_alloc (tb->pool_cnt);

    if (tb->pool == NULL)
    {
      table_err (err_buf, err_size, "the table needs a pool of %" PRIu64 " bytes and the host has none to give", tb->pool_cnt * 4);

      return false;
    }

    u8 *pb = (u8 *) tb->pool;

    u64 at  = idx_cnt * 4;
    u64 idx = 1;

    for (u32 i = 0; i < tb->bucket_cnt; i++)
    {
      table_bucket_t *b = &tb->bucket[i];

      b->pool_off = (u32) idx;
      b->ent_len  = 0;

      for (u32 j = 0; j < b->ent_cnt; j++)
      {
        tb->pool[idx] = (u32) at;

        idx++;

        for (u32 k = 0; k < b->ent[j].len; k++) pb[at + k] = tb->arena[b->ent[j].off + k];

        at += b->ent[j].len;
      }

      tb->pool[idx] = (u32) at;

      idx++;
    }

    return true;
  }

  // Word zero is left out so that a pool_off of zero is never a real bucket.

  u64 at = 4;

  for (u32 i = 0; i < tb->bucket_cnt; i++)
  {
    table_bucket_t *b = &tb->bucket[i];

    b->ent_len  = b->ent[0].len;
    b->pool_off = (u32) at;

    at += (u64) b->ent_cnt * b->ent_len;
  }

  if (at > 0xffffffffULL)
  {
    table_err (err_buf, err_size, "the table needs a pool of %" PRIu64 " bytes and an offset into it is a 32 bit number, so it cannot be addressed", at);

    return false;
  }

  tb->pool_cnt = (at + 3) / 4;
  tb->pool     = table_pool_alloc (tb->pool_cnt);

  if (tb->pool == NULL)
  {
    table_err (err_buf, err_size, "the table needs a pool of %" PRIu64 " bytes and the host has none to give", tb->pool_cnt * 4);

    return false;
  }

  u8 *pb = (u8 *) tb->pool;

  for (u32 i = 0; i < tb->bucket_cnt; i++)
  {
    const table_bucket_t *b = &tb->bucket[i];

    for (u32 j = 0; j < b->ent_cnt; j++)
    {
      const u64 dst = b->pool_off + ((u64) j * b->ent_len);

      for (u32 k = 0; k < b->ent_len; k++) pb[dst + k] = tb->arena[b->ent[j].off + k];
    }
  }

  return true;
}

// A blank line is skipped and a # in the first column is a comment. Every other line is taken only
// when it holds exactly one tab, so a line of prose and a line whose trailing tab an editor stripped
// are both passed over rather than read as a rule.

// One table file read into the set. Several of them are read into the same one, so a source named by
// more than one table ends up with the union of what they say about it, in the order the tables were
// given and with exact repeats dropped. That is what lets a leetspeak table and a case table be
// combined on the command line rather than shipped pre-merged.

static bool table_read (table_t *tb, const char *path, char *err_buf, const size_t err_size)
{
  u64 len = 0;

  u8 *buf = table_slurp (path, &len, err_buf, err_size);

  if (buf == NULL) return false;

  u64 pos  = 0;
  u64 line = 0;

  while (pos < len)
  {
    line++;

    u64 end = pos;

    while ((end < len) && (buf[end] != '\n')) end++;

    u64 stop = end;

    if ((stop > pos) && (buf[stop - 1] == '\r')) stop--;

    const u64 next = end + 1;

    if (stop == pos)
    {
      pos = next;

      continue;
    }

    if (buf[pos] == '#')
    {
      pos = next;

      continue;
    }

    u64 tab = 0;
    u64 at  = 0;

    for (u64 i = pos; i < stop; i++)
    {
      if (buf[i] != '\t') continue;

      tab++;
      at = i;
    }

    if (tab != 1)
    {
      pos = next;

      continue;
    }

    u8 src[TABLE_SRC_MAX];
    u8 ent[TABLE_ENT_MAX];

    const int src_len = table_decode (&buf[pos],     (u32) (at - pos),      src, TABLE_SRC_MAX);
    const int ent_len = table_decode (&buf[at + 1],  (u32) (stop - at - 1), ent, TABLE_ENT_MAX);

    if (src_len < 0)
    {
      table_err (err_buf, err_size, "%s: line %" PRIu64 ": source longer than %d bytes", path, line, TABLE_SRC_MAX);

      hcfree (buf);

      return false;
    }

    if (ent_len < 0)
    {
      table_err (err_buf, err_size, "%s: line %" PRIu64 ": replacement longer than %d bytes", path, line, TABLE_ENT_MAX);

      hcfree (buf);

      return false;
    }

    // A source of no bytes matches nowhere, so the line says nothing.

    if (src_len == 0)
    {
      pos = next;

      continue;
    }

    u32 idx = table_bucket_find (tb, src, (u32) src_len);

    if (idx == TABLE_TOK_LITERAL) idx = table_bucket_add (tb, src, (u32) src_len);

    if (idx == TABLE_TOK_LITERAL)
    {
      table_err (err_buf, err_size, "%s: line %" PRIu64 ": out of memory", path, line);

      hcfree (buf);

      return false;
    }

    // The unchanged entry is not a replacement, so it is discounted where it has already gone in.
    // Turning the line away here rather than after the load is what keeps a capped run's memory and
    // load time down to what it kept.

    if (tb->cap > 0)
    {
      const u32 head = ((tb->identity == true) && (tb->identity_last == false)) ? 1 : 0;

      if (tb->bucket[idx].ent_cnt >= (tb->cap + head))
      {
        tb->cap_dropped++;

        pos = next;

        continue;
      }
    }

    if (table_ent_add (tb, idx, ent, (u32) ent_len) == false)
    {
      table_err (err_buf, err_size, "%s: line %" PRIu64 ": out of memory", path, line);

      hcfree (buf);

      return false;
    }

    pos = next;
  }

  hcfree (buf);
  return true;
}

// Order is part of it. Two tables holding the same rules in a different order are the same set of
// candidates in a different sequence, and a keyspace index describes a sequence.

static void table_ident (table_t *tb)
{
  paw64_ctx_t state;

  paw64_init (&state, 0);

  const u32 identity = (tb->identity == true) ? 1 : 0;

  paw64_update (&state, &identity, sizeof (identity));
  paw64_update (&state, &tb->bucket_cnt, sizeof (tb->bucket_cnt));

  for (u32 i = 0; i < tb->bucket_cnt; i++)
  {
    const table_bucket_t *b = &tb->bucket[i];

    paw64_update (&state, &b->src_len, sizeof (b->src_len));
    paw64_update (&state, &tb->arena[b->src_off], b->src_len);
    paw64_update (&state, &b->ent_cnt, sizeof (b->ent_cnt));

    for (u32 j = 0; j < b->ent_cnt; j++)
    {
      paw64_update (&state, &b->ent[j].len, sizeof (b->ent[j].len));
      paw64_update (&state, &tb->arena[b->ent[j].off], b->ent[j].len);
    }
  }

  tb->ident = paw64_final (&state);
}

bool table_load (table_t *tb, char * const *paths, const int paths_cnt, const bool identity, const bool identity_last, const u32 cap, char *err_buf, const size_t err_size)
{
  memset (tb, 0, sizeof (table_t));

  tb->identity      = identity;
  tb->identity_last = identity_last;
  tb->cap           = cap;

  for (int i = 0; i < paths_cnt; i++)
  {
    if (table_read (tb, paths[i], err_buf, err_size) == false)
    {
      table_free (tb);

      return false;
    }
  }


  if (tb->bucket_cnt == 0)
  {
    table_err (err_buf, err_size, "no rules in any table given, and a table line is a source and a replacement with one tab between them");

    return false;
  }

  // Appended once every table has been read, so it lands after the replacements rather than in front
  // of them. The source bytes are copied out first because table_ent_add () may grow the arena, and
  // a pointer into it does not survive that.

  if ((tb->identity == true) && (tb->identity_last == true))
  {
    for (u32 i = 0; i < tb->bucket_cnt; i++)
    {
      const u32 src_len = tb->bucket[i].src_len;

      u8 src[PW_MAX];

      if (src_len > PW_MAX) continue;

      for (u32 k = 0; k < src_len; k++) src[k] = tb->arena[tb->bucket[i].src_off + k];

      if (table_ent_add (tb, i, src, src_len) == false)
      {
        table_err (err_buf, err_size, "out of memory adding the identity entries");

        table_free (tb);

        return false;
      }
    }
  }

  for (u32 i = 0; i < tb->bucket_cnt; i++)
  {
    const table_bucket_t *b = &tb->bucket[i];

    tb->src_max = MAX (tb->src_max, b->src_len);

    // Whether an entry is the length of what it replaces, which is what lets the candidate keep the
    // base word's layout and the literal runs stay where they are.
    //
    // Comparing entries against each other is not the same test and was wrong. It only looked right
    // because the source is normally an entry of its own bucket, so a bucket of one length was a
    // bucket of the source's length. With identity off it is not: a keyboard map gives every bucket a
    // single two byte entry against a one byte source, every bucket agrees with itself, and the
    // candidate is still not the base word's shape.

    tb->bucket[i].ent_min = 0xffffffff;

    for (u32 j = 0; j < b->ent_cnt; j++)
    {
      tb->bucket[i].ent_min = MIN (tb->bucket[i].ent_min, b->ent[j].len);
      tb->bucket[i].ent_max = MAX (tb->bucket[i].ent_max, b->ent[j].len);

      if (b->ent[j].len != b->src_len) tb->varlen = true;
    }

    if (b->ent_cnt == 0) tb->bucket[i].ent_min = 0;
  }

  table_index_build (tb);

  if (table_pool_build (tb, err_buf, err_size) == false)
  {
    table_free (tb);

    return false;
  }

  table_ident (tb);

  return true;
}

void table_free (table_t *tb)
{
  for (u32 i = 0; i < tb->bucket_cnt; i++) hcfree (tb->bucket[i].ent);

  for (u32 i = 0; i < 256; i++) hcfree (tb->flen[i]);

  hcfree (tb->hmap);
  hcfree (tb->bucket);
  hcfree (tb->arena);

  hc_free_aligned ((void **) &tb->pool);

  memset (tb, 0, sizeof (table_t));
}

// Reading the table over a word. Every position takes the longest source that matches there, bytes no
// source matches gather into a literal run, and the run is closed as soon as a source does match.

// Every place a source matches, for single=1. This is the tokenizer's lookup without the two things
// that make it a partition: it does not stop at the longest match, and it does not step over what it
// matched. Offsets ascend and, within an offset, the buckets come out in the order the first byte
// index holds them, which is longest source first. A run seeks against that order, so it has to be
// the same on every host and every call.

static u32 table_scan (const table_t *tb, const u8 *word, const u32 word_len, table_tok_t *hit, const u32 hit_max)
{
  u32 cnt = 0;

  for (u32 i = 0; i < word_len; i++)
  {
    const u32 c = word[i];

    for (u32 n = 0; n < tb->flen_cnt[c]; n++)
    {
      const u32 len = tb->flen[c][n];

      if ((i + len) > word_len) continue;

      const u32 idx = table_bucket_find (tb, &word[i], len);

      if (idx == TABLE_TOK_LITERAL) continue;

      // A bucket holding nothing but the unchanged entry offers no substitution, so it is left out
      // here for the same reason the tokenizer leaves it out of the variable list. An idle bucket is
      // one of those, which is why the index it was left out of is not consulted here.

      if (tb->bucket[idx].ent_cnt < 2) continue;

      if (cnt == hit_max) return cnt;

      hit[cnt].off    = i;
      hit[cnt].len    = len;
      hit[cnt].bucket = idx;

      cnt++;
    }
  }

  return cnt;
}

int table_tokenize (const table_t *tb, const u8 *word, const u32 word_len, table_tok_t *tok, const u32 tok_max)
{
  u32 cnt = 0;
  u32 lit = 0;

  bool in_lit = false;

  u32 i = 0;

  while (i < word_len)
  {
    const u32 c = word[i];

    u32 hit = TABLE_TOK_LITERAL;

    for (u32 n = 0; n < tb->flen_cnt[c]; n++)
    {
      const u32 len = tb->flen[c][n];

      if ((i + len) > word_len) continue;

      const u32 idx = table_bucket_find (tb, &word[i], len);

      if (idx == TABLE_TOK_LITERAL) continue;

      // A bucket that varies not at all is not a token. The first byte lists leave those out, so the
      // walk they served never met one, and the hash index holds every source there is.

      if (table_bucket_idle (tb, idx) == true) continue;

      hit = idx;

      break;
    }

    if (hit == TABLE_TOK_LITERAL)
    {
      if (in_lit == false)
      {
        lit    = i;
        in_lit = true;
      }

      i++;

      continue;
    }

    if (in_lit == true)
    {
      if (cnt == tok_max) return -1;

      tok[cnt].off    = lit;
      tok[cnt].len    = i - lit;
      tok[cnt].bucket = TABLE_TOK_LITERAL;

      cnt++;

      in_lit = false;
    }

    if (cnt == tok_max) return -1;

    tok[cnt].off    = i;
    tok[cnt].len    = tb->bucket[hit].src_len;
    tok[cnt].bucket = hit;

    cnt++;

    i += tb->bucket[hit].src_len;
  }

  if (in_lit == true)
  {
    if (cnt == tok_max) return -1;

    tok[cnt].off    = lit;
    tok[cnt].len    = word_len - lit;
    tok[cnt].bucket = TABLE_TOK_LITERAL;

    cnt++;
  }

  return (int) cnt;
}

// What a word is worth, which is the product of the radices the tokenizer found in it. Saturates
// rather than wrapping, because a word that reaches the top of a u64 is one the caller has to refuse
// and a wrapped product would look small.

u64 table_rect (const table_t *tb, const table_tok_t *tok, const u32 tok_cnt)
{
  u64 rect = 1;

  for (u32 i = 0; i < tok_cnt; i++)
  {
    if (tok[i].bucket == TABLE_TOK_LITERAL) continue;

    const u64 radix = tb->bucket[tok[i].bucket].ent_cnt;

    if (rect > (0xffffffffffffffffULL / radix)) return 0xffffffffffffffffULL;

    rect *= radix;
  }

  return rect;
}

/**
 * interface
 */

const int GENERIC_PLUGIN_VERSION = FEEDS_INTERFACE_VERSION_CURRENT;

// AUTOHEX is off on purpose. hashcat would apply it to what this feed returns, which is a candidate
// the table has already been read over, and a $HEX[] line of the wordlist has to be decoded before
// that rather than after. The feed decodes it itself, below.

const int GENERIC_PLUGIN_OPTIONS = GENERIC_PLUGIN_OPTIONS_ICONV
                                 | GENERIC_PLUGIN_OPTIONS_RULES
                                 | GENERIC_PLUGIN_OPTIONS_DEVICE
                                 | GENERIC_PLUGIN_OPTIONS_EXPLAIN;

// How wide the inner loop may be, as a power of two. A cell never reaches further than this, and the
// host enumerates whatever is left over, so it trades base words the CPU must produce against work
// items the card must find room for.

#define TABLE_KBITS_DEF 20
#define TABLE_KBITS_MAX 31

// How much of the first wordlist is read to work out what a cell is worth on average. The answer
// only sizes launches and scales the status line, so a sample is enough and a pass over the file is
// not worth its seconds.

#define TABLE_SAMPLE_BYTES (64 * 1024)

// and how many places it is read from. A wordlist is very often ordered, by length or by how likely a
// word is, so reading only the front of one describes the front and not the file. Spreading the reads
// costs a seek each and is the difference between sizing a launch for the wordlist and sizing it for
// whatever happens to sort first.

#define TABLE_SAMPLE_CHUNKS 16

// How many lines one entry of the keyspace index stands for. A seek reads the entry in front of its
// target and walks from there, so this is how many words a seek may have to walk over, against 16
// bytes of memory for every step of it.

#define TABLE_INDEX_STEP 1024

// and how many entries it may come to before the step is widened, which holds the index to 16 MiB
// however long the wordlist is.

#define TABLE_INDEX_MAX (1024 * 1024)

// The most candidates one word of the wordlist may be worth.
//
// A word is worth the product of its radices, so what it costs grows exponentially with its length
// while what it is likely to be worth does not. On a million real passwords with a full leet and case
// table, the words of 16 characters and under come to 367 million base words and the whole file comes
// to 2.9e17: the 5.7 percent that are longer carry all but a billionth of the run, and the attack
// never leaves the first few of them it meets.
//
// So a word gets a budget. What the budget buys is described at table_front_plan ().

#define TABLE_MAXPERM_DEF (1024 * 1024)

// How many substitutions a candidate may make outside the part the graphics card enumerates. It is
// what the budget is spent on, and every step of it costs another row of the table below.

#define TABLE_WMAX 8

// How many places one word may offer a substitution under single=1. Every source that matches at
// every offset is one of them, overlaps included, so it is bounded by the word length times the
// number of source lengths sharing a first byte rather than by the token count.

#define TABLE_SINGMAX 1024

// Where the run is, in units, at every TABLE_INDEX_STEP'th line. What a word is worth depends on the
// word and on the table, so this cannot be worked out from a line number the way an ordinary wordlist
// attack can, and a seek would otherwise read the whole wordlist to find out.
//
// A word is worth at most what a u64 holds, but a wordlist of such words is not, so the run and every
// position in it are counted in 128 bits.

typedef struct table_index
{
  u128 *cum;
  u64   cnt;
  u64   step;

  u128  units;
  u128  total;

} table_index_t;

typedef struct table_global
{
  feed_global_t wl;

  table_t tb;

  // kept for feed_say (), which is the only place a feed says anything and needs it

  hashcat_ctx_t *hcctx;

  u32 il_cnt;
  u32 maxword;

  u64 maxperm;

  // Whether a candidate carries one substitution rather than a choice at every position. The cross
  // product is what the attack is for and stays the default. One substitution is a different attack:
  // it reaches the words a person actually typed, where only one letter was swapped, and it reaches
  // far more of them per candidate spent.

  bool single;

  // Whether a word the table had nothing to say about is a candidate. Off, it is: the word comes out
  // as it went in, which is what a table that varies a word wants. On, it is worth nothing and the
  // wordlist is read as a set of patterns rather than as a list of passwords, so only the words the
  // table reaches produce anything at all.

  bool template;

  // The lengths this hash mode accepts. A candidate outside them is built, copied over and thrown
  // away again, so a word that cannot land inside them is work with no possible outcome. pwmax 0
  // means the run never said, and then nothing is filtered.

  u32 pwmin;
  u32 pwmax;

  // how many words those bounds took out, and how many the table never reached, for the lines this
  // says on startup

  u64 outside;
  u64 unmatched;

  bool dev;

  // the widest a word wanted to be before the budget was applied, and how many were held back, both
  // for the line this says on startup

  u64 widest;
  u64 capped;

  // how many words were worth more than a word's count holds and are walked only as far as it goes,
  // for a startup line of their own

  u64 cut;

  // What global_dev_init () worked out, kept rather than said. It runs before the wordlist is counted
  // and the counting prints a block of its own, so saying it there splits what this feed has to say
  // in two and puts somebody else's lines between the halves.

  u32 dev_mean;

  table_index_t idx;

} table_global_t;

// A word in hand, what the tokenizer made of it, and where the odometer has got to inside it.
//
// var holds the tokens that actually vary, because those are the only ones that carry a digit and,
// on the device, the only ones that become a slot. A literal run never does either: with entries the
// same length as their sources the candidate has the base word's own layout, so a literal is already
// in place and the cell writes over the rest.
//
// nfront is how many of them this side enumerates. It is all of them for the host engine, and it is
// what the cell did not take for the device engine.

typedef struct table_thread
{
  feed_thread_t *wl;

  u8  word[PW_MAX];
  u32 word_len;

  table_tok_t tok[PW_MAX];
  u32         tok_cnt;

  u32 var[PW_MAX];
  u32 var_cnt;

  u32 digit[PW_MAX];

  // Under single=1 a unit changes one position and leaves the rest. sing_v is which of the varying
  // positions it is, and sing_d the entry that position takes, which only the host engine reads
  // because on a fixed length table the cell walks that rectangle itself.

  u32 sing_v;
  u32 sing_d;

  // Whether this word's units are base words the card expands, or finished candidates. A word the
  // card cannot take is enumerated here instead, exactly as the cross product does with one.

  bool sing_dev;

  // Every place this word offers a substitution under single=1. The cross product needs a partition,
  // because it chooses at each position at once and two overlapping choices would fight over the same
  // bytes. One substitution has no such conflict, so a source is offered wherever it matches and a
  // longer source no longer covers a shorter one underneath it. That is most of what single=1 is
  // worth: the tokenised form of it reaches 71 percent of a target set where this reaches 92.

  table_tok_t sing[TABLE_SINGMAX];
  u32         sing_cnt;

  // The first token the cell covers. Everything in front of it is written into the base word here,
  // and everything from it on is the cell's.

  u32 dev_tok;

  u32 nfront;
  u64 cell_rect;

  // How many substitutions the front may make, and how much each weight up to it is worth. dp[i][w] is
  // what the front positions from i on are worth at exactly w substitutions, which is what turns a
  // position in the run into a set of positions to change.

  u32 wmax;

  // How many base words the front comes to. On the device engine that is what a unit is; on the host
  // engine a unit is a candidate and there are cell_rect of them to each.

  u64 front_units;

  // what the front wanted before the budget, which is what the startup line reports

  u64 front_full;

  // Why this word is worth nothing, when it is. The two reasons are counted apart because they are
  // different things to tell somebody: one is a table that never reached the word, the other is a
  // hash mode that would not take any candidate the word makes.

  bool unmatched;

  // Whether the input word is one of this word's candidates and has to go. It is, when the unchanged
  // choice is on and the word matched something, and template=1 asks for it to be dropped. Everything
  // is arranged so that it is the LAST candidate of the word, which makes dropping it a smaller count
  // rather than an index the enumeration has to step over.

  bool drop_last;

  u64 dp[PW_MAX + 1][TABLE_WMAX + 1];

  u64 rect;
  u64 at;

  // Whether rect stopped at 2^64-1, short of what the word is worth, see table_split ().

  bool cut;

  // Where the next unit sits in the whole run, which is what makes a seek forward able to carry on
  // from here instead of counting from the first word again. A unit is a candidate for the host
  // engine and a base word for the device engine.

  u128 pos;

} table_thread_t;

static u32 table_radix (const table_t *tb, const table_tok_t *tok)
{
  const u32 radix = tb->bucket[tok->bucket].ent_cnt;

  return radix;
}

// Reading an entry out of the pool with the arithmetic the kernel uses, so that the host engine and
// the device engine cannot drift apart on what an entry is. Both shapes are here: pool_off is the
// byte offset of the first entry when every entry of the bucket is the same length, and the index of
// the bucket's offset table when they are not. A length changing table reaches the device too, which
// is what the copy slot kind is for.

static const u8 *table_ent (const table_t *tb, const u32 bucket, const u32 d, u32 *ent_len)
{
  const u8 *pb = (const u8 *) tb->pool;

  const table_bucket_t *b = &tb->bucket[bucket];

  if (tb->varlen == true)
  {
    const u32 off = tb->pool[b->pool_off + d];

    ent_len[0] = tb->pool[b->pool_off + d + 1] - off;

    return &pb[off];
  }

  ent_len[0] = b->ent_len;

  return &pb[b->pool_off + (d * b->ent_len)];
}

// The whole candidate, which is what the host engine hands over.

// A table that lengthens can make a candidate longer than hashcat takes, and only the host engine can
// reach one: the device split refuses a word whose widest form passes the kernel's buffer. What is
// written stops at the buffer, and what is returned is the length the candidate really has, because
// hashcat rejects an over-length candidate and handing it a clipped one would hash a password the
// table never described. It is the same contract process_word () keeps for an over-length line.

// The candidate a single=1 unit stands for: the bytes in front of the place, the entry, then the
// bytes behind it. One substitution never touches a second place, so there is no odometer and no
// token walk, and a word that offers no place at all is itself.

static u32 table_single_write (const table_global_t *tg, const table_thread_t *tt, u8 *out_buf, const u32 out_size)
{
  if (tt->sing_cnt == 0)
  {
    const u32 len = tt->word_len;

    const u32 fit = MIN (len, out_size);

    for (u32 k = 0; k < fit; k++) out_buf[k] = tt->word[k];

    return len;
  }

  const table_tok_t *hit = &tt->sing[tt->sing_v];

  u32 ent_len = 0;

  const u8 *ent = table_ent (&tg->tb, hit->bucket, tt->sing_d, &ent_len);

  const u32 tail_off = hit->off + hit->len;

  u32 len = 0;

  for (u32 k = 0; k < hit->off; k++)
  {
    if (len < out_size) out_buf[len] = tt->word[k];

    len++;
  }

  for (u32 k = 0; k < ent_len; k++)
  {
    if (len < out_size) out_buf[len] = ent[k];

    len++;
  }

  for (u32 k = tail_off; k < tt->word_len; k++)
  {
    if (len < out_size) out_buf[len] = tt->word[k];

    len++;
  }

  return len;
}

static u32 table_write (const table_global_t *tg, const table_thread_t *tt, u8 *out_buf, const u32 out_size)
{
  const table_t *tb = &tg->tb;

  if (tg->single == true)
  {
    const u32 len = table_single_write (tg, tt, out_buf, out_size);

    return len;
  }

  u32 len = 0;
  u32 v   = 0;

  for (u32 i = 0; i < tt->tok_cnt; i++)
  {
    if (tt->tok[i].bucket == TABLE_TOK_LITERAL)
    {
      for (u32 k = 0; k < tt->tok[i].len; k++)
      {
        if (len < out_size) out_buf[len] = tt->word[tt->tok[i].off + k];

        len++;
      }

      continue;
    }

    u32 ent_len = 0;

    const u8 *ent = table_ent (tb, tt->tok[i].bucket, tt->digit[v], &ent_len);

    v++;

    for (u32 k = 0; k < ent_len; k++)
    {
      if (len < out_size) out_buf[len] = ent[k];

      len++;
    }
  }

  return len;
}

// The base word the device engine starts from: the word with the substitutions this side enumerates
// already written into it, and everything the cell has not been given left as it was.
//
// With entries the length of what they replace this is the word's own bytes with some overwritten in
// place. Otherwise it is built token by token, because a substitution in front moves everything behind
// it, and the tail is copied over unchanged for the cell's copy slots to read back out.

static u32 table_write_base (const table_global_t *tg, const table_thread_t *tt, u8 *out_buf, const u32 out_size)
{
  const table_t *tb = &tg->tb;

  if (tg->single == true)
  {
    // The card is handed the word as it was read, because its cell writes the substitution over it.
    // A word the card would not take is enumerated here instead, and then the unit is the candidate.

    if (tt->sing_dev == true)
    {
      const u32 len = tt->word_len;

      const u32 fit = MIN (len, out_size);

      for (u32 k = 0; k < fit; k++) out_buf[k] = tt->word[k];

      return len;
    }

    const u32 len = table_single_write (tg, tt, out_buf, out_size);

    return len;
  }

  if (tb->varlen == false)
  {
    // What is written stops at the buffer and what is returned is the length the base word really
    // has, the same contract table_write () keeps. hashcat rejects a base word past PW_MAX, and
    // reporting the clipped length instead would have it hash a truncation of a candidate the table
    // never described.

    const u32 len = tt->word_len;

    const u32 fit = MIN (len, out_size);

    for (u32 k = 0; k < fit; k++) out_buf[k] = tt->word[k];

    for (u32 v = 0; v < tt->nfront; v++)
    {
      const table_tok_t *tok = &tt->tok[tt->var[v]];

      u32 ent_len = 0;

      const u8 *ent = table_ent (tb, tok->bucket, tt->digit[v], &ent_len);

      for (u32 k = 0; k < ent_len; k++)
      {
        if ((tok->off + k) >= fit) break;

        out_buf[tok->off + k] = ent[k];
      }
    }

    return len;
  }

  u32 len = 0;
  u32 v   = 0;

  for (u32 i = 0; i < tt->tok_cnt; i++)
  {
    const table_tok_t *tok = &tt->tok[i];

    const bool lit = (tok->bucket == TABLE_TOK_LITERAL);

    // In front of the cell a substitution is written out. From the cell on the word's own bytes are,
    // because that is what a copy slot reads back and what a substitution slot writes over.

    if ((lit == false) && (i < tt->dev_tok))
    {
      u32 ent_len = 0;

      const u8 *ent = table_ent (tb, tok->bucket, tt->digit[v], &ent_len);

      v++;

      for (u32 k = 0; k < ent_len; k++)
      {
        if (len < out_size) out_buf[len] = ent[k];

        len++;
      }

      continue;
    }

    if (lit == false) v++;

    for (u32 k = 0; k < tok->len; k++)
    {
      if (len < out_size) out_buf[len] = tt->word[tok->off + k];

      len++;
    }
  }

  return len;
}

// Where the cell starts writing, in the base word this side has just built.

static u32 table_base_head (const table_t *tb, const table_thread_t *tt)
{
  if (tb->varlen == false)
  {
    const u32 off = (tt->dev_tok < tt->tok_cnt) ? tt->tok[tt->dev_tok].off : tt->word_len;

    return off;
  }

  u32 len = 0;
  u32 v   = 0;

  for (u32 i = 0; i < tt->dev_tok; i++)
  {
    const table_tok_t *tok = &tt->tok[i];

    if (tok->bucket == TABLE_TOK_LITERAL)
    {
      len += tok->len;

      continue;
    }

    u32 ent_len = 0;

    table_ent (tb, tok->bucket, tt->digit[v], &ent_len);

    v++;

    len += ent_len;
  }

  return len;
}

// One substitution per candidate. A unit changes one varying position and leaves every other at the
// unchanged choice, so unit i is tok[var[i]] and the word keeps its other letters.
//
// The unchanged choice sits last in every bucket here. A position that is not the one being
// substituted is therefore skipped by making the rectangle one shorter, rather than by starting it at
// digit 1: the kernel's odometer seeds from il_pos alone and does not read a starting digit, so
// shortening is the only one of the two that the device and pcfg_expand () would agree on.
//
// The word itself stays a candidate exactly once. It is the last entry of the first position's
// rectangle, which is why that one position keeps its full radix and every other one loses an entry.

static u64 table_single_block (const table_global_t *tg, const table_thread_t *tt, const u32 v)
{
  const u64 radix = table_radix (&tg->tb, &tt->sing[v]);

  // The word itself is a candidate exactly once, and it is the last entry of the first place's
  // rectangle. Every other place skips it, which is that rectangle one shorter.

  if ((v == 0) && (tg->template == false)) return radix;

  const u64 blk = radix - 1;

  return blk;
}

// The cell. With entries the length of what they replace it is the variable tokens the host did not
// take, each writing over the bytes its own token had in the base word. Otherwise it is every token
// from the cut on, a substitution reading the pool and a literal run copying itself back out of the
// base word, with the write offsets a running sum the odometer keeps.

static void table_cell (const table_global_t *tg, const table_thread_t *tt, pcfg_cell_t *cell)
{
  const table_t *tb = &tg->tb;

  memset (cell, 0, sizeof (pcfg_cell_t));

  if (tg->single == true)
  {
    // A word the card cannot take, and a word the table never matched, both hand over a finished
    // candidate with nothing to expand. var[] is empty in the second case, so this has to come first.

    if ((tt->sing_dev == false) || (tt->sing_cnt == 0))
    {
      cell->rect     = 1;
      cell->slot_cnt = 0;

      return;
    }

    // The base word is the word as it was read. radix stays the whole bucket because that is the
    // modulus the odometer decomposes against, while rect is what the rectangle actually reaches,
    // which is one shorter wherever the unchanged entry at the end of the bucket has to be skipped.

    const table_tok_t *tok = &tt->sing[tt->sing_v];

    const table_bucket_t *b = &tb->bucket[tok->bucket];

    cell->rect = (u32) table_single_block (tg, tt, tt->sing_v);

    // Entries the length of what they replace leave the rest of the word where it already is, so one
    // slot writing over the token is the whole cell.

    if (tb->varlen == false)
    {
      cell->slot_cnt = 1;

      cell->slots[0].pool_off = b->pool_off;
      cell->slots[0].radix    = b->ent_cnt;
      cell->slots[0].digit    = 0;
      cell->slots[0].packed   = (b->ent_len & 0xff) | ((tok->off & 0xff) << 8) | (PCFG_SLOT_KIND_BYTES << 16);

      return;
    }

    // An entry of another length moves everything behind it, so the bytes after the token are written
    // again. Only one token changes here, so what follows it is a single run of the word rather than
    // the token by token walk the cross product needs, and the cell is 2 slots however long the word
    // is and however many tokens the table matched in it.

    const u32 tail_off = tok->off + tok->len;
    const u32 tail_len = (tt->word_len > tail_off) ? (tt->word_len - tail_off) : 0;

    cell->flags    = PCFG_CELL_VARLEN;
    cell->slot_cnt = (tail_len > 0) ? 2 : 1;

    cell->slots[0].pool_off = b->pool_off;
    cell->slots[0].radix    = b->ent_cnt;
    cell->slots[0].digit    = 0;
    cell->slots[0].packed   = ((tok->off & 0xff) << 8) | (PCFG_SLOT_KIND_BYTES << 16);

    if (tail_len > 0)
    {
      cell->slots[1].pool_off = tail_off;
      cell->slots[1].radix    = 1;
      cell->slots[1].digit    = 0;
      cell->slots[1].packed   = (tail_len & 0xff) | (PCFG_SLOT_KIND_COPY << 16) | (1 << 24);
    }

    return;
  }

  cell->rect = (u32) tt->cell_rect;

  // The word itself is the last candidate of the last base word under template=1, so that one base
  // word hands the card a rectangle one shorter. The kernel already stops at the count it is given,
  // which is why none of this needs the kernel to know about it.

  if ((tt->drop_last == true) && (tt->cell_rect > 1) && (tt->rect > 0) && (tt->at == (tt->rect - 1)))
  {
    cell->rect = (u32) (tt->cell_rect - 1);
  }

  if (tb->varlen == false)
  {
    cell->slot_cnt = tt->var_cnt - tt->nfront;
    cell->flags    = 0;

    for (u32 j = 0; j < cell->slot_cnt; j++)
    {
      const table_tok_t *tok = &tt->tok[tt->var[tt->nfront + j]];

      const table_bucket_t *b = &tb->bucket[tok->bucket];

      cell->slots[j].pool_off = b->pool_off;
      cell->slots[j].radix    = b->ent_cnt;
      cell->slots[j].digit    = 0;
      cell->slots[j].packed   = (b->ent_len & 0xff) | ((tok->off & 0xff) << 8) | (PCFG_SLOT_KIND_BYTES << 16) | ((j & 0xff) << 24);
    }

    return;
  }

  cell->slot_cnt = tt->tok_cnt - tt->dev_tok;
  cell->flags    = PCFG_CELL_VARLEN;

  u32 at = table_base_head (tb, tt);

  for (u32 j = 0; j < cell->slot_cnt; j++)
  {
    const table_tok_t *tok = &tt->tok[tt->dev_tok + j];

    // Only the first slot's offset is read, because every other one is the running sum.

    const u32 off = (j == 0) ? at : 0;

    if (tok->bucket == TABLE_TOK_LITERAL)
    {
      cell->slots[j].pool_off = at;
      cell->slots[j].radix    = 1;
      cell->slots[j].digit    = 0;
      cell->slots[j].packed   = (tok->len & 0xff) | ((off & 0xff) << 8) | (PCFG_SLOT_KIND_COPY << 16) | ((j & 0xff) << 24);
    }
    else
    {
      const table_bucket_t *b = &tb->bucket[tok->bucket];

      cell->slots[j].pool_off = b->pool_off;
      cell->slots[j].radix    = b->ent_cnt;
      cell->slots[j].digit    = 0;
      cell->slots[j].packed   = ((off & 0xff) << 8) | (PCFG_SLOT_KIND_BYTES << 16) | ((j & 0xff) << 24);
    }

    at += tok->len;
  }
}

#define TABLE_WFULL 0xffffffff

static u64 table_sat_mul (const u64 a, const u64 b)
{
  if (a == 0) return 0;
  if (a > (0xffffffffffffffffULL / b)) return 0xffffffffffffffffULL;

  const u64 r = a * b;

  return r;
}

static u64 table_sat_add (const u64 a, const u64 b)
{
  if ((0xffffffffffffffffULL - a) < b) return 0xffffffffffffffffULL;

  const u64 r = a + b;

  return r;
}

// What the run comes to, summed over its words. On a 64-bit host the base word count cannot overflow,
// because a wordlist has fewer than 2^64 lines and each is worth a u64. On a 32-bit host a u128 is a
// u64 and it can, so the sum saturates there and global_keyspace_u128 () refuses it.

static u128 table_run_add (const u128 a, const u128 b)
{
  if (overflow_check_u128_add (a, b) == true) return U128_MAX;

  const u128 r = a + b;

  return r;
}

static u128 table_run_mul (const u128 a, const u128 b)
{
  if (overflow_check_u128_mul (a, b) == true) return U128_MAX;

  const u128 r = a * b;

  return r;
}

// What the front of a word is allowed to do.
//
// The card enumerates the last few substitutable positions in full and the host enumerates everything
// in front of them, and that front is where a long word explodes: another letter is another factor,
// without end. A budget stops it, and the whole question is what the budget buys.
//
// Taking the first so many base words of the front's own odometer is the obvious answer and the wrong
// one. That odometer turns its last digit fastest, so what it gives up is the beginning of the word:
// truncate it and administrator1234 is never spelled with a 4 at the front, however much budget is
// left. It is not that too little is kept, it is that the wrong part is.
//
// So the budget is spent on how many substitutions the front makes rather than on where they are. The
// word itself first, then every candidate that changes one letter of the front, then every one that
// changes two, as far as the budget reaches. Every position is reachable at every weight, and the
// candidates dropped are the ones that change a great many letters at once, which is not what people
// type.
//
// A word whose front fits the budget outright keeps its full cross product and none of this applies.
//
// dp[i][w] is what the positions from i on are worth at exactly w substitutions. It is what makes the
// count exact and what a seek walks to turn a position back into a set of letters to change.

static void table_front_plan (const table_global_t *tg, table_thread_t *tt)
{
  u64 full = 1;

  for (u32 v = 0; v < tt->nfront; v++)
  {
    full = table_sat_mul (full, table_radix (&tg->tb, &tt->tok[tt->var[v]]));
  }

  tt->front_full = full;

  const u64 cell = (tt->cell_rect > 0) ? tt->cell_rect : 1;

  if (tg->maxperm == 0)
  {
    tt->wmax        = TABLE_WFULL;
    tt->front_units = full;

    return;
  }

  u64 budget = tg->maxperm / cell;

  if (budget == 0) budget = 1;

  if (full <= budget)
  {
    tt->wmax        = TABLE_WFULL;
    tt->front_units = full;

    return;
  }

  const u32 nf = tt->nfront;

  for (u32 w = 0; w <= TABLE_WMAX; w++) tt->dp[nf][w] = 0;

  tt->dp[nf][0] = 1;

  for (int i = (int) nf - 1; i >= 0; i--)
  {
    const u64 less = table_radix (&tg->tb, &tt->tok[tt->var[i]]) - 1;

    tt->dp[i][0] = 1;

    for (u32 w = 1; w <= TABLE_WMAX; w++)
    {
      tt->dp[i][w] = table_sat_add (tt->dp[i + 1][w], table_sat_mul (less, tt->dp[i + 1][w - 1]));
    }
  }

  u64 sum = 1;

  u32 wmax = 0;

  for (u32 w = 1; w <= TABLE_WMAX; w++)
  {
    const u64 next = table_sat_add (sum, tt->dp[0][w]);

    if (next > budget) break;

    sum  = next;
    wmax = w;
  }

  tt->wmax        = wmax;
  tt->front_units = sum;
}

// Turning a position in the front back into the letters it changes.

static void table_front_unrank (const table_global_t *tg, table_thread_t *tt, const u64 pos)
{
  tt->at = pos;

  if (tt->wmax == TABLE_WFULL)
  {
    u64 carry = pos;

    for (int v = (int) tt->nfront - 1; v >= 0; v--)
    {
      const u64 radix = table_radix (&tg->tb, &tt->tok[tt->var[v]]);

      tt->digit[v] = (u32) (carry % radix);

      carry /= radix;
    }

    return;
  }

  // Leaving a token as it was is digit 0 normally and the top digit when the unchanged choice sits
  // last, which is what template=1 asks for.

  for (u32 v = 0; v < tt->nfront; v++)
  {
    const u32 radix = table_radix (&tg->tb, &tt->tok[tt->var[v]]);

    tt->digit[v] = (tg->tb.identity_last == true) ? (radix - 1) : 0;
  }

  u64 rem = pos;

  u32 need = 0;

  // Weight 0 is the one position that changes nothing, so it is the word itself. Under template=1 it
  // is enumerated last rather than first, which puts the word at the very end of the run and lets it
  // be dropped by counting one fewer. dp[0][0] is always 1, so that position is simply the last.

  if (tt->drop_last == true)
  {
    if ((tt->front_units > 0) && (pos == (tt->front_units - 1))) return;

    need = 1;
  }

  while (need <= tt->wmax)
  {
    if (rem < tt->dp[0][need]) break;

    rem -= tt->dp[0][need];

    need++;
  }

  // Past the end of the plan, which a caller that respects rect never asks for.

  if (need > tt->wmax) return;

  u32 i = 0;

  while ((need > 0) && (i < tt->nfront))
  {
    const u64 per  = tt->dp[i + 1][need - 1];
    const u64 less = table_radix (&tg->tb, &tt->tok[tt->var[i]]) - 1;
    const u64 with = table_sat_mul (less, per);

    if ((per > 0) && (rem < with))
    {
      tt->digit[i] = (tg->tb.identity_last == true) ? (u32) (rem / per) : 1 + (u32) (rem / per);

      rem = rem % per;

      need--;
    }
    else
    {
      rem -= with;
    }

    i++;
  }
}

// What one word is worth under single=1, and where its units sit.
//
// On a fixed length table a unit is a varying position and the card walks that position's entries, so
// a word comes to as many units as it has positions the table matched. Everywhere else a unit is a
// candidate, and a word comes to the sum of what its positions are worth.

static void table_single_plan (const table_global_t *tg, table_thread_t *tt, const bool hostonly)
{
  bool dev = ((tg->dev == true) && (hostonly == false));

  // The kernel seeds its odometer from a position in the rectangle alone and cannot be told to start
  // part way along a bucket, so a bucket wider than the inner loop cannot be handed over in pieces.
  // Such a word is enumerated on the host, which is the same answer the cross product gives a word it
  // cannot fit on the card.

  if (dev == true)
  {
    for (u32 v = 0; v < tt->sing_cnt; v++)
    {
      if (table_single_block (tg, tt, v) <= tg->il_cnt) continue;

      dev = false;

      break;
    }
  }

  // A slot's write offset and a copy slot's length are a byte each, so a word that reaches past that
  // cannot be described to the card.

  if (tt->word_len > 0xff) dev = false;

  tt->sing_dev = dev;

  // The device engine leaves the base word exactly as it was read and lets the cell write the one
  // substitution. The host engine builds the whole candidate itself, so every position is a front
  // position there and the digits say which one moved.

  // Under single=1 the host never applies a substitution through the token digits, so nfront and
  // dev_tok say only that nothing is expanded in front of the cell. table_write_base () branches on
  // single before it reads either of them.

  tt->wmax      = TABLE_WFULL;
  tt->nfront    = 0;
  tt->dev_tok   = tt->tok_cnt;
  tt->cell_rect = 1;

  u64 total = 0;

  for (u32 v = 0; v < tt->sing_cnt; v++)
  {
    total = table_sat_add (total, table_single_block (tg, tt, v));
  }

  // A word the table never reached has no substitution to make, so the word itself is all it is
  // worth. template=1 asks for the wordlist to be left out and takes that away too.

  if (tt->sing_cnt == 0) total = (tg->template == true) ? 0 : 1;

  tt->front_full  = total;
  tt->front_units = total;

  if ((dev == true) && (tt->sing_cnt > 0)) tt->front_units = tt->sing_cnt;
}

// Landing on one unit of a word under single=1.

static void table_single_unrank (const table_global_t *tg, table_thread_t *tt, const u64 pos)
{
  tt->at = pos;

  tt->sing_v = 0;
  tt->sing_d = 0;

  if (tt->sing_cnt == 0) return;

  // On the card a unit is one of the places, and which entry it takes is the card's business.

  if (tt->sing_dev == true)
  {
    tt->sing_v = (u32) pos;

    return;
  }

  u64 rem = pos;

  u32 v = 0;

  while (v < tt->sing_cnt)
  {
    const u64 blk = table_single_block (tg, tt, v);

    if (rem < blk) break;

    rem -= blk;

    v++;
  }

  // Past the end of the word, which a caller that respects rect never asks for.

  if (v >= tt->sing_cnt) return;

  tt->sing_v = v;
  tt->sing_d = (u32) rem;
}

// How the word is divided between the two engines.
//
// With entries the length of what they replace, the candidate keeps the base word's layout: a literal
// run is already in place and only the substitutions need a slot. With entries of any length every
// byte behind a substitution moves, so the cell writes the whole tail and a literal run costs a slot
// of its own.
//
// Either way the cell takes the longest suffix it can: no more than a cell has slots, no further than
// the inner loop reaches, and no longer than the kernel's candidate buffer.

// The shortest and longest this word can come out, which is every token at its shortest and at its
// longest. For a table whose entries are the length of what they replace the two are the same number
// and the test below is exact, so such a run rejects nothing at all.

static void table_span (const table_global_t *tg, const table_thread_t *tt, u32 *lo, u32 *hi)
{
  // One substitution leaves the rest of the word alone, so a candidate is the word with one place
  // swapped and the word itself is one of them.

  if (tg->single == true)
  {
    u32 a = tt->word_len;
    u32 b = tt->word_len;

    for (u32 v = 0; v < tt->sing_cnt; v++)
    {
      const table_tok_t *hit = &tt->sing[v];

      const table_bucket_t *bk = &tg->tb.bucket[hit->bucket];

      const u32 rest = tt->word_len - hit->len;

      a = MIN (a, rest + bk->ent_min);
      b = MAX (b, rest + bk->ent_max);
    }

    lo[0] = a;
    hi[0] = b;

    return;
  }

  u32 a = 0;
  u32 b = 0;

  for (u32 i = 0; i < tt->tok_cnt; i++)
  {
    const table_tok_t *tok = &tt->tok[i];

    if (tok->bucket == TABLE_TOK_LITERAL)
    {
      a += tok->len;
      b += tok->len;

      continue;
    }

    a += tg->tb.bucket[tok->bucket].ent_min;
    b += tg->tb.bucket[tok->bucket].ent_max;
  }

  lo[0] = a;
  hi[0] = b;
}

// Defined below, and called from the end of table_split () to place the first candidate of a word
// when template=1 moves it off position zero.

static void table_unrank (const table_global_t *tg, table_thread_t *tt, const u64 pos);

static void table_split (const table_global_t *tg, table_thread_t *tt)
{
  const u32 maxbyte = (tg->maxword * 4) - 1;

  // The longest this word could ever come out. Past the kernel's candidate buffer it stops expanding
  // a cell and hashes the base word alone, so a word that could reach there is enumerated here in
  // full instead and every base word it makes is a finished candidate. That is the one case where the
  // card is handed no work, and it is a word longer than a password.

  u64 wide = 0;

  // And the longest the base word could come out, which is not the same number. A cell that copies
  // runs of the base word reads the word's own bytes from the cell onward, so the base word carries
  // the source text of every token the card handles rather than its replacement. Where a replacement
  // is shorter than what it replaces, and identity=0 with a keyboard layout is exactly that, the base
  // word is longer than any candidate built from it. Bounding only the candidate would let a base
  // word past the kernel's buffer, and the kernel answers that by dropping the cell and hashing the
  // base word, which is not a candidate of this attack.
  //
  // Each token contributes its replacement or its source depending on which side of the split it
  // lands, and the split is not chosen yet, so the larger of the two is counted for each.

  u64 basewide = 0;
  u64 basemin  = 0;

  for (u32 i = 0; i < tt->tok_cnt; i++)
  {
    const table_tok_t *tok = &tt->tok[i];

    if (tok->bucket == TABLE_TOK_LITERAL)
    {
      wide     += tok->len;
      basewide += tok->len;
      basemin  += tok->len;

      continue;
    }

    const u32 ent_max = tg->tb.bucket[tok->bucket].ent_max;
    const u32 ent_min = tg->tb.bucket[tok->bucket].ent_min;

    wide     += ent_max;
    basewide += MAX (ent_max, tok->len);
    basemin  += MIN (ent_min, tok->len);
  }

  // The card is handed the base word and hashcat judges that against the hash mode's shortest
  // password before the cell is ever expanded, so a base word under it takes every candidate of its
  // cell with it however long those candidates are. A table that shortens what it replaces can do
  // that: the base word carries the source text and the candidates are longer than it. Such a word is
  // enumerated in full on the host instead, where each candidate is judged on its own length.

  u64 rect = 1;

  const bool hostonly = ((wide > maxbyte) || (basewide > maxbyte) || (basemin < tg->pwmin));

  if (tg->single == true)
  {
    // table_single_plan () below settles the split, because one substitution divides a word in a way
    // that has nothing to do with the longest suffix the cross product looks for.
  }
  else if (hostonly == true)
  {
    tt->nfront  = tt->var_cnt;
    tt->dev_tok = tt->tok_cnt;
  }
  else if (tg->tb.varlen == false)
  {
    u32 seen = 0;

    while (seen < tt->var_cnt)
    {
      if (seen == PCFG_DEV_MAXSLOT) break;

      const u64 radix = table_radix (&tg->tb, &tt->tok[tt->var[tt->var_cnt - 1 - seen]]);

      if ((rect * radix) > tg->il_cnt) break;

      rect *= radix;

      seen++;
    }

    tt->nfront  = tt->var_cnt - seen;
    tt->dev_tok = (seen == 0) ? tt->tok_cnt : tt->var[tt->var_cnt - seen];
  }
  else
  {
    // How long the tail could get, counted back from the end. The kernel carries a slot's write offset
    // in a byte, so a tail that could outgrow that is not one this cell may take.

    u32 k     = 0;
    u32 grown = 0;

    while (k < tt->tok_cnt)
    {
      if (k == PCFG_DEV_MAXSLOT) break;

      const table_tok_t *tok = &tt->tok[tt->tok_cnt - 1 - k];

      const bool lit = (tok->bucket == TABLE_TOK_LITERAL);

      const u64 radix = (lit == true) ? 1 : table_radix (&tg->tb, tok);
      const u32 wide  = (lit == true) ? tok->len : tg->tb.bucket[tok->bucket].ent_max;

      if ((rect * radix) > tg->il_cnt) break;
      if ((grown + wide) > maxbyte) break;

      rect  *= radix;
      grown += wide;

      k++;
    }

    tt->dev_tok = tt->tok_cnt - k;

    tt->nfront = 0;

    for (u32 v = 0; v < tt->var_cnt; v++)
    {
      if (tt->var[v] >= tt->dev_tok) break;

      tt->nfront++;
    }

    // A cell of nothing but literal runs reaches one candidate and spends slots doing it, so the word
    // is better handed over whole.

    if (rect == 1)
    {
      tt->dev_tok = tt->tok_cnt;
      tt->nfront  = tt->var_cnt;
    }
  }

  tt->cell_rect = rect;

  if (tg->single == true)
  {
    table_single_plan (tg, tt, hostonly);
  }
  else
  {
    table_front_plan (tg, tt);
  }

  // A unit is a base word where the card expands one and a candidate where it does not, and the split
  // above is the same either way, so the two engines walk the same candidates in the same order.

  // The input word is one of this word's candidates whenever the unchanged choice is on and the word
  // matched something, and template=1 says it should not be tried: it is the wordlist, which the user
  // can run with -a 0. Everything above arranges for it to be the last candidate of the word, so it
  // goes by counting one fewer. A cell with room loses its last entry and a cell of one loses the
  // whole base word it sat in.

  // Under single=1 template=1 is already in what each position is worth, because the unchanged entry
  // is the last of the first position's rectangle and dropping it is that rectangle one shorter.

  tt->drop_last = ((tg->single == false) && (tg->template == true) && (tg->tb.identity == true) && (tt->var_cnt > 0));

  // A word's count is a u64 that stops at 2^64-1, in base words on the card and in candidates here.
  // A word worth more is walked that far and no further, and the startup line counts such words.

  if (tg->dev == true)
  {
    tt->rect = tt->front_units;

    tt->cut = (tt->rect == 0xffffffffffffffffULL);

    if ((tt->drop_last == true) && (tt->cell_rect <= 1) && (tt->rect > 0)) tt->rect--;
  }
  else
  {
    tt->rect = table_sat_mul (tt->front_units, tt->cell_rect);

    tt->cut = (tt->rect == 0xffffffffffffffffULL);

    if ((tt->drop_last == true) && (tt->rect > 0)) tt->rect--;
  }

  tt->at = 0;

  // A word no rule in the table matched is worth nothing under template=1. Every token of it is a
  // literal run, so the only candidate it could make is the word itself, and somebody reading a
  // wordlist as a set of patterns wants the patterns the table fills in rather than the wordlist back.

  const u32 places = (tg->single == true) ? tt->sing_cnt : tt->var_cnt;

  tt->unmatched = ((tg->template == true) && (places == 0));

  if (tt->unmatched == true) tt->rect = 0;

  // A word none of whose candidates the hash mode would accept is worth nothing, and a word worth
  // nothing is stepped over by the same loop that steps over an exhausted one. The keyspace counts
  // what it counts here, so the run never builds them and never has them thrown back.

  if (tg->pwmax > 0)
  {
    u32 lo = 0;
    u32 hi = 0;

    table_span (tg, tt, &lo, &hi);

    if ((hi < tg->pwmin) || (lo > tg->pwmax)) tt->rect = 0;
  }

  // Where the first candidate sits. All zeros is right for a plain odometer and for the weight plan
  // as it normally runs, where position 0 is the word itself. Under template=1 the plan starts at one
  // change instead, so the digits for position 0 have to be worked out rather than assumed.

  for (u32 v = 0; v < tt->var_cnt; v++) tt->digit[v] = 0;

  if (tg->single == true) table_single_unrank (tg, tt, 0);

  if ((tt->drop_last == true) && (tt->rect > 0)) table_unrank (tg, tt, 0);
}

// One step of whichever odometer this engine is walking. On the host that is the cell's digits inside
// the front's, because a unit there is a candidate rather than a base word.

static void table_step (const table_global_t *tg, table_thread_t *tt)
{
  if (tg->single == true)
  {
    table_single_unrank (tg, tt, tt->at + 1);

    return;
  }

  if (tg->dev == false)
  {
    bool carry = true;

    for (int v = (int) tt->var_cnt - 1; v >= (int) tt->nfront; v--)
    {
      tt->digit[v]++;

      if (tt->digit[v] < table_radix (&tg->tb, &tt->tok[tt->var[v]]))
      {
        carry = false;

        break;
      }

      tt->digit[v] = 0;
    }

    const u64 at = tt->at + 1;

    if (carry == true) table_front_unrank (tg, tt, at / tt->cell_rect);

    tt->at = at;

    return;
  }

  if (tt->wmax == TABLE_WFULL)
  {
    for (int v = (int) tt->nfront - 1; v >= 0; v--)
    {
      tt->digit[v]++;

      if (tt->digit[v] < table_radix (&tg->tb, &tt->tok[tt->var[v]])) break;

      tt->digit[v] = 0;
    }

    tt->at++;

    return;
  }

  table_front_unrank (tg, tt, tt->at + 1);
}

// Landing on one unit of a word without walking the ones in front of it.

static void table_unrank (const table_global_t *tg, table_thread_t *tt, const u64 pos)
{
  if (tg->single == true)
  {
    table_single_unrank (tg, tt, pos);

    return;
  }

  if (tg->dev == true)
  {
    table_front_unrank (tg, tt, pos);

    return;
  }

  table_front_unrank (tg, tt, pos / tt->cell_rect);

  u64 carry = pos % tt->cell_rect;

  for (int v = (int) tt->var_cnt - 1; v >= (int) tt->nfront; v--)
  {
    const u64 radix = table_radix (&tg->tb, &tt->tok[tt->var[v]]);

    tt->digit[v] = (u32) (carry % radix);

    carry /= radix;
  }

  tt->at = pos;
}

// Reading the table over one word. Everything a word is worth on either side follows from this, so
// the sampler below runs it too rather than estimating.

static bool table_take (const table_global_t *tg, table_thread_t *tt, const u8 *word, const u32 word_len)
{
  // A line longer than PW_MAX arrives as a length with nothing behind it. wordlist_next () writes at
  // most as many bytes as it was given room for and still reports what it read, deliberately, so that
  // hashcat can reject an over-length word rather than be handed a truncated one that is not in the
  // wordlist. Copying by that length would read past the caller's buffer and write past this one.
  //
  // Such a word is worth nothing here. Every candidate it could make is at least as long as the parts
  // of it the table leaves alone, so none of them fits either, which is the same answer the hash
  // mode's length window gives and is stepped over by the same loop.

  if (word_len > PW_MAX)
  {
    tt->word_len    = 0;
    tt->tok_cnt     = 0;
    tt->var_cnt     = 0;
    tt->sing_cnt    = 0;
    tt->nfront      = 0;
    tt->cell_rect   = 1;
    tt->front_units = 0;
    tt->front_full  = 0;
    tt->wmax        = TABLE_WFULL;
    tt->rect        = 0;
    tt->at          = 0;
    tt->cut         = false;

    return true;
  }

  u32 len = word_len;

  for (u32 i = 0; i < len; i++) tt->word[i] = word[i];

  // A $HEX[] line stands for bytes, and the table matches those bytes rather than the spelling.

  if (is_hexify (tt->word, len) == true)
  {
    u8 dec[PW_MAX];

    const int dec_len = table_decode (tt->word, len, dec, PW_MAX);

    if (dec_len >= 0)
    {
      for (int i = 0; i < dec_len; i++) tt->word[i] = dec[i];

      len = (u32) dec_len;
    }
  }

  tt->word_len = len;

  // A word is at most PW_MAX bytes and a token covers at least one, so the array cannot be too small
  // and this cannot fail. It is still read, because a change to either bound would make it able to.

  const int tok_cnt = table_tokenize (&tg->tb, tt->word, len, tt->tok, PW_MAX);

  if (tok_cnt < 0) return false;

  tt->tok_cnt = (u32) tok_cnt;
  tt->var_cnt = 0;

  tt->sing_cnt = (tg->single == true) ? table_scan (&tg->tb, tt->word, len, tt->sing, TABLE_SINGMAX) : 0;

  for (u32 i = 0; i < tt->tok_cnt; i++)
  {
    if (tt->tok[i].bucket == TABLE_TOK_LITERAL) continue;

    tt->var[tt->var_cnt] = i;

    tt->var_cnt++;
  }

  table_split (tg, tt);

  return true;
}

static int table_word_load (generic_global_ctx_t *global_ctx, table_global_t *tg, generic_thread_ctx_t *thread_ctx, table_thread_t *tt)
{
  const int word_len = wordlist_next (global_ctx, &tg->wl, thread_ctx, tt->wl, tt->word, PW_MAX);

  if (word_len < 0)
  {
    tt->rect = 0;
    tt->at   = 0;

    return word_len;
  }

  // Same over-length line as table_take () guards against, caught before this copy rather than inside
  // it, because both of these buffers are PW_MAX and the length can exceed it.

  if (word_len > PW_MAX)
  {
    table_take (tg, tt, tt->word, (u32) word_len);

    return word_len;
  }

  u8 word[PW_MAX];

  for (int i = 0; i < word_len; i++) word[i] = tt->word[i];

  if (table_take (tg, tt, word, (u32) word_len) == false) return GENERIC_RC_ERROR;

  return word_len;
}

// Moving the reader on by units without building any of them. A word whose whole rectangle is passed
// over costs only the tokenizing, and the word the target lands in is entered by unranking rather
// than by stepping.

static int table_skip (generic_global_ctx_t *global_ctx, table_global_t *tg, generic_thread_ctx_t *thread_ctx, table_thread_t *tt, u128 n)
{
  while (n > 0)
  {
    if (tt->at >= tt->rect)
    {
      const int rc = table_word_load (global_ctx, tg, thread_ctx, tt);

      if (rc < 0) return rc;

      continue;
    }

    const u64 left = tt->rect - tt->at;

    if (n < left)
    {
      table_unrank (tg, tt, tt->at + u128_lo (n));

      tt->pos += n;

      return 0;
    }

    tt->at   = tt->rect;
    tt->pos += left;

    n -= left;
  }

  return 0;
}

bool global_init (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t **thread_ctx, hashcat_ctx_t *hashcat_ctx)
{
  table_global_t *tg = hccalloc (1, sizeof (table_global_t));

  global_ctx->gbldata = tg;

  tg->hcctx = hashcat_ctx;

  // The first argument is the wordlist and every one after it is a table. One wordlist rather than
  // several, because a directory already stands for as many as you like and the reader lays them end to
  // end, and because whatever follows it has to mean one thing. Several tables are read into one set,
  // so a leetspeak table and a case table are combined here rather than shipped pre-merged.
  //
  // The positional arguments run until the first key=value setting.

  int pos_end = global_ctx->workc;

  for (int i = 1; i < global_ctx->workc; i++)
  {
    if (feed_param_is_setting (global_ctx->workv[i]) == false) continue;

    pos_end = i;

    break;
  }

  const int tables_cnt = pos_end - 2;

  if (tables_cnt < 1)
  {
    error_set (global_ctx, "usage: table <wordlist|directory> <table ..> [maxperm=%d] [identity=0] [template=1] [single=1] [cap=N]", TABLE_MAXPERM_DEF);

    return false;
  }

  u64 maxperm = TABLE_MAXPERM_DEF;

  bool identity = true;
  bool template = false;
  bool single   = false;

  u64 cap = 0;

  const feed_param_t params[] =
  {
    { "maxperm",  FEED_PARAM_TYPE_U64,  &maxperm,  0, 0xffffffffffffffffULL, "candidates one word may be worth, 0 for no limit" },
    { "identity", FEED_PARAM_TYPE_BOOL, &identity, 0, 0,                     "whether leaving a token alone is one of its choices, 0 for a table that converts rather than varies" },
    { "template", FEED_PARAM_TYPE_BOOL, &template, 0, 0,                     "whether a word no rule matched is dropped, 1 to read the wordlist as a template" },
    { "single",   FEED_PARAM_TYPE_BOOL, &single,   0, 0,                     "whether a candidate carries one substitution instead of the cross product of every position" },
    { "cap",      FEED_PARAM_TYPE_U64,  &cap,      0, 0xffffffffULL,          "how many replacements one source may carry, 0 for no limit" },
    { NULL, 0, NULL, 0, 0, NULL }
  };

  if (feed_param_parse (global_ctx->workc, global_ctx->workv, params, global_ctx->error_msg, sizeof (global_ctx->error_msg)) == false)
  {
    global_ctx->error = true;

    return false;
  }

  // One substitution needs a token it can leave alone, and identity=0 takes that away: with nothing
  // to leave alone, every position is converted and there is no single substitution to make.

  if ((single == true) && (identity == false))
  {
    error_set (global_ctx, "table: single=1 and identity=0 cannot be combined, because one substitution needs the other positions left alone");

    return false;
  }

  tg->maxperm  = maxperm;
  tg->template = template;
  tg->single   = single;

  if (wordlist_init (global_ctx, &tg->wl, hashcat_ctx, 1, 2) == false) return false;

  char err[256];

  // The unchanged choice goes last exactly when it is going to be dropped, which is what makes the
  // word the last candidate of a word rather than the first. single=1 wants it last for a different
  // reason: a position that is not the one being substituted has to skip it, and skipping the last
  // digit is a shorter rectangle where skipping the first would need a starting digit the kernel's
  // odometer does not read.

  if (table_load (&tg->tb, &global_ctx->workv[2], tables_cnt, identity, (identity == true) && ((template == true) || (single == true)), (u32) cap, err, sizeof (err)) == false)
  {
    error_set (global_ctx, "%s", err);

    return false;
  }

  tg->il_cnt  = 1 << TABLE_KBITS_DEF;
  tg->maxword = PCFG_DEV_MAXWORD;

  // hashconfig_init () runs in outer_loop () before generic_ctx_init () gets here, so the hash mode's
  // own bounds are settled and a feed may read them.

  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  if (hashconfig != NULL)
  {
    tg->pwmin = hashconfig->pw_min;
    tg->pwmax = hashconfig->pw_max;
  }

  // With several tables the list is longer than the status line has room for, so it says how many.

  if (tables_cnt == 1)
  {
    snprintf (global_ctx->guess_base, sizeof (global_ctx->guess_base), "%s + %s", tg->wl.sources[0].path, global_ctx->workv[2]);
  }
  else
  {
    snprintf (global_ctx->guess_base, sizeof (global_ctx->guess_base), "%s + %d tables", tg->wl.sources[0].path, tables_cnt);
  }

  return true;
}

void global_term (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t **thread_ctx, MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx)
{
  table_global_t *tg = global_ctx->gbldata;

  if (tg == NULL) return;

  wordlist_term (global_ctx, &tg->wl);

  hcfree (tg->idx.cum);

  table_free (&tg->tb);

  hcfree (tg);

  global_ctx->gbldata = NULL;
}

// What a cell is worth on this wordlist, and one real cell for the autotuner to search with. Both
// come from reading the front of the first source, because global_dev_init () runs before the
// keyspace pass and there is no reader open yet.

static u64 table_sample (table_global_t *tg, pcfg_cell_t *probe, u32 *step)
{
  step[0] = 1;

  if (tg->wl.sources_cnt == 0) return 1;

  const char *path = tg->wl.sources[0].path;

  HCFILE fp;

  if (hc_fopen (&fp, path, "rb") == false) return 1;

  // How big the file is, taken here rather than from the source. wordlist_keyspace () fills that in
  // and it runs after this does, so reading it would spread the sample over a size of zero and quietly
  // sample the front of the file instead.

  struct stat st;

  const u64 size = (stat (path, &st) == 0) ? (u64) st.st_size : 0;

  // A compressed source cannot be seeked into without decoding what is in front, so it is read from
  // the front alone and the estimate is worth whatever its first lines are worth.

  const bool spread = (hc_path_is_compressed (path) == false) && (size > (TABLE_SAMPLE_BYTES * TABLE_SAMPLE_CHUNKS));

  u8 *buf = (u8 *) hcmalloc (TABLE_SAMPLE_BYTES);

  table_thread_t *tt = (table_thread_t *) hccalloc (1, sizeof (table_thread_t));

  u64 seen = 0;
  u64 sum  = 0;
  u64 best = 0;

  const u32 chunks = (spread == true) ? TABLE_SAMPLE_CHUNKS : 1;

  for (u32 c = 0; c < chunks; c++)
  {
    if (spread == true)
    {
      const u64 at = (size / chunks) * c;

      if (hc_fseek (&fp, (off_t) at, SEEK_SET) != 0) break;
    }

    const size_t got = hc_fread (buf, 1, TABLE_SAMPLE_BYTES, &fp);

    if (got == 0) break;

    size_t pos = 0;

    // every chunk but the first begins in the middle of a line, so that line is dropped

    if (c > 0)
    {
      while ((pos < got) && (buf[pos] != 0x0a)) pos++;

      pos++;
    }

    while (pos < got)
    {
      size_t end = pos;

      while ((end < got) && (buf[end] != 0x0a)) end++;

      // the last line of a chunk is cut by the chunk rather than by the file, so it is dropped too

      if (end == got) break;

      size_t stop = end;

      if ((stop > pos) && (buf[stop - 1] == 0x0d)) stop--;

      const size_t len = stop - pos;

      const size_t at = pos;

      pos = end + 1;

      if (len == 0) continue;
      if (len > PW_MAX) continue;

      if (table_take (tg, tt, &buf[at], (u32) len) == false) continue;

      // What one unit hands the card. Under single=1 that is the word's candidates spread over its
      // places, because cell_rect belongs to the cross product's shared rectangle and is 1 here.

      const u64 cell = (tg->single == false) ? tt->cell_rect : ((tt->sing_cnt > 0) ? (tt->front_full / tt->sing_cnt) : 1);

      sum += cell;

      seen++;

      // A probe the autotuner searches with has to be one the feed really emits, and the widest of
      // the sample is the one whose launch is worth sizing for.

      if (cell <= best) continue;

      best = cell;

      // The widest place of the word is the one worth sizing a launch for, so the probe is taken
      // there rather than at the word's first place.

      if (tg->single == true)
      {
        u64 wide = 0;

        for (u32 v = 0; v < tt->sing_cnt; v++)
        {
          const u64 blk = table_single_block (tg, tt, v);

          if (blk <= wide) continue;

          wide = blk;

          tt->sing_v = v;
        }
      }

      table_cell (tg, tt, probe);

      if (tg->single == true)
      {
        step[0] = (tt->sing_cnt > 0) ? tg->tb.bucket[tt->sing[tt->sing_v].bucket].ent_len : 1;

        continue;
      }

      step[0] = (tt->var_cnt > tt->nfront) ? tg->tb.bucket[tt->tok[tt->var[tt->nfront]].bucket].ent_len : 1;
    }
  }

  hc_fclose (&fp);

  hcfree (tt);
  hcfree (buf);

  if (seen == 0) return 1;

  const u64 avg = sum / seen;

  return (avg > 0) ? avg : 1;
}

bool global_dev_init (generic_global_ctx_t *global_ctx, const u32 **pool, u64 *pool_size, u32 *il_cnt, u32 *avg, u32 *maxword, u32 *front, u32 *step, u32 *varlen, pcfg_cell_t *probe)
{
  table_global_t *tg = global_ctx->gbldata;

  memset (probe, 0, sizeof (pcfg_cell_t));

  pool[0]      = tg->tb.pool;
  pool_size[0] = tg->tb.pool_cnt * sizeof (u32);
  maxword[0]   = tg->maxword;
  varlen[0]    = 0;
  step[0]      = 1;
  avg[0]       = 1;
  front[0]     = 1;

  tg->dev = true;

  varlen[0] = (tg->tb.varlen == true) ? 1 : 0;

  il_cnt[0] = tg->il_cnt;

  const u64 mean = table_sample (tg, probe, step);

  avg[0]   = (mean > 0xffffffffULL) ? 0xffffffff : (u32) mean;
  front[0] = avg[0];

  if (avg[0] == 0) avg[0] = 1;
  if (front[0] == 0) front[0] = 1;

  tg->dev_mean = avg[0];

  return true;
}

// Everything this feed has to say, in one block, once the wordlist has finished saying its own.

static void table_report (table_global_t *tg, const u64 lines, const double runtime)
{
  if (tg->dev == true)
  {
    feed_say (tg->hcctx, "table: device engine, %u buckets, %" PRIu64 " byte pool, mean cell %u%s", tg->tb.bucket_cnt, tg->tb.pool_cnt * 4, tg->dev_mean, (tg->tb.varlen == true) ? ", entries of several lengths" : "");
  }
  else
  {
    feed_say (tg->hcctx, "table: host engine, %u buckets, every candidate is built here and copied over", tg->tb.bucket_cnt);
  }

  // Only worth saying when it was turned off, which is the unusual case and the one that changes what
  // a table means.

  if (tg->tb.identity == false)
  {
    feed_say (tg->hcctx, "table: identity off, so every token the table matches is converted rather than offered the choice");
  }

  if (tg->template == true)
  {
    feed_say (tg->hcctx, "table: template on, %" PRIu64 " of %" PRIu64 " words matched no rule and were dropped", tg->unmatched, lines);
  }

  if (tg->single == true)
  {
    feed_say (tg->hcctx, "table: single on, one substitution per candidate rather than a choice at every position, so maxperm has nothing to cut and is ignored");
  }

  if (tg->tb.cap > 0)
  {
    u32 at_cap = 0;

    const u32 head = ((tg->tb.identity == true) && (tg->tb.identity_last == false)) ? 1 : 0;

    for (u32 i = 0; i < tg->tb.bucket_cnt; i++)
    {
      if (tg->tb.bucket[i].ent_cnt >= (tg->tb.cap + head)) at_cap++;
    }

    feed_say (tg->hcctx, "table: cap %u, %u of %u sources reached it and %" PRIu64 " lines were left out", tg->tb.cap, at_cap, tg->tb.bucket_cnt, tg->tb.cap_dropped);
  }

  if (runtime > 1000) feed_say (tg->hcctx, "table: %" PRIu64 " words measured in %.1fs", lines, runtime / 1000);

  // The mean is what one base word comes to on the card, so it is a cell and fits a u64.

  const u64 mean = (tg->idx.units > 0) ? u128_lo (tg->idx.total / tg->idx.units) : 1;

  char units_buf[U128_DEC_SIZE];

  if (tg->dev == true)
  {
    char total_buf[U128_DEC_SIZE];

    feed_say (tg->hcctx, "table: %s base words for %s candidates (x%" PRIu64 ")", u128_to_dec (units_buf, tg->idx.units), u128_to_dec (total_buf, tg->idx.total), mean);
  }
  else
  {
    feed_say (tg->hcctx, "table: %s candidates", u128_to_dec (units_buf, tg->idx.units));
  }

  if (tg->outside > 0)
  {
    feed_say (tg->hcctx, "table: %" PRIu64 " words left out, no candidate of theirs is between the %u and %u bytes this hash mode accepts", tg->outside, tg->pwmin, tg->pwmax);
  }

  // Nothing else in the run shows that a word stopped short, so the line says how many did.

  const char *cut_unit = (tg->dev == true) ? "base words" : "candidates";

  if (tg->cut == 1)
  {
    feed_say (tg->hcctx, "table: 1 word is worth more than 2^64-1 %s and is cut there", cut_unit);
  }
  else if (tg->cut > 1)
  {
    feed_say (tg->hcctx, "table: %" PRIu64 " words are worth more than 2^64-1 %s and are cut there", tg->cut, cut_unit);
  }

  // Under single=1 a word is worth what its positions add up to and the budget never binds, so the
  // line reports the width alone rather than a limit that did nothing.

  // A word wide enough to overflow the count is reported as wanting more than 2^64, rather than as the
  // number the count saturated at.

  if ((tg->maxperm == 0) || (tg->single == true))
  {
    if (tg->widest == 0xffffffffffffffffULL)
    {
      feed_say (tg->hcctx, "table: no limit per word, the widest wants more than 2^64 candidates");

      return;
    }

    feed_say (tg->hcctx, "table: no limit per word, the widest is %" PRIu64 " candidates", tg->widest);

    return;
  }

  // With a budget, such a word is exactly the kind it is here for.

  if (tg->widest == 0xffffffffffffffffULL)
  {
    feed_say (tg->hcctx, "table: maxperm %" PRIu64 ", %" PRIu64 " words held to it, the widest wanting more than 2^64", tg->maxperm, tg->capped);

    return;
  }

  feed_say (tg->hcctx, "table: maxperm %" PRIu64 ", %" PRIu64 " words held to it, widest wanted %" PRIu64, tg->maxperm, tg->capped, tg->widest);
}

// The keyspace index, kept between runs.
//
// Building it reads the whole wordlist, which is the one unavoidable cost of the attack: a word is
// worth what the table makes of it, so the run's length cannot be worked out from a line count. That
// read is the same every time for the same wordlist and the same tables, so it is done once and the
// answer is written down.
//
// The file is raw u128 rather than packed. The index is one number per TABLE_INDEX_STEP lines and
// TABLE_INDEX_MAX caps it, so a wordlist of any size comes to at most 16 MiB and a realistic one to
// a few hundred kilobytes. Packing it would buy little and cost the reader something to get wrong.

#define TABLE_CACHE_MAGIC   0x584449454c424154ULL
#define TABLE_CACHE_VERSION 10

typedef struct table_cache_head
{
  u64 magic;
  u32 version;

  // Which engine the index counts for. A unit is a base word where the card expands one and a
  // candidate where it does not, so the two engines number the same run differently and an index
  // built for one says nothing about a position in the other. The split itself is the same, which is
  // why only this one field separates them.

  u32 dev;

  // What the index describes. The wordlist set as one number, from the seek databases, and the merged
  // table as another.

  u64 wl_ident;
  u64 tb_ident;

  // The wordlist ident is the seek database's, which is the file size plus its two ends rather than
  // all of it, because reading every byte to name a file defeats the point of not reading it. A seek
  // database survives an edit that keeps every line the same length, since no line offset moves. This
  // index does not: it counts what each block of words is worth, and that changes with the bytes. The
  // line count is cheap to carry and catches an edit that adds or removes a line, which is most of
  // them. An edit that changes neither the size nor the line count is not detected, the same blind
  // spot the seek database has and for the same reason.

  u64 lines;

  // What the pass was told. maxperm bounds what a word may be worth, and the hash mode's length
  // window decides which candidates count at all, so a word can be worth nothing under one mode and
  // something under another.

  u64 maxperm;

  // single=1 walks different candidates in a different order, so a database built without it
  // describes a run this one is not.

  u32 single;
  u32 pwmin;
  u32 pwmax;

  // Compile time limits that shape the same numbers. A build with a different slot count or a
  // different step reads its own files rather than someone else's.

  u32 wmax;
  u32 slotcap;
  u32 maxword;
  u32 ilcnt;
  u32 template;
  u32 countbytes;
  u64 index_step;
  u64 index_max;

  // What the pass found

  u64  cnt;
  u64  step;
  u128 units;
  u128 total;
  u64  outside;
  u64  unmatched;
  u64  capped;
  u64  widest;
  u64  cut;

  // Last and on its own, because it can only be checked once the rows have been read

  u64 sum;

} table_cache_head_t;

static void table_cache_head_fill (const table_global_t *tg, table_cache_head_t *h, const u64 wl_ident)
{
  memset (h, 0, sizeof (table_cache_head_t));

  h->magic      = TABLE_CACHE_MAGIC;
  h->version    = TABLE_CACHE_VERSION;
  h->dev        = (tg->dev == true) ? 1 : 0;
  h->wl_ident   = wl_ident;
  h->lines      = tg->wl.line_count;
  h->tb_ident   = tg->tb.ident;
  h->maxperm    = tg->maxperm;
  h->single     = (tg->single == true) ? 1 : 0;
  h->pwmin      = tg->pwmin;
  h->pwmax      = tg->pwmax;
  h->wmax       = TABLE_WMAX;
  h->slotcap    = PCFG_DEV_MAXSLOT;
  h->maxword    = tg->maxword;
  h->ilcnt      = tg->il_cnt;
  h->template   = (tg->template == true) ? 1 : 0;
  h->countbytes = sizeof (u128);
  h->index_step = TABLE_INDEX_STEP;
  h->index_max  = TABLE_INDEX_MAX;
  h->cnt        = tg->idx.cnt;
  h->step       = tg->idx.step;
  h->units      = tg->idx.units;
  h->total      = tg->idx.total;
  h->outside    = tg->outside;
  h->unmatched  = tg->unmatched;
  h->capped     = tg->capped;
  h->widest     = tg->widest;
  h->cut        = tg->cut;
}

// make says where a name goes: a load only reads, and creating the folder for it would leave an empty
// one behind on every run that never writes anything.

static char *table_cache_path (const generic_global_ctx_t *global_ctx, const table_global_t *tg, const bool make)
{
  if (global_ctx->cache_dir == NULL) return NULL;
  if (tg->wl.ident == 0) return NULL;
  if (tg->tb.ident == 0) return NULL;

  char *dir = NULL;

  // Named after the feed, the way the plugin beside it is: feeds/feed_table.so writes this.

  hc_asprintf (&dir, "%s/feeds/table", global_ctx->cache_dir);

  if (dir == NULL) return NULL;

  // Recursive because the feeds level above may not be there yet.

  if (make == true) hc_mkdir_rec (dir, 0700);

  // Every configuration of one wordlist and one table set is a file of its own, the engine and the
  // width of a count included.
  // Keeping any of it out of the name and only in the header would leave two runs that differ in it
  // writing the same file over each other, so neither would ever find what it wrote.

  char *path = NULL;

  hc_asprintf (&path, "%s/%016" PRIx64 "-%016" PRIx64 "-%" PRIu64 "-%u-%u-%u-%u-%u.tabledb", dir, tg->wl.ident, tg->tb.ident, tg->maxperm, tg->pwmin, tg->pwmax, (tg->dev == true) ? 1 : 0, (tg->single == true) ? 1 : 0, (u32) (sizeof (u128) * 8));

  hcfree (dir);

  return path;
}

static bool table_cache_load (const generic_global_ctx_t *global_ctx, table_global_t *tg)
{
  char *path = table_cache_path (global_ctx, tg, false);

  if (path == NULL) return false;

  HCFILE fp;

  const bool open = hc_fopen_raw (&fp, path, "rb");

  hcfree (path);

  if (open == false) return false;

  table_cache_head_t want;
  table_cache_head_t have;

  table_cache_head_fill (tg, &want, tg->wl.ident);

  if (hc_fread (&have, sizeof (have), 1, &fp) != 1) { hc_fclose (&fp); return false; }

  // A file found under the right name is not yet the right file. Only the fields the caller knows
  // before the pass can be compared, so cnt and everything after it are what the file says.

  if (have.magic      != want.magic)      { hc_fclose (&fp); return false; }
  if (have.version    != want.version)    { hc_fclose (&fp); return false; }
  if (have.dev        != want.dev)        { hc_fclose (&fp); return false; }
  if (have.wl_ident   != want.wl_ident)   { hc_fclose (&fp); return false; }
  if (have.lines      != want.lines)      { hc_fclose (&fp); return false; }
  if (have.tb_ident   != want.tb_ident)   { hc_fclose (&fp); return false; }
  if (have.maxperm    != want.maxperm)    { hc_fclose (&fp); return false; }
  if (have.single     != want.single)     { hc_fclose (&fp); return false; }
  if (have.pwmin      != want.pwmin)      { hc_fclose (&fp); return false; }
  if (have.pwmax      != want.pwmax)      { hc_fclose (&fp); return false; }
  if (have.wmax       != want.wmax)       { hc_fclose (&fp); return false; }
  if (have.slotcap    != want.slotcap)    { hc_fclose (&fp); return false; }
  if (have.maxword    != want.maxword)    { hc_fclose (&fp); return false; }
  if (have.ilcnt      != want.ilcnt)      { hc_fclose (&fp); return false; }
  if (have.template   != want.template)   { hc_fclose (&fp); return false; }
  if (have.countbytes != want.countbytes) { hc_fclose (&fp); return false; }
  if (have.index_step != want.index_step) { hc_fclose (&fp); return false; }
  if (have.index_max  != want.index_max)  { hc_fclose (&fp); return false; }

  // A cnt the pass could never have produced is a corrupt file rather than a big wordlist

  if (have.cnt == 0)              { hc_fclose (&fp); return false; }
  if (have.cnt > TABLE_INDEX_MAX + 1) { hc_fclose (&fp); return false; }
  if (have.step == 0)             { hc_fclose (&fp); return false; }

  u128 *cum = (u128 *) hcmalloc (have.cnt * sizeof (u128));

  if (cum == NULL) { hc_fclose (&fp); return false; }

  const size_t got = hc_fread (cum, sizeof (u128), have.cnt, &fp);

  hc_fclose (&fp);

  if (got != have.cnt) { hcfree (cum); return false; }

  if (paw64 (cum, have.cnt * sizeof (u128), 0) != have.sum) { hcfree (cum); return false; }

  // The index only means anything if it climbs, because a seek finds its line by walking it

  for (u64 i = 1; i < have.cnt; i++)
  {
    if (cum[i] >= cum[i - 1]) continue;

    hcfree (cum);

    return false;
  }

  if (cum[have.cnt - 1] > have.units) { hcfree (cum); return false; }

  tg->idx.cum   = cum;
  tg->idx.cnt   = have.cnt;
  tg->idx.step  = have.step;
  tg->idx.units = have.units;
  tg->idx.total = have.total;

  tg->outside   = have.outside;
  tg->unmatched = have.unmatched;
  tg->capped  = have.capped;
  tg->widest  = have.widest;
  tg->cut     = have.cut;

  return true;
}

static void table_cache_save (const generic_global_ctx_t *global_ctx, const table_global_t *tg)
{
  char *path = table_cache_path (global_ctx, tg, true);

  if (path == NULL) return;

  // Written beside the name and moved onto it, so a run that dies leaves no file the next would
  // trust. The temporary carries the process and the host it is on, or two runs on one wordlist
  // write the same one over each other.

  char *tmp = NULL;

  hc_asprintf (&tmp, "%s.%016" PRIx64 ".tmp", path, hc_tmp_tag ());

  if (tmp == NULL) { hcfree (path); return; }

  HCFILE fp;

  if (hc_fopen_raw (&fp, tmp, "wb") == false) { hcfree (tmp); hcfree (path); return; }

  table_cache_head_t h;

  table_cache_head_fill (tg, &h, tg->wl.ident);

  h.sum = paw64 (tg->idx.cum, tg->idx.cnt * sizeof (u128), 0);

  bool ok = (hc_fwrite (&h, sizeof (h), 1, &fp) == 1);

  if (ok == true) ok = (hc_fwrite (tg->idx.cum, sizeof (u128), tg->idx.cnt, &fp) == tg->idx.cnt);

  hc_fclose (&fp);

  // A directory that cannot be written to is a normal way to use this, so a failure here is not an
  // error: the run carries on from the index it just built in memory.

  // rename () refuses an existing target on Windows, where POSIX replaces it silently.

  #if defined (_WIN)
  if (ok == true) remove (path);
  #endif

  if (ok == true) ok = (rename (tmp, path) == 0);

  if (ok == false) unlink (tmp);

  hcfree (tmp);
  hcfree (path);
}

// One pass over the wordlist, which is what says how long the attack is and where a seek lands.
//
// A word is worth what the table makes of it, so unlike an ordinary wordlist attack the run's length
// is not the line count and a position in it does not follow from a line number. The pass reads every
// line once and records where the run has got to every so many lines. A seek then reads the entry in
// front of its target and walks the few lines from there, instead of reading the wordlist from the
// start.

static bool table_keyspace_build (generic_global_ctx_t *global_ctx, table_global_t *tg, generic_thread_ctx_t *thread_ctx)
{
  const u64 lines = tg->wl.line_count;

  if (lines == 0) return true;

  u64 step = TABLE_INDEX_STEP;

  while ((lines / step) > TABLE_INDEX_MAX) step *= 2;

  // One entry per block the fill loop below reaches, which is every step'th line from 0 up to the
  // last one. Sizing it lines / step + 1 leaves a trailing entry nothing ever writes whenever the
  // line count is an exact multiple of the step, and a zero there is smaller than the entry in front
  // of it, so the index stops being ascending and every reader of it is wrong.

  const u64 cnt = ((lines - 1) / step) + 1;

  feed_thread_t *ft = wordlist_thread_init (thread_ctx);

  if (ft == NULL) return false;

  if (wordlist_seek (&tg->wl, thread_ctx, ft, 0) == false)
  {
    wordlist_thread_term (ft);

    return false;
  }

  table_thread_t *tt = (table_thread_t *) hccalloc (1, sizeof (table_thread_t));

  u128 *cum = (u128 *) hcmalloc (cnt * sizeof (u128));

  u128 units = 0;
  u128 total = 0;

  bool ok = true;

  for (u64 i = 0; i < lines; i++)
  {
    if ((i % step) == 0) cum[i / step] = units;

    u8 word[PW_MAX];

    const int word_len = wordlist_next (global_ctx, &tg->wl, thread_ctx, ft, word, PW_MAX);

    if (word_len == GENERIC_RC_EOF) break;

    if (word_len < 0)
    {
      ok = false;

      break;
    }

    if (table_take (tg, tt, word, (u32) word_len) == false)
    {
      ok = false;

      break;
    }

    // maxperm=0 lets one word be worth 2^64-1, so the words of a wordlist add up to more than a u64
    // holds. That is why the run is summed in 128 bits while a word is counted in a u64.

    units = table_run_add (units, tt->rect);

    if (tt->rect == 0)
    {
      if (tt->unmatched == true) tg->unmatched++; else tg->outside++;
    }

    if (tt->wmax != TABLE_WFULL) tg->capped++;

    if ((tt->rect > 0) && (tt->cut == true)) tg->cut++;

    const u64 wanted = table_sat_mul (tt->front_full, tt->cell_rect);

    if (wanted > tg->widest) tg->widest = wanted;

    // What the run comes to in candidates rather than in base words, which the status line would
    // otherwise reconstruct from a mean rounded down to an integer and always fall short of.

    // rect is base words on the card and candidates on the host, so the cell is what turns one into
    // the other only on the card. Multiplying by it on both would count the cell twice.

    u128 full = (tg->dev == true) ? table_run_mul (tt->rect, tt->cell_rect) : tt->rect;

    // Under single=1 every unit carries a rectangle of its own rather than one the whole word shares,
    // so what the word is worth is the sum the plan already worked out and not a product. A word the
    // length window or template=1 threw out is worth nothing whatever that sum says.

    if (tg->single == true) full = (tt->rect > 0) ? tt->front_full : 0;

    // On the card the base word count still holds every base word, and it is the last one's rectangle
    // that is a candidate shorter. Where the rectangle is one, the base word went instead and rect is
    // already right.

    if ((tt->drop_last == true) && (tg->dev == true) && (tt->cell_rect > 1) && (full > 0)) full--;

    total = table_run_add (total, full);
  }

  hcfree (tt);

  wordlist_thread_term (ft);

  if (ok == false)
  {
    hcfree (cum);

    return false;
  }

  tg->idx.cum   = cum;
  tg->idx.cnt   = cnt;
  tg->idx.step  = step;
  tg->idx.units = units;
  tg->idx.total = total;

  return true;
}

u128 global_keyspace_u128 (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t **thread_ctx, MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx)
{
  table_global_t *tg = global_ctx->gbldata;

  const u64 lines = wordlist_keyspace (global_ctx, thread_ctx[0], hashcat_ctx, &tg->wl);

  if ((lines == GENERIC_KEYSPACE_ERROR) || (global_ctx->error == true)) return GENERIC_KEYSPACE_ERROR_U128;

  // The reader publishes where each wordlist starts as a line number, which is what a position means
  // to the wordlist feed. It is not what one means here: this feed counts base words or candidates,
  // and a word is worth as many of them as the table makes of it. Comparing a position against those
  // line numbers names the wrong file in the status display and moves the bypass key to the wrong
  // place, so the segments are dropped rather than left to be read in the wrong unit. Guess.Base
  // still names the wordlist and the tables, which global_init () sets.

  // dropped means given back: the wordlist_keyspace () call above fills these two in when it gets
  // that far, and wordlist_term () finds the fields already NULL.

  hcfree ((void *) global_ctx->segment_names);
  hcfree ((void *) global_ctx->segment_first);

  global_ctx->segments_cnt  = 0;
  global_ctx->segment_names = NULL;
  global_ctx->segment_first = NULL;

  hc_timer_t start;

  hc_timer_set (&start);

  // The pass is the same every time for the same wordlist and the same tables, so it runs once and
  // what it found is written down. A miss for any reason is a build, which is what happened before
  // there was a file to look for.

  const bool cache_hit = table_cache_load (global_ctx, tg);

  if (cache_hit == false)
  {
    if (table_keyspace_build (global_ctx, tg, thread_ctx[0]) == false)
    {
      error_set (global_ctx, "could not read the wordlist to measure the attack: %s", thread_ctx[0]->error_msg);

      return GENERIC_KEYSPACE_ERROR_U128;
    }

    table_cache_save (global_ctx, tg);
  }

  // The sums saturate where they overflow, which in practice takes a 32-bit host, where a u128 is a
  // u64. A keyspace capped short of the run would be walked without a word about the rest, and a
  // capped total would be shown as the run's length, so either is refused instead.

  if ((tg->idx.units >= GENERIC_KEYSPACE_ERROR_U128) || (tg->idx.total >= GENERIC_KEYSPACE_ERROR_U128))
  {
    error_set (global_ctx, "the wordlist and the tables make more candidates than this build can count.");

    return GENERIC_KEYSPACE_ERROR_U128;
  }

  table_report (tg, lines, (cache_hit == true) ? 0 : hc_timer_get (start));

  // The run's length in candidates, which is known exactly here. Without it the status line multiplies
  // the base word count by a mean rounded down to an integer and never quite reaches its own total.

  if (tg->dev == true) global_ctx->dev_total_u128 = tg->idx.total;

  return tg->idx.units;
}

bool thread_init (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t *thread_ctx)
{
  table_thread_t *tt = hccalloc (1, sizeof (table_thread_t));

  tt->wl = wordlist_thread_init (thread_ctx);

  if (tt->wl == NULL)
  {
    hcfree (tt);

    return false;
  }

  thread_ctx->thrdata = tt;

  return true;
}

void thread_term (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t *thread_ctx)
{
  table_thread_t *tt = thread_ctx->thrdata;

  if (tt == NULL) return;

  wordlist_thread_term (tt->wl);

  hcfree (tt);

  thread_ctx->thrdata = NULL;
}

int thread_next (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t *thread_ctx, u8 *out_buf, const int out_size)
{
  table_global_t *tg = global_ctx->gbldata;
  table_thread_t *tt = thread_ctx->thrdata;

  while (tt->at >= tt->rect)
  {
    const int rc = table_word_load (global_ctx, tg, thread_ctx, tt);

    if (rc < 0) return rc;
  }

  const u32 len = table_write (tg, tt, out_buf, (u32) out_size);

  table_step (tg, tt);

  tt->pos++;

  return (int) len;
}

// One base word and the cell that extends it. The base word carries the substitutions the host
// enumerates and every byte the table said nothing about, and the cell carries the rest.

// Which bucket a slot reads from. A slot names a pool offset rather than a bucket, because that is
// what the kernel needs, so this walks back the other way. It runs once per crack and there are a few
// hundred buckets, so a search costs nothing worth avoiding.

static u32 table_bucket_of (const table_t *tb, const u32 pool_off)
{
  for (u32 i = 0; i < tb->bucket_cnt; i++)
  {
    if (tb->bucket[i].pool_off == pool_off) return i;
  }

  return 0xffffffff;
}

// How this candidate was made, for --debug-mode. The same four things pcfg_expand () rebuilds the
// candidate from, walked the same way, reporting the choices rather than the bytes.
//
// Only the part the card expanded is here. A word too wide for one cell has its leading substitutions
// made on the host and carried in the base word, and the base word is what --debug-mode prints beside
// this, so what the two say together is still the whole story.

int global_explain_u128 (MAYBE_UNUSED generic_global_ctx_t *global_ctx, const pcfg_cell_t *cell, MAYBE_UNUSED const u32 *pool, MAYBE_UNUSED const u8 *base, MAYBE_UNUSED const int base_len, const u32 il_pos, MAYBE_UNUSED const u128 pos, char *out_buf, const int out_size)
{
  // No cell, so the card expanded nothing and there is nothing here to decompose. That is the host
  // engine, which a slow hash always gets, and everything below reads the cell.

  if (cell == NULL) return -1;

  const table_global_t *tg = global_ctx->gbldata;

  if (tg == NULL) return -1;

  const table_t *tb = &tg->tb;

  const u32 slot_cnt = (cell->slot_cnt < PCFG_DEV_MAXSLOT) ? cell->slot_cnt : PCFG_DEV_MAXSLOT;

  if (slot_cnt == 0) return 0;

  // The same decomposition the kernel and pcfg_expand () make, so the digits name the same entries.

  u32 digit[PCFG_DEV_MAXSLOT];

  u64 carry = il_pos;

  for (int j = (int) slot_cnt - 1; j >= 0; j--)
  {
    const u32 radix = cell->slots[j].radix;

    if (radix == 0) return -1;

    digit[j] = (u32) (carry % radix);

    carry = carry / radix;
  }

  if (carry != 0) return -1;

  int len = 0;

  for (u32 j = 0; j < slot_cnt; j++)
  {
    // A run of the base word is not a substitution, it is the part the table said nothing about.

    if (PCFG_SLOT_KIND (cell->slots[j].packed) == PCFG_SLOT_KIND_COPY) continue;

    const u32 idx = table_bucket_of (tb, cell->slots[j].pool_off);

    if (idx == 0xffffffff) continue;

    const table_bucket_t *b = &tb->bucket[idx];

    u32 ent_len = 0;

    const u8 *ent = table_ent (tb, idx, digit[j], &ent_len);

    // The choice that leaves a token alone says nothing, and printing it for every token the word
    // happens to contain would bury the ones that fired. Compared byte for byte here rather than with
    // table_span_eq (), which takes an offset into the arena where an entry lives in the pool.

    bool same = (ent_len == b->src_len);

    for (u32 k = 0; (same == true) && (k < ent_len); k++)
    {
      if (ent[k] != tb->arena[b->src_off + k]) same = false;
    }

    if (same == true) continue;

    if (len > 0)
    {
      if (len >= out_size) break;

      out_buf[len] = ',';

      len++;
    }

    for (u32 k = 0; k < b->src_len; k++)
    {
      if (len >= out_size) break;

      out_buf[len] = (char) tb->arena[b->src_off + k];

      len++;
    }

    if ((len + 2) <= out_size)
    {
      out_buf[len + 0] = '-';
      out_buf[len + 1] = '>';

      len += 2;
    }

    for (u32 k = 0; k < ent_len; k++)
    {
      if (len >= out_size) break;

      out_buf[len] = (char) ent[k];

      len++;
    }
  }

  return len;
}

int thread_next_dev (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t *thread_ctx, u8 *out_buf, const int out_size, pcfg_cell_t *cell)
{
  table_global_t *tg = global_ctx->gbldata;
  table_thread_t *tt = thread_ctx->thrdata;

  while (tt->at >= tt->rect)
  {
    const int rc = table_word_load (global_ctx, tg, thread_ctx, tt);

    if (rc < 0) return rc;
  }

  const u32 len = table_write_base (tg, tt, out_buf, (u32) out_size);

  table_cell (tg, tt, cell);

  table_step (tg, tt);

  tt->pos++;

  return (int) len;
}

// Walking to a unit. Seeking forward carries on from where the reader already is, which is what keeps
// a run whose dispatcher hands out one chunk after another from re-reading the wordlist for every one
// of them. Only a seek backwards starts over.
//
// It is still a walk. What it is not yet is an index, so a device handed a range deep in a large
// wordlist pays for every word in front of it once.

bool thread_seek_u128 (MAYBE_UNUSED generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t *thread_ctx, const u128 offset)
{
  table_global_t *tg = global_ctx->gbldata;
  table_thread_t *tt = thread_ctx->thrdata;

  // The entry in front of the target, which is where the walk starts unless the reader is already
  // between it and the target. Carrying on from where the reader is beats jumping backwards to an
  // index entry, and a dispatcher that hands out one chunk after another is doing exactly that.

  if (tg->idx.cum != NULL)
  {
    u64 lo = 0;
    u64 hi = tg->idx.cnt - 1;

    while (lo < hi)
    {
      const u64 mid = lo + ((hi - lo + 1) / 2);

      if (tg->idx.cum[mid] > offset) hi = mid - 1;
      else                           lo = mid;
    }

    if ((tt->pos > offset) || (tg->idx.cum[lo] > tt->pos))
    {
      if (wordlist_seek (&tg->wl, thread_ctx, tt->wl, lo * tg->idx.step) == false) return false;

      tt->rect = 0;
      tt->at   = 0;
      tt->pos  = tg->idx.cum[lo];
    }
  }
  else if (offset < tt->pos)
  {
    if (wordlist_seek (&tg->wl, thread_ctx, tt->wl, 0) == false) return false;

    tt->rect = 0;
    tt->at   = 0;
    tt->pos  = 0;
  }

  const int rc = table_skip (global_ctx, tg, thread_ctx, tt, offset - tt->pos);

  // Running out of words on the way to a target past the end is not a failure. The reader is left
  // saying it has nothing, and the next call for a unit reports the end of the feed.

  if (rc == GENERIC_RC_ERROR) return false;

  return true;
}
