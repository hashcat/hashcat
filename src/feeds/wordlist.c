/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// Reading wordlists: a list of sources laid end to end into one keyspace, the seek database that makes
// a position in it cheap to reach, and the line by line read itself. Every feed that takes a wordlist
// wants all of it, so it is a file a feed includes rather than a plugin of its own, the same way
// seekdb.c is.
//
// Nothing here reaches into a plugin's own context. A feed hands over its feed_global_t and its
// feed_thread_t, which lets a feed keep them inside something larger, as the table feed keeps its
// table beside them.
//
// A feed hashes a wordlist to name the seek database that belongs to it. paw64 is part of what the
// core offers a plugin, so the feed calls the one in the library rather than carrying a copy of its
// own.

#include "common.h"
#include "types.h"
#include "paw64.h"
#include "memory.h"
#include "convert.h"
#include "filehandling.h"
#include "folder.h"
#include "shared.h"
#include "path.h"
#include "memchr.h"
#include "timer.h"
#include "event.h"
#include "feed.h"
#include "feed_error.h"
#include "wordlist.h"
#include "status_rc.h"

#if defined (_WIN)
#include "mmap_windows.c"
#else
#include <sys/mman.h>
#endif

// seekdb.c walks a source to count its lines, and a compressed one is walked a window at a time, so
// it needs the refill that source_open () below sets up. It rereads the front of a compressed source
// once it is watching for frame boundaries, which is what the restart is for.

static bool source_fill    (feed_thread_t *feed_thread);
static bool source_restart (feed_thread_t *feed_thread);

#include "seekdb.c"

static int wordlist_next (generic_global_ctx_t *global_ctx, feed_global_t *feed_global, generic_thread_ctx_t *thread_ctx, feed_thread_t *feed_thread, u8 *out_buf, const int out_size);

// Hand out the word that starts here, and say where the next one starts. Finding the end of it and
// taking the line ending off is hc_line_next () in memchr.h, which is the same code the stdin feed and
// the line counter use.

static size_t process_word (const hc_memchr_t hc_memchr, const u8 *buf, const size_t max_len, u8 *out_buf, const size_t out_size, size_t *out_len)
{
  size_t word_len = 0;

  const size_t step = hc_line_next_with (hc_memchr, buf, max_len, &word_len);

  // hashcat hands out a pointer straight into the buffer it uploads, so there is no room past
  // out_size. Write no more than that, and still report the real length: hashcat rejects an
  // over-length word, and reporting the clipped length instead would hand it a candidate that is
  // not in the wordlist.

  const size_t copy_len = MIN (word_len, out_size);

  memcpy ((char *) out_buf, buf, copy_len);

  *out_len = word_len;

  return step;
}

static int wordlist_next_source (generic_global_ctx_t *global_ctx, feed_global_t *feed_global, generic_thread_ctx_t *thread_ctx, feed_thread_t *feed_thread, u8 *out_buf, const int out_size);

static feed_thread_t *wordlist_thread_init (generic_thread_ctx_t *thread_ctx);
static void           wordlist_thread_term (feed_thread_t *feed_thread);

// How many line ending characters sit at the end of these bytes.
//
// A line ending may be "\r\n", and the "\r" belongs to the ending rather than to the word. Counting
// them is separate from finding them because a line read a window at a time can end with the "\r" in
// one window and the "\n" in the next, and by then the "\r" is bytes the reader has already passed.

static size_t trailing_cr (const u8 *buf, const size_t len)
{
  size_t n = 0;

  while ((n < len) && (buf[len - 1 - n] == '\r')) n++;

  return n;
}

// Read and drop the rest of a line that ran past the end of the window, and answer with the whole
// length of it.
//
// A compressed source is read through a window, so a line longer than the window has no line ending
// in what is in hand. The line is still one line. Handing over the part that fits and calling the
// rest a second word would give hashcat a candidate that is not in the wordlist, and would leave
// this thread one line further on than the seek database says, so every later seek into this source
// would land a line short. A mapped source never gets here: it has the whole file in front of it, so
// a line with no ending after it really is the last one.
//
// head is what the caller already took, which it must have taken before this runs: topping the
// window up moves what is left of it to the front, and that is where head points.

static size_t source_finish_line (feed_thread_t *feed_thread, const u8 *head, const size_t head_len)
{
  hc_memchr_t hc_memchr = hc_memchr_get ();

  size_t len = head_len;
  size_t cr  = trailing_cr (head, head_len);

  while (true)
  {
    if (source_fill (feed_thread) == false) break;

    const size_t avail = feed_thread->fd_len - feed_thread->fd_off;

    if (avail == 0) break;

    const u8 *pos = (const u8 *) feed_thread->fd_mem + feed_thread->fd_off;

    // hc_memchr answers with the length it was given when there is no line ending in it, which is
    // this line running on into the window after this one.

    const size_t take = hc_memchr (pos, '\n', avail);

    const size_t tail = trailing_cr (pos, take);

    cr = (tail == take) ? (cr + tail) : tail;

    len += take;

    if (take == avail)
    {
      feed_thread->fd_off += take;

      continue;
    }

    feed_thread->fd_off += take + 1;

    break;
  }

  const size_t line_len = len - cr;

  return line_len;
}

/**
 * sources
 */

static bool source_add (generic_global_ctx_t *global_ctx, feed_global_t *feed_global, const char *path)
{
  struct stat s;

  if (stat (path, &s) == -1)
  {
    error_set (global_ctx, "%s: %s", path, strerror (errno));

    return false;
  }

  // An empty wordlist contributes nothing and is not an error, the same way -a 0 treats one.

  if (s.st_size == 0) return true;

  feed_source_t *sources = (feed_source_t *) hcrealloc (feed_global->sources, feed_global->sources_cnt * sizeof (feed_source_t), sizeof (feed_source_t));

  if (sources == NULL)
  {
    error_set (global_ctx, "%s: out of memory", path);

    return false;
  }

  feed_global->sources = sources;

  feed_source_t *source = &feed_global->sources[feed_global->sources_cnt];

  source->path        = hcstrdup (path);
  source->seek_db     = NULL;
  source->seek_count  = 0;
  source->line_count  = 0;
  source->size        = 0;
  source->frame_db    = NULL;
  source->frame_count = 0;
  source->first_line  = 0;

  feed_global->sources_cnt++;

  return true;
}

// A directory expands to the files directly inside it, in name order, which is what -a 0 does. The
// order has to be stable, because it is what an offset means.

static bool source_add_path (generic_global_ctx_t *global_ctx, feed_global_t *feed_global, const char *path)
{
  if (hc_path_is_directory (path) == false)
  {
    const bool rc = source_add (global_ctx, feed_global, path);

    return rc;
  }

  char **files = scan_directory (path);

  if (files == NULL)
  {
    error_set (global_ctx, "%s: %s", path, strerror (errno));

    return false;
  }

  qsort (files, (size_t) count_dictionaries (files), sizeof (char *), sort_by_stringptr);

  for (int i = 0; files[i] != NULL; i++)
  {
    if (hc_path_is_file (files[i]) == false) continue;

    if (source_add (global_ctx, feed_global, files[i]) == false)
    {
      // scan_directory () allocates one string per file plus the array holding them, and source_add ()
      // keeps a copy of the path rather than the pointer, so the strings go back here with the array.

      for (int j = 0; files[j] != NULL; j++) hcfree (files[j]);

      hcfree (files);

      return false;
    }
  }

  for (int i = 0; files[i] != NULL; i++) hcfree (files[i]);

  hcfree (files);

  return true;
}

// How big a window of decompressed bytes a compressed source is read through, and how little may
// be left in it before it is refilled. The low mark is what bounds a line: a line longer than it is
// handed over cut short, which hashcat rejects for length anyway, and no wordlist line is near it.

#define FEED_WIN_CAP (1024 * 1024)
#define FEED_WIN_LOW (64 * 1024)

static void source_close (feed_thread_t *feed_thread)
{
  if (feed_thread->source_open == false) return;

  if (feed_thread->compressed == true)
  {
    hcfree (feed_thread->win);

    feed_thread->win = NULL;
  }
  else
  {
    munmap (feed_thread->fd_mem, feed_thread->fd_len);
  }

  hc_fclose (&feed_thread->hcfile);

  feed_thread->source_open = false;
  feed_thread->compressed  = false;
  feed_thread->fd_mem      = NULL;
  feed_thread->fd_len      = 0;
  feed_thread->fd_off      = 0;
  feed_thread->last_valid  = false;
}

// Top the window up when it is running low, moving whatever is left of the current line to the
// front first. Answers false only when the source could not be read at all.

static bool source_fill (feed_thread_t *feed_thread)
{
  if (feed_thread->compressed == false) return true;

  const size_t left = feed_thread->fd_len - feed_thread->fd_off;

  if (left >= FEED_WIN_LOW) return true;
  if (feed_thread->win_eof == true) return true;

  if (left > 0) memmove (feed_thread->win, feed_thread->win + feed_thread->fd_off, left);

  feed_thread->last_valid = false;

  feed_thread->win_pos += feed_thread->fd_off;
  feed_thread->fd_off   = 0;
  feed_thread->fd_len   = left;

  const size_t want = feed_thread->win_cap - left;

  const size_t got = hc_fread (feed_thread->win + left, 1, want, &feed_thread->hcfile);

  // A decode error is reported as (size_t) -1, which is not a length. Added to fd_len it makes the
  // window claim to hold SIZE_MAX bytes, and the next reader walks the whole address space looking
  // for a line ending. A corrupt .gz is enough to get here. The window keeps what it already had and
  // the source is finished.

  if (got == (size_t) -1)
  {
    feed_thread->win_eof = true;

    return false;
  }

  feed_thread->fd_len += got;

  if (got < want) feed_thread->win_eof = true;

  return true;
}

// Back to the first byte of the source, which for a compressed one means decoding it again from the
// start. Only a seek backwards needs this, and a seek forwards never does.

static bool source_restart (feed_thread_t *feed_thread)
{
  feed_thread->last_valid = false;

  if (feed_thread->compressed == false)
  {
    feed_thread->fd_off  = 0;
    feed_thread->fd_line = 0;

    return true;
  }

  hc_rewind (&feed_thread->hcfile);

  feed_thread->fd_off  = 0;
  feed_thread->fd_len  = 0;
  feed_thread->fd_line = 0;
  feed_thread->win_pos = 0;
  feed_thread->win_eof = false;

  const bool rc = source_fill (feed_thread);

  return rc;
}

// Start reading a compressed source again at one of its frames, left sitting on the first whole line
// inside it.
//
// The entry says where the frame begins in the file on disk and how many decompressed bytes came
// before it. What a decoder started there finds first is usually the tail of a line that began in
// the frame before, and entry[2] is how many bytes of tail there are. Reading those and dropping
// them leaves the reader at the start of the line entry[3] names.

static bool source_seek_frame (feed_thread_t *feed_thread, const u64 *entry)
{
  const u64 comp_off   = entry[0];
  const u64 uncomp_off = entry[1];
  const u64 line_off   = entry[2];
  const u64 first_line = entry[3];

  feed_thread->last_valid = false;

  // The first frame begins where the file begins, and going back to that is a rewind. A compressed
  // format with no frames of its own is described by that one entry and nothing else, so it lands
  // here too and behaves as it always did.

  if (comp_off == 0)
  {
    if (source_restart (feed_thread) == false) return false;
  }
  else
  {
    // The database says where the pieces of this file are, and this build cannot always start a
    // decoder at one of them. A database is named after the wordlist and nothing else, so one
    // written on a host whose liblzma has the block calls is found and used on a host whose liblzma
    // does not, and --cache-path exists so that a cluster shares exactly that directory. Reading
    // the file from its beginning still reaches the line, at the cost the index was there to save,
    // which is what every compressed wordlist did before there was an index. The index is an
    // optimisation and never a requirement.

    if (hc_frame_restart (&feed_thread->hcfile, comp_off, uncomp_off) == false)
    {
      const bool rc = source_restart (feed_thread);

      return rc;
    }

    feed_thread->fd_off  = 0;
    feed_thread->fd_len  = 0;
    feed_thread->fd_line = 0;
    feed_thread->win_pos = uncomp_off;
    feed_thread->win_eof = false;

    if (source_fill (feed_thread) == false) return false;
  }

  u64 left = line_off;

  while (left > 0)
  {
    if (source_fill (feed_thread) == false) return false;

    const size_t avail = feed_thread->fd_len - feed_thread->fd_off;

    if (avail == 0) return false;

    const size_t take = (size_t) MIN ((u64) avail, left);

    feed_thread->fd_off += take;

    left -= take;
  }

  feed_thread->fd_line = first_line;

  return true;
}

// Which frame of a compressed source holds a line. The frames are in file order and the line each
// one starts at only increases, so this is the search source_of_offset () does over the sources.

static u64 frame_of_line (const feed_source_t *source, const u64 local)
{
  u64 lo = 0;
  u64 hi = source->frame_count - 1;

  while (lo < hi)
  {
    const u64 mid = lo + ((hi - lo + 1) / 2);

    if (source->frame_db[(mid * SEEKDB_FRAME_WORDS) + 3] > local)
    {
      hi = mid - 1;
    }
    else
    {
      lo = mid;
    }
  }

  return lo;
}

static bool source_open (generic_thread_ctx_t *thread_ctx, feed_thread_t *feed_thread, feed_global_t *feed_global, const u64 idx)
{
  if ((feed_thread->source_open == true) && (feed_thread->source_idx == idx)) return true;

  source_close (feed_thread);

  feed_source_t *source = &feed_global->sources[idx];

  const bool compressed = hc_path_is_compressed (source->path);

  // A compressed source goes through hc_fopen (), which decompresses as it is read. An ordinary one
  // goes through hc_fopen_raw () and is mapped, which is what it has always done and what keeps a
  // read down to a pointer and an offset.

  const bool opened = (compressed == true)
                    ? hc_fopen     (&feed_thread->hcfile, source->path, "rb")
                    : hc_fopen_raw (&feed_thread->hcfile, source->path, "rb");

  if (opened == false)
  {
    thread_error_set (thread_ctx, "%s: %s", source->path, hc_fopen_strerror ());

    return false;
  }

  struct stat s;

  if (fstat (feed_thread->hcfile.fd, &s) == -1)
  {
    thread_error_set (thread_ctx, "%s: %s", source->path, strerror (errno));

    hc_fclose (&feed_thread->hcfile);

    return false;
  }

  feed_thread->compressed = compressed;
  feed_thread->file_size  = (u64) s.st_size;

  if (compressed == true)
  {
    feed_thread->win = (u8 *) hcmalloc (FEED_WIN_CAP);

    if (feed_thread->win == NULL)
    {
      thread_error_set (thread_ctx, "%s: out of memory", source->path);

      hc_fclose (&feed_thread->hcfile);

      return false;
    }

    feed_thread->win_cap = FEED_WIN_CAP;
    feed_thread->win_pos = 0;
    feed_thread->win_eof = false;

    feed_thread->fd_mem = feed_thread->win;
    feed_thread->fd_len = 0;
    feed_thread->fd_off = 0;

    source_fill (feed_thread);
  }
  else
  {
    void *fd_mem = mmap (NULL, s.st_size, PROT_READ, MAP_PRIVATE, feed_thread->hcfile.fd, 0);

    if (fd_mem == MAP_FAILED)
    {
      thread_error_set (thread_ctx, "%s: mmap failed", source->path);

      hc_fclose (&feed_thread->hcfile);

      return false;
    }

    feed_thread->fd_mem = fd_mem;
    feed_thread->fd_len = s.st_size;
    feed_thread->fd_off = 0;

    #if !defined (_WIN)
    #ifdef POSIX_MADV_SEQUENTIAL
    posix_madvise (feed_thread->fd_mem, feed_thread->fd_len, POSIX_MADV_SEQUENTIAL);
    #endif
    #endif
  }

  feed_thread->fd_line     = 0;
  feed_thread->last_valid  = false;
  feed_thread->source_idx  = idx;
  feed_thread->source_open = true;

  return true;
}

// Which source holds a global line offset. The sources are laid end to end and first_line only
// increases, so this is a plain binary search.

static u64 source_of_offset (const feed_global_t *feed_global, const u64 offset)
{
  u64 lo = 0;
  u64 hi = feed_global->sources_cnt - 1;

  while (lo < hi)
  {
    const u64 mid = lo + ((hi - lo + 1) / 2);

    if (feed_global->sources[mid].first_line > offset)
    {
      hi = mid - 1;
    }
    else
    {
      lo = mid;
    }
  }

  return lo;
}

// Building the source list out of a range of the feed's arguments. The range is the caller's because
// a feed that takes something else on the command line as well, as the table feed takes its table,
// still wants every wordlist argument laid end to end the same way.

static bool wordlist_init (generic_global_ctx_t *global_ctx, feed_global_t *feed_global, hashcat_ctx_t *hashcat_ctx, const int from, const int to)
{
  // Every argument after the plugin name is a wordlist or a directory of them, and they are laid end
  // to end into one keyspace. -a 0 runs several dictionaries as several attacks instead, which is why
  // it has to refuse --skip and --limit when there is more than one. Here they keep working.

  for (int i = from; i < to; i++)
  {
    if (source_add_path (global_ctx, feed_global, global_ctx->workv[i]) == false)
    {
      // a wordlist that is there and does not open is the machine's, and stays -1

      if (hc_path_exist (global_ctx->workv[i]) == false)
      {
        const int path_errno = errno;

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));
      }

      return false;
    }
  }

  if (feed_global->sources_cnt == 0)
  {
    error_set (global_ctx, "No usable dictionary file found.");

    // The wordlists exist, because the command line was checked for that. What is wrong is their content.

    status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

    return false;
  }

  // name the status line after the wordlist rather than after this plugin, because with several
  // sessions running the file is the thing that tells them apart. With more than one source the status
  // line replaces this with the source the run has reached, which needs the line counts and so cannot
  // happen before global_keyspace ().

  snprintf (global_ctx->guess_base, sizeof (global_ctx->guess_base), "%s", feed_global->sources[0].path);

  return true;
}

// The sources and what the status line was told about them. The feed_global_t itself belongs to
// whoever allocated it, which is not always a plugin's whole context.

static void wordlist_term (generic_global_ctx_t *global_ctx, feed_global_t *feed_global)
{
  // the segment arrays point at the source paths, so they go first and the paths go with the sources

  hcfree ((void *) global_ctx->segment_names);
  hcfree ((void *) global_ctx->segment_first);

  global_ctx->segments_cnt  = 0;
  global_ctx->segment_names = NULL;
  global_ctx->segment_first = NULL;

  for (u64 i = 0; i < feed_global->sources_cnt; i++)
  {
    hcfree (feed_global->sources[i].path);
    hcfree (feed_global->sources[i].seek_db);
    hcfree (feed_global->sources[i].frame_db);
  }

  hcfree (feed_global->sources);

  feed_global->sources     = NULL;
  feed_global->sources_cnt = 0;
}

// Where each source begins in the feed's keyspace, published as the two flat arrays the interface
// hands over rather than as this plugin's own struct. One line is worth scale positions there, which
// is 1 for a feed whose keyspace counts lines.
//
// A table published before is given back first. A feed that counts two wordlists with this reader has
// each count replace the table of the one before it, and the one it keeps is the one it publishes
// last. Offsets are u64, so a table whose last offset would pass 2^64 is not published at all rather
// than published with wrapped offsets.

static void wordlist_segments_publish (generic_global_ctx_t *global_ctx, const feed_global_t *feed_global, const u64 scale)
{
  hcfree ((void *) global_ctx->segment_names);
  hcfree ((void *) global_ctx->segment_first);

  global_ctx->segments_cnt  = 0;
  global_ctx->segment_names = NULL;
  global_ctx->segment_first = NULL;

  if (feed_global->sources_cnt == 0) return;

  // first_line ascends, so the last source holds the largest offset and checking it covers them all

  const u64 last_line = feed_global->sources[feed_global->sources_cnt - 1].first_line;

  if (overflow_check_u64_mul (last_line, scale) == true) return;

  const char **segment_names = hcmalloc (feed_global->sources_cnt * sizeof (char *));

  u64 *segment_first = hcmalloc (feed_global->sources_cnt * sizeof (u64));

  for (u64 i = 0; i < feed_global->sources_cnt; i++)
  {
    segment_names[i] = feed_global->sources[i].path;
    segment_first[i] = feed_global->sources[i].first_line * scale;
  }

  global_ctx->segments_cnt  = feed_global->sources_cnt;
  global_ctx->segment_names = segment_names;
  global_ctx->segment_first = segment_first;
}

static u64 wordlist_keyspace (generic_global_ctx_t *global_ctx, generic_thread_ctx_t *thread_ctx, hashcat_ctx_t *hashcat_ctx, feed_global_t *feed_global)
{
  // The seek database is built by reading a file once, and this is the reader that does it. It is its
  // own rather than the first device's, because a feed that wraps this one keeps something else in
  // that device's context and there is no reader to borrow there.

  feed_thread_t *feed_thread = wordlist_thread_init (thread_ctx);

  if (feed_thread == NULL)
  {
    error_set (global_ctx, "%s", thread_ctx->error_msg);

    thread_ctx->error = false;

    return GENERIC_KEYSPACE_UNKNOWN;
  }

  for (u64 i = 0; i < feed_global->sources_cnt; i++)
  {
    feed_source_t *source = &feed_global->sources[i];

    source->first_line = feed_global->line_count;

    u64 source_ident = 0;
    u64 source_size  = 0;

    char *seekdb_file = seekdb_path (global_ctx, source->path, &source_ident, &source_size);

    if (seekdb_file == NULL)
    {
      error_set (global_ctx, "%s: %s", source->path, strerror (errno));

      wordlist_thread_term (feed_thread);

      return GENERIC_KEYSPACE_UNKNOWN;
    }

    // Fold each source into what the feed as a whole reads from, in the order they were given, so that
    // the same files in a different order come out different. They are different: a keyspace position
    // means a different word.

    global_ctx->source_ident = paw64 (&source_ident, sizeof (source_ident), global_ctx->source_ident);

    // The same fold kept where the core cannot mark it. See feed_global_t.

    feed_global->ident = paw64 (&source_ident, sizeof (source_ident), feed_global->ident);

    u64 frame_gen = 0;

    source->seek_db = seekdb_load (seekdb_file, &source->seek_count, &source->line_count, &source->size, &source->seek_step, &source->frame_db, &source->frame_count, &frame_gen, source_ident, source_size);

    // A compressed source whose database carries an older frame index is rebuilt rather than used.
    // What is on disk is not wrong, it is only a poorer description of the same file: an index built
    // before .zst was seekable has no frames at all, and one built before .xz was has a single
    // useless entry for an .xz. Either way every seek backwards decodes the file from the start and
    // every device pays for it. One more pass over the file buys that back, once.

    if ((source->seek_db != NULL) && (frame_gen != SEEKDB_FRAME_GEN) && (hc_path_is_compressed (source->path) == true))
    {
      hcfree (source->seek_db);
      hcfree (source->frame_db);

      source->seek_db     = NULL;
      source->frame_db    = NULL;
      source->frame_count = 0;
    }

    if (source->seek_db)
    {
      cache_hit_t cache_hit;

      cache_hit.dictfile      = source->path;
      cache_hit.stat.st_size  = source->size;
      cache_hit.cached_cnt    = source->line_count;

      EVENT_DATA (EVENT_WORDLIST_CACHE_HIT, &cache_hit, sizeof (cache_hit));

      hcfree (seekdb_file);

      feed_global->line_count += source->line_count;

      continue;
    }

    if (source_open (thread_ctx, feed_thread, feed_global, i) == false)
    {
      error_set (global_ctx, "%s", thread_ctx->error_msg);

      thread_ctx->error = false;

      hcfree (seekdb_file);

      wordlist_thread_term (feed_thread);

      return GENERIC_KEYSPACE_UNKNOWN;
    }

    hc_timer_t start;

    hc_timer_set (&start);

    source->seek_db = seekdb_build (feed_thread, seekdb_file, source->path, &source->seek_count, &source->line_count, &source->size, &source->seek_step, &source->frame_db, &source->frame_count, source_ident, hashcat_ctx);

    hcfree (seekdb_file);

    // The error is what stops the run. The return value alone reads as a feed that cannot count itself.

    if (source->seek_db == NULL)
    {
      error_set (global_ctx, "%s: could not build the seek index for this wordlist.", source->path);

      wordlist_thread_term (feed_thread);

      return GENERIC_KEYSPACE_UNKNOWN;
    }

    cache_generate_t cache_generate;

    cache_generate.dictfile    = source->path;
    cache_generate.comp        = source->size;
    cache_generate.percent     = 100;
    cache_generate.cnt         = source->line_count;
    cache_generate.runtime     = hc_timer_get (start);

    EVENT_DATA (EVENT_WORDLIST_CACHE_GENERATE, &cache_generate, sizeof (cache_generate));

    feed_global->line_count += source->line_count;
  }

  wordlist_thread_term (feed_thread);

  // Publish where each source begins so the status line can say which one the run has reached. It has
  // to be here rather than in global_init (), because first_line is only known once every source has
  // been counted.

  wordlist_segments_publish (global_ctx, feed_global, 1);

  return feed_global->line_count;
}

static feed_thread_t *wordlist_thread_init (generic_thread_ctx_t *thread_ctx)
{
  feed_thread_t *feed_thread = hcmalloc (sizeof (feed_thread_t));

  if (feed_thread == NULL)
  {
    thread_error_set (thread_ctx, "hcmalloc failed");

    return NULL;
  }

  // Nothing is opened here. Which file a device reads depends on the offset it is given, and hashcat
  // always seeks before it asks for the first candidate.

  feed_thread->source_idx  = 0;
  feed_thread->source_open = false;
  feed_thread->compressed  = false;
  feed_thread->win         = NULL;
  feed_thread->win_cap     = 0;
  feed_thread->win_pos     = 0;
  feed_thread->win_eof     = false;
  feed_thread->fd_mem      = NULL;
  feed_thread->fd_len      = 0;
  feed_thread->fd_off      = 0;
  feed_thread->fd_line     = 0;
  feed_thread->last_valid  = false;
  feed_thread->last_off    = 0;

  feed_thread->memchr      = hc_memchr_get ();

  return feed_thread;
}

static void wordlist_thread_term (feed_thread_t *feed_thread)
{
  if (feed_thread == NULL) return;

  source_close (feed_thread);

  hcfree (feed_thread);
}

// Moving to the next source, and the end of the feed. Kept out of thread_next () so that the common
// case stays a straight read with everything it needs already in registers.

static int wordlist_next_source (generic_global_ctx_t *global_ctx, feed_global_t *feed_global, generic_thread_ctx_t *thread_ctx, feed_thread_t *feed_thread, u8 *out_buf, const int out_size)
{
  // hashcat seeks before it asks for the first candidate, so a source is normally already open.
  // Opening the first one here too means the feed still works for anything that does not.

  if (feed_thread->source_open == false)
  {
    if (source_open (thread_ctx, feed_thread, feed_global, 0) == false) return GENERIC_RC_ERROR;
  }

  while (feed_thread->fd_off >= feed_thread->fd_len)
  {
    const u64 next_idx = feed_thread->source_idx + 1;

    if (next_idx >= feed_global->sources_cnt) return GENERIC_RC_EOF;

    if (source_open (thread_ctx, feed_thread, feed_global, next_idx) == false) return GENERIC_RC_ERROR;
  }

  const int word_len = wordlist_next (global_ctx, feed_global, thread_ctx, feed_thread, out_buf, out_size);

  return word_len;
}

// How many bytes of byte order mark the front of a source carries.
//
// hc_string_bom_size () reads a fixed five bytes, which a wordlist shorter than that does not have,
// and a mapped file whose length is a multiple of the page size has nothing readable behind it. The
// bytes in hand are copied into a padded buffer so the test stays the one the rest of hashcat makes,
// and a mark that claims more bytes than the source holds is no mark at all.

static size_t wordlist_bom_size (const u8 *buf, const size_t len)
{
  u8 head[8] = { 0 };

  const size_t take = MIN (len, sizeof (head));

  memcpy (head, buf, take);

  const size_t bom = (size_t) hc_string_bom_size (head);

  if (bom > len) return 0;

  return bom;
}

static int wordlist_next (generic_global_ctx_t *global_ctx, feed_global_t *feed_global, generic_thread_ctx_t *thread_ctx, feed_thread_t *feed_thread, u8 *out_buf, const int out_size)
{
  // A mapped source always has the whole file in front of it. A compressed one has a window, and
  // this is where it is topped up, so that running out of window is not mistaken for running out of
  // source below.

  if (feed_thread->compressed == true) source_fill (feed_thread);

  const u8      *fd_mem = feed_thread->fd_mem;
  const size_t   fd_len = feed_thread->fd_len;
  const size_t   fd_off = feed_thread->fd_off;

  // Out of the current source, or none open yet. Both are rare and both are handled elsewhere.

  if (fd_off >= fd_len)
  {
    const int word_len = wordlist_next_source (global_ctx, feed_global, thread_ctx, feed_thread, out_buf, out_size);

    return word_len;
  }

  const size_t remaining = fd_len - fd_off;

  // A byte order mark belongs to the file rather than to the first word in it. hc_fopen () drops one
  // for every caller that goes through it, but a plain wordlist is opened raw and mapped, and a
  // compressed one carries its mark inside the compressed bytes, so neither has been looked at yet.
  // Only the first line of a source can hold one, so this costs a predictable branch per word.

  const size_t bom = (feed_thread->fd_line == 0) ? wordlist_bom_size (fd_mem + fd_off, remaining) : 0;

  const size_t avail = remaining - bom;

  size_t word_len = 0;

  const size_t step = process_word (feed_thread->memchr, fd_mem + fd_off + bom, avail, out_buf, out_size, &word_len);

  if (step < avail)
  {
    feed_thread->fd_off += bom + step + 1;

    // The line lies whole in what is in hand, from fd_off on. A byte order mark in front of it is
    // left in, because a read back at line 0 looks for it again.

    feed_thread->last_valid = true;
    feed_thread->last_off   = fd_off;
  }
  else
  {
    // source_finish_line () may top the window up and move it, which leaves no offset to come back to

    feed_thread->last_valid = false;

    // No line ending in what is in hand. For a mapped source that is the last word in the file, and
    // it runs to the end. For a compressed source the window simply ran out, and the rest of the
    // line is read here so that the line is handed over once.

    feed_thread->fd_off += remaining;

    if (feed_thread->compressed == true) word_len = source_finish_line (feed_thread, fd_mem + fd_off + bom, avail);
  }

  feed_thread->fd_line++;

  // The length goes back as an int, and a line long enough to overflow one would come back negative,
  // which is how this interface says end of file. Nothing that long is a candidate, so the ceiling
  // is as true as the caller needs and cannot be read as a code.

  if (word_len > INT_MAX) word_len = INT_MAX;

  return (int) word_len;
}

static bool wordlist_seek (feed_global_t *feed_global, generic_thread_ctx_t *thread_ctx, feed_thread_t *feed_thread, const u64 offset)
{
  if (offset >= feed_global->line_count)
  {
    thread_error_set (thread_ctx, "seek target past EOF: %zu", (size_t) offset);

    return false;
  }

  const u64 idx = source_of_offset (feed_global, offset);

  if (source_open (thread_ctx, feed_thread, feed_global, idx) == false) return false;

  feed_source_t *source = &feed_global->sources[idx];

  // the offset within this source, now that the source is known

  const u64 local = offset - source->first_line;

  // Back to the line handed out last. The fill loop does that for every line longer than its buffer,
  // to read it again into a larger one. The line is still in hand, so the reader moves back over it.
  // Every other route back is a restart, and a compressed source without frames, a single member
  // .gz for one, decodes again from its first byte for each such line.

  if ((feed_thread->last_valid == true) && ((local + 1) == feed_thread->fd_line))
  {
    feed_thread->fd_off     = feed_thread->last_off;
    feed_thread->fd_line    = local;
    feed_thread->last_valid = false;

    return true;
  }

  // Any other seek moves the reader without handing out a line, so last_off no longer names the one
  // before it.

  feed_thread->last_valid = false;

  // A compressed source is seeked by its frames rather than by the checkpoints below, because a
  // checkpoint is an offset into the decompressed bytes and there is no such place in the file on
  // disk. A frame is a place in the file on disk, and starting the decoder at one of them is what
  // gets the reader near the target without decoding everything in front of it.

  if (feed_thread->compressed == true)
  {
    if (source->frame_count > 0)
    {
      const u64 *entry = &source->frame_db[frame_of_line (source, local) * SEEKDB_FRAME_WORDS];

      const u64 frame_line = entry[3];

      // Only where it saves work. A reader already sitting between that frame and the target reaches
      // the target by reading on, and restarting the frame would decode those lines a second time.

      if ((feed_thread->fd_line > local) || (feed_thread->fd_line < frame_line))
      {
        if (source_seek_frame (feed_thread, entry) == false)
        {
          thread_error_set (thread_ctx, "%s: could not seek to frame", source->path);

          return false;
        }
      }
    }
    else if (feed_thread->fd_line > local)
    {
      if (source_restart (feed_thread) == false)
      {
        thread_error_set (thread_ctx, "%s: could not restart source", source->path);

        return false;
      }
    }

    while (feed_thread->fd_line < local)
    {
      source_fill (feed_thread);

      const size_t avail = feed_thread->fd_len - feed_thread->fd_off;

      if (avail == 0)
      {
        thread_error_set (thread_ctx, "Seek past EOF");

        return false;
      }

      const u8 *pos = (const u8 *) feed_thread->fd_mem + feed_thread->fd_off;

      const u8 *next = memchr (pos, '\n', avail);

      if (next == NULL)
      {
        // no line ending in what is in hand, so the line runs on into the next window

        feed_thread->fd_off += avail;

        continue;
      }

      feed_thread->fd_off += (size_t) (next - pos) + 1;
      feed_thread->fd_line++;
    }

    return true;
  }

  const u8      *fd_mem = feed_thread->fd_mem;
  const size_t   fd_len = feed_thread->fd_len;

  // The checkpoints land on every seek_step'th line, so the nearest one at or before the target gets
  // the scan down to at most that many lines. The step comes from the database rather than from
  // SEEKDB_STEP, because a database built by an older hashcat may have used a different one.

  bool checkpoint_used = false;

  if ((source->seek_db) && (source->seek_step > 0))
  {
    const u64 db_idx = local / source->seek_step;

    if (db_idx < source->seek_count)
    {
      const u64 db_off = source->seek_db[db_idx];

      // A checkpoint is the first byte of a line, so the byte in front of it is the line ending that
      // closed the one before. Where it is not, this database does not describe this file: the size
      // matched, so a boundary moved without the length changing and the identity hash cannot see
      // that. Ignoring the checkpoint and scanning instead is slow, and it is right.

      if ((db_off == 0) || ((db_off < fd_len) && (fd_mem[db_off - 1] == '\n')))
      {
        feed_thread->fd_off  = db_off;
        feed_thread->fd_line = db_idx * source->seek_step;

        checkpoint_used = true;
      }
    }
  }

  if ((checkpoint_used == false) && (feed_thread->fd_line > local))
  {
    // No checkpoint was usable and the file is already read past the target. The scan below only
    // moves forward, so without this the seek would quietly leave the reader where it was.

    feed_thread->fd_off  = 0;
    feed_thread->fd_line = 0;
  }

  hc_memchr_t hc_memchr = hc_memchr_get ();

  while (feed_thread->fd_line < local)
  {
    if (feed_thread->fd_off >= fd_len)
    {
      thread_error_set (thread_ctx, "Seek past EOF");

      return false;
    }

    const size_t remaining = fd_len - feed_thread->fd_off;

    const size_t step = hc_memchr (fd_mem + feed_thread->fd_off, '\n', remaining);

    // hc_memchr answers with the length it was given when there is no line ending left, so the file
    // holds no further line to move to. The line count a seek database carries is never checked
    // against the file it describes, and one that claims more lines than the file has walked past
    // the end of the mapping here: fd_off went one byte past fd_len and the subtraction above
    // wrapped to an enormous length, which the old empty check could not see.

    if (step == remaining)
    {
      thread_error_set (thread_ctx, "Seek past EOF");

      return false;
    }

    feed_thread->fd_off += step + 1; // +1 for '\n'
    feed_thread->fd_line++;
  }

  return true;
}
