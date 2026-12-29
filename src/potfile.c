/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "convert.h"
#include "dynamicx.h"
#include "memory.h"
#include "event.h"
#include "hashes.h"
#include "filehandling.h"
#include "loopback.h"
#include "outfile.h"
#include "locking.h"
#include "shared.h"
#include "path.h"
#include "potfile.h"
#include "status_rc.h"
#include "memchr.h"
#include "system.h"
#include "thread.h"

static const char MASKED_PLAIN[] = "[notfound]";

// get rid of this later
int sort_by_hash         (const void *v1, const void *v2, void *v3);
int sort_by_hash_no_salt (const void *v1, const void *v2, void *v3);
// get rid of this later

// this function is for potfile comparison where the potfile does not contain all the
// information requires to do a true sort_by_hash() bsearch
/*
static int sort_by_hash_t_salt (const void *v1, const void *v2)
{
  const hash_t *h1 = (const hash_t *) v1;
  const hash_t *h2 = (const hash_t *) v2;

  const salt_t *s1 = h1->salt;
  const salt_t *s2 = h2->salt;

  const int res1 = (int) s1->salt_len - (int) s2->salt_len;

  if (res1 != 0) return (res1);

  //const int res2 = (int) s1->salt_iter - (int) s2->salt_iter;
  //
  //if (res2 != 0) return (res2);

  for (int n = 0; n < 16; n++)
  {
    if (s1->salt_buf[n] > s2->salt_buf[n]) return  1;
    if (s1->salt_buf[n] < s2->salt_buf[n]) return -1;
  }

  for (int n = 0; n < 8; n++)
  {
    if (s1->salt_buf_pc[n] > s2->salt_buf_pc[n]) return  1;
    if (s1->salt_buf_pc[n] < s2->salt_buf_pc[n]) return -1;
  }

  return 0;
}
*/

// this function is special and only used whenever --username or --dynamic-x is combined with
// --show or --left: it will sort all tree entries according to the settings stored in hashconfig

int sort_pot_tree_by_hash (const void *v1, const void *v2)
{
  const pot_tree_entry_t *t1 = (const pot_tree_entry_t *) v1;
  const pot_tree_entry_t *t2 = (const pot_tree_entry_t *) v2;

  const hash_t *h1 = (const hash_t *) t1->nodes->hash_buf;
  const hash_t *h2 = (const hash_t *) t2->nodes->hash_buf;

  hashconfig_t *hc = t1->hashconfig; // is same as t2->hashconfig

  return sort_by_hash (h1, h2, hc);
}

// this function is used to reproduce the hash ordering based on the original input hash file

int sort_pot_orig_line (const void *v1, const void *v2)
{
  const pot_orig_line_entry_t *t1 = (const pot_orig_line_entry_t *) v1;
  const pot_orig_line_entry_t *t2 = (const pot_orig_line_entry_t *) v2;

  if (t1->line_pos > t2->line_pos) return 1;
  if (t1->line_pos < t2->line_pos) return -1;

  return 0;
}

// the problem with the GNU tdestroy () function is that it doesn't work with mingw etc
// there are 2 alternatives:
// 1. recursively delete the entries with entry->left and entry->right
// 2. use tdelete () <- this is what we currently use, but this could be slower!

void pot_tree_destroy (pot_tree_entry_t *tree)
{
  pot_tree_entry_t *entry = tree;

  while (tree != NULL)
  {
    entry = *(pot_tree_entry_t **) tree;

    tdelete (entry, (void **) &tree, sort_pot_tree_by_hash);
  }
}

int potfile_init (hashcat_ctx_t *hashcat_ctx)
{
  const folder_config_t *folder_config = hashcat_ctx->folder_config;
  const user_options_t  *user_options  = hashcat_ctx->user_options;
  const hashconfig_t    *hashconfig    = hashcat_ctx->hashconfig;
        potfile_ctx_t   *potfile_ctx   = hashcat_ctx->potfile_ctx;

  potfile_ctx->enabled      = false;
  potfile_ctx->write_failed = false;

  // Test-only costs must neither consume nor create persistent cracking results.
  if (getenv ("HASHCAT_ITER_OVERRIDE") != NULL) return 0;

  if (user_options->usage            > 0)     return 0;
  if (user_options->backend_info     > 0)     return 0;
  if (user_options->hash_info        > 0)     return 0;

  if (user_options->benchmark       == true)  return 0;
  if (user_options->keyspace        == true)  return 0;
  if (user_options->stdout_flag     == true)  return 0;
  if (user_options->speed_only      == true)  return 0;
  if (user_options->progress_only   == true)  return 0;
  if (user_options->version         == true)  return 0;
  if (user_options->identify        == true)  return 0;
  if (user_options->potfile         == false) return 0;

  if (hashconfig->potfile_disable   == true)  return 0;

  potfile_ctx->enabled = true;

  if (user_options->potfile_path == NULL)
  {
    hc_asprintf (&potfile_ctx->filename, "%s/hashcat.potfile", folder_config->profile_dir);
    potfile_ctx->fp.pfp   = NULL;
  }
  else
  {
    potfile_ctx->filename = hcstrdup (user_options->potfile_path);
    potfile_ctx->fp.pfp   = NULL;
  }

  // starting from here, we should allocate some scratch buffer for later use

  u8 *out_buf = (u8 *) hcmalloc (HCBUFSIZ_LARGE);

  potfile_ctx->out_buf = out_buf;

  // we need two buffers in parallel

  u8 *tmp_buf = (u8 *) hcmalloc (HCBUFSIZ_LARGE);

  potfile_ctx->tmp_buf = tmp_buf;

  // old potfile detection

  if (user_options->potfile_path == NULL)
  {
    char *potfile_old;

    hc_asprintf (&potfile_old, "%s/hashcat.pot", folder_config->profile_dir);

    if (hc_path_exist (potfile_old) == true)
    {
      event_log_warning (hashcat_ctx, "Old potfile detected: %s", potfile_old);
      event_log_warning (hashcat_ctx, "New potfile is: %s ", potfile_ctx->filename);
      event_log_warning (hashcat_ctx, NULL);
    }

    hcfree (potfile_old);
  }

  return 0;
}

void potfile_destroy (hashcat_ctx_t *hashcat_ctx)
{
  potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

  if (potfile_ctx->enabled == false) return;

  hcfree (potfile_ctx->tmp_buf);
  hcfree (potfile_ctx->out_buf);
  hcfree (potfile_ctx->filename);

  memset (potfile_ctx, 0, sizeof (potfile_ctx_t));
}

int potfile_read_open (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t  *hashconfig  = hashcat_ctx->hashconfig;
        potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

  if (potfile_ctx->enabled == false) return 0;

  if (hashconfig->potfile_disable == true) return 0;

  if (hc_fopen (&potfile_ctx->fp, potfile_ctx->filename, "rb") == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", potfile_ctx->filename, hc_fopen_strerror ());

    return -1;
  }

  return 0;
}

void potfile_read_close (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t  *hashconfig  = hashcat_ctx->hashconfig;
        potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

  if (potfile_ctx->enabled == false) return;

  if (hashconfig->potfile_disable == true) return;

  hc_fclose (&potfile_ctx->fp);
}

// An xz or zstd potfile is read like any other, but nothing can append to one. A run that is going
// to crack is told so before it builds its kernels rather than when potfile_write_open () comes to
// open the file. --show and --left only read it, and they are done before this is asked.

int potfile_write_check (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t  *hashconfig  = hashcat_ctx->hashconfig;
  const potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

  if (potfile_ctx->enabled == false) return 0;

  if (hashconfig->potfile_disable == true) return 0;

  const char *container = hc_path_container_name (potfile_ctx->filename);

  if ((strcmp (container, "xz") != 0) && (strcmp (container, "zstd") != 0)) return 0;

  event_log_error (hashcat_ctx, "%s: Cannot append to an existing %s file. Decompress it or choose another file.", potfile_ctx->filename, container);

  return -1;
}

int potfile_write_open (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t  *hashconfig  = hashcat_ctx->hashconfig;
        potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

  if (potfile_ctx->enabled == false) return 0;

  if (hashconfig->potfile_disable == true) return 0;

  if (hc_fopen (&potfile_ctx->fp, potfile_ctx->filename, "ab") == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", potfile_ctx->filename, hc_fopen_strerror ());

    return -1;
  }

  return 0;
}

// A cracked hash that never reaches the potfile is cracked again by the next run, and --show does
// not list it, so a failed write ends the run with an error rather than letting it report success.
// The file is named once, however many writes fail after the first.

static int potfile_write_failed (hashcat_ctx_t *hashcat_ctx, const int err)
{
  potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

  if (potfile_ctx->write_failed == false)
  {
    const char *reason = (err == 0) ? "Write error" : strerror (err);

    event_log_error (hashcat_ctx, "%s: %s", potfile_ctx->filename, reason);
  }

  potfile_ctx->write_failed = true;

  return -1;
}

// The stdio or zlib buffer holds what was written since the last flush, so the flush is where a full
// disk shows. The error stays set on the handle, so a write that failed earlier is seen here too.

static int potfile_flush (hashcat_ctx_t *hashcat_ctx)
{
  potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

  errno = 0;

  hc_fflush (&potfile_ctx->fp);

  const int err = errno;

  if (hc_ferror (&potfile_ctx->fp) == 0) return 0;

  const int rc = potfile_write_failed (hashcat_ctx, err);

  return rc;
}

int potfile_write_close (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t  *hashconfig  = hashcat_ctx->hashconfig;
        potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

  if (potfile_ctx->enabled == false) return 0;

  if (hashconfig->potfile_disable == true) return 0;

  // zlib writes once more when a gzip potfile is closed, an empty member at least, so that happens
  // under the lock too, and closing the file releases it. A batch that was cut short still holds the
  // lock, and taking it a second time would wait forever on Windows.

  if (potfile_ctx->batch_depth == 0) hc_lockfile_warn (hashcat_ctx, &potfile_ctx->fp, potfile_ctx->filename, &potfile_ctx->lock_warned);

  errno = 0;

  if (hc_fclose (&potfile_ctx->fp) == 0) return 0;

  const int rc = potfile_write_failed (hashcat_ctx, errno);

  return rc;
}

int potfile_write_append (hashcat_ctx_t *hashcat_ctx, const char *out_buf, const int out_len, u8 *plain_ptr, unsigned int plain_len)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
        potfile_ctx_t  *potfile_ctx  = hashcat_ctx->potfile_ctx;

  if (potfile_ctx->enabled == false) return 0;

  if (hashconfig->potfile_disable == true) return 0;

  // The hash and the plaintext both come from the input line, so neither has a length this function
  // decides. Every write goes through the bounded appenders in shared.c, which clamp to the room left
  // in tmp_buf and keep 1 byte back for the trailing null below. outfile.c writes the same kind of
  // line through the same helpers.

  char *tmp_buf = (char *) potfile_ctx->tmp_buf;

  int tmp_len = 0;

  tmp_len = hc_append_raw (tmp_buf, tmp_len, HCBUFSIZ_LARGE, (const u8 *) out_buf, out_len);

  tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, hashconfig->separator);

  if ((hashconfig->opts_type & OPTS_TYPE_POTFILE_NOPASS) == 0)
  {
    const bool always_ascii = (hashconfig->opts_type & OPTS_TYPE_PT_ALWAYS_ASCII) ? true : false;

    if (need_hexify (plain_ptr, plain_len, hashconfig->separator, always_ascii) == true)
    {
      tmp_len = hc_append_raw (tmp_buf, tmp_len, HCBUFSIZ_LARGE, (const u8 *) "$HEX[", 5);

      tmp_len = hc_append_hexify (tmp_buf, tmp_len, HCBUFSIZ_LARGE, plain_ptr, (int) plain_len);

      tmp_len = hc_append_chr (tmp_buf, tmp_len, HCBUFSIZ_LARGE, ']');
    }
    else
    {
      tmp_len = hc_append_raw (tmp_buf, tmp_len, HCBUFSIZ_LARGE, plain_ptr, (int) plain_len);
    }
  }

  tmp_buf[tmp_len] = 0;

  // inside a batch the lock is already held and the flush happens when the batch ends, so a launch
  // that returns tens of thousands of results locks and flushes once rather than that many times

  if (potfile_ctx->batch_depth > 0)
  {
    hc_fprintf (&potfile_ctx->fp, "%s" EOL, tmp_buf);

    return 0;
  }

  hc_lockfile_warn (hashcat_ctx, &potfile_ctx->fp, potfile_ctx->filename, &potfile_ctx->lock_warned);

  hc_fprintf (&potfile_ctx->fp, "%s" EOL, tmp_buf);

  const int rc = potfile_flush (hashcat_ctx);

  hc_unlockfile_warn (hashcat_ctx, &potfile_ctx->fp, potfile_ctx->filename, &potfile_ctx->lock_warned);

  return rc;
}

void potfile_batch_begin (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t *hashconfig  = hashcat_ctx->hashconfig;
  potfile_ctx_t      *potfile_ctx = hashcat_ctx->potfile_ctx;

  if (potfile_ctx->enabled == false) return;
  if (hashconfig->potfile_disable == true) return;

  if (potfile_ctx->batch_depth == 0) hc_lockfile_warn (hashcat_ctx, &potfile_ctx->fp, potfile_ctx->filename, &potfile_ctx->lock_warned);

  potfile_ctx->batch_depth++;
}

int potfile_batch_end (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t *hashconfig  = hashcat_ctx->hashconfig;
  potfile_ctx_t      *potfile_ctx = hashcat_ctx->potfile_ctx;

  if (potfile_ctx->enabled == false) return 0;
  if (hashconfig->potfile_disable == true) return 0;

  if (potfile_ctx->batch_depth == 0) return 0;

  potfile_ctx->batch_depth--;

  if (potfile_ctx->batch_depth > 0) return 0;

  const int rc = potfile_flush (hashcat_ctx);

  hc_unlockfile_warn (hashcat_ctx, &potfile_ctx->fp, potfile_ctx->filename, &potfile_ctx->lock_warned);

  return rc;
}

void potfile_update_hash (hashcat_ctx_t *hashcat_ctx, hash_t *found, char *line_pw_buf, int line_pw_len)
{
  const loopback_ctx_t *loopback_ctx = hashcat_ctx->loopback_ctx;

  if (found == NULL) return;

  char *pw_buf = line_pw_buf;
  int   pw_len = line_pw_len;

  // a potfile can name the same hash more than once, the last line wins

  hcfree (found->pw_buf);

  found->pw_buf = (char *) hcmalloc (pw_len + 1);
  found->pw_len = pw_len;

  if (pw_buf)
  {
    memcpy (found->pw_buf, pw_buf, pw_len);

    found->pw_buf[found->pw_len] = 0;
  }

  found->cracked_pot = 1;

  // if enabled, update also the loopback file

  if (loopback_ctx->fp.pfp != NULL)
  {
    loopback_write_append (hashcat_ctx, (u8 *) pw_buf, (unsigned int) pw_len);
  }
}

// One potfile line, against a hash list that may hold the same hash many times over.
//
// The password is left on the tree entry and handed to the hashes afterwards, by
// potfile_apply_hashes. Walking the entry's list here instead would cost one pass over every copy
// of the hash for every potfile line naming it, and a potfile that has been written to across many
// runs names the same hash more than once. Two hundred thousand copies against two hundred thousand
// lines is a minute of that; the same list against a potfile that names each hash once is instant,
// which is what made it look like the shape of the hash list was the problem.
//
// The last line naming a hash still wins, as it did when each line wrote straight through.

void potfile_update_hashes (hashcat_ctx_t *hashcat_ctx, hash_t *hash_buf, char *line_pw_buf, int line_pw_len, pot_tree_entry_t *tree)
{
  hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  // the linked list node:

  pot_hash_node_t search_node;

  search_node.hash_buf = hash_buf;
  search_node.next     = NULL;

  // the search entry:

  pot_tree_entry_t search_entry;

  search_entry.nodes      = &search_node;
  search_entry.hashconfig = hashconfig;

  // the main search function is this:

  void **found = (void **) tfind (&search_entry, (void **) &tree, sort_pot_tree_by_hash);

  if (found)
  {
    pot_tree_entry_t *found_entry = (pot_tree_entry_t *) *found;

    hcfree (found_entry->pw_buf);

    found_entry->pw_buf = (char *) hcmalloc (line_pw_len + 1);
    found_entry->pw_len = line_pw_len;

    if (line_pw_buf != NULL) memcpy (found_entry->pw_buf, line_pw_buf, line_pw_len);

    found_entry->pw_buf[line_pw_len] = 0;
  }
}

// Hand what the potfile had to every copy of the hash, once the whole potfile has been read.

static void potfile_apply_hashes (hashcat_ctx_t *hashcat_ctx, pot_tree_entry_t **entries, const u32 entries_cnt)
{
  for (u32 i = 0; i < entries_cnt; i++)
  {
    pot_tree_entry_t *entry = entries[i];

    if (entry->pw_buf == NULL) continue;

    for (pot_hash_node_t *node = entry->nodes; node != NULL; node = node->next)
    {
      potfile_update_hash (hashcat_ctx, node->hash_buf, entry->pw_buf, entry->pw_len);
    }

    hcfree (entry->pw_buf);

    entry->pw_buf = NULL;
  }
}

// A potfile lookup is a binary search over the whole sorted digest array, once per potfile line. On
// a list of tens of millions that is around 27 probes spread across gigabytes, and every one of them
// is a cache miss. Bucketing the array by the top 16 bits of its leading digest word turns that into
// a lookup plus around 11 probes inside a window of tens of kilobytes.
//
// Which word leads is not fixed. The array is sorted on dgst_pos3 first, but several unsalted modes
// leave that word zero for every hash, 200, 3000, 5100, 16000 and 34211 among them, and those are
// exactly the modes people run against hundred million line lists. Keying on a constant word would
// put every hash in one bucket and buy nothing, so the first word that actually varies is used. The
// array is sorted on the earlier words too, so it is still ordered by whichever word is picked.

#define POTFILE_PREFIX_BITS    16
#define POTFILE_PREFIX_BUCKETS (1 << POTFILE_PREFIX_BITS)
#define POTFILE_PREFIX_MINIMUM (1 << 16)

typedef struct potfile_prefix
{
  u32 *bounds;
  u32  word;

} potfile_prefix_t;

static bool potfile_prefix_build (potfile_prefix_t *prefix, const hash_t *hashes_buf, const u32 hashes_cnt, const hashconfig_t *hashconfig)
{
  prefix->bounds = NULL;

  if (hashconfig->is_salted == true) return false;
  if (hashes_cnt < POTFILE_PREFIX_MINIMUM) return false;

  const u32 *first = (const u32 *) hashes_buf[0].digest;
  const u32 *last  = (const u32 *) hashes_buf[hashes_cnt - 1].digest;

  const u32 order[4] = { hashconfig->dgst_pos3, hashconfig->dgst_pos2, hashconfig->dgst_pos1, hashconfig->dgst_pos0 };

  u32 word = 0;

  bool varies = false;

  for (u32 i = 0; i < 4; i++)
  {
    if (first[order[i]] == last[order[i]]) continue;

    word = order[i];

    varies = true;

    break;
  }

  // every hash carries the same digest, so there is nothing to narrow

  if (varies == false) return false;

  u32 *bounds = (u32 *) hccalloc (POTFILE_PREFIX_BUCKETS + 1, sizeof (u32));

  if (bounds == NULL) return false;

  // one pass, not one binary search per bucket

  u32 bucket_pos = 0;

  for (u32 i = 0; i < hashes_cnt; i++)
  {
    const u32 *digest = (const u32 *) hashes_buf[i].digest;

    const u32 bucket = digest[word] >> (32 - POTFILE_PREFIX_BITS);

    while (bucket_pos <= bucket)
    {
      bounds[bucket_pos] = i;

      bucket_pos++;
    }
  }

  while (bucket_pos <= POTFILE_PREFIX_BUCKETS)
  {
    bounds[bucket_pos] = hashes_cnt;

    bucket_pos++;
  }

  prefix->bounds = bounds;
  prefix->word   = word;

  return true;
}

static void potfile_clear_digest_salt (hash_t *hash_buf, const hashconfig_t *hashconfig)
{
  memset (hash_buf->digest, 0, hashconfig->dgst_size);

  if (hash_buf->salt) memset (hash_buf->salt, 0, sizeof (salt_t));
}

static void potfile_clear_salt_bufs (hash_t *hash_buf, const hashconfig_t *hashconfig)
{
  if (hash_buf->esalt)     memset (hash_buf->esalt,     0, hashconfig->esalt_size);
  if (hash_buf->hook_salt) memset (hash_buf->hook_salt, 0, hashconfig->hook_salt_size);
}

// The plain path decodes and looks up one potfile line at a time, and a large potfile against a large
// hash list spent most of startup there. The file is read a block at a time instead, and every thread
// decodes and looks up a range of lines in it. No hash is touched until all of them are done. The
// matches are then applied in file order, so the last line naming a hash still wins and the loopback
// file gets them in the same order as before.

#define POTFILE_BLOCK_SIZE (64 * 1024 * 1024)
#define POTFILE_PARSE_MIN  (1024 * 1024)

typedef struct potfile_match
{
  hash_t *found;
  char   *pw_buf;
  u32     pw_len;

} potfile_match_t;

typedef struct potfile_chunk
{
  hashcat_ctx_t *hashcat_ctx;

  const potfile_prefix_t *prefix;
  bool                    prefix_ok;

  char   *buf;
  size_t  from;
  size_t  to;

  hash_t  hash_buf;

  bool    salt_bufs_dirty;
  bool    salt_bufs_touched;

  u64     truncated;
  bool    alloc_failed;

  potfile_match_t *matches;
  u32              matches_cnt;
  u32              matches_sz;

} potfile_chunk_t;

static bool potfile_parse_threaded_ok (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;
  const module_ctx_t *module_ctx = hashcat_ctx->module_ctx;

  if (module_ctx->module_hash_decode_potfile != MODULE_DEFAULT) return false;

  if (hashconfig->potfile_keep_all_hashes == true) return false;

  // the modules the hash list parser keeps on one thread stay on one here as well

  if (hashconfig->opts_type & OPTS_TYPE_HASH_COPY)  return false;
  if (hashconfig->opts_type & OPTS_TYPE_HASH_SPLIT) return false;

  // every thread decodes into salt buffers of its own, and a few modes size an esalt or a hook salt
  // in megabytes, which would then be held once per thread

  if ((hashconfig->esalt_size + hashconfig->hook_salt_size) > (1024 * 1024)) return false;

  return true;
}

static void potfile_match_add (potfile_chunk_t *chunk, hash_t *found, char *pw_buf, const u32 pw_len)
{
  if (chunk->alloc_failed == true) return;

  if (chunk->matches_cnt == chunk->matches_sz)
  {
    const u32 matches_sz = (chunk->matches_sz == 0) ? 1024 : chunk->matches_sz * 2;

    potfile_match_t *matches = (potfile_match_t *) hcrealloc (chunk->matches, (size_t) chunk->matches_sz * sizeof (potfile_match_t), (size_t) (matches_sz - chunk->matches_sz) * sizeof (potfile_match_t));

    if (matches == NULL)
    {
      chunk->alloc_failed = true;

      return;
    }

    chunk->matches    = matches;
    chunk->matches_sz = matches_sz;
  }

  potfile_match_t *match = &chunk->matches[chunk->matches_cnt];

  match->found  = found;
  match->pw_buf = pw_buf;
  match->pw_len = pw_len;

  chunk->matches_cnt++;
}

// the same steps as the plain path of the loop in potfile_remove_parse (), on a range of lines

static HC_THREAD_FUNC potfile_parse_thread (void *p)
{
  potfile_chunk_t *chunk = (potfile_chunk_t *) p;

  hashcat_ctx_t *hashcat_ctx = chunk->hashcat_ctx;

  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;
  const hashes_t     *hashes     = hashcat_ctx->hashes;
  const module_ctx_t *module_ctx = hashcat_ctx->module_ctx;

  hash_t   *hashes_buf = hashes->hashes_buf;
  const u32 hashes_cnt = hashes->hashes_cnt;

  hash_t *hash_buf = &chunk->hash_buf;

  const bool has_salt_bufs = (hash_buf->esalt != NULL) || (hash_buf->hook_salt != NULL);

  hc_memchr_t hc_memchr = hc_memchr_get ();

  // read once into locals, because the chunks of all threads sit next to each other in one array

  const potfile_prefix_t *prefix    = chunk->prefix;
  const bool              prefix_ok = chunk->prefix_ok;

  const size_t to = chunk->to;

  bool salt_bufs_dirty   = chunk->salt_bufs_dirty;
  bool salt_bufs_touched = chunk->salt_bufs_touched;

  char *buf = chunk->buf;

  size_t pos = chunk->from;

  while (pos < to)
  {
    if (chunk->alloc_failed == true) break;

    size_t line_len;

    const size_t step = hc_line_next_with (hc_memchr, (const u8 *) buf + pos, to - pos, &line_len);

    char *line_buf = buf + pos;

    pos += step + 1;

    if (line_len == 0) continue;

    if (line_len > (HCBUFSIZ_LARGE - 1))
    {
      chunk->truncated += line_len - (HCBUFSIZ_LARGE - 1);

      line_len = HCBUFSIZ_LARGE - 1;
    }

    line_buf[line_len] = 0;

    char *last_separator = strrchr (line_buf, hashconfig->separator);

    if (last_separator == NULL) continue;

    char *line_pw_buf = last_separator + 1;

    const size_t line_pw_len = line_buf + line_len - line_pw_buf;

    char *line_hash_buf = line_buf;

    const int line_hash_len = last_separator - line_buf;

    line_hash_buf[line_hash_len] = 0;

    if (line_hash_len == 0) continue;

    potfile_clear_digest_salt (hash_buf, hashconfig);

    if (salt_bufs_dirty == true)
    {
      potfile_clear_salt_bufs (hash_buf, hashconfig);

      salt_bufs_dirty   = false;
      salt_bufs_touched = false;
    }

    int parser_status = module_ctx->module_hash_decode (hashconfig, hash_buf->digest, hash_buf->salt, hash_buf->esalt, hash_buf->hook_salt, hash_buf->hash_info, line_hash_buf, line_hash_len);

    if ((parser_status == PARSER_OK) && (salt_bufs_touched == true))
    {
      potfile_clear_digest_salt (hash_buf, hashconfig);
      potfile_clear_salt_bufs   (hash_buf, hashconfig);

      parser_status = module_ctx->module_hash_decode (hashconfig, hash_buf->digest, hash_buf->salt, hash_buf->esalt, hash_buf->hook_salt, hash_buf->hash_info, line_hash_buf, line_hash_len);
    }

    salt_bufs_touched = has_salt_bufs;

    if (parser_status != PARSER_OK) continue;

    salt_bufs_dirty = has_salt_bufs;

    hash_t *search_buf = hashes_buf;
    u32     search_cnt = hashes_cnt;

    if (prefix_ok == true)
    {
      const u32 *digest = (const u32 *) hash_buf->digest;

      const u32 bucket = digest[prefix->word] >> (32 - POTFILE_PREFIX_BITS);

      search_buf = hashes_buf + prefix->bounds[bucket];
      search_cnt = prefix->bounds[bucket + 1] - prefix->bounds[bucket];
    }

    hash_t *found = (hash_t *) hc_bsearch_r (hash_buf, search_buf, search_cnt, sizeof (hash_t), sort_by_hash, (void *) hashconfig);

    if (found == NULL) continue;

    potfile_match_add (chunk, found, line_pw_buf, (u32) line_pw_len);
  }

  chunk->salt_bufs_dirty   = salt_bufs_dirty;
  chunk->salt_bufs_touched = salt_bufs_touched;

  return 0;
}

static void potfile_chunks_free (potfile_chunk_t *chunks, const int chunks_cnt)
{
  for (int i = 0; i < chunks_cnt; i++)
  {
    hcfree (chunks[i].hash_buf.digest);
    hcfree (chunks[i].hash_buf.salt);
    hcfree (chunks[i].hash_buf.esalt);
    hcfree (chunks[i].hash_buf.hook_salt);

    hcfree (chunks[i].matches);
  }

  hcfree (chunks);
}

// Returns 1 when the file was read, 0 when nothing was read and the caller does it line by line, and
// -1 on an allocation failure part of the way through, where the matches already applied stay.

static int potfile_parse_threaded (hashcat_ctx_t *hashcat_ctx, const potfile_prefix_t *prefix, const bool prefix_ok)
{
  const hashconfig_t  *hashconfig  = hashcat_ctx->hashconfig;
        potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

  HCFILE *fp = &potfile_ctx->fp;

  int chunks_cnt = hc_get_processor_count ();

  if (chunks_cnt < 1) chunks_cnt = 1;

  char            *block   = (char *)            hcmalloc (POTFILE_BLOCK_SIZE + 1);
  potfile_chunk_t *chunks  = (potfile_chunk_t *) hccalloc ((size_t) chunks_cnt, sizeof (potfile_chunk_t));
  hc_thread_t     *threads = (hc_thread_t *)     hcmalloc ((size_t) chunks_cnt * sizeof (hc_thread_t));

  if ((block == NULL) || (chunks == NULL) || (threads == NULL))
  {
    hcfree (block);
    hcfree (chunks);
    hcfree (threads);

    return 0;
  }

  bool alloc_ok = true;

  for (int i = 0; i < chunks_cnt; i++)
  {
    potfile_chunk_t *chunk = &chunks[i];

    chunk->hashcat_ctx = hashcat_ctx;
    chunk->prefix      = prefix;
    chunk->prefix_ok   = prefix_ok;
    chunk->buf         = block;

    chunk->hash_buf.digest = hcmalloc (hashconfig->dgst_size);

    if (chunk->hash_buf.digest == NULL) alloc_ok = false;

    if (hashconfig->is_salted == true)
    {
      chunk->hash_buf.salt = (salt_t *) hcmalloc (sizeof (salt_t));

      if (chunk->hash_buf.salt == NULL) alloc_ok = false;
    }

    if (hashconfig->esalt_size > 0)
    {
      chunk->hash_buf.esalt = hcmalloc (hashconfig->esalt_size);

      if (chunk->hash_buf.esalt == NULL) alloc_ok = false;
    }

    if (hashconfig->hook_salt_size > 0)
    {
      chunk->hash_buf.hook_salt = hcmalloc (hashconfig->hook_salt_size);

      if (chunk->hash_buf.hook_salt == NULL) alloc_ok = false;
    }
  }

  if (alloc_ok == false)
  {
    potfile_chunks_free (chunks, chunks_cnt);

    hcfree (block);
    hcfree (threads);

    return 0;
  }

  hc_memchr_t hc_memchr = hc_memchr_get ();

  size_t keep     = 0;
  bool   overlong = false;
  u64    dropped  = 0;

  int rc = 1;

  while (true)
  {
    const size_t room = POTFILE_BLOCK_SIZE - keep;

    size_t nread = 0;

    while (nread < room)
    {
      const size_t got = hc_fread (block + keep + nread, 1, room - nread, fp);

      if ((got == 0) || (got == (size_t) -1)) break;

      nread += got;
    }

    const bool eof = (nread < room);

    size_t total = keep + nread;

    if (total == 0) break;

    // a line with no ending in a whole block is already longer than four times what fgetl keeps of
    // it, so keep that much and drop the rest of it, up to and including the next line ending

    if (overlong == true)
    {
      const size_t step = hc_memchr ((const u8 *) block + keep, '\n', total - keep);

      if ((keep + step) == total)
      {
        dropped += total - keep;

        if (eof == false) continue;

        total = keep;
      }
      else
      {
        dropped += step;

        memmove (block + keep + 1, block + keep + step + 1, total - (keep + step + 1));

        total -= step;

        block[keep] = '\n';
      }

      overlong = false;

      fprintf (stderr, "\nOversized line detected! Truncated %" PRIu64 " bytes\n", dropped);

      dropped = 0;
    }

    size_t end = 0;

    for (size_t i = total; i > 0; i--)
    {
      if (block[i - 1] == '\n')
      {
        end = i;

        break;
      }
    }

    if (eof == true)
    {
      if ((total > 0) && (block[total - 1] != '\n'))
      {
        block[total] = '\n';

        total++;
      }

      end = total;
    }
    else if (end == 0)
    {
      keep = MIN (total, (size_t) (HCBUFSIZ_LARGE - 1));

      dropped  += total - keep;
      overlong  = true;

      continue;
    }

    keep = total - end;

    // one byte range per thread, each one starting right after a line ending. A small block is not
    // worth the threads.

    const int chunks_use = (end >= POTFILE_PARSE_MIN) ? chunks_cnt : 1;

    size_t from = 0;

    int used = 0;

    for (int i = 0; i < chunks_use; i++)
    {
      size_t to = (size_t) (((u64) end * (u64) (i + 1)) / (u64) chunks_use);

      if (to < from) to = from;

      if (to < end)
      {
        const size_t step = hc_memchr ((const u8 *) block + to, '\n', end - to);

        to = ((to + step) == end) ? end : (to + step + 1);
      }

      chunks[used].from        = from;
      chunks[used].to          = to;
      chunks[used].truncated   = 0;
      chunks[used].matches_cnt = 0;

      used++;

      from = to;

      if (to == end) break;
    }

    int threads_live = 0;

    for (int i = 1; i < used; i++)
    {
      // a thread that cannot be started does its range here instead

      if (hc_thread_create_ok (threads[threads_live], potfile_parse_thread, &chunks[i]) == true)
      {
        threads_live++;
      }
      else
      {
        potfile_parse_thread (&chunks[i]);
      }
    }

    potfile_parse_thread (&chunks[0]);

    for (int i = 0; i < threads_live; i++)
    {
      hc_thread_join (threads[i]);
    }

    for (int i = 0; i < used; i++)
    {
      if (chunks[i].truncated > 0)
      {
        fprintf (stderr, "\nOversized line detected! Truncated %" PRIu64 " bytes\n", chunks[i].truncated);
      }

      if (chunks[i].alloc_failed == true) rc = -1;

      for (u32 j = 0; j < chunks[i].matches_cnt; j++)
      {
        const potfile_match_t *match = &chunks[i].matches[j];

        potfile_update_hash (hashcat_ctx, match->found, match->pw_buf, (int) match->pw_len);
      }
    }

    if (rc == -1) break;

    memmove (block, block + end, keep);

    if (eof == true) break;
  }

  potfile_chunks_free (chunks, chunks_cnt);

  hcfree (block);
  hcfree (threads);

  return rc;
}

int potfile_remove_parse (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t  *hashconfig   = hashcat_ctx->hashconfig;
  const hashes_t      *hashes       = hashcat_ctx->hashes;
  const module_ctx_t  *module_ctx   = hashcat_ctx->module_ctx;
        potfile_ctx_t *potfile_ctx  = hashcat_ctx->potfile_ctx;

  if (potfile_ctx->enabled == false) return 0;

  if (hashconfig->potfile_disable == true) return 0;

  if (hashconfig->opts_type & OPTS_TYPE_PT_NEVERCRACK) return 0;

  // if no potfile exists yet we don't need to do anything here

  if (hc_path_exist (potfile_ctx->filename) == false) return 0;

  // opened before anything is allocated, so a potfile that cannot be read leaves nothing to free

  if (potfile_read_open (hashcat_ctx) == -1) return -1;

  hash_t *hashes_buf = hashes->hashes_buf;
  u32     hashes_cnt = hashes->hashes_cnt;

  // only for the plain path below. A module with its own potfile decoder, and the keep-all-hashes
  // mode, both take a different route and are left exactly as they were.

  potfile_prefix_t prefix;

  const bool prefix_ok = (module_ctx->module_hash_decode_potfile == MODULE_DEFAULT)
                      && (hashconfig->potfile_keep_all_hashes == false)
                      && (potfile_prefix_build (&prefix, hashes_buf, hashes_cnt, hashconfig) == true);

  // no solution for these special hash types (for instance because they use hashfile in output etc)

  hash_t hash_buf;

  hash_buf.digest    = hcmalloc (hashconfig->dgst_size);
  hash_buf.salt      = NULL;
  hash_buf.esalt     = NULL;
  hash_buf.hook_salt = NULL;
  hash_buf.cracked   = 0;
  hash_buf.hash_info = NULL;
  hash_buf.pw_buf    = NULL;
  hash_buf.pw_len    = 0;

  if (hashconfig->is_salted == true)
  {
    hash_buf.salt = (salt_t *) hcmalloc (sizeof (salt_t));
  }

  if (hashconfig->esalt_size > 0)
  {
    hash_buf.esalt = hcmalloc (hashconfig->esalt_size);
  }

  if (hashconfig->hook_salt_size > 0)
  {
    hash_buf.hook_salt = hcmalloc (hashconfig->hook_salt_size);
  }

  // we only need these in a very specific situation: whenever --username or --dynamic-x is combined
  // with --show or --left we want to keep all hashes sorted within a nice structure

  pot_tree_entry_t  *all_hashes_tree  = NULL;
  pot_tree_entry_t  *tree_entry_cache = NULL;
  pot_hash_node_t   *tree_nodes_cache = NULL;
  pot_tree_entry_t **tree_entries     = NULL;

  u32 tree_entries_cnt = 0;

  if (hashconfig->potfile_keep_all_hashes == true)
  {
    // we need *at most* one entry for every hash
    // (if there are no hashes with the same keys (hash + salt), a counter example would be: same hash but different user name)
    tree_entry_cache = (pot_tree_entry_t *) hccalloc (hashes_cnt, sizeof (pot_tree_entry_t));

    // we need *always exactly* one linked list for every hash
    tree_nodes_cache = (pot_hash_node_t  *) hccalloc (hashes_cnt, sizeof (pot_hash_node_t));

    // the entries that made it into the tree, so that they can be walked afterwards without it

    tree_entries = (pot_tree_entry_t **) hccalloc (hashes_cnt, sizeof (pot_tree_entry_t *));

    for (u32 hash_pos = 0; hash_pos < hashes_cnt; hash_pos++)
    {
      // initialize the linked list node:
      // we always need to create a new one and add it, because we want to keep and later update all hashes:

      pot_hash_node_t *new_node = &tree_nodes_cache[hash_pos];

      new_node->hash_buf = &hashes_buf[hash_pos];
      new_node->next     = NULL;

      // initialize the entry:

      pot_tree_entry_t *new_entry = &tree_entry_cache[hash_pos];

      // note: the "key" (hash + salt) is indirectly accessible via the first nodes "hash_buf"

      new_entry->nodes      = new_node;
      // the hashconfig is needed here because we need to be able to check within the sort function if we also need
      // to sort by salt and we also need to have the correct order of dgst_pos0...dgst_pos3:
      new_entry->hashconfig = (hashconfig_t *) hashconfig; // "const hashconfig_t" gives a warning

      // the following function searches if the "key" is already present and if not inserts the new entry:

      void **found = (void **) tsearch (new_entry, (void **) &all_hashes_tree, sort_pot_tree_by_hash);

      pot_tree_entry_t *found_entry = (pot_tree_entry_t *) *found;

      // we now need to check these cases; tsearch () could return:
      // 1. NULL : if we have a memory allocation problem (not enough memory for the tree structure)
      // 2. found_entry == new_entry: if we successfully insert a new key (which was not present yet)
      // 3. found_entry != new_entry: if the key was already present

      // case 1: memory allocation error

      if (found_entry == NULL)
      {
        fprintf (stderr, "Error while allocating memory for the potfile search: %s\n", MSG_ENOMEM);

        return -1;
      }

      // case 2: this means it was a new insert (and the insert was successful)

      if (found_entry == new_entry)
      {
        // no updates to the linked list required (since it is the first one!)

        tree_entries[tree_entries_cnt++] = new_entry;
      }
      // case 3: if we have found an already existing entry
      else
      {
        new_node->next = found_entry->nodes;
      }

      // we always insert the new node at the very beginning
      // (or in other words: the head of the linked list always points to *this* new inserted node)

      found_entry->nodes = new_node;
    }
  }

  void *tmps = NULL;

  if (hashconfig->tmp_size > 0)
  {
    tmps = hcmalloc (hashconfig->tmp_size);
  }

  char *line_buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

  // An esalt or a hook salt can run to megabytes (BitLocker, 7-Zip, KeePass), and clearing it for
  // every line made a large potfile of some other hash type take hours to load. A decoder refuses such
  // a line before it writes either buffer, so both are cleared only after a line was accepted. A line
  // accepted on top of what a refused line left behind is decoded once more from cleared buffers, so
  // every accepted line is still decoded from zero.

  const bool has_salt_bufs = (hash_buf.esalt != NULL) || (hash_buf.hook_salt != NULL);

  bool salt_bufs_dirty   = false;
  bool salt_bufs_touched = false;

  int rc_threaded = 0;

  if (potfile_parse_threaded_ok (hashcat_ctx) == true) rc_threaded = potfile_parse_threaded (hashcat_ctx, &prefix, prefix_ok);

  while ((rc_threaded == 0) && (hc_feof (&potfile_ctx->fp) == 0))
  {
    size_t line_len = fgetl (&potfile_ctx->fp, line_buf, HCBUFSIZ_LARGE);

    if (line_len == 0) continue;

    char *last_separator = strrchr (line_buf, hashconfig->separator);

    if (last_separator == NULL) continue; // ??

    char *line_pw_buf = last_separator + 1;

    size_t line_pw_len = line_buf + line_len - line_pw_buf;

    char *line_hash_buf = line_buf;

    int line_hash_len = last_separator - line_buf;

    line_hash_buf[line_hash_len] = 0;

    if (line_hash_len == 0) continue;

    // One digest buffer serves every line, so a decoder that leaves part of it alone starts from
    // whatever the line before wrote. Only the four words at dgst_pos0 to dgst_pos3 are ever
    // compared, and no decoder in the tree writes one of those on one line and skips it on the next,
    // so today the bytes that survive are zero on both sides. That holds because of what the
    // decoders happen to do and not because of anything here, which is why the salt is cleared as
    // well.

    potfile_clear_digest_salt (&hash_buf, hashconfig);

    if (module_ctx->module_hash_decode_potfile != MODULE_DEFAULT)
    {
      if (module_ctx->module_potfile_custom_check != MODULE_DEFAULT)
      {
        potfile_clear_salt_bufs (&hash_buf, hashconfig);

        const int parser_status = module_ctx->module_hash_decode_potfile (hashconfig, hash_buf.digest, hash_buf.salt, hash_buf.esalt, hash_buf.hook_salt, hash_buf.hash_info, line_hash_buf, line_hash_len, tmps);

        if (parser_status != PARSER_OK) continue;

        for (u32 hashes_pos = 0; hashes_pos < hashes_cnt; hashes_pos++)
        {
          const bool cracked = module_ctx->module_potfile_custom_check (hashconfig, &hashes_buf[hashes_pos], &hash_buf, tmps);

          if (cracked == true)
          {
            potfile_update_hash (hashcat_ctx, &hashes_buf[hashes_pos], line_pw_buf, (u32) line_pw_len);
          }
        }

        continue;
      }

      // should be rejected?
      //const int parser_status = module_ctx->module_hash_decode_potfile (hashconfig, hash_buf.digest, hash_buf.salt, hash_buf.esalt, hash_buf.hook_salt, hash_buf.hash_info, line_hash_buf, line_hash_len, NULL);
      //if (parser_status != PARSER_OK) continue;
    }
    else
    {
      if (salt_bufs_dirty == true)
      {
        potfile_clear_salt_bufs (&hash_buf, hashconfig);

        salt_bufs_dirty   = false;
        salt_bufs_touched = false;
      }

      int parser_status = module_ctx->module_hash_decode (hashconfig, hash_buf.digest, hash_buf.salt, hash_buf.esalt, hash_buf.hook_salt, hash_buf.hash_info, line_hash_buf, line_hash_len);

      if ((parser_status == PARSER_OK) && (salt_bufs_touched == true))
      {
        potfile_clear_digest_salt (&hash_buf, hashconfig);
        potfile_clear_salt_bufs   (&hash_buf, hashconfig);

        parser_status = module_ctx->module_hash_decode (hashconfig, hash_buf.digest, hash_buf.salt, hash_buf.esalt, hash_buf.hook_salt, hash_buf.hash_info, line_hash_buf, line_hash_len);
      }

      salt_bufs_touched = has_salt_bufs;

      if (parser_status != PARSER_OK) continue;

      salt_bufs_dirty = has_salt_bufs;

      if (hashconfig->potfile_keep_all_hashes == true)
      {
        potfile_update_hashes (hashcat_ctx, &hash_buf, line_pw_buf, (u32) line_pw_len, all_hashes_tree);

        continue;
      }

      hash_t *search_buf = hashes_buf;
      u32     search_cnt = hashes_cnt;

      if (prefix_ok == true)
      {
        const u32 *digest = (const u32 *) hash_buf.digest;

        const u32 bucket = digest[prefix.word] >> (32 - POTFILE_PREFIX_BITS);

        search_buf = hashes_buf + prefix.bounds[bucket];
        search_cnt = prefix.bounds[bucket + 1] - prefix.bounds[bucket];
      }

      hash_t *found = (hash_t *) hc_bsearch_r (&hash_buf, search_buf, search_cnt, sizeof (hash_t), sort_by_hash, (void *) hashconfig);

      potfile_update_hash (hashcat_ctx, found, line_pw_buf, (u32) line_pw_len);
    }
  }

  hcfree (line_buf);

  if (hashconfig->tmp_size > 0)
  {
    hcfree (tmps);
  }

  if (prefix_ok == true) hcfree (prefix.bounds);

  // What a compressed potfile gave before it stopped decoding can end in half a line, and that half
  // would count as the password. The run stops instead, which also keeps it from cracking again what
  // the rest of the file holds.

  const bool damaged = (hc_ferror (&potfile_ctx->fp) != 0);

  if (damaged == true)
  {
    event_log_error (hashcat_ctx, "%s: The file could not be read to its end.", potfile_ctx->filename);

    status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_TASK);
  }

  if (rc_threaded == -1)
  {
    event_log_error (hashcat_ctx, "%s: %s", potfile_ctx->filename, MSG_ENOMEM);
  }

  potfile_read_close (hashcat_ctx);

  if (hashconfig->potfile_keep_all_hashes == true)
  {
    potfile_apply_hashes (hashcat_ctx, tree_entries, tree_entries_cnt);

    pot_tree_destroy (all_hashes_tree); // this could be slow (should we just skip it?)

    hcfree (tree_entries);
    hcfree (tree_nodes_cache);
    hcfree (tree_entry_cache);
  }

  if (hashconfig->esalt_size > 0)
  {
    hcfree (hash_buf.esalt);
  }

  if (hashconfig->hook_salt_size > 0)
  {
    hcfree (hash_buf.hook_salt);
  }

  if (hashconfig->is_salted == true)
  {
    hcfree (hash_buf.salt);
  }

  hcfree (hash_buf.digest);

  if (damaged == true) return -1;

  if (rc_threaded == -1) return -1;

  return 0;
}

// --dynamic-x: the tag goes back in front of the hash. What --show and --left reproduce is a line
// of John's, and John will not read it back without it. Nothing goes between the two, the tag ends
// with the $ that John writes before the hash.

static int potfile_dynamicx_prefix (const hashinfo_t *hash_info, u8 *out_buf)
{
  if (hash_info == NULL) return 0;

  const dynamicx_t *dynamicx = hash_info->dynamicx;

  if (dynamicx == NULL) return 0;
  if (dynamicx->dynamicx_buf == NULL) return 0;

  memcpy (out_buf, dynamicx->dynamicx_buf, dynamicx->dynamicx_len);

  return (int) dynamicx->dynamicx_len;
}

// The potfile holds each half of a split hash on a line of its own, and a half that needs it is in
// $HEX[] format there. The password is both halves together, so they are decoded before they are
// joined, and the password goes back into $HEX[] format only if it needs that as a whole.

static size_t potfile_decode_half (const hash_t *hash, u8 *out_buf, const size_t out_sz)
{
  const u8 *pw_buf = (const u8 *) hash->pw_buf;

  const size_t pw_len = (size_t) hash->pw_len;

  if (is_hexify (pw_buf, pw_len) == true)
  {
    const size_t out_len = exec_unhexify (pw_buf, pw_len, out_buf, out_sz);

    return out_len;
  }

  const size_t out_len = MIN (pw_len, out_sz);

  memcpy (out_buf, pw_buf, out_len);

  return out_len;
}

static int potfile_join_halves (const hashconfig_t *hashconfig, const hash_t *hash1, const hash_t *hash2, char *out_buf, const int out_sz)
{
  u8 plain_buf[32] = { 0 };

  size_t plain_len = potfile_decode_half (hash1, plain_buf, sizeof (plain_buf));

  if (hash2 != NULL) plain_len += potfile_decode_half (hash2, &plain_buf[plain_len], sizeof (plain_buf) - plain_len);

  const bool always_ascii = (hashconfig->opts_type & OPTS_TYPE_PT_ALWAYS_ASCII) ? true : false;

  int out_len = 0;

  if (need_hexify (plain_buf, plain_len, hashconfig->separator, always_ascii) == true)
  {
    out_len = hc_append_raw    (out_buf, out_len, out_sz, (const u8 *) "$HEX[", 5);
    out_len = hc_append_hexify (out_buf, out_len, out_sz, plain_buf, (int) plain_len);
    out_len = hc_append_chr    (out_buf, out_len, out_sz, ']');
  }
  else
  {
    out_len = hc_append_raw (out_buf, out_len, out_sz, plain_buf, (int) plain_len);
  }

  return out_len;
}

int potfile_handle_show (hashcat_ctx_t *hashcat_ctx)
{
  hashconfig_t  *hashconfig  = hashcat_ctx->hashconfig;
  hashes_t      *hashes      = hashcat_ctx->hashes;
  outfile_ctx_t *outfile_ctx = hashcat_ctx->outfile_ctx;
  potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

  u32     salts_cnt  = hashes->salts_cnt;
  salt_t *salts_buf  = hashes->salts_buf;

  hash_t *hashes_buf = hashes->hashes_buf;

  // outfile_write() has already written the line when an outfile is open, and both event handlers
  // return without reading anything in that case. Collecting, sorting and freeing the lines then
  // produces nothing, so skip the whole chain rather than only the allocation.

  const bool collect_lines = (outfile_ctx->fp.pfp == NULL);

  pot_orig_line_entry_t *final_buf = NULL;

  if (collect_lines == true)
  {
    final_buf = (pot_orig_line_entry_t *) hccalloc (hashes->hashes_cnt, sizeof (pot_orig_line_entry_t));
  }

  u32 final_cnt = 0;

  if (hashconfig->opts_type & OPTS_TYPE_HASH_SPLIT)
  {
    // this implementation will work for LM only
    // however, LM is the only hash support which splits the password into multiple hashes

    for (u32 salt_idx = 0; salt_idx < salts_cnt; salt_idx++)
    {
      salt_t *salt_buf = salts_buf + salt_idx;

      u32 digests_cnt = salt_buf->digests_cnt;

      for (u32 digest_idx = 0; digest_idx < digests_cnt; digest_idx++)
      {
        const u32 hashes_idx = salt_buf->digests_offset + digest_idx;

        u32 *digests_shown = hashes->digests_shown;

        hash_t *hash1 = &hashes_buf[hashes_idx];
        hash_t *hash2 = NULL;

        int split_neighbor = -1;

        // find out if at least one of the parts has been cracked

        if (hash1->hash_info->split->split_origin == SPLIT_ORIGIN_LEFT)
        {
          split_neighbor = hash1->hash_info->split->split_neighbor;

          hash2 = &hashes_buf[split_neighbor];

          if ((digests_shown[hashes_idx] == 0) && (digests_shown[split_neighbor] == 0)) continue;
        }
        else if (hash1->hash_info->split->split_origin == SPLIT_ORIGIN_NONE)
        {
          if (digests_shown[hashes_idx] == 0) continue;
        }
        else
        {
          // SPLIT_ORIGIN_RIGHT are not handled this way

          continue;
        }

        u8 *out_buf = potfile_ctx->out_buf;

        const int tag_len = potfile_dynamicx_prefix (hash1->hash_info, out_buf);

        int hash_len = hash_encode (hashcat_ctx->user_options, hashcat_ctx->hashconfig, hashcat_ctx->hashes, hashcat_ctx->module_ctx, (char *) out_buf + tag_len, HCBUFSIZ_LARGE - tag_len, salt_idx, digest_idx);

        if (hash2)
        {
          hash_len += hash_encode (hashcat_ctx->user_options, hashcat_ctx->hashconfig, hashcat_ctx->hashes, hashcat_ctx->module_ctx, (char *) out_buf + tag_len + hash_len, HCBUFSIZ_LARGE - tag_len - hash_len, salt_idx, split_neighbor);
        }

        const int out_len = dynamicx_encode ((char *) out_buf, hash1->hash_info, tag_len, hash_len, HCBUFSIZ_LARGE);

        out_buf[out_len] = 0;

        // user
        unsigned char *username = NULL;

        u32 user_len = 0;

        user_t *user = hash1->hash_info->user;

        if (user)
        {
          username = (unsigned char *) (user->user_name);

          user_len = user->user_len;

          username[user_len] = 0;
        }

        u8 *tmp_buf = potfile_ctx->tmp_buf;

        tmp_buf[0] = 0;

        // The two halves of a split hash are joined here. Next to a half that is not cracked, the other
        // half stays as the potfile has it, so that MASKED_PLAIN can be read. Both lengths come out of
        // the potfile and neither is clamped on the way in, so the appenders take only the room that is
        // left. A half hashcat wrote is at most 7 characters, 20 in $HEX[] format, and MASKED_PLAIN is
        // 10, so nothing legitimate is shortened.

        char mixed_buf[64] = { 0 };

        int mixed_len = 0;

        const bool left_cracked  = (digests_shown[hashes_idx] == 1);
        const bool right_cracked = (hash2 == NULL) || (digests_shown[split_neighbor] == 1);

        if ((left_cracked == true) && (right_cracked == true))
        {
          mixed_len = potfile_join_halves (hashconfig, hash1, hash2, mixed_buf, sizeof (mixed_buf));
        }
        else if (left_cracked == true)
        {
          mixed_len = hc_append_raw (mixed_buf, mixed_len, sizeof (mixed_buf), (const u8 *) hash1->pw_buf, (int) hash1->pw_len);
          mixed_len = hc_append_raw (mixed_buf, mixed_len, sizeof (mixed_buf), (const u8 *) MASKED_PLAIN, (int) strlen (MASKED_PLAIN));
        }
        else
        {
          mixed_len = hc_append_raw (mixed_buf, mixed_len, sizeof (mixed_buf), (const u8 *) MASKED_PLAIN, (int) strlen (MASKED_PLAIN));
          mixed_len = hc_append_raw (mixed_buf, mixed_len, sizeof (mixed_buf), (const u8 *) hash2->pw_buf, (int) hash2->pw_len);
        }

        const int tmp_len = outfile_write (hashcat_ctx, (char *) out_buf, out_len, (u8 *) mixed_buf, mixed_len, 0, username, user_len, true, (char *) tmp_buf);

        //EVENT_DATA (EVENT_POTFILE_HASH_SHOW, tmp_buf, tmp_len);

        if (collect_lines == false) continue;

        final_buf[final_cnt].hash_buf = (u8 *) hcmalloc (tmp_len);

        memcpy (final_buf[final_cnt].hash_buf, tmp_buf, tmp_len);

        final_buf[final_cnt].hash_len = tmp_len;

        final_buf[final_cnt].line_pos = hash1->orig_line_pos;

        final_cnt++;
      }
    }
  }
  else
  {
    for (u32 salt_idx = 0; salt_idx < salts_cnt; salt_idx++)
    {
      salt_t *salt_buf = salts_buf + salt_idx;

      u32 digests_cnt = salt_buf->digests_cnt;

      for (u32 digest_idx = 0; digest_idx < digests_cnt; digest_idx++)
      {
        const u32 hashes_idx = salt_buf->digests_offset + digest_idx;

        u32 *digests_shown = hashes->digests_shown;

        if (digests_shown[hashes_idx] == 0) continue;

        hash_t *hash = &hashes_buf[hashes_idx];

        u8 *out_buf = potfile_ctx->out_buf;

        const int tag_len = potfile_dynamicx_prefix (hash->hash_info, out_buf);

        const int hash_len = hash_encode (hashcat_ctx->user_options, hashcat_ctx->hashconfig, hashcat_ctx->hashes, hashcat_ctx->module_ctx, (char *) out_buf + tag_len, HCBUFSIZ_LARGE - tag_len, salt_idx, digest_idx);

        const int out_len = dynamicx_encode ((char *) out_buf, hash->hash_info, tag_len, hash_len, HCBUFSIZ_LARGE);

        out_buf[out_len] = 0;

        // user
        unsigned char *username = NULL;

        u32 user_len = 0;

        if (hash->hash_info != NULL)
        {
          user_t *user = hash->hash_info->user;

          if (user)
          {
            username = (unsigned char *) (user->user_name);

            user_len = user->user_len;

            username[user_len] = 0;
          }
        }

        u8 *tmp_buf = potfile_ctx->tmp_buf;

        tmp_buf[0] = 0;

        // special case for collider modes: we do not use the $HEX[] format within the hash itself
        // therefore we need to convert the $HEX[] password into hexadecimal (without "$HEX[" and "]")

        bool is_collider_hex_password = false;

        if (hashconfig->opts_type & OPTS_TYPE_PT_ALWAYS_HEXIFY)
        {
          if (is_hexify ((u8 *) hash->pw_buf, hash->pw_len) == true)
          {
            is_collider_hex_password = true;
          }
        }

        int tmp_len = 0;

        if (is_collider_hex_password == true)
        {
          u8 pass_unhexified[HCBUFSIZ_SMALL] = { 0 };

          const size_t pass_unhexified_len = exec_unhexify ((u8 *) hash->pw_buf, hash->pw_len, pass_unhexified, sizeof (pass_unhexified));

          tmp_len = outfile_write (hashcat_ctx, (char *) out_buf, out_len, pass_unhexified, (u32) pass_unhexified_len, 0, username, user_len, true, (char *) tmp_buf);
        }
        else
        {
          tmp_len = outfile_write (hashcat_ctx, (char *) out_buf, out_len, (u8 *) hash->pw_buf, hash->pw_len, 0, username, user_len, true, (char *) tmp_buf);
        }

        //EVENT_DATA (EVENT_POTFILE_HASH_SHOW, tmp_buf, tmp_len);

        if (collect_lines == false) continue;

        final_buf[final_cnt].hash_buf = (u8 *) hcmalloc (tmp_len);

        memcpy (final_buf[final_cnt].hash_buf, tmp_buf, tmp_len);

        final_buf[final_cnt].hash_len = tmp_len;

        final_buf[final_cnt].line_pos = hash->orig_line_pos;

        final_cnt++;
      }
    }
  }

  if (collect_lines == true)
  {
    qsort (final_buf, final_cnt, sizeof (pot_orig_line_entry_t), sort_pot_orig_line);

    for (u32 final_pos = 0; final_pos < final_cnt; final_pos++)
    {
      EVENT_DATA (EVENT_POTFILE_HASH_SHOW, final_buf[final_pos].hash_buf, final_buf[final_pos].hash_len);

      hcfree (final_buf[final_pos].hash_buf);
    }
  }

  hcfree (final_buf);

  return 0;
}

int potfile_handle_left (hashcat_ctx_t *hashcat_ctx)
{
  hashconfig_t  *hashconfig  = hashcat_ctx->hashconfig;
  hashes_t      *hashes      = hashcat_ctx->hashes;
  module_ctx_t  *module_ctx  = hashcat_ctx->module_ctx;
  outfile_ctx_t *outfile_ctx = hashcat_ctx->outfile_ctx;
  potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

  u32     salts_cnt  = hashes->salts_cnt;
  salt_t *salts_buf  = hashes->salts_buf;

  hash_t *hashes_buf = hashes->hashes_buf;

  // outfile_write() has already written the line when an outfile is open, and both event handlers
  // return without reading anything in that case. Collecting, sorting and freeing the lines then
  // produces nothing, so skip the whole chain rather than only the allocation.

  const bool collect_lines = (outfile_ctx->fp.pfp == NULL);

  pot_orig_line_entry_t *final_buf = NULL;

  if (collect_lines == true)
  {
    final_buf = (pot_orig_line_entry_t *) hccalloc (hashes->hashes_cnt, sizeof (pot_orig_line_entry_t));
  }

  u32 final_cnt = 0;

  if (hashconfig->opts_type & OPTS_TYPE_HASH_SPLIT)
  {
    // this implementation will work for LM only
    // however, LM is the only hash support which splits the password into multiple hashes

    for (u32 salt_idx = 0; salt_idx < salts_cnt; salt_idx++)
    {
      salt_t *salt_buf = salts_buf + salt_idx;

      u32 digests_cnt = salt_buf->digests_cnt;

      for (u32 digest_idx = 0; digest_idx < digests_cnt; digest_idx++)
      {
        const u32 hashes_idx = salt_buf->digests_offset + digest_idx;

        u32 *digests_shown = hashes->digests_shown;

        hash_t *hash1 = &hashes_buf[hashes_idx];
        hash_t *hash2 = NULL;

        int split_neighbor = -1;

        // find out if at least one of the parts has been cracked

        if (hash1->hash_info->split->split_origin == SPLIT_ORIGIN_LEFT)
        {
          split_neighbor = hash1->hash_info->split->split_neighbor;

          hash2 = &hashes_buf[split_neighbor];

          if ((digests_shown[hashes_idx] == 1) && (digests_shown[split_neighbor] == 1)) continue;
        }
        else if (hash1->hash_info->split->split_origin == SPLIT_ORIGIN_NONE)
        {
          if (digests_shown[hashes_idx] == 1) continue;
        }
        else
        {
          // SPLIT_ORIGIN_RIGHT are not handled this way

          continue;
        }

        u8 *out_buf = potfile_ctx->out_buf;

        const int tag_len = potfile_dynamicx_prefix (hash1->hash_info, out_buf);

        int hash_len = hash_encode (hashcat_ctx->user_options, hashcat_ctx->hashconfig, hashcat_ctx->hashes, hashcat_ctx->module_ctx, (char *) out_buf + tag_len, HCBUFSIZ_LARGE - tag_len, salt_idx, digest_idx);

        if (hash2)
        {
          hash_len += hash_encode (hashcat_ctx->user_options, hashcat_ctx->hashconfig, hashcat_ctx->hashes, hashcat_ctx->module_ctx, (char *) out_buf + tag_len + hash_len, HCBUFSIZ_LARGE - tag_len - hash_len, salt_idx, split_neighbor);
        }

        const int out_len = dynamicx_encode ((char *) out_buf, hash1->hash_info, tag_len, hash_len, HCBUFSIZ_LARGE);

        out_buf[out_len] = 0;

        // user
        unsigned char *username = NULL;

        u32 user_len = 0;

        user_t *user = hash1->hash_info->user;

        if (user)
        {
          username = (unsigned char *) (user->user_name);

          user_len = user->user_len;

          username[user_len] = 0;
        }

        u8 *tmp_buf = potfile_ctx->tmp_buf;

        tmp_buf[0] = 0;

        const int tmp_len = outfile_write (hashcat_ctx, (char *) out_buf, out_len, NULL, 0, 0, username, user_len, true, (char *) tmp_buf);

        //EVENT_DATA (EVENT_POTFILE_HASH_LEFT, tmp_buf, tmp_len);

        if (collect_lines == false) continue;

        final_buf[final_cnt].hash_buf = (u8 *) hcmalloc (tmp_len);

        memcpy (final_buf[final_cnt].hash_buf, tmp_buf, tmp_len);

        final_buf[final_cnt].hash_len = tmp_len;

        final_buf[final_cnt].line_pos = hash1->orig_line_pos;

        final_cnt++;
      }
    }
  }
  else
  {
    for (u32 salt_idx = 0; salt_idx < salts_cnt; salt_idx++)
    {
      salt_t *salt_buf = salts_buf + salt_idx;

      u32 digests_cnt = salt_buf->digests_cnt;

      for (u32 digest_idx = 0; digest_idx < digests_cnt; digest_idx++)
      {
        const u32 hashes_idx = salt_buf->digests_offset + digest_idx;

        u32 *digests_shown = hashes->digests_shown;

        if (digests_shown[hashes_idx] == 1) continue;

        hash_t *hash = &hashes_buf[hashes_idx];

        u8 *out_buf = potfile_ctx->out_buf;

        int out_len;

        if (module_ctx->module_hash_binary_save != MODULE_DEFAULT)
        {
          char *binary_buf = NULL;

          int binary_len = module_ctx->module_hash_binary_save (hashes, salt_idx, digest_idx, &binary_buf);

          if ((hashconfig->opts_type & OPTS_TYPE_BINARY_HASHFILE) == 0)
          {
            binary_len--; // no need for the newline
          }

          // A module that saved nothing returns 0, and the decrement above then leaves a negative
          // length. memcpy () takes a size_t, so it would arrive as SIZE_MAX. No module in the tree
          // returns 0 today, and out_buf[out_len] below would index out_buf[-1] just as happily.

          if (binary_len < 0) binary_len = 0;

          memcpy (out_buf, binary_buf, binary_len);

          out_len = binary_len;

          hcfree (binary_buf);
        }
        else
        {
          const int tag_len = potfile_dynamicx_prefix (hash->hash_info, out_buf);

          const int hash_len = hash_encode (hashcat_ctx->user_options, hashcat_ctx->hashconfig, hashcat_ctx->hashes, hashcat_ctx->module_ctx, (char *) out_buf + tag_len, HCBUFSIZ_LARGE - tag_len, salt_idx, digest_idx);

          out_len = dynamicx_encode ((char *) out_buf, hash->hash_info, tag_len, hash_len, HCBUFSIZ_LARGE);
        }

        out_buf[out_len] = 0;

        // user
        unsigned char *username = NULL;

        u32 user_len = 0;

        if (hash->hash_info != NULL)
        {
          user_t *user = hash->hash_info->user;

          if (user)
          {
            username = (unsigned char *) (user->user_name);

            user_len = user->user_len;

            username[user_len] = 0;
          }
        }

        const bool print_eol = (hashconfig->opts_type & OPTS_TYPE_BINARY_HASHFILE) == 0;

        u8 *tmp_buf = potfile_ctx->tmp_buf;

        tmp_buf[0] = 0;

        const int tmp_len = outfile_write (hashcat_ctx, (char *) out_buf, out_len, NULL, 0, 0, username, user_len, print_eol, (char *) tmp_buf);

        //EVENT_DATA (EVENT_POTFILE_HASH_LEFT, tmp_buf, tmp_len);

        if (collect_lines == false) continue;

        final_buf[final_cnt].hash_buf = (u8 *) hcmalloc (tmp_len);

        memcpy (final_buf[final_cnt].hash_buf, tmp_buf, tmp_len);

        final_buf[final_cnt].hash_len = tmp_len;

        final_buf[final_cnt].line_pos = hash->orig_line_pos;

        final_cnt++;
      }
    }
  }

  if (collect_lines == true)
  {
    qsort (final_buf, final_cnt, sizeof (pot_orig_line_entry_t), sort_pot_orig_line);

    for (u32 final_pos = 0; final_pos < final_cnt; final_pos++)
    {
      u8 *event_data = NULL;

      int event_len = 0;

      // add EOL after hash, but only if NOT binary:

      if ((hashconfig->opts_type & OPTS_TYPE_BINARY_HASHFILE) == 0)
      {
        u8 *eol_chars = (u8 *) EOL;

        int eol_len = (int) strlen (EOL);

        event_len = final_buf[final_pos].hash_len + eol_len;

        event_data = (u8 *) hcmalloc (event_len);

        memcpy (event_data, final_buf[final_pos].hash_buf, final_buf[final_pos].hash_len);

        // only difference (add EOL to the buffer):

        for (int i = 0, j = event_len - eol_len; i < eol_len; i++, j++)
        {
          event_data[j] = eol_chars[i];
        }
      }
      else
      {
        event_len = final_buf[final_pos].hash_len;

        event_data = (u8 *) hcmalloc (event_len);

        memcpy (event_data, final_buf[final_pos].hash_buf, final_buf[final_pos].hash_len);
      }

      EVENT_DATA (EVENT_POTFILE_HASH_LEFT, event_data, event_len);

      hcfree (event_data);

      hcfree (final_buf[final_pos].hash_buf);
    }
  }

  hcfree (final_buf);

  return 0;
}
