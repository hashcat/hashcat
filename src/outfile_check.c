/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "memory.h"
#include "event.h"
#include "filehandling.h"
#include "folder.h"
#include "hashes.h"
#include "shared.h"
#include "path.h"
#include "thread.h"
#include "status_rc.h"
#include "outfile_check.h"

static int sort_by_salt_buf (const void *v1, const void *v2, MAYBE_UNUSED void * v3)
{
  return sort_by_salt (v1, v2);
}

// out_info[].file_name points into these strings, so free them only together with out_info

static void outfile_files_free (char **out_files)
{
  if (out_files == NULL) return;

  for (u32 i = 0; out_files[i] != NULL; i++) hcfree (out_files[i]);

  hcfree (out_files);
}

static int outfile_remove (hashcat_ctx_t *hashcat_ctx, const bool once)
{
  // some hash-dependent constants

  hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  hashes_t       *hashes       = hashcat_ctx->hashes;
  module_ctx_t   *module_ctx   = hashcat_ctx->module_ctx;
  outcheck_ctx_t *outcheck_ctx = hashcat_ctx->outcheck_ctx;
  status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;
  user_options_t *user_options = hashcat_ctx->user_options;

  const size_t dgst_size = hashconfig->dgst_size;
  const bool   is_salted = hashconfig->is_salted;
  const char   separator = hashconfig->separator;

  salt_t    *salts_buf   = hashes->salts_buf;
  const u32  salts_cnt   = hashes->salts_cnt;

  char      *digests_buf = (char *) hashes->digests_buf;

  char *root_directory      = outcheck_ctx->root_directory;
  u32   outfile_check_timer = user_options->outfile_check_timer;

  // buffers
  hash_t hash_buf;

  hash_buf.digest    = hcmalloc (dgst_size);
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

  outfile_data_t *out_info = NULL;

  char **out_files = NULL;

  time_t folder_mtime = 0;

  int out_cnt = 0;

  u32 check_left = 1; // or outfile_check_timer if we want to check it after the --outfile-check-timer delay

  // A preflight pass runs before the attack exists, so it waits for nothing, does not ask whether
  // devices are running, and goes round exactly once. The body below leaves by continue in a dozen
  // places, so one pass is enforced at the top rather than at the bottom where those would skip it.

  bool first_pass = true;

  while (status_ctx->shutdown_inner == false)
  {
    if (once == true)
    {
      if (first_pass == false) break;

      first_pass = false;
    }
    else
    {
      // the loop body below counts iterations as seconds, so the cadence stays one second. Only the
      // waiting is broken up, and shutdown_inner_set () cuts a slice short, so a shutdown is noticed
      // at once. The monitor thread waits the same way, and this thread is joined beside it: leaving
      // it on a flat sleep put most of a second into every run's shutdown, whether or not
      // --outfile-check-dir was ever used, because this thread runs by default.

      for (u32 slice = 0; slice < 10; slice++)
      {
        if (status_ctx->shutdown_inner == true) break;

        shutdown_inner_sleep (hashcat_ctx, 100);
      }

      if (status_ctx->shutdown_inner == true) break;

      if (status_ctx->devices_status != STATUS_RUNNING) continue;

      check_left--;

      if (check_left != 0) continue;

      check_left = outfile_check_timer;
    }

    if (hc_path_exist (root_directory) == false) continue;

    const bool is_dir = hc_path_is_directory (root_directory);

    if (is_dir == false) continue;

    struct stat outfile_check_stat;

    if (stat (root_directory, &outfile_check_stat) == -1)
    {
      event_log_error (hashcat_ctx, "%s: %s", root_directory, strerror (errno));

      outfile_files_free (out_files);
      hcfree (out_info);

      return -1;
    }

    if (outfile_check_stat.st_mtime > folder_mtime)
    {
      char **out_files_new = scan_directory (root_directory);

      if (out_files_new == NULL)
      {
        event_log_error (hashcat_ctx, "%s: %s", root_directory, strerror (errno));

        outfile_files_free (out_files);
        hcfree (out_info);

        return -1;
      }

      int out_cnt_new = count_dictionaries (out_files_new);

      outfile_data_t *out_info_new = NULL;

      if (out_cnt_new > 0)
      {
        out_info_new = (outfile_data_t *) hccalloc (out_cnt_new, sizeof (outfile_data_t));

        for (int i = 0; i < out_cnt_new; i++)
        {
          out_info_new[i].file_name = out_files_new[i];

          // check if there are files that we have seen/checked before (and not changed)

          for (int j = 0; j < out_cnt; j++)
          {
            if (strcmp (out_info[j].file_name, out_info_new[i].file_name) != 0) continue;

            struct stat outfile_stat;

            if (stat (out_info_new[i].file_name, &outfile_stat) != 0) continue;

            if (outfile_stat.st_ctime != out_info[j].ctime) continue;

            out_info_new[i].ctime = out_info[j].ctime;
            out_info_new[i].seek  = out_info[j].seek;
          }
        }
      }

      hcfree (out_info);
      outfile_files_free (out_files);

      out_files = out_files_new;
      out_cnt   = out_cnt_new;
      out_info  = out_info_new;

      folder_mtime = outfile_check_stat.st_mtime;
    }

    // Only the preflight pass is announced. It holds up the start of the attack for as long as it
    // reads, and with a large directory that is a long pause with nothing on screen. The pass during
    // the attack has the status screen, and an empty directory is not worth a line.

    const bool announce = ((once == true) && (out_cnt > 0));

    if (announce == true) EVENT (EVENT_OUTCHECK_PREFLIGHT_PRE);

    outcheck_cracked_t cracked_pass;

    cracked_pass.digests = 0;
    cracked_pass.files   = 0;

    for (int j = 0; j < out_cnt; j++)
    {
      HCFILE fp;

      if (hc_fopen (&fp, out_info[j].file_name, "rb") == false) continue;

      struct stat outfile_stat;

      if (hc_fstat (&fp, &outfile_stat))
      {
        hc_fclose (&fp);

        continue;
      }

      if (outfile_stat.st_ctime > out_info[j].ctime)
      {
        out_info[j].ctime = outfile_stat.st_ctime;
        out_info[j].seek  = 0;
      }

      hc_fseek (&fp, out_info[j].seek, SEEK_SET);

      // one byte more than fgetl will ever fill, so the fake separator written after the line still
      // leaves room for a terminator

      char *line_buf = (char *) hcmalloc (HCBUFSIZ_LARGE + 1);

      u32 digests_file = 0;

      // large portion of the following code is the same as in potfile_remove_parse
      // maybe subject of a future optimization

      while (!hc_feof (&fp))
      {
        size_t line_len = fgetl (&fp, line_buf, HCBUFSIZ_LARGE);

        if (line_len == 0) continue;

        // this fake separator is used to enable loading outfiles without password

        line_buf[line_len] = separator;

        line_len++;

        // strrchr below walks to a terminator, and the separator has just taken the place where
        // fgetl left one. The buffer carries a spare byte for this.

        line_buf[line_len] = 0;

        for (int tries = 0; tries < PW_MAX; tries++)
        {
          char *last_separator = strrchr (line_buf, separator);

          if (last_separator == NULL) break;

          char *line_hash_buf = line_buf;

          int line_hash_len = last_separator - line_buf;

          line_hash_buf[line_hash_len] = 0;

          if (line_hash_len == 0) continue;

          if (hash_buf.salt)
          {
            memset (hash_buf.salt, 0, sizeof (salt_t));
          }

          if (hash_buf.esalt)
          {
            memset (hash_buf.esalt, 0, hashconfig->esalt_size);
          }

          if (hash_buf.hook_salt)
          {
            memset (hash_buf.hook_salt, 0, hashconfig->hook_salt_size);
          }

          int parser_status = module_ctx->module_hash_decode (hashconfig, hash_buf.digest, hash_buf.salt, hash_buf.esalt, hash_buf.hook_salt, hash_buf.hash_info, line_buf, line_hash_len);

          if (parser_status != PARSER_OK) continue;

          salt_t *salt_buf = salts_buf;

          if (is_salted == true)
          {
            salt_buf = (salt_t *) hc_bsearch_r (hash_buf.salt, salts_buf, salts_cnt, sizeof (salt_t), sort_by_salt_buf, (void *) hashconfig);
          }

          if (salt_buf == NULL) continue;

          const u32 salt_pos = salt_buf - salts_buf; // the offset from the start of the array (unit: sizeof (salt_t))

          if (hashes->salts_shown[salt_pos] == 1) break; // already marked as cracked (no action needed)

          u32 idx = salt_buf->digests_offset;

          bool cracked = false;

          if (hashconfig->outfile_check_nocomp == true)
          {
            cracked = true;
          }
          else
          {
            char *digests_buf_ptr = digests_buf + (salt_buf->digests_offset * dgst_size);
            u32   digests_buf_cnt = salt_buf->digests_cnt;

            char *digest_buf = (char *) hc_bsearch_r (hash_buf.digest, digests_buf_ptr, digests_buf_cnt, dgst_size, sort_by_digest_p0p1, (void *) hashconfig);

            if (digest_buf != NULL)
            {
              idx += (digest_buf - digests_buf_ptr) / dgst_size;

              if (hashes->digests_shown[idx] == 1) break;

              cracked = true;
            }
          }

          if (cracked == true)
          {
            hc_thread_mutex_lock (status_ctx->mux_display);

            if (hashes->digests_shown[idx] == 0)
            {
              hashes->digests_shown[idx] = 1;

              hashes->digests_done++;

              digests_file++;

              salt_buf->digests_done++;

              if (salt_buf->digests_done == salt_buf->digests_cnt)
              {
                hashes->salts_shown[salt_pos] = 1;

                hashes->salts_done++;

                if (hashes->salts_done == salts_cnt) mycracked (hashcat_ctx);
              }
            }

            hc_thread_mutex_unlock (status_ctx->mux_display);

            break;
          }

          if (status_ctx->shutdown_inner == true) break;
        }
      }

      hcfree (line_buf);

      if (digests_file > 0)
      {
        cracked_pass.digests += digests_file;
        cracked_pass.files   += 1;
      }

      out_info[j].seek = hc_ftell (&fp);

      hc_fclose (&fp);

      if (status_ctx->shutdown_inner == true) break;
    }

    if (announce == true) EVENT (EVENT_OUTCHECK_PREFLIGHT_POST);

    // The preflight count is printed on the startup screen. During the attack a removal would only
    // move the Recovered counter, so each pass that removes hashes prints a line for them.

    if ((once == false) && (cracked_pass.digests > 0)) EVENT_DATA (EVENT_OUTCHECK_CRACKED, &cracked_pass, sizeof (cracked_pass));
  }

  hcfree (hash_buf.esalt);
  hcfree (hash_buf.hook_salt);

  hcfree (hash_buf.salt);

  hcfree (hash_buf.digest);

  hcfree (out_info);

  outfile_files_free (out_files);

  return 0;
}

HC_THREAD_FUNC thread_outfile_remove (void *p)
{
  hashcat_ctx_t *hashcat_ctx = (hashcat_ctx_t *) p;

  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const outcheck_ctx_t *outcheck_ctx = hashcat_ctx->outcheck_ctx;

  if (hashconfig->outfile_check_disable == true) return 0;

  if (outcheck_ctx->enabled == false) return 0;

  // The checks end with the error, so the run ends with it too, as the preflight pass does.

  const int rc = outfile_remove (hashcat_ctx, false);

  if (rc == -1) status_abort_with_error (hashcat_ctx, RC_FINAL_ERROR_TASK);

  return 0;
}

// Compare the hashes we just loaded against results another run has already written, before any of
// the expensive setup happens. Bitmaps, the candidate source, kernel building, device buffers and
// autotune all come after this, and a list the directory already accounts for needs none of them.

int outcheck_preflight (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
        hashes_t       *hashes       = hashcat_ctx->hashes;
  const outcheck_ctx_t *outcheck_ctx = hashcat_ctx->outcheck_ctx;

  if (hashconfig->outfile_check_disable == true) return 0;

  if (outcheck_ctx->enabled == false) return 0;

  const u32 digests_done_before = hashes->digests_done;

  const int rc = outfile_remove (hashcat_ctx, true);

  hashes->digests_done_outcheck = hashes->digests_done - digests_done_before;

  return rc;
}

int outcheck_ctx_init (hashcat_ctx_t *hashcat_ctx)
{
  const folder_config_t *folder_config = hashcat_ctx->folder_config;
  const hashconfig_t    *hashconfig    = hashcat_ctx->hashconfig;
        outcheck_ctx_t  *outcheck_ctx  = hashcat_ctx->outcheck_ctx;
  const user_options_t  *user_options  = hashcat_ctx->user_options;

  outcheck_ctx->enabled = false;

  if (user_options->backend_info   > 0)    return 0;
  if (user_options->hash_info      > 0)    return 0;
  if (user_options->keyspace      == true) return 0;
  if (user_options->benchmark     == true) return 0;
  if (user_options->speed_only    == true) return 0;
  if (user_options->progress_only == true) return 0;
  if (user_options->identify      == true) return 0;

  if (hashconfig->outfile_check_disable == true) return 0;
  if (user_options->outfile_check_timer == 0)    return 0;

  if (user_options->outfile_check_dir == NULL)
  {
    hc_asprintf (&outcheck_ctx->root_directory, "%s/%s.%s", folder_config->session_dir, user_options->session, OUTFILES_DIR);
  }
  else
  {
    outcheck_ctx->root_directory = user_options->outfile_check_dir;
  }

  outcheck_ctx->enabled = true;

  if (hc_path_exist (outcheck_ctx->root_directory) == false)
  {
    if (hc_mkdir (outcheck_ctx->root_directory, 0700) == -1)
    {
      event_log_error (hashcat_ctx, "%s: %s", outcheck_ctx->root_directory, strerror (errno));

      return -1;
    }
  }

  return 0;
}

void outcheck_ctx_destroy (hashcat_ctx_t *hashcat_ctx)
{
  hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  outcheck_ctx_t *outcheck_ctx = hashcat_ctx->outcheck_ctx;
  user_options_t *user_options = hashcat_ctx->user_options;

  if (outcheck_ctx->enabled == false)            return;
  if (hashconfig->outfile_check_disable == true) return;

  if (rmdir (outcheck_ctx->root_directory) == -1)
  {
    if (errno == ENOENT)
    {
      // good, we can ignore
    }
    else if (errno == ENOTEMPTY)
    {
      // good, we can ignore
    }
    else
    {
      event_log_error (hashcat_ctx, "%s: %s", outcheck_ctx->root_directory, strerror (errno));

      //return -1;
    }
  }

  if (user_options->outfile_check_dir == NULL)
  {
    hcfree (outcheck_ctx->root_directory);
  }

  memset (outcheck_ctx, 0, sizeof (outcheck_ctx_t));
}
