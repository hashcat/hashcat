/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"

#include <stdio.h>
#include <stdlib.h>
#include <getopt.h>
#include <signal.h>

#include "types.h"
#include "user_options.h"
#include "module_options.h"
#include "usage.h"
#include "memory.h"
#include "hashcat.h"
#include "terminal.h"
#include "timer.h"
#include "thread.h"
#include "status.h"
#include "status_rc.h"
#include "shared.h"
#include "path.h"
#include "mpsp.h"
#include "system.h"
#include "dynloader.h"
#include "event.h"
#include "hwmon.h"

#ifdef WITH_BRAIN
#include "brain.h"
#endif

#if defined (__MINGW64__) || defined (__MINGW32__)
int _dowildcard = -1;
#endif

#if defined (_WIN)

// The console handle behind this stream, or INVALID_HANDLE_VALUE when the stream is not a console.
// GetConsoleMode () is what tells the two apart: _isatty () answers yes for any character device, a
// pipe included, and asking for STD_OUTPUT_HANDLE answers for stdout no matter which stream is being
// written.

static HANDLE main_log_console (FILE *fp)
{
  const int fd = _fileno (fp);

  if (fd < 0) return INVALID_HANDLE_VALUE;

  const HANDLE h = (HANDLE) _get_osfhandle (fd);

  if (h == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;

  DWORD mode;

  if (GetConsoleMode (h, &mode) == 0) return INVALID_HANDLE_VALUE;

  return h;
}

// Windows renders what a program writes to a console through the console output code page, which is
// not the process code page and is rarely UTF-8. Our messages are UTF-8, so any character outside
// that code page arrives as mojibake, and telling the user to run chcp 65001 first is a worse answer
// than writing the console the way it wants. WriteConsoleW takes UTF-16 and skips the code page
// entirely.
//
// Only a real console comes through here. Redirected output keeps its raw UTF-8 bytes, because that
// is what a script reading it expects, and candidate data must never be converted at all.
//
// Returns false and writes nothing when the message is not valid UTF-8, so the caller can fall back
// to the byte write it would have done anyway.

static bool main_log_console_write (HANDLE h, const char *buf, const int len)
{
  if (len <= 0) return true;

  const int wide_len = MultiByteToWideChar (CP_UTF8, MB_ERR_INVALID_CHARS, buf, len, NULL, 0);

  if (wide_len <= 0) return false;

  wchar_t *wide_buf = (wchar_t *) hcmalloc ((size_t) wide_len * sizeof (wchar_t));

  if (wide_buf == NULL) return false;

  if (MultiByteToWideChar (CP_UTF8, MB_ERR_INVALID_CHARS, buf, len, wide_buf, wide_len) != wide_len)
  {
    hcfree (wide_buf);

    return false;
  }

  bool ok = true;

  int off = 0;

  while (off < wide_len)
  {
    int chunk = MIN (wide_len - off, 16384);

    // a character outside the basic plane is two units, and half of one means nothing to the console

    if ((chunk < (wide_len - off)) && (wide_buf[off + chunk - 1] >= 0xd800) && (wide_buf[off + chunk - 1] <= 0xdbff)) chunk--;

    DWORD written = 0;

    if (WriteConsoleW (h, wide_buf + off, (DWORD) chunk, &written, NULL) == 0)
    {
      ok = false;

      break;
    }

    if (written == 0)
    {
      ok = false;

      break;
    }

    off += (int) written;
  }

  hcfree (wide_buf);

  return ok;
}

#endif

static void main_log_clear_line (MAYBE_UNUSED const size_t prev_len, MAYBE_UNUSED FILE *fp)
{
  if (!is_stdout_terminal ()) return;

  #if defined (_WIN)

  fputc ('\r', fp);

  for (size_t i = 0; i < prev_len; i++) fputc (' ', fp);

  fputc ('\r', fp);

  #else

  fputs ("\033[2K\r", fp);

  #endif
}

static void main_log (hashcat_ctx_t *hashcat_ctx, FILE *fp, const int loglevel)
{
  event_ctx_t *event_ctx = hashcat_ctx->event_ctx;

  const char  *msg_buf     = event_ctx->msg_buf;
  const size_t msg_len     = event_ctx->msg_len;
  const bool   msg_newline = event_ctx->msg_newline;

  // handle last_len

  const size_t prev_len = event_ctx->prev_len;

  if (prev_len) main_log_clear_line (prev_len, fp);

  if (msg_newline == true)
  {
    event_ctx->prev_len = 0;
  }
  else
  {
    event_ctx->prev_len = msg_len;
  }

  #if defined (_WIN)

  // the stream being written, which is stderr for an error, not whatever stdout happens to be

  HANDLE hConsole = main_log_console (fp);

  const bool is_console = (hConsole != INVALID_HANDLE_VALUE);

  int orig = 0;

  if (is_console == true)
  {
    CONSOLE_SCREEN_BUFFER_INFO con_info;

    if (GetConsoleScreenBufferInfo (hConsole, &con_info) != 0) orig = con_info.wAttributes;
  }
  #endif

  // color stuff pre
  #if defined (_WIN)
  if (is_console == true)
  #else
  if (is_stdout_terminal ())
  #endif
  {
  #if defined (_WIN)
    switch (loglevel)
    {
      case LOGLEVEL_INFO:
        break;
      case LOGLEVEL_WARNING: SetConsoleTextAttribute (hConsole, 6);
        break;
      case LOGLEVEL_ERROR:   SetConsoleTextAttribute (hConsole, FOREGROUND_RED | FOREGROUND_INTENSITY);
        break;
      case LOGLEVEL_ADVICE:  SetConsoleTextAttribute (hConsole, 6);
        break;
    }

  #else
    switch (loglevel)
    {
      case LOGLEVEL_INFO:                                   break;
      case LOGLEVEL_WARNING: fwrite ("\033[33m", 5, 1, fp); break;
      case LOGLEVEL_ERROR:   fwrite ("\033[31m", 5, 1, fp); break;
      case LOGLEVEL_ADVICE:  fwrite ("\033[33m", 5, 1, fp); break;
    }
  #endif
  }

  // finally, print

  #if defined (_WIN)

  bool printed = false;

  if (is_console == true)
  {
    // the clear line above and the colour calls go through two different paths to the same console,
    // one buffered by the C runtime and one not, so the stream has to be drained before this writes

    fflush (fp);

    printed = main_log_console_write (hConsole, msg_buf, (int) msg_len);
  }

  if (printed == false) fwrite (msg_buf, msg_len, 1, fp);

  #else

  fwrite (msg_buf, msg_len, 1, fp);

  #endif

  // color stuff post
  #if defined (_WIN)
  if (is_console == true)
  #else
  if (is_stdout_terminal ())
  #endif
  {
  #if defined (_WIN)
    switch (loglevel)
    {
      case LOGLEVEL_INFO:                                              break;
      case LOGLEVEL_WARNING: SetConsoleTextAttribute (hConsole, orig); break;
      case LOGLEVEL_ERROR:   SetConsoleTextAttribute (hConsole, orig); break;
      case LOGLEVEL_ADVICE:  SetConsoleTextAttribute (hConsole, orig); break;
    }
  #else
    switch (loglevel)
    {
      case LOGLEVEL_INFO:                                  break;
      case LOGLEVEL_WARNING: fwrite ("\033[0m", 4, 1, fp); break;
      case LOGLEVEL_ERROR:   fwrite ("\033[0m", 4, 1, fp); break;
      case LOGLEVEL_ADVICE:  fwrite ("\033[0m", 4, 1, fp); break;
    }
  #endif
  }

  // eventual newline

  if (msg_newline == true)
  {
    fwrite (EOL, strlen (EOL), 1, fp);

    // on error, add another newline

    if (loglevel == LOGLEVEL_ERROR)
    {
      fwrite (EOL, strlen (EOL), 1, fp);
    }
  }

  fflush (fp);
}

static void main_log_advice (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->advice == false) return;

  main_log (hashcat_ctx, stdout, LOGLEVEL_ADVICE);
}

// under --stdout the candidate stream owns stdout, so a diagnostic written there would land in
// the middle of the candidates and be read back as one

static void main_log_info (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  main_log (hashcat_ctx, (user_options->stdout_flag == true) ? stderr : stdout, LOGLEVEL_INFO);
}

static void main_log_warning (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  main_log (hashcat_ctx, (user_options->stdout_flag == true) ? stderr : stdout, LOGLEVEL_WARNING);
}

static void main_log_error (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  main_log (hashcat_ctx, stderr, LOGLEVEL_ERROR);
}

// One line that says who has to act, under the error that says what went wrong. It is for a person at
// a terminal. A wrapper reads the exit code, and to one reading stderr the line would be a second
// error, or a write to a pipe it has already closed after the first.

static void main_error_banner (hashcat_ctx_t *hashcat_ctx, const int rc_final, const bool quiet)
{
  if (quiet == true) return;

  if (is_stderr_terminal () == false) return;

  const char *what = NULL;

  // -5, -10 and -11 can come from kernel or module bugs, so they get no label.

  switch (rc_final)
  {
    case RC_FINAL_ERROR_COMMAND:      what = "attack command (flags)"; break;
    case RC_FINAL_ERROR_TASK:         what = "task";                   break;
    case RC_FINAL_ERROR_BRIDGE:       what = "bridge (plugin)";        break;
    case RC_FINAL_ERROR_RUNTIME_SKIP:
    case RC_FINAL_ERROR_MEMORY_HIT:
    case RC_FINAL_ERROR_KERNELCREATE:
    case RC_FINAL_ERROR_EXTRA_SIZE:
    case RC_FINAL_ERROR_MIXED:        what = "backend";                break;
  }

  if (what == NULL) return;

  // what was written to stdout before belongs above this line

  fflush (stdout);

  event_log_error (hashcat_ctx, "The cause is in the %s.", what);
}

static void main_outerloop_starting (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  hashcat_user_t *hashcat_user = hashcat_ctx->hashcat_user;
  status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;

  /**
   * keypress thread
   */

  hashcat_user->outer_threads_cnt = 0;

  hashcat_user->outer_threads = (hc_thread_t *) hccalloc (2, sizeof (hc_thread_t)); if (hashcat_user->outer_threads == NULL) return;

  status_ctx->shutdown_outer = false;

  if (user_options->backend_info  > 0)    return;
  if (user_options->hash_info     > 0)    return;

  if (user_options->keyspace     == true) return;
  if (user_options->stdout_flag  == true) return;
  if (user_options->speed_only   == true) return;
  if (user_options->identify     == true) return;

  // Key presses come from a terminal. Anything else on stdin is data the attack does not read, and a
  // 'c' or a 'q' in a redirected wordlist would stop the run.

  if (is_stdin_terminal () == false) return;

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    // see thread_keypress() how to access status information

    // only a thread that actually started goes into the count the wait later walks

    if (hc_thread_create_ok (hashcat_user->outer_threads[hashcat_user->outer_threads_cnt], thread_keypress, hashcat_ctx) == true)
    {
      hashcat_user->outer_threads_cnt++;
    }
    else
    {
      event_log_warning (hashcat_ctx, "Could not start the keypress thread, interactive commands are unavailable.");
      event_log_warning (hashcat_ctx, NULL);
    }
  }
}

static void main_outerloop_finished (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  hashcat_user_t *hashcat_user = hashcat_ctx->hashcat_user;
  status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;

  // we should never stop hashcat with STATUS_INIT:
  // keypress thread blocks on STATUS_INIT forever!

  if (status_ctx->devices_status == STATUS_INIT)
  {
    status_ctx->devices_status = STATUS_ERROR;
  }

  // wait for outer threads

  status_ctx->shutdown_outer = true;

  for (int thread_idx = 0; thread_idx < hashcat_user->outer_threads_cnt; thread_idx++)
  {
    hc_thread_wait (1, &hashcat_user->outer_threads[thread_idx]);
  }

  hcfree (hashcat_user->outer_threads);

  hashcat_user->outer_threads_cnt = 0;
}

static void main_clear_event_line (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, NULL);
}

static volatile sig_atomic_t sigterm_received = 0;

static void main_cracker_starting (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (sigterm_received == 1) hashcat_session_quit (hashcat_ctx);

  if (user_options->quiet == true) return;

  // Tell the user we're about to start

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    if ((user_options->quiet == false) && (user_options->speed_only == false))
    {
      event_log_info_nn (hashcat_ctx, NULL);

      clear_prompt (hashcat_ctx);

      send_prompt (hashcat_ctx);
    }
  }
  else if (user_options_extra->wordlist_mode == WL_MODE_STDIN)
  {
    event_log_info (hashcat_ctx, "Starting attack in stdin mode");
    event_log_info (hashcat_ctx, NULL);
  }
}

static void main_cracker_finished (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const hashes_t             *hashes             = hashcat_ctx->hashes;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options->backend_info  > 0)    return;
  if (user_options->hash_info     > 0)    return;

  if (user_options->keyspace     == true) return;
  if (user_options->stdout_flag  == true) return;

  // if we had a prompt, clear it

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    if ((user_options->speed_only == false) && (user_options->quiet == false))
    {
      clear_prompt (hashcat_ctx);
    }
  }

  // print final status

  if (user_options->benchmark == true)
  {
    status_benchmark (hashcat_ctx);

    if (user_options->machine_readable == false)
    {
      event_log_info (hashcat_ctx, NULL);
    }
  }
  else if (user_options->progress_only == true)
  {
    status_progress (hashcat_ctx);

    if (user_options->machine_readable == false)
    {
      event_log_info (hashcat_ctx, NULL);
    }
  }
  else if (user_options->speed_only == true)
  {
    status_speed (hashcat_ctx);

    if (user_options->machine_readable == false)
    {
      event_log_info (hashcat_ctx, NULL);
    }
  }
  else if (user_options->machine_readable == true)
  {
    status_display (hashcat_ctx);
  }
  else if (user_options->status == true)
  {
    status_display (hashcat_ctx);
  }
  else if (user_options->status_json == true)
  {
    status_display (hashcat_ctx);
  }
  else
  {
    if (user_options->quiet == false)
    {
      if (hashes->digests_saved != hashes->digests_done) event_log_info (hashcat_ctx, NULL);

      status_display (hashcat_ctx);

      event_log_info (hashcat_ctx, NULL);
    }
  }
}

static void main_cracker_hash_cracked (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  outfile_ctx_t         *outfile_ctx        = hashcat_ctx->outfile_ctx;
  status_ctx_t          *status_ctx         = hashcat_ctx->status_ctx;
  user_options_t        *user_options       = hashcat_ctx->user_options;
  user_options_extra_t  *user_options_extra = hashcat_ctx->user_options_extra;

  if (outfile_ctx->fp.pfp != NULL) return; // cracked hash was not written to an outfile

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    if (outfile_ctx->filename == NULL) if (user_options->quiet == false) clear_prompt (hashcat_ctx);
  }

  // color option for cracked hashes
  if (user_options->color_cracked == true && is_stdout_terminal()) fputs("\033[0;36m", stdout);
  fwrite (buf, len,          1, stdout);
  if (user_options->color_cracked == true && is_stdout_terminal()) fwrite("\033[0m", 4, 1, stdout);
  fwrite (EOL, strlen (EOL), 1, stdout);

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    if (status_ctx->devices_status != STATUS_CRACKED)
    {
      if (outfile_ctx->filename == NULL) if (user_options->quiet == false) send_prompt (hashcat_ctx);
    }
  }
}

static void main_calculated_words_base (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->keyspace == false) return;
  if (user_options->total_candidates == true) return;

  // --lookup turns itself into --keyspace to get the queue sized round by round, and then answers a
  // different question. The keyspace is not what was asked for.

  if (user_options->lookup != NULL) return;

  char dec_buf[U128_DEC_SIZE];

  if (user_options->json == true)
  {
    event_log_info (hashcat_ctx, "{ \"keyspace\": %s }", u128_to_dec (dec_buf, status_ctx->words_base));
  }
  else
  {
    event_log_info (hashcat_ctx, "%s", u128_to_dec (dec_buf, status_ctx->words_base));
  }
}

static void main_calculated_words_cnt (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->keyspace == false) return;
  if (user_options->total_candidates == false) return;

  char dec_buf[U128_DEC_SIZE];

  if (user_options->json == true)
  {
    event_log_info (hashcat_ctx, "{ \"total_candidates\": %s }", u128_to_dec (dec_buf, status_ctx->words_cnt));
  }
  else
  {
    event_log_info (hashcat_ctx, "%s", u128_to_dec (dec_buf, status_ctx->words_cnt));
  }
}

static void main_potfile_remove_parse_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Comparing hashes with potfile entries. Please be patient...");
}

static void main_potfile_remove_parse_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Compared hashes with potfile entries");
}

static void main_outcheck_preflight_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Comparing hashes with outfile check directory. Please be patient...");
}

static void main_outcheck_preflight_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Compared hashes with outfile check directory");
}

static void main_outcheck_cracked (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options->quiet == true) return;

  const outcheck_cracked_t *cracked = (const outcheck_cracked_t *) buf;

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    clear_prompt (hashcat_ctx);
  }

  event_log_info (hashcat_ctx, "Removed %u %s found in %u %s in the outfile check directory.",
    cracked->digests, (cracked->digests == 1) ? "hash" : "hashes",
    cracked->files,   (cracked->files   == 1) ? "file" : "files");

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    send_prompt (hashcat_ctx);
  }
}

static void main_rulesfiles_parse_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Loading rules. Please be patient...");
}

static void main_rulesfiles_parse_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Loading rules finished");
}

static void main_potfile_hash_show (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  outfile_ctx_t *outfile_ctx = hashcat_ctx->outfile_ctx;

  if (outfile_ctx->fp.pfp != NULL) return; // cracked hash was not written to an outfile

  fwrite (buf, len,          1, stdout);
  fwrite (EOL, strlen (EOL), 1, stdout);
}

static void main_potfile_hash_left (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  outfile_ctx_t *outfile_ctx = hashcat_ctx->outfile_ctx;

  if (outfile_ctx->fp.pfp != NULL) return; // cracked hash was not written to an outfile

  fwrite (buf, len, 1, stdout);
}

static void main_potfile_num_cracked (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;
  hashes_t             *hashes       = hashcat_ctx->hashes;

  if (user_options->quiet == true) return;

  if (hashes->digests_done_zero == 1)
  {
    event_log_info (hashcat_ctx, "INFO: Removed hash found as empty hash.");
    event_log_info (hashcat_ctx, NULL);
  }
  else if (hashes->digests_done_zero > 1)
  {
    event_log_info (hashcat_ctx, "INFO: Removed %d hashes found as empty hashes.", hashes->digests_done_zero);
    event_log_info (hashcat_ctx, NULL);
  }

  if (hashes->digests_done_pot == 1)
  {
    event_log_info (hashcat_ctx, "INFO: Removed hash found as potfile entry.");
    event_log_info (hashcat_ctx, NULL);
  }
  else if (hashes->digests_done_pot > 1)
  {
    event_log_info (hashcat_ctx, "INFO: Removed %d hashes found as potfile entries.", hashes->digests_done_pot);
    event_log_info (hashcat_ctx, NULL);
  }

  if (hashes->digests_done_outcheck == 1)
  {
    event_log_info (hashcat_ctx, "INFO: Removed hash found in the outfile check directory.");
    event_log_info (hashcat_ctx, NULL);
  }
  else if (hashes->digests_done_outcheck > 1)
  {
    event_log_info (hashcat_ctx, "INFO: Removed %d hashes found in the outfile check directory.", hashes->digests_done_outcheck);
    event_log_info (hashcat_ctx, NULL);
  }

  // Where a crack ends up is a frequent question from new users, and the path depends on the profile
  // folder and --potfile-path, so it belongs with what the lines above say the potfile already held.
  // A benchmark and a speed or progress run crack nothing, and where the hash mode or the attack
  // mode turns the potfile off the main screen has said so already. potfile_ctx is not the place to
  // ask about the hash mode: potfile_init () runs before hashconfig_init (), so its enabled flag
  // answers true for a mode that writes no potfile at all.

  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  const bool cracks_nothing = (user_options->benchmark == true) || (user_options->speed_only == true) || (user_options->progress_only == true);

  const bool said_above = (hashconfig->potfile_disable == true) || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION);

  if ((cracks_nothing == false) && (said_above == false))
  {
    const potfile_ctx_t *potfile_ctx = hashcat_ctx->potfile_ctx;

    if (potfile_ctx->enabled == true)
    {
      event_log_advice (hashcat_ctx, "Cracked hashes are saved to the potfile %s", potfile_ctx->filename);
    }
    else
    {
      event_log_advice (hashcat_ctx, "Cracked hashes are not saved to a potfile in this run.");
    }

    event_log_advice (hashcat_ctx, NULL);
  }
}

static void main_potfile_all_cracked (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info (hashcat_ctx, "INFO: All hashes found as potfile and/or empty entries! Use --show to display them.");
  event_log_info (hashcat_ctx, "      For more information, see https://hashcat.net/faq/potfile");
  event_log_info (hashcat_ctx, NULL);
}

static void main_outerloop_mainscreen (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const bitmap_ctx_t   *bitmap_ctx   = hashcat_ctx->bitmap_ctx;
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const hashes_t       *hashes       = hashcat_ctx->hashes;
  const hwmon_ctx_t    *hwmon_ctx    = hashcat_ctx->hwmon_ctx;
  const module_ctx_t   *module_ctx   = hashcat_ctx->module_ctx;
  const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  /**
   * In benchmark-mode, inform user which algorithm is checked
   */

  if (user_options->benchmark == true)
  {
    if ((user_options->machine_readable == false) && (user_options->benchmark_json == false))
    {
      char buf[HCBUFSIZ_TINY] = { 0 };

      // a mode with both kernels gives two different numbers, so the row has to say which kernel
      // produced the one below it

      const bool optimized_kernel = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL) != 0;

      const char *kernel_name = (optimized_kernel == true) ? "optimized" : "pure";

      size_t len = 0;

      if (module_ctx->module_benchmark_cost != MODULE_DEFAULT)
      {
        // A mode whose cost is not one iteration count, such as argon2 with its m, t and p, spells
        // out its own parameters here in place of the Iterations readout.

        char cost[HCBUFSIZ_TINY] = { 0 };

        module_ctx->module_benchmark_cost (hashconfig, &hashes[0].salts_buf[0], hashes[0].esalts_buf, cost, sizeof (cost));

        len = snprintf (buf, sizeof (buf), "* Hash-Mode %d (%s) [%s] [Kernel: %s]", hashconfig->hash_mode, hashconfig->hash_name, cost, kernel_name);
      }
      else if ((hashconfig->attack_exec == ATTACK_EXEC_OUTSIDE_KERNEL) && (hashconfig->is_salted == true))
      {
        len = snprintf (buf, sizeof (buf), "* Hash-Mode %d (%s) [Iterations: %d] [Kernel: %s]", hashconfig->hash_mode, hashconfig->hash_name, hashes[0].salts_buf[0].salt_iter, kernel_name);
      }
      else
      {
        len = snprintf (buf, sizeof (buf), "* Hash-Mode %d (%s) [Kernel: %s]", hashconfig->hash_mode, hashconfig->hash_name, kernel_name);
      }

      char line[HCBUFSIZ_TINY] = { 0 };

      memset (line, '-', len);

      line[len] = 0;

      event_log_info (hashcat_ctx, "%s", line);
      event_log_info (hashcat_ctx, "%s", buf);
      event_log_info (hashcat_ctx, "%s", line);
      event_log_info (hashcat_ctx, NULL);
    }
  }

  if (user_options->quiet == true) return;

  event_log_info (hashcat_ctx, "Hashes: %u digests; %u unique digests, %u unique salts", hashes->hashes_cnt_orig, hashes->digests_cnt, hashes->salts_cnt);

  if (hashes->combined_salts_cnt > 0)
  {
    const char *with = (hashes->combined_salts_cnt == 1) ? "it" : "them";

    char salt_lens[32];
    char pw_lens[32];

    if (hashes->combined_salt_len_min == hashes->combined_salt_len_max) snprintf (salt_lens, sizeof (salt_lens), "%u", hashes->combined_salt_len_max);
    else snprintf (salt_lens, sizeof (salt_lens), "%u to %u", hashes->combined_salt_len_min, hashes->combined_salt_len_max);

    if (hashes->combined_pw_len_min == hashes->combined_pw_len_max) snprintf (pw_lens, sizeof (pw_lens), "%u", hashes->combined_pw_len_max);
    else snprintf (pw_lens, sizeof (pw_lens), "%u to %u", hashes->combined_pw_len_min, hashes->combined_pw_len_max);

    event_log_info (hashcat_ctx, "Salts: %s bytes of the shared buffer, the kernel cracks passwords up to %s bytes long with %s", salt_lens, pw_lens, with);
  }

  event_log_info (hashcat_ctx, "Bitmaps: %u bits, %u entries, 0x%08x mask, %u bytes", bitmap_ctx->bitmap_bits, bitmap_ctx->bitmap_nums, bitmap_ctx->bitmap_mask, bitmap_ctx->bitmap_size);

  if ((user_options->attack_mode == ATTACK_MODE_STRAIGHT) || (user_options->attack_mode == ATTACK_MODE_GENERIC) || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION))
  {
    event_log_info (hashcat_ctx, "Rules: %u", straight_ctx->kernel_rules_cnt);
  }

  if (user_options->quiet == false) event_log_info (hashcat_ctx, NULL);

  if (hashconfig->opti_type)
  {
    event_log_info (hashcat_ctx, "Optimizers applied:");

    for (u32 i = 0; i < 32; i++)
    {
      const u32 opti_bit = 1U << i;

      if (hashconfig->opti_type & opti_bit) event_log_info (hashcat_ctx, "* %s", stroptitype (opti_bit));
    }
  }

  event_log_info (hashcat_ctx, NULL);

  if ((hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL) == 0)
  {
    if (hashconfig->has_optimized_kernel == true)
    {
      event_log_advice (hashcat_ctx, "ATTENTION! Pure (unoptimized) backend kernels selected.");
      event_log_advice (hashcat_ctx, "Pure kernels can crack longer passwords, but drastically reduce performance.");
      event_log_advice (hashcat_ctx, "If you want to switch to optimized kernels, append -O to your commandline.");
      event_log_advice (hashcat_ctx, "See the above message to find out about the exact limits.");
      event_log_advice (hashcat_ctx, NULL);
    }
  }

  if (hashes->combined_salts_short > 0)
  {
    event_log_advice (hashcat_ctx, "ATTENTION! Password and salt share a buffer in this kernel.");
    event_log_advice (hashcat_ctx, "%u of %u salts leave less room than the maximum password length of %u.", hashes->combined_salts_short, hashes->combined_salts_cnt, hashconfig->pw_max);
    event_log_advice (hashcat_ctx, "The longest one leaves %u, so longer candidates cannot crack its hashes.", hashes->combined_pw_len_min);

    // A mode with a recipe runs the recipe's pure kernels without -O, which has_pure_kernel does not
    // count because it probes for the mode's own.

    const bool pure_available = (hashconfig->has_pure_kernel == true) || (module_ctx->module_hash_recipe != MODULE_DEFAULT);

    if (pure_available == true)
    {
      event_log_advice (hashcat_ctx, "Remove -O to lift this limit, the pure kernel has none.");
    }
    else
    {
      event_log_advice (hashcat_ctx, "This hash-mode has no pure kernel without this limit.");
    }

    event_log_advice (hashcat_ctx, NULL);
  }

  if (mask_is_feed (user_options) == true)
  {
    event_log_advice (hashcat_ctx, "ATTENTION! The mask is being generated on the host.");
    event_log_advice (hashcat_ctx, "No kernel both walks a mask and applies a rule, so a mask attack given rules builds");
    event_log_advice (hashcat_ctx, "its candidates on the host and the rules amplify them on the device.");
    event_log_advice (hashcat_ctx, "A slow hash barely notices. A fast hash with a small ruleset loses most of its speed,");
    event_log_advice (hashcat_ctx, "and a larger ruleset wins some of it back by asking more of each candidate.");
    event_log_advice (hashcat_ctx, NULL);
  }

  if (user_options->keep_guessing == true)
  {
    event_log_advice (hashcat_ctx, "ATTENTION! --keep-guessing mode is enabled.");
    event_log_advice (hashcat_ctx, "This tells hashcat to continue attacking all target hashes until exhaustion.");
    event_log_advice (hashcat_ctx, "hashcat will NOT check for or remove targets present in the potfile, and");
    event_log_advice (hashcat_ctx, "will add ALL plains/collisions found, even duplicates, to the potfile.");
    event_log_advice (hashcat_ctx, NULL);
  }

  if (hashconfig->potfile_disable == true && user_options->attack_mode != ATTACK_MODE_ASSOCIATION)
  {
    event_log_advice (hashcat_ctx, "ATTENTION! Potfile storage is disabled for this hash mode.");
    event_log_advice (hashcat_ctx, "Passwords cracked during this session will NOT be stored to the potfile.");

    if(user_options->outfile_chgd == false)
    {
      event_log_advice (hashcat_ctx, "Consider using -o to save cracked passwords.");
    }

    event_log_advice (hashcat_ctx, NULL);
  }

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
  {
    event_log_advice (hashcat_ctx, "ATTENTION! Potfile read/write is disabled for this attack mode.");
    event_log_advice (hashcat_ctx, "Passwords cracked during this session will NOT be stored to the potfile.");

    if(user_options->outfile_chgd == false)
    {
      event_log_advice (hashcat_ctx, "Consider using -o to save cracked passwords.");
    }

    event_log_advice (hashcat_ctx, NULL);
  }

  // What this attack tries is not what the hash file literally holds, and the two ways it differs are
  // both surprising enough to be worth saying once at the start. A password that never appears in the
  // file reads as a wrong answer, and the same line behaving differently on its own than it does inside
  // a large list reads as a bug.

  if (user_options_extra->association_autosplit == true)
  {
    event_log_advice (hashcat_ctx, "This attack guesses from what hashcat knows about each hash: the account name in front of");
    event_log_advice (hashcat_ctx, "it, cut into words, and whatever the hash mode itself can tell, such as a network name.");
    event_log_advice (hashcat_ctx, "Those words are then run through a rule list, one hash at a time.");
    event_log_advice (hashcat_ctx, "A cracked password therefore need not appear in the file. Say phases=rules,pcfg to carry");
    event_log_advice (hashcat_ctx, "on into a grammar afterwards, which does not run out.");

    event_log_advice (hashcat_ctx, NULL);
  }
  /**
   * Watchdog and Temperature balance
   */

  if (hwmon_ctx->enabled == false)
  {
    event_log_info (hashcat_ctx, "Watchdog: Hardware monitoring interface not found on your system.");
  }

  hm_temperature_abort_banner (hashcat_ctx);

  event_log_info (hashcat_ctx, NULL);
}

static void main_backend_session_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Initializing device kernels and memory. Please be patient...");
}

static void main_backend_session_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Initialized device kernels and memory");
}

static void main_backend_session_hostmem (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  const u64 *hostmem = (const u64 *) buf;

  u64 free_memory = 0;

  if (get_free_memory (&free_memory) == false)
  {
    event_log_info (hashcat_ctx, "Host memory allocated for this attack: %" PRIu64 " MB", *hostmem / (1024 * 1024));
  }
  else
  {
    event_log_info (hashcat_ctx, "Host memory allocated for this attack: %" PRIu64 " MB (%" PRIu64 " MB free)", *hostmem / (1024 * 1024), free_memory / (1024 * 1024));
  }

  event_log_info (hashcat_ctx, NULL);
}

static void main_backend_device_init_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  const u32 *device_id = (const u32 *) buf;

  event_log_info_nn (hashcat_ctx, "Initializing backend runtime for device #%u. Please be patient...", *device_id + 1);
}

static void main_backend_device_init_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  const u32 *device_id = (const u32 *) buf;

  event_log_info_nn (hashcat_ctx, "Initialized backend runtime for device #%u", *device_id + 1);
}

static void main_bitmap_init_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Generating bitmap tables...");
}

static void main_bitmap_init_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Generated bitmap tables");
}

static void main_bitmap_final_overflow (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_advice (hashcat_ctx, "Bitmap table overflowed at %d bits.", user_options->bitmap_max);
  event_log_advice (hashcat_ctx, "This typically happens with too many hashes and reduces your performance.");
  event_log_advice (hashcat_ctx, "You can increase the bitmap table size with --bitmap-max, but");
  event_log_advice (hashcat_ctx, "this creates a trade-off between L2-cache and bitmap efficiency.");
  event_log_advice (hashcat_ctx, "It is therefore not guaranteed to restore full performance.");
  event_log_advice (hashcat_ctx, NULL);
}

static void main_set_kernel_power_final (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  clear_prompt (hashcat_ctx);

  event_log_advice (hashcat_ctx, "Approaching final keyspace - workload adjusted.");
  event_log_advice (hashcat_ctx, NULL);

  send_prompt (hashcat_ctx);
}

static void main_monitor_throttle1 (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options->quiet == true) return;

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    clear_prompt (hashcat_ctx);
  }

  const u32 *device_id = (const u32 *) buf;

  event_log_warning (hashcat_ctx, "Driver temperature threshold met on GPU #%u. Expect reduced performance.", *device_id + 1);

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    send_prompt (hashcat_ctx);
  }
}

static void main_monitor_throttle2 (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options->quiet == true) return;

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    clear_prompt (hashcat_ctx);
  }

  const u32 *device_id = (const u32 *) buf;

  event_log_warning (hashcat_ctx, "Driver temperature threshold met on GPU #%u. Expect reduced performance.", *device_id + 1);

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    send_prompt (hashcat_ctx);
  }
}

static void main_monitor_throttle3 (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options->quiet == true) return;

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    clear_prompt (hashcat_ctx);
  }

  const u32 *device_id = (const u32 *) buf;

  event_log_warning (hashcat_ctx, "Driver temperature threshold met on GPU #%u. Expect reduced performance.", *device_id + 1);
  event_log_warning (hashcat_ctx, NULL);

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    send_prompt (hashcat_ctx);
  }
}

static void main_monitor_performance_hint (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const backend_ctx_t        *backend_ctx        = hashcat_ctx->backend_ctx;
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options->quiet == true) return;

  if (backend_ctx->kernel_power_final > 0) return;

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    clear_prompt (hashcat_ctx);
  }

  event_log_advice (hashcat_ctx, "Cracking performance lower than expected?");
  event_log_advice (hashcat_ctx, NULL);

  if (user_options->optimized_kernel == false)
  {
    if ((hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL) == 0)
    {
      if (hashconfig->has_optimized_kernel == true)
      {
        event_log_advice (hashcat_ctx, "* Append -O to the commandline.");
        event_log_advice (hashcat_ctx, "  This lowers the maximum supported password/salt length (usually down to 32).");
        event_log_advice (hashcat_ctx, NULL);
      }
    }
  }

  if (user_options->slow_candidates == false)
  {
    if ((user_options_extra->wordlist_mode == WL_MODE_MASK))
    {
      if ((user_options->attack_mode != ATTACK_MODE_HYBRID) && (user_options->attack_mode != ATTACK_MODE_ASSOCIATION))
      {
        event_log_advice (hashcat_ctx, "* Append -S to the commandline.");
        event_log_advice (hashcat_ctx, "  This has a drastic speed impact but can be better for specific attacks.");
        event_log_advice (hashcat_ctx, "  Typical scenarios are a small wordlist but a large ruleset.");
        event_log_advice (hashcat_ctx, NULL);
      }
    }
  }

  event_log_advice (hashcat_ctx, "* Update your backend API runtime / driver the right way:");
  event_log_advice (hashcat_ctx, "  https://hashcat.net/faq/wrongdriver");
  event_log_advice (hashcat_ctx, NULL);
  event_log_advice (hashcat_ctx, "* Create more work items to make use of your parallelization power:");
  event_log_advice (hashcat_ctx, "  https://hashcat.net/faq/morework");
  event_log_advice (hashcat_ctx, NULL);

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    send_prompt (hashcat_ctx);
  }
}

static void main_monitor_noinput_hint (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_advice (hashcat_ctx, "ATTENTION! Read timeout in stdin mode. Password candidates input is too slow:");
  event_log_advice (hashcat_ctx, "* Are you sure you are using the correct attack mode (--attack-mode or -a)?");
  event_log_advice (hashcat_ctx, "* Are you sure you want to use input from standard input (stdin)?");
  event_log_advice (hashcat_ctx, "* If using stdin, are you sure it is working correctly, and is fast enough?");
  event_log_advice (hashcat_ctx, NULL);
}

static void main_monitor_noinput_abort (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  event_log_error (hashcat_ctx, "No password candidates received in stdin mode, aborting");
}

static void main_monitor_stdin_overrun (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_warning (hashcat_ctx, "Input on stdin exceeded --stdin-count. Progress and time estimate are no longer shown.");
}

// The candidate generator, not the unit. Worth its own message because the device number in the
// payload is a VIRTUAL one belonging to a bridge unit, so reporting it the usual way would name the
// unit, which is running perfectly well, while the GPU beside it is the thing overheating.

static void main_monitor_temp_abort_feeder (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC)) && user_options->quiet == false)
  {
    clear_prompt (hashcat_ctx);
  }

  event_log_error (hashcat_ctx, "Temperature limit on the candidate generator reached, aborting");
}

// A bridge unit, named the way the watchdog banner names it. The watchdog only checks a device that is
// not a bridge unit when it is a GPU, so the other message can keep calling it one.

static void main_monitor_temp_abort_bridge (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC)) && user_options->quiet == false)
  {
    clear_prompt (hashcat_ctx);
  }

  const u32 *device_id = (const u32 *) buf;

  event_log_error (hashcat_ctx, "Temperature limit on Bridge unit #%u reached, aborting", *device_id + 1);
}

static void main_monitor_temp_abort (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;


  if (((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC)) && user_options->quiet == false)
  {
    clear_prompt (hashcat_ctx);
  }

  const u32 *device_id = (const u32 *) buf;

  event_log_error (hashcat_ctx, "Temperature limit on GPU #%u reached, aborting", *device_id + 1);
}

static void main_monitor_runtime_limit (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options->quiet == true) return;

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    clear_prompt (hashcat_ctx);
  }

  event_log_warning (hashcat_ctx, "Runtime limit reached, aborting");
}

static void main_monitor_status_refresh (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;
  const status_ctx_t         *status_ctx         = hashcat_ctx->status_ctx;

  if (status_ctx->accessible == false) return;

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    if (user_options->quiet == false)
    {
      //clear_prompt (hashcat_ctx);

      event_log_info (hashcat_ctx, NULL);
      event_log_info (hashcat_ctx, NULL);
    }
  }

  status_display (hashcat_ctx);

  if ((user_options_extra->wordlist_mode == WL_MODE_MASK) || (user_options_extra->wordlist_mode == WL_MODE_GENERIC))
  {
    if (user_options->quiet == false)
    {
      event_log_info (hashcat_ctx, NULL);

      send_prompt (hashcat_ctx);
    }
  }

  if (user_options_extra->wordlist_mode == WL_MODE_STDIN)
  {
    if (user_options->quiet == false)
    {
      event_log_info (hashcat_ctx, NULL);
    }
  }
}

static void main_wordlist_cache_hit (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  const cache_hit_t *cache_hit = (const cache_hit_t *) buf;

  event_log_info (hashcat_ctx, "Dictionary cache hit:");
  event_log_info (hashcat_ctx, "* Filename..: %s", cache_hit->dictfile);
  event_log_info (hashcat_ctx, "* Passwords.: %" PRIu64, cache_hit->cached_cnt);
  event_log_info (hashcat_ctx, "* Bytes.....: %" PRId64, cache_hit->stat.st_size);
  event_log_info (hashcat_ctx, NULL);
}

static void main_wordlist_cache_generate (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  const cache_generate_t *cache_generate = (const cache_generate_t *) buf;

  // --lookup sets quiet itself, to keep the startup out of an answer that is meant to be read on its
  // own. What it cannot do is make the wait silent as well: a lookup over a wordlist with no seekdb
  // yet counts the whole file before it can begin, and on a large one that is minutes with nothing
  // on the screen. The progress is kept there, on a terminal, where someone is waiting for it, and
  // only the progress: the finished summary below stays suppressed, because that is startup noise
  // and the answer is what should be left on the screen.

  if (user_options->quiet == true)
  {
    if (user_options->lookup == NULL)   return;
    if (is_stdout_terminal () == false) return;
    if (cache_generate->percent >= 100) return;
  }

  // comp is a count of bytes and runtime a count of milliseconds, so their quotient is bytes a
  // millisecond. A mebibyte a second is 1048.576 of those.

  const u64 speed = (cache_generate->runtime > 0) ? (u64) (cache_generate->comp / cache_generate->runtime / 1048.576) : 0;

  if (cache_generate->percent < 100)
  {
    event_log_info_nn (hashcat_ctx, "Dictionary cache building %s: %" PRIu64 " bytes (%.2f%%), %" PRIu64 " MiB/s", cache_generate->dictfile, cache_generate->comp, cache_generate->percent, speed);
  }
  else
  {
    event_log_info (hashcat_ctx, "Dictionary cache built:");
    event_log_info (hashcat_ctx, "* Filename..: %s", cache_generate->dictfile);
    event_log_info (hashcat_ctx, "* Passwords.: %" PRIu64, cache_generate->cnt);
    event_log_info (hashcat_ctx, "* Bytes.....: %" PRId64, cache_generate->comp);
    event_log_info (hashcat_ctx, "* Speed.....: %" PRIu64 " MiB/s", speed);
    event_log_info (hashcat_ctx, "* Runtime...: %.2fs", cache_generate->runtime / 1000);
    event_log_info (hashcat_ctx, NULL);
  }
}

static void main_hashconfig_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
}

static void main_hashconfig_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  /**
   * Optimizer constraints
   */

  event_log_info (hashcat_ctx, "Minimum password length supported by kernel: %u", hashconfig->pw_min);
  event_log_info (hashcat_ctx, "Maximum password length supported by kernel: %u", hashconfig->pw_max);

  if (hashconfig->is_salted == true)
  {
    if (hashconfig->opti_type & OPTI_TYPE_RAW_HASH || hashconfig->salt_type & SALT_TYPE_GENERIC)
    {
      event_log_info (hashcat_ctx, "Minimum salt length supported by kernel: %u", hashconfig->salt_min);
      event_log_info (hashcat_ctx, "Maximum salt length supported by kernel: %u", hashconfig->salt_max);
    }

    if (hashconfig->combined_len_max > 0)
    {
      event_log_info (hashcat_ctx, "Maximum combined password and salt length supported by kernel: %u", hashconfig->combined_len_max);
    }
  }

  event_log_info (hashcat_ctx, NULL);
}

static void main_hashlist_count_lines_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  const char *hashfile = (const char *) buf;

  event_log_info_nn (hashcat_ctx, "Counting lines in %s. Please be patient...", hashfile);
}

static void main_hashlist_count_lines_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  const char *hashfile = (const char *) buf;

  event_log_info_nn (hashcat_ctx, "Counted lines in %s", hashfile);
}

static void main_hashlist_parse_hash (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  const hashlist_parse_t *hashlist_parse = (const hashlist_parse_t *) buf;

  const u64 hashes_cnt   = hashlist_parse->hashes_cnt;
  const u64 hashes_avail = hashlist_parse->hashes_avail;

  if (hashes_cnt < hashes_avail)
  {
    event_log_info_nn (hashcat_ctx, "Parsing Hashes: %" PRIu64 "/%" PRIu64 " (%0.2f%%)...", hashes_cnt, hashes_avail, hc_percent_display (((double) hashes_cnt / hashes_avail) * 100.0));
  }
  else
  {
    event_log_info_nn (hashcat_ctx, "Parsed Hashes: %" PRIu64 "/%" PRIu64 " (%0.2f%%)", hashes_cnt, hashes_avail, 100.0);
  }
}

static void main_hashlist_sort_hash_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Sorting hashes. Please be patient...");
}

static void main_hashlist_sort_hash_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Sorted hashes");
}

static void main_hashlist_unique_hash_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Removing duplicate hashes. Please be patient...");
}

static void main_hashlist_unique_hash_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Removed duplicate hashes");
}

static void main_hashlist_sort_salt_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Sorting salts. Please be patient...");
}

static void main_hashlist_sort_salt_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Sorted salts");
}

static void main_autodetect_starting (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Autodetecting hash-modes. Please be patient...");
}

static void main_autodetect_finished (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Autodetected hash-modes");
}

static void main_selftest_starting (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Starting self-test. Please be patient...");
}

static void main_selftest_finished (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Finished self-test");
}

static void main_autotune_starting (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Starting autotune. Please be patient...");
}

static void main_autotune_finished (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Finished autotune");
}

static void main_backend_runtimes_init_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Initializing backend runtimes. Please be patient...");
}

static void main_backend_runtimes_init_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Initialized backend runtimes");
}

static void main_backend_runtime_slow (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  // -I turns on --quiet by itself, and a hang during -I is the case this warning is for

  if ((user_options->quiet == true) && (user_options->backend_info == 0)) return;

  const backend_slow_t *slow = (const backend_slow_t *) buf;

  const char *runtime = NULL;
  const char *option  = NULL;

  switch (slow->phase)
  {
    case BACKEND_PHASE_CUDA:   runtime = "CUDA";   option = "--backend-ignore-cuda";   break;
    case BACKEND_PHASE_HIP:    runtime = "HIP";    option = "--backend-ignore-hip";    break;
    case BACKEND_PHASE_METAL:  runtime = "Metal";  option = "--backend-ignore-metal";  break;
    case BACKEND_PHASE_OPENCL: runtime = "OpenCL"; option = "--backend-ignore-opencl"; break;
    case BACKEND_PHASE_NONE:                                                           return;
  }

  // without --quiet, the line above ends on "Please be patient..." with no newline

  if (user_options->quiet == false) event_log_info (hashcat_ctx, NULL);

  event_log_warning (hashcat_ctx, "The %s runtime has not answered for %u seconds.", runtime, slow->seconds);
  event_log_warning (hashcat_ctx, "If hashcat hangs here, %s leaves %s out.", option, runtime);
  event_log_warning (hashcat_ctx, "To fix the runtime, update or reinstall the driver the right way: https://hashcat.net/faq/wrongdriver");
  event_log_warning (hashcat_ctx, NULL);
}

static void main_backend_devices_init_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Initializing backend devices. Please be patient...");
}

static void main_backend_devices_init_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Initialized backend devices");
}

static void main_bridges_init_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Initializing bridges. Please be patient...");
}

static void main_bridges_init_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Initialized bridges");
}

static void main_generic_init_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  // the name comes with the event because a run can bring up more than one instance, and the one
  // being initialised is the one worth naming

  const char *plugin_name = (const char *) buf;

  event_log_info_nn (hashcat_ctx, "Initializing feed plugin %s. Please be patient...", plugin_name);
}

static void main_generic_init_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  const char *plugin_name = (const char *) buf;

  event_log_info_nn (hashcat_ctx, "Initialized feed plugin %s", plugin_name);
}

static void main_bridges_salt_pre (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Initializing bridge salts. Please be patient...");
}

static void main_bridges_salt_post (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const void *buf, MAYBE_UNUSED const size_t len)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  event_log_info_nn (hashcat_ctx, "Initialized bridge salts");
}

// Where a run's wall clock went, opt in with --task-time-breakdown.
//
// Every stage below is bracketed by an event pair the tree already fires, except the four that have
// no event and are started and stopped in main () directly. A stage can be entered more than once,
// a rule file per -r for instance, so the entries accumulate rather than overwrite.
//
// Unclassified time stays visible. Each section prints an "Other" line holding whatever its total
// does not account for, which is what makes the report honest when a stage is missing: the time does
// not disappear, it lands in the bucket above it. The outfile check is one such gap today, because
// ours runs in its own thread with no parse phase to bracket.

typedef enum main_timing_stage
{
  MAIN_TIMING_TOTAL = 0,
  MAIN_TIMING_COMMAND_SETUP,
  MAIN_TIMING_SESSION_INIT,
  MAIN_TIMING_BEFORE_ATTACK,
  MAIN_TIMING_ATTACK,
  MAIN_TIMING_AFTER_ATTACK,
  MAIN_TIMING_SESSION_DESTROY,

  MAIN_TIMING_BRIDGES_INIT,
  MAIN_TIMING_BACKEND_RUNTIMES,
  MAIN_TIMING_BACKEND_DEVICES,

  MAIN_TIMING_AUTODETECT,
  MAIN_TIMING_HASHCONFIG,
  MAIN_TIMING_HASH_PARSE,
  MAIN_TIMING_HASH_COUNT,
  MAIN_TIMING_HASH_SORT,
  MAIN_TIMING_SALT_SORT,
  MAIN_TIMING_HASH_UNIQUE,
  MAIN_TIMING_POTFILE,
  MAIN_TIMING_OUTCHECK,
  MAIN_TIMING_CANDIDATE_SOURCE,
  MAIN_TIMING_RULES,
  MAIN_TIMING_BITMAP,
  MAIN_TIMING_BRIDGE_SALTS,
  MAIN_TIMING_BACKEND_SESSION,
  MAIN_TIMING_KERNEL_BUILD,
  MAIN_TIMING_SELFTEST,
  MAIN_TIMING_AUTOTUNE,

  MAIN_TIMING_STAGE_MAX,

} main_timing_stage_t;

typedef struct main_timing_entry
{
  hc_timer_t timer;

  double msec;
  u32    calls;
  bool   running;

} main_timing_entry_t;

typedef struct main_timing_profile
{
  main_timing_entry_t entries[MAIN_TIMING_STAGE_MAX];

  bool initialized;
  bool finalized;
  bool attack_seen;

} main_timing_profile_t;

static main_timing_profile_t main_timing_profile;

static void main_timing_start (const main_timing_stage_t stage)
{
  main_timing_entry_t *entry = &main_timing_profile.entries[stage];

  if (entry->running == true) return;

  hc_timer_set (&entry->timer);

  entry->running = true;
}

static void main_timing_stop (const main_timing_stage_t stage)
{
  main_timing_entry_t *entry = &main_timing_profile.entries[stage];

  if (entry->running == false) return;

  entry->msec += hc_timer_get (entry->timer);
  entry->calls++;
  entry->running = false;
}

static void main_timing_reset (void)
{
  memset (&main_timing_profile, 0, sizeof (main_timing_profile));

  main_timing_profile.initialized = true;

  main_timing_start (MAIN_TIMING_TOTAL);
  main_timing_start (MAIN_TIMING_BEFORE_ATTACK);
  main_timing_start (MAIN_TIMING_COMMAND_SETUP);
}

static void main_timing_event (const u32 id)
{
  if (main_timing_profile.initialized == false) return;

  switch (id)
  {
    case EVENT_BRIDGES_INIT_PRE:           main_timing_start (MAIN_TIMING_BRIDGES_INIT);     break;
    case EVENT_BRIDGES_INIT_POST:          main_timing_stop  (MAIN_TIMING_BRIDGES_INIT);     break;
    case EVENT_BACKEND_RUNTIMES_INIT_PRE:  main_timing_start (MAIN_TIMING_BACKEND_RUNTIMES); break;
    case EVENT_BACKEND_RUNTIMES_INIT_POST: main_timing_stop  (MAIN_TIMING_BACKEND_RUNTIMES); break;
    case EVENT_BACKEND_DEVICES_INIT_PRE:   main_timing_start (MAIN_TIMING_BACKEND_DEVICES);  break;
    case EVENT_BACKEND_DEVICES_INIT_POST:  main_timing_stop  (MAIN_TIMING_BACKEND_DEVICES);  break;
    case EVENT_AUTODETECT_STARTING:        main_timing_start (MAIN_TIMING_AUTODETECT);       break;
    case EVENT_AUTODETECT_FINISHED:        main_timing_stop  (MAIN_TIMING_AUTODETECT);       break;
    case EVENT_HASHCONFIG_PRE:             main_timing_start (MAIN_TIMING_HASHCONFIG);       break;
    case EVENT_HASHCONFIG_POST:            main_timing_stop  (MAIN_TIMING_HASHCONFIG);       break;
    case EVENT_HASHLIST_PARSE_INPUT_PRE:   main_timing_start (MAIN_TIMING_HASH_PARSE);       break;
    case EVENT_HASHLIST_PARSE_INPUT_POST:  main_timing_stop  (MAIN_TIMING_HASH_PARSE);       break;
    case EVENT_HASHLIST_COUNT_LINES_PRE:   main_timing_start (MAIN_TIMING_HASH_COUNT);       break;
    case EVENT_HASHLIST_COUNT_LINES_POST:  main_timing_stop  (MAIN_TIMING_HASH_COUNT);       break;
    case EVENT_HASHLIST_SORT_HASH_PRE:     main_timing_start (MAIN_TIMING_HASH_SORT);        break;
    case EVENT_HASHLIST_SORT_HASH_POST:    main_timing_stop  (MAIN_TIMING_HASH_SORT);        break;
    case EVENT_HASHLIST_SORT_SALT_PRE:     main_timing_start (MAIN_TIMING_SALT_SORT);        break;
    case EVENT_HASHLIST_SORT_SALT_POST:    main_timing_stop  (MAIN_TIMING_SALT_SORT);        break;
    case EVENT_HASHLIST_UNIQUE_HASH_PRE:   main_timing_start (MAIN_TIMING_HASH_UNIQUE);      break;
    case EVENT_HASHLIST_UNIQUE_HASH_POST:  main_timing_stop  (MAIN_TIMING_HASH_UNIQUE);      break;
    case EVENT_POTFILE_REMOVE_PARSE_PRE:   main_timing_start (MAIN_TIMING_POTFILE);          break;
    case EVENT_POTFILE_REMOVE_PARSE_POST:  main_timing_stop  (MAIN_TIMING_POTFILE);          break;
    case EVENT_OUTCHECK_PREFLIGHT_PRE:     main_timing_start (MAIN_TIMING_OUTCHECK);         break;
    case EVENT_OUTCHECK_PREFLIGHT_POST:    main_timing_stop  (MAIN_TIMING_OUTCHECK);         break;
    case EVENT_CANDIDATE_SOURCE_PRE:       main_timing_start (MAIN_TIMING_CANDIDATE_SOURCE); break;
    case EVENT_CANDIDATE_SOURCE_POST:      main_timing_stop  (MAIN_TIMING_CANDIDATE_SOURCE); break;
    case EVENT_RULESFILES_PARSE_PRE:       main_timing_start (MAIN_TIMING_RULES);            break;
    case EVENT_RULESFILES_PARSE_POST:      main_timing_stop  (MAIN_TIMING_RULES);            break;
    case EVENT_BITMAP_INIT_PRE:            main_timing_start (MAIN_TIMING_BITMAP);           break;
    case EVENT_BITMAP_INIT_POST:           main_timing_stop  (MAIN_TIMING_BITMAP);           break;
    case EVENT_BRIDGES_SALT_PRE:           main_timing_start (MAIN_TIMING_BRIDGE_SALTS);     break;
    case EVENT_BRIDGES_SALT_POST:          main_timing_stop  (MAIN_TIMING_BRIDGE_SALTS);     break;
    case EVENT_BACKEND_SESSION_PRE:        main_timing_start (MAIN_TIMING_BACKEND_SESSION);  break;
    case EVENT_BACKEND_SESSION_POST:       main_timing_stop  (MAIN_TIMING_BACKEND_SESSION);  break;
    case EVENT_KERNEL_BUILD_PRE:           main_timing_start (MAIN_TIMING_KERNEL_BUILD);     break;
    case EVENT_KERNEL_BUILD_POST:          main_timing_stop  (MAIN_TIMING_KERNEL_BUILD);     break;
    case EVENT_SELFTEST_STARTING:          main_timing_start (MAIN_TIMING_SELFTEST);         break;
    case EVENT_SELFTEST_FINISHED:          main_timing_stop  (MAIN_TIMING_SELFTEST);         break;
    case EVENT_AUTOTUNE_STARTING:          main_timing_start (MAIN_TIMING_AUTOTUNE);         break;
    case EVENT_AUTOTUNE_FINISHED:          main_timing_stop  (MAIN_TIMING_AUTOTUNE);         break;

    // the attack begins, so whatever preparation was still open closes here. A restored session
    // reaches this more than once, which is why AFTER_ATTACK is stopped as well as ATTACK started.

    case EVENT_CRACKER_STARTING:
      main_timing_stop  (MAIN_TIMING_BEFORE_ATTACK);
      main_timing_stop  (MAIN_TIMING_AFTER_ATTACK);
      main_timing_start (MAIN_TIMING_ATTACK);

      main_timing_profile.attack_seen = true;

      break;

    case EVENT_CRACKER_FINISHED:
      main_timing_stop  (MAIN_TIMING_ATTACK);
      main_timing_start (MAIN_TIMING_AFTER_ATTACK);

      break;
  }
}

static void main_timing_finalize (void)
{
  if (main_timing_profile.initialized == false) return;
  if (main_timing_profile.finalized   == true)  return;

  for (u32 stage = 0; stage < MAIN_TIMING_STAGE_MAX; stage++)
  {
    main_timing_stop ((main_timing_stage_t) stage);
  }

  main_timing_profile.finalized = true;
}

static double main_timing_msec (const main_timing_stage_t stage)
{
  const double msec = main_timing_profile.entries[stage].msec;

  return msec;
}

static double main_timing_other (const double total, const double known)
{
  const double other = (total > known) ? (total - known) : 0;

  return other;
}

static double main_timing_percent (const double part, const double total)
{
  const double percent = (total > 0) ? ((part * 100) / total) : 0;

  return percent;
}

static void main_timing_line (hashcat_ctx_t *hashcat_ctx, const char *label, const double msec, const double total_msec, const int indent)
{
  event_log_info (hashcat_ctx, "%*s%-38s %10.3f s  %6.2f%%", indent, "", label, msec / 1000, main_timing_percent (msec, total_msec));
}

static void main_timing_detail_line (hashcat_ctx_t *hashcat_ctx, const char *label, const main_timing_stage_t stage, const double total_msec, const int indent)
{
  const main_timing_entry_t *entry = &main_timing_profile.entries[stage];

  if (entry->calls == 0) return;

  main_timing_line (hashcat_ctx, label, entry->msec, total_msec, indent);
}

static bool main_timing_report_enabled (const user_options_t *user_options)
{
  if (user_options->task_time_breakdown == false) return false;

  // anything that produces machine readable output, or that is not a run at all, keeps the output it
  // has today. --quiet silences the human text, and the breakdown is what was asked for.

  if (user_options->machine_readable == true) return false;
  if (user_options->keyspace         == true) return false;
  if (user_options->stdout_flag      == true) return false;
  if (user_options->show             == true) return false;
  if (user_options->left             == true) return false;
  if (user_options->identify         == true) return false;
  if (user_options->usage             > 0)    return false;
  if (user_options->hash_info         > 0)    return false;
  if (user_options->backend_info      > 0)    return false;

  return true;
}

static void main_timing_report (hashcat_ctx_t *hashcat_ctx, const bool enabled, const int rc_final)
{
  main_timing_finalize ();

  if (enabled == false) return;

  // A session that never ran still reaches here, so the times below can describe a run that gave up
  // in its first few milliseconds. Every value RC_FINAL names for a session that reached a
  // conclusion is zero or above, so a negative one is the signal, whichever way it failed.

  const bool failed = (rc_final < 0);

  const double total          = main_timing_msec (MAIN_TIMING_TOTAL);
  const double before         = main_timing_msec (MAIN_TIMING_BEFORE_ATTACK);
  const double attack         = main_timing_msec (MAIN_TIMING_ATTACK);
  const double after          = main_timing_msec (MAIN_TIMING_AFTER_ATTACK);
  const double command_setup  = main_timing_msec (MAIN_TIMING_COMMAND_SETUP);
  const double session_init   = main_timing_msec (MAIN_TIMING_SESSION_INIT);
  const double session_close  = main_timing_msec (MAIN_TIMING_SESSION_DESTROY);

  const double init_detail = main_timing_msec (MAIN_TIMING_BRIDGES_INIT)
                           + main_timing_msec (MAIN_TIMING_BACKEND_RUNTIMES)
                           + main_timing_msec (MAIN_TIMING_BACKEND_DEVICES);

  const double prep_detail = main_timing_msec (MAIN_TIMING_AUTODETECT)
                           + main_timing_msec (MAIN_TIMING_HASHCONFIG)
                           + main_timing_msec (MAIN_TIMING_HASH_PARSE)
                           + main_timing_msec (MAIN_TIMING_HASH_SORT)
                           + main_timing_msec (MAIN_TIMING_SALT_SORT)
                           + main_timing_msec (MAIN_TIMING_HASH_UNIQUE)
                           + main_timing_msec (MAIN_TIMING_POTFILE)
                           + main_timing_msec (MAIN_TIMING_OUTCHECK)
                           + main_timing_msec (MAIN_TIMING_CANDIDATE_SOURCE)
                           + main_timing_msec (MAIN_TIMING_BITMAP)
                           + main_timing_msec (MAIN_TIMING_BRIDGE_SALTS)
                           + main_timing_msec (MAIN_TIMING_BACKEND_SESSION)
                           + main_timing_msec (MAIN_TIMING_SELFTEST)
                           + main_timing_msec (MAIN_TIMING_AUTOTUNE);

  const double preparation = main_timing_other (before, command_setup + session_init);
  const double cleanup     = main_timing_other (after, session_close);

  event_log_info (hashcat_ctx, NULL);

  if (failed == true)
  {
    event_log_info (hashcat_ctx, "Task Time Breakdown (THE SESSION FAILED, SO THESE TIMES ARE INCOMPLETE)");
    event_log_info (hashcat_ctx, "=======================================================================");
  }
  else
  {
    event_log_info (hashcat_ctx, "Task Time Breakdown");
    event_log_info (hashcat_ctx, "===================");
  }

  event_log_info (hashcat_ctx, NULL);

  main_timing_line (hashcat_ctx, "BEFORE ATTACK", before, total, 0);
  main_timing_line (hashcat_ctx, "Program and options setup", command_setup, total, 2);
  main_timing_line (hashcat_ctx, "Session initialization", session_init, total, 2);
  main_timing_detail_line (hashcat_ctx, "Bridge and plugin initialization", MAIN_TIMING_BRIDGES_INIT, total, 4);
  main_timing_detail_line (hashcat_ctx, "Backend runtime loading", MAIN_TIMING_BACKEND_RUNTIMES, total, 4);
  main_timing_detail_line (hashcat_ctx, "Backend device setup", MAIN_TIMING_BACKEND_DEVICES, total, 4);
  main_timing_line (hashcat_ctx, "Other session initialization", main_timing_other (session_init, init_detail), total, 4);
  main_timing_line (hashcat_ctx, "Attack preparation", preparation, total, 2);
  main_timing_detail_line (hashcat_ctx, "Hash-mode autodetection", MAIN_TIMING_AUTODETECT, total, 4);
  main_timing_detail_line (hashcat_ctx, "Hash-mode and module setup", MAIN_TIMING_HASHCONFIG, total, 4);

  if (main_timing_profile.entries[MAIN_TIMING_HASH_PARSE].calls > 0)
  {
    const double hash_parse = main_timing_msec (MAIN_TIMING_HASH_PARSE);
    const double hash_count = main_timing_msec (MAIN_TIMING_HASH_COUNT);

    main_timing_detail_line (hashcat_ctx, "Read and parse hash input", MAIN_TIMING_HASH_PARSE, total, 4);
    main_timing_detail_line (hashcat_ctx, "Count hash input lines", MAIN_TIMING_HASH_COUNT, total, 6);
    main_timing_line (hashcat_ctx, "Other hash parsing", main_timing_other (hash_parse, hash_count), total, 6);
  }

  main_timing_detail_line (hashcat_ctx, "Sort hashes", MAIN_TIMING_HASH_SORT, total, 4);
  main_timing_detail_line (hashcat_ctx, "Sort salts", MAIN_TIMING_SALT_SORT, total, 4);
  main_timing_detail_line (hashcat_ctx, "Remove duplicate hashes", MAIN_TIMING_HASH_UNIQUE, total, 4);
  main_timing_detail_line (hashcat_ctx, "Check potfile", MAIN_TIMING_POTFILE, total, 4);
  main_timing_detail_line (hashcat_ctx, "Check outfile check directory", MAIN_TIMING_OUTCHECK, total, 4);

  if (main_timing_profile.entries[MAIN_TIMING_CANDIDATE_SOURCE].calls > 0)
  {
    const double candidate_source = main_timing_msec (MAIN_TIMING_CANDIDATE_SOURCE);
    const double rules            = main_timing_msec (MAIN_TIMING_RULES);

    main_timing_detail_line (hashcat_ctx, "Prepare wordlists, masks and rules", MAIN_TIMING_CANDIDATE_SOURCE, total, 4);
    main_timing_detail_line (hashcat_ctx, "Load and validate rules", MAIN_TIMING_RULES, total, 6);
    main_timing_line (hashcat_ctx, "Other candidate source setup", main_timing_other (candidate_source, rules), total, 6);
  }

  main_timing_detail_line (hashcat_ctx, "Build hash lookup bitmaps", MAIN_TIMING_BITMAP, total, 4);
  main_timing_detail_line (hashcat_ctx, "Prepare bridge salts", MAIN_TIMING_BRIDGE_SALTS, total, 4);
  main_timing_detail_line (hashcat_ctx, "Allocate attack and device session", MAIN_TIMING_BACKEND_SESSION, total, 4);

  // The build is the whole of a cold start here and none of a warm one, so it is named rather than
  // left inside the line above, where it reads as a permanent cost that it is not.

  if (main_timing_profile.entries[MAIN_TIMING_KERNEL_BUILD].calls > 0)
  {
    const double backend_session = main_timing_msec (MAIN_TIMING_BACKEND_SESSION);
    const double kernel_build    = main_timing_msec (MAIN_TIMING_KERNEL_BUILD);

    main_timing_detail_line (hashcat_ctx, "Compile kernels, cached afterwards", MAIN_TIMING_KERNEL_BUILD, total, 6);
    main_timing_line (hashcat_ctx, "Other device session setup", main_timing_other (backend_session, kernel_build), total, 6);
  }
  main_timing_detail_line (hashcat_ctx, "Kernel self-test", MAIN_TIMING_SELFTEST, total, 4);
  main_timing_detail_line (hashcat_ctx, "Kernel autotune", MAIN_TIMING_AUTOTUNE, total, 4);
  main_timing_line (hashcat_ctx, "Other attack preparation", main_timing_other (preparation, prep_detail), total, 4);

  if (main_timing_profile.attack_seen == true)
  {
    main_timing_line (hashcat_ctx, "ATTACK", attack, total, 0);
    main_timing_line (hashcat_ctx, "AFTER ATTACK", after, total, 0);
    main_timing_line (hashcat_ctx, "Finish monitors, output and session", cleanup, total, 2);
    main_timing_line (hashcat_ctx, "Destroy remaining session contexts", session_close, total, 2);
  }

  event_log_info (hashcat_ctx, NULL);

  main_timing_line (hashcat_ctx, (failed == true) ? "MEASURED TOTAL, SESSION FAILED" : "MEASURED TOTAL", total, total, 0);

  // What the run cost in memory as well as in time. Peak rather than current, because the interesting
  // number is the high water mark a machine had to have room for, and by here it has usually passed.

  const u64 peak_rss = hc_peak_rss ();

  if (peak_rss > 0)
  {
    event_log_info (hashcat_ctx, "%-38s %10.0f MB", "PEAK MEMORY", (double) peak_rss / (1024 * 1024));
  }

  event_log_info (hashcat_ctx, NULL);
}

static void event (const u32 id, hashcat_ctx_t *hashcat_ctx, const void *buf, const size_t len)
{
  main_timing_event (id);

  switch (id)
  {
    case EVENT_AUTOTUNE_FINISHED:         main_autotune_finished         (hashcat_ctx, buf, len); break;
    case EVENT_AUTOTUNE_STARTING:         main_autotune_starting         (hashcat_ctx, buf, len); break;
    case EVENT_SELFTEST_FINISHED:         main_selftest_finished         (hashcat_ctx, buf, len); break;
    case EVENT_SELFTEST_STARTING:         main_selftest_starting         (hashcat_ctx, buf, len); break;
    case EVENT_AUTODETECT_FINISHED:       main_autodetect_finished       (hashcat_ctx, buf, len); break;
    case EVENT_AUTODETECT_STARTING:       main_autodetect_starting       (hashcat_ctx, buf, len); break;
    case EVENT_BACKEND_RUNTIMES_INIT_POST:main_backend_runtimes_init_post(hashcat_ctx, buf, len); break;
    case EVENT_BACKEND_RUNTIMES_INIT_PRE: main_backend_runtimes_init_pre (hashcat_ctx, buf, len); break;
    case EVENT_BACKEND_RUNTIME_SLOW:      main_backend_runtime_slow      (hashcat_ctx, buf, len); break;
    case EVENT_BACKEND_DEVICES_INIT_POST: main_backend_devices_init_post (hashcat_ctx, buf, len); break;
    case EVENT_BACKEND_DEVICES_INIT_PRE:  main_backend_devices_init_pre  (hashcat_ctx, buf, len); break;
    case EVENT_BITMAP_INIT_POST:          main_bitmap_init_post          (hashcat_ctx, buf, len); break;
    case EVENT_BITMAP_INIT_PRE:           main_bitmap_init_pre           (hashcat_ctx, buf, len); break;
    case EVENT_BITMAP_FINAL_OVERFLOW:     main_bitmap_final_overflow     (hashcat_ctx, buf, len); break;
    case EVENT_BRIDGES_INIT_POST:         main_bridges_init_post         (hashcat_ctx, buf, len); break;
    case EVENT_BRIDGES_INIT_PRE:          main_bridges_init_pre          (hashcat_ctx, buf, len); break;
    case EVENT_BRIDGES_SALT_POST:         main_bridges_salt_post         (hashcat_ctx, buf, len); break;
    case EVENT_BRIDGES_SALT_PRE:          main_bridges_salt_pre          (hashcat_ctx, buf, len); break;
    case EVENT_CALCULATED_WORDS_BASE:     main_calculated_words_base     (hashcat_ctx, buf, len); break;
    case EVENT_CALCULATED_WORDS_CNT:      main_calculated_words_cnt      (hashcat_ctx, buf, len); break;
    case EVENT_CLEAR_EVENT_LINE:          main_clear_event_line          (hashcat_ctx, buf, len); break;
    case EVENT_CRACKER_FINISHED:          main_cracker_finished          (hashcat_ctx, buf, len); break;
    case EVENT_CRACKER_HASH_CRACKED:      main_cracker_hash_cracked      (hashcat_ctx, buf, len); break;
    case EVENT_CRACKER_STARTING:          main_cracker_starting          (hashcat_ctx, buf, len); break;
    case EVENT_GENERIC_INIT_POST:         main_generic_init_post         (hashcat_ctx, buf, len); break;
    case EVENT_GENERIC_INIT_PRE:          main_generic_init_pre          (hashcat_ctx, buf, len); break;
    case EVENT_HASHCONFIG_PRE:            main_hashconfig_pre            (hashcat_ctx, buf, len); break;
    case EVENT_HASHCONFIG_POST:           main_hashconfig_post           (hashcat_ctx, buf, len); break;
    case EVENT_HASHLIST_COUNT_LINES_POST: main_hashlist_count_lines_post (hashcat_ctx, buf, len); break;
    case EVENT_HASHLIST_COUNT_LINES_PRE:  main_hashlist_count_lines_pre  (hashcat_ctx, buf, len); break;
    case EVENT_HASHLIST_PARSE_HASH:       main_hashlist_parse_hash       (hashcat_ctx, buf, len); break;
    case EVENT_HASHLIST_SORT_HASH_POST:   main_hashlist_sort_hash_post   (hashcat_ctx, buf, len); break;
    case EVENT_HASHLIST_SORT_HASH_PRE:    main_hashlist_sort_hash_pre    (hashcat_ctx, buf, len); break;
    case EVENT_HASHLIST_SORT_SALT_POST:   main_hashlist_sort_salt_post   (hashcat_ctx, buf, len); break;
    case EVENT_HASHLIST_SORT_SALT_PRE:    main_hashlist_sort_salt_pre    (hashcat_ctx, buf, len); break;
    case EVENT_HASHLIST_UNIQUE_HASH_POST: main_hashlist_unique_hash_post (hashcat_ctx, buf, len); break;
    case EVENT_HASHLIST_UNIQUE_HASH_PRE:  main_hashlist_unique_hash_pre  (hashcat_ctx, buf, len); break;
    case EVENT_LOG_ERROR:                 main_log_error                 (hashcat_ctx, buf, len); break;
    case EVENT_LOG_INFO:                  main_log_info                  (hashcat_ctx, buf, len); break;
    case EVENT_LOG_WARNING:               main_log_warning               (hashcat_ctx, buf, len); break;
    case EVENT_LOG_ADVICE:                main_log_advice                (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_RUNTIME_LIMIT:     main_monitor_runtime_limit     (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_STATUS_REFRESH:    main_monitor_status_refresh    (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_TEMP_ABORT:        main_monitor_temp_abort        (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_TEMP_ABORT_FEEDER: main_monitor_temp_abort_feeder (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_TEMP_ABORT_BRIDGE: main_monitor_temp_abort_bridge (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_THROTTLE1:         main_monitor_throttle1         (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_THROTTLE2:         main_monitor_throttle2         (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_THROTTLE3:         main_monitor_throttle3         (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_PERFORMANCE_HINT:  main_monitor_performance_hint  (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_NOINPUT_HINT:      main_monitor_noinput_hint      (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_NOINPUT_ABORT:     main_monitor_noinput_abort     (hashcat_ctx, buf, len); break;
    case EVENT_MONITOR_STDIN_OVERRUN:     main_monitor_stdin_overrun     (hashcat_ctx, buf, len); break;
    case EVENT_BACKEND_SESSION_POST:      main_backend_session_post      (hashcat_ctx, buf, len); break;
    case EVENT_BACKEND_SESSION_PRE:       main_backend_session_pre       (hashcat_ctx, buf, len); break;
    case EVENT_BACKEND_SESSION_HOSTMEM:   main_backend_session_hostmem   (hashcat_ctx, buf, len); break;
    case EVENT_BACKEND_DEVICE_INIT_POST:  main_backend_device_init_post  (hashcat_ctx, buf, len); break;
    case EVENT_BACKEND_DEVICE_INIT_PRE:   main_backend_device_init_pre   (hashcat_ctx, buf, len); break;
    case EVENT_OUTCHECK_PREFLIGHT_POST:   main_outcheck_preflight_post   (hashcat_ctx, buf, len); break;
    case EVENT_OUTCHECK_PREFLIGHT_PRE:    main_outcheck_preflight_pre    (hashcat_ctx, buf, len); break;
    case EVENT_OUTCHECK_CRACKED:          main_outcheck_cracked          (hashcat_ctx, buf, len); break;
    case EVENT_OUTERLOOP_FINISHED:        main_outerloop_finished        (hashcat_ctx, buf, len); break;
    case EVENT_OUTERLOOP_MAINSCREEN:      main_outerloop_mainscreen      (hashcat_ctx, buf, len); break;
    case EVENT_OUTERLOOP_STARTING:        main_outerloop_starting        (hashcat_ctx, buf, len); break;
    case EVENT_POTFILE_ALL_CRACKED:       main_potfile_all_cracked       (hashcat_ctx, buf, len); break;
    case EVENT_POTFILE_HASH_LEFT:         main_potfile_hash_left         (hashcat_ctx, buf, len); break;
    case EVENT_POTFILE_HASH_SHOW:         main_potfile_hash_show         (hashcat_ctx, buf, len); break;
    case EVENT_POTFILE_NUM_CRACKED:       main_potfile_num_cracked       (hashcat_ctx, buf, len); break;
    case EVENT_POTFILE_REMOVE_PARSE_POST: main_potfile_remove_parse_post (hashcat_ctx, buf, len); break;
    case EVENT_POTFILE_REMOVE_PARSE_PRE:  main_potfile_remove_parse_pre  (hashcat_ctx, buf, len); break;
    case EVENT_RULESFILES_PARSE_POST:     main_rulesfiles_parse_post     (hashcat_ctx, buf, len); break;
    case EVENT_RULESFILES_PARSE_PRE:      main_rulesfiles_parse_pre      (hashcat_ctx, buf, len); break;
    case EVENT_SET_KERNEL_POWER_FINAL:    main_set_kernel_power_final    (hashcat_ctx, buf, len); break;
    case EVENT_WORDLIST_CACHE_GENERATE:   main_wordlist_cache_generate   (hashcat_ctx, buf, len); break;
    case EVENT_WORDLIST_CACHE_HIT:        main_wordlist_cache_hit        (hashcat_ctx, buf, len); break;
  }
}

static hashcat_ctx_t *volatile sigterm_hashcat_ctx = NULL;

static void sigterm_abort (MAYBE_UNUSED const int sig)
{
  sigterm_received = 1;

  if (sigterm_hashcat_ctx == NULL) return;

  // a session that has cracked every hash is already ending, and the quit would overwrite that

  if (sigterm_hashcat_ctx->status_ctx->devices_status == STATUS_CRACKED) return;

  hashcat_session_quit (sigterm_hashcat_ctx);
}

int main (int argc, char **argv)
{
  // before any library is loaded, and on Windows only, so that a library found by name cannot come
  // out of whatever directory hashcat was started in

  hc_dynlib_harden_search_path ();

  // this increases the size on windows dos boxes

  setup_console ();

  const time_t proc_start = time (NULL);

  // hashcat main context

  hashcat_ctx_t *hashcat_ctx = (hashcat_ctx_t *) hcmalloc (sizeof (hashcat_ctx_t));

  main_timing_reset ();

  if (hashcat_init (hashcat_ctx, event) == -1)
  {
    hcfree (hashcat_ctx);

    return -1;
  }
  // install and shared folder need to be set to recognize "make install" use

  const char *install_folder = NULL;
  const char *shared_folder  = NULL;

  #if defined (INSTALL_FOLDER)
  install_folder = INSTALL_FOLDER;
  #endif

  #if defined (SHARED_FOLDER)
  shared_folder = SHARED_FOLDER;
  #endif

  #if defined (PLUGINS_FOLDER)
  hashcat_ctx->folder_config->plugins_folder = PLUGINS_FOLDER;
  #endif

  // initialize the user options with some defaults (you can override them later)

  if (user_options_init (hashcat_ctx) == -1)
  {
    hashcat_destroy (hashcat_ctx);

    hcfree (hashcat_ctx);

    return -1;
  }

  // the options the modules add are collected first, so that the command line below can use them. The
  // options that control how they are collected are read ahead of the parse, and so is --version.

  user_options_prescan (hashcat_ctx, argc, argv);

  // Collecting the options opens every module, which is seconds of work on a cold start. --version
  // answers with a constant that no module contributes to, so it answers here and the modules are left
  // alone. The prescan sets this only for a command line it understands from end to end, so a line
  // that is wrong in any way still reaches the parse and still gets the parse's error. The version
  // print further down is what answers then.

  if (hashcat_ctx->user_options->version == true)
  {
    printf ("%s\n", VERSION_TAG);

    user_options_destroy (hashcat_ctx);

    hashcat_destroy (hashcat_ctx);

    hcfree (hashcat_ctx);

    return 0;
  }

  if (module_options_init (hashcat_ctx, install_folder, shared_folder, VERSION_TAG, COMPTIME) == -1)
  {
    user_options_destroy (hashcat_ctx);

    hashcat_destroy (hashcat_ctx);

    hcfree (hashcat_ctx);

    return -1;
  }

  // parse commandline parameters and check them

  // getopt and sanity reject a wrong command line, so they exit with -2
  // getopt leaves no option table only when the table could not be allocated, and that exits with -1.

  if (user_options_getopt (hashcat_ctx, argc, argv) == -1)
  {
    const rc_final_t rc_getopt = (hashcat_ctx->user_options->option_table == NULL) ? RC_FINAL_ERROR : RC_FINAL_ERROR_COMMAND;

    main_error_banner (hashcat_ctx, rc_getopt, hashcat_ctx->user_options->quiet);

    user_options_destroy (hashcat_ctx);

    hashcat_destroy (hashcat_ctx);

    hcfree (hashcat_ctx);

    return rc_getopt;
  }

  if (user_options_sanity (hashcat_ctx) == -1)
  {
    main_error_banner (hashcat_ctx, RC_FINAL_ERROR_COMMAND, hashcat_ctx->user_options->quiet);

    user_options_destroy (hashcat_ctx);

    hashcat_destroy (hashcat_ctx);

    hcfree (hashcat_ctx);

    return RC_FINAL_ERROR_COMMAND;
  }

  // some early exits

  user_options_t *user_options = hashcat_ctx->user_options;

  #ifdef WITH_BRAIN
  if (user_options->brain_feed == true)
  {
    const int rc = brain_feed (hashcat_ctx);

    user_options_destroy (hashcat_ctx);

    hashcat_destroy (hashcat_ctx);

    hcfree (hashcat_ctx);

    return rc;
  }

  if (user_options->brain_server == true)
  {
    const int rc = brain_server_dump_folder (user_options->brain_host, user_options->brain_port, user_options->brain_password, user_options->brain_session_whitelist, user_options->brain_server_timer, user_options->brain_server_dump_dir);

    user_options_destroy (hashcat_ctx);

    hashcat_destroy (hashcat_ctx);

    hcfree (hashcat_ctx);

    return rc;
  }
  #endif

  if (user_options->version == true)
  {
    printf ("%s\n", VERSION_TAG);

    user_options_destroy (hashcat_ctx);

    hashcat_destroy (hashcat_ctx);

    hcfree (hashcat_ctx);

    return 0;
  }

  // module_options_init () has collected the options from every module and written the cache already

  if (user_options->module_cache_rebuild == true)
  {
    const int rc = module_options_cache_report (hashcat_ctx);

    user_options_destroy (hashcat_ctx);

    hashcat_destroy (hashcat_ctx);

    hcfree (hashcat_ctx);

    return rc;
  }

  // the report is decided before the session runs, because a session that fails still ends here

  const bool timing_report_enabled = main_timing_report_enabled (user_options);

  main_timing_stop (MAIN_TIMING_COMMAND_SETUP);

  // init a hashcat session; this initializes backend devices, hwmon, etc

  welcome_screen (hashcat_ctx, VERSION_TAG);

  int rc_final = -1;

  main_timing_start (MAIN_TIMING_SESSION_INIT);

  const int session_init_rc = hashcat_session_init (hashcat_ctx, install_folder, shared_folder, argc, argv, COMPTIME);

  main_timing_stop (MAIN_TIMING_SESSION_INIT);

  if (session_init_rc == 0)
  {
    if (hashcat_ctx->restore_ctx->print_only == true)
    {
      // --restore has printed what the restore file holds and stopped there

      rc_final = 0;
    }
    else if (user_options->usage > 0)
    {
      usage_big_print (hashcat_ctx);

      rc_final = 0;
    }
    else if (user_options->hash_info > 0)
    {
      hash_info (hashcat_ctx);

      rc_final = 0;
    }
    else if (user_options->backend_info > 0)
    {
      // if this is just backend_info, no need to execute some real cracking session

      backend_info (hashcat_ctx);

      rc_final = 0;
    }
    else
    {
      // now execute hashcat

      backend_info_compact (hashcat_ctx);

      user_options_info (hashcat_ctx);

      sigterm_hashcat_ctx = hashcat_ctx;

      signal (SIGTERM, sigterm_abort);

      rc_final = hashcat_session_execute (hashcat_ctx);

      // The attack is over, so there is nothing left to stop gracefully, and a teardown that hangs,
      // in a driver for example, can still be ended with SIGTERM as before.

      sigterm_hashcat_ctx = NULL;

      signal (SIGTERM, SIG_DFL);
    }
  }

  // A wrong attack command exits -2, an unusable task -12 and a failed bridge -13, so a caller can tell them apart
  // from the generic -1. Most sites surface as -1, but the restore-value check aborts through
  // myabort, which reports 2, so that code is refined here too. Read before hashcat_session_destroy,
  // while status_ctx is still valid.

  const rc_final_t rc_error = status_get_rc_error (hashcat_ctx);

  if ((sigterm_received == 1) && ((rc_final == RC_FINAL_OK) || (rc_final == RC_FINAL_EXHAUSTED)) && (hashcat_ctx->status_ctx->devices_status != STATUS_CRACKED)) rc_final = RC_FINAL_ABORT;

  // A bridge failure that did not end the run, such as one only autotune saw, does not turn a later
  // quit into an error.

  const bool refine_abort = (rc_final == RC_FINAL_ABORT) && (rc_error != RC_FINAL_ERROR_BRIDGE);

  if (((rc_final == RC_FINAL_ERROR) || (refine_abort == true)) && (rc_error != RC_FINAL_OK)) rc_final = rc_error;

  // A bridge failure during autotune or the self-test says nothing about the kernel.

  if (((rc_final == RC_FINAL_ERROR_AUTOTUNE) || (rc_final == RC_FINAL_ERROR_SELFTEST)) && (rc_error == RC_FINAL_ERROR_BRIDGE)) rc_final = RC_FINAL_ERROR_BRIDGE;

  // the session teardown below can still log an error, which belongs above the banner, and it takes
  // user_options with it

  const bool quiet = user_options->quiet;

  // A run that stopped short leaves a restore file that continues it, and the session teardown
  // below frees the context that knows where. Only a file this run wrote counts, so an earlier
  // session's file is never offered as this one's.

  const restore_ctx_t *restore_ctx = hashcat_ctx->restore_ctx;

  char *restore_left = NULL;

  if ((restore_ctx->enabled == true) && (restore_ctx->written == true) && (hc_path_exist (restore_ctx->eff_restore_file) == true))
  {
    restore_left = hcstrdup (restore_ctx->eff_restore_file);
  }

  const bool restore_named = (user_options->restore_file_path != NULL);

  // finish the hashcat session, this shuts down backend devices, hwmon, etc

  main_timing_start (MAIN_TIMING_SESSION_DESTROY);

  hashcat_session_destroy (hashcat_ctx);

  main_timing_stop (MAIN_TIMING_SESSION_DESTROY);

  // The two timestamps end the output, so what the user does next goes above them rather than after
  // the last line of the run.

  if ((restore_left != NULL) && (quiet == false))
  {
    if (restore_named == true)
    {
      event_log_advice (hashcat_ctx, "To continue this session, run hashcat with --restore-file-path %s --restore, which prints the command for it.", restore_left);
    }
    else if (user_options->profile_dir != NULL)
    {
      // the restore file is in the profile folder's sessions folder, which only --profile-dir finds again

      event_log_advice (hashcat_ctx, "To continue this session, run hashcat with --profile-dir %s --session %s --restore, which prints the command for it.", user_options->profile_dir, user_options->session);
    }
    else
    {
      event_log_advice (hashcat_ctx, "To continue this session, run hashcat with --session %s --restore, which prints the command for it.", user_options->session);
    }

    event_log_advice (hashcat_ctx, NULL);
  }

  hcfree (restore_left);

  main_error_banner (hashcat_ctx, rc_final, quiet);

  // finished with hashcat, clean up

  const time_t proc_stop = time (NULL);

  goodbye_screen (hashcat_ctx, proc_start, proc_stop);

  main_timing_report (hashcat_ctx, timing_report_enabled, rc_final);

  hashcat_destroy (hashcat_ctx);

  hcfree (hashcat_ctx);

  return rc_final;
}
