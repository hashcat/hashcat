/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "memory.h"
#include "event.h"
#include "user_options.h"
#include "shared.h"
#include "filehandling.h"
#include "path.h"
#include "pidfile.h"
#include "folder.h"
#include "thread.h"
#include "restore.h"

#include <time.h>

static void init_restore (hashcat_ctx_t *hashcat_ctx)
{
  const folder_config_t *folder_config = hashcat_ctx->folder_config;
  restore_ctx_t         *restore_ctx   = hashcat_ctx->restore_ctx;

  restore_data_t *rd = (restore_data_t *) hcmalloc (sizeof (restore_data_t));

  restore_ctx->rd = rd;

  rd->version = RESTORE_VERSION_CUR;

  rd->argc = restore_ctx->argc;
  rd->argv = restore_ctx->argv;

  restore_ctx->cwd = hcstrdup (folder_config->cwd);
}

// Everything that comes out of the restore file is shown to the user before it is acted on, and the
// file can hold any byte at all. A terminal escape sequence in there would let the file decide what
// the screen says about it, so anything outside printable ASCII is written as \xNN instead.

static char *restore_str_escape (const char *src)
{
  const size_t src_len = strlen (src);

  char *dst = (char *) hcmalloc ((src_len * 4) + 1);

  size_t dst_len = 0;

  for (size_t i = 0; i < src_len; i++)
  {
    const u8 c = (u8) src[i];

    if ((c >= 0x20) && (c <= 0x7e))
    {
      dst[dst_len] = (char) c;

      dst_len++;

      continue;
    }

    snprintf (&dst[dst_len], 5, "\\x%02x", c);

    dst_len += 4;
  }

  dst[dst_len] = 0;

  return dst;
}

// The command line printed for --restore is meant to be pasted into a shell, which is somewhere the
// arguments in the file have never been. Quoting them is not cosmetic. An argument holding
// '; rm -rf ~; ' would otherwise turn something the file controls into something the shell runs, and
// that would be a worse hole than the one being closed.
//
// A word built only out of the characters below means the same thing quoted or not, and nearly all of
// a hashcat command line is built out of exactly those. Anything else is wrapped, in single quotes on
// a POSIX shell where every byte inside is literal, and in double quotes on Windows because cmd.exe
// does not take single ones.

static bool restore_char_is_bare (const char c)
{
  if ((c >= 'A') && (c <= 'Z')) return true;
  if ((c >= 'a') && (c <= 'z')) return true;
  if ((c >= '0') && (c <= '9')) return true;

  if (strchr ("_./=:,@+-", c) != NULL) return true;

  return false;
}

static char *restore_shell_quote (const char *src)
{
  const size_t src_len = strlen (src);

  bool bare = (src_len > 0);

  for (size_t i = 0; i < src_len; i++)
  {
    if (restore_char_is_bare (src[i]) == true) continue;

    bare = false;

    break;
  }

  if (bare == true) return hcstrdup (src);

  // A single quote inside single quotes cannot be escaped, so the quoting is closed, the quote is
  // passed through on its own, and the quoting is opened again. That is four characters for one, and
  // it is the worst any byte can cost.

  char *dst = (char *) hcmalloc ((src_len * 4) + 3);

  size_t dst_len = 0;

  #if defined (_WIN)

  // cmd.exe gives a backslash no meaning of its own, and the characters that could end the quoted
  // region early are rejected as not pasteable before this runs, so the bytes can go through as they
  // are. The program being started parses its own argv though, and that parser folds a run of
  // backslashes touching a double quote into half as many. A trailing run would swallow the closing
  // quote, so it is doubled. Backslashes anywhere else are literal, which keeps a printed path
  // looking like the path.

  dst[dst_len] = '"';

  dst_len++;

  for (size_t i = 0; i < src_len; i++)
  {
    dst[dst_len] = src[i];

    dst_len++;
  }

  size_t tail = 0;

  while ((tail < src_len) && (src[src_len - 1 - tail] == '\\')) tail++;

  for (size_t i = 0; i < tail; i++)
  {
    dst[dst_len] = '\\';

    dst_len++;
  }

  dst[dst_len] = '"';

  dst_len++;

  #else

  dst[dst_len] = '\'';

  dst_len++;

  for (size_t i = 0; i < src_len; i++)
  {
    const char c = src[i];

    if (c == '\'')
    {
      dst[dst_len + 0] = '\'';
      dst[dst_len + 1] = '\\';
      dst[dst_len + 2] = '\'';
      dst[dst_len + 3] = '\'';

      dst_len += 4;

      continue;
    }

    // fish reads \\ and \' inside single quotes as escapes, so a backslash left inside them can
    // swallow the closing quote there. Like the single quote, it is written outside the quotes,
    // where every shell reads \\ as one backslash.

    if (c == '\\')
    {
      dst[dst_len + 0] = '\'';
      dst[dst_len + 1] = '\\';
      dst[dst_len + 2] = '\\';
      dst[dst_len + 3] = '\'';

      dst_len += 4;

      continue;
    }

    dst[dst_len] = c;

    dst_len++;
  }

  dst[dst_len] = '\'';

  dst_len++;

  #endif

  dst[dst_len] = 0;

  return dst;
}

// No quoting makes a byte the terminal reads as a command safe to hand back to the user as something
// to paste, so a file holding one gets no pasteable line at all. On Windows five printable
// characters join that list. cmd.exe expands %VAR% inside double quotes and there is no quoting that
// stops it. With delayed expansion enabled the same happens to !VAR!. And cmd.exe does not let a
// backslash escape a double quote, so a double quote inside an argument would end the quoted region
// and hand the rest of the argument to the shell. PowerShell, the default shell on current Windows,
// expands $name and $(...) inside double quotes and reads a backtick as an escape, including one in
// front of the closing quote. No double quoting is safe in both shells, so these are refused too.

static bool restore_str_is_pasteable (const char *src)
{
  const size_t src_len = strlen (src);

  for (size_t i = 0; i < src_len; i++)
  {
    const u8 c = (u8) src[i];

    if (c <  0x20) return false;
    if (c >  0x7e) return false;

    #if defined (_WIN)
    if (c == '%') return false;
    if (c == '!') return false;
    if (c == '"') return false;
    if (c == '$') return false;
    if (c == '`') return false;
    #endif
  }

  return true;
}

// A restore file stores each argument as it was typed, so a control byte in one is possible but rare,
// and unusual enough to be worth a look. Text outside ASCII is common, from a path or a mask the
// user typed, and so is a %, ! or double quote.

static bool restore_str_has_control (const char *src)
{
  const size_t src_len = strlen (src);

  for (size_t i = 0; i < src_len; i++)
  {
    const u8 c = (u8) src[i];

    if (c <  0x20) return true;
    if (c == 0x7f) return true;
  }

  return false;
}

// The options below are hashcat's own bookkeeping and are appended fresh to every printed command
// line, so a copy left over from a previous resume is dropped rather than printed twice.

// A restore file named by a relative path was resolved against the directory hashcat was started in,
// and the printed command line may begin by changing to a different one. Printing the path as it was
// given would then point at a file that is not there, so it is made absolute first.

static bool restore_path_is_absolute (const char *path)
{
  if (path[0] == '/') return true;

  #if defined (_WIN)
  if (path[0] == '\\') return true;
  if ((path[0] != 0) && (path[1] == ':')) return true;
  #endif

  return false;
}

// The printed command line is sized before it is built, so this never has to cut anything. It is
// bounded anyway, because a buffer that is one byte short should print a short command line rather
// than corrupt the heap.

static size_t restore_cmd_append (char *dst, const size_t dst_sz, size_t dst_len, const char *src)
{
  const size_t src_len = strlen (src);

  for (size_t i = 0; i < src_len; i++)
  {
    if (dst_len == (dst_sz - 1)) break;

    dst[dst_len] = src[i];

    dst_len++;
  }

  dst[dst_len] = 0;

  return dst_len;
}

static bool restore_arg_is_ours (const char *arg)
{
  if (strcmp (arg, "--restore")           == 0) return true;
  if (strcmp (arg, "--restore-position")  == 0) return true;
  if (strcmp (arg, "--restore-file-path") == 0) return true;

  if (strncmp (arg, "--restore-file-path=", sizeof ("--restore-file-path=") - 1) == 0) return true;

  return false;
}

static int check_restore_cwd (hashcat_ctx_t *hashcat_ctx, const bool with_chdir, MAYBE_UNUSED const char *install_folder, const char *shared_folder);

// The check value ties the argv slot to this low half. An older hashcat writes a pointer back there
// when that hashcat resumes the file and saves it again, and the check keeps it from being taken for a
// high half. That older hashcat cannot hold a position past 2^64, so a slot it rewrote is read as a
// high half of zero.

#ifdef U128_WIDE
static u32 restore_words_cur_check (const u64 lo, const u64 hi)
{
  const u64 mix = lo ^ (hi * 0x9e3779b97f4a7c15ULL) ^ 0x31323862ULL;

  const u32 check = (u32) (mix >> 32) ^ (u32) (mix >> 0);

  return check;
}
#endif

static u64 restore_read_words_cur_hi (MAYBE_UNUSED const restore_data_t *rd)
{
  #ifdef U128_WIDE
  if (rd->version < RESTORE_VERSION_WIDE) return 0;

  u64 hi = 0;

  memcpy (&hi, &rd->argv, sizeof (hi));

  if (rd->words_cur_check != restore_words_cur_check (rd->words_cur, hi)) return 0;

  return hi;
  #else
  return 0;
  #endif
}

// Since RESTORE_VERSION_CWD the working directory is kept at the end of the file, as its bytes, a u32
// length and the four bytes of restore_cwd_magic, in that order. It is found from the end, so the
// argument lines before it are never counted, and an argument holding a newline cannot move it. A
// file without it ends in the newline of its last argument, which the magic does not end in.
//
// The fixed field in the header still holds the directory when it fits, for an older hashcat, which
// stops reading after the argument lines. When it does not fit the field is left empty, and an older
// hashcat refuses the file rather than entering a shortened path.
//
// A writer takes the directory from folder_config_init (), whose getcwd () buffer holds at most
// HCBUFSIZ_TINY - 2 bytes of it, so a longer one did not come from hashcat.

static const u8 restore_cwd_magic[4] = { 'h', 'c', 'w', 'd' };

static int read_restore_cwd (hashcat_ctx_t *hashcat_ctx, HCFILE *fp)
{
  restore_ctx_t *restore_ctx = hashcat_ctx->restore_ctx;

  const char *eff_restore_file = restore_ctx->eff_restore_file;

  // The argument lines start here, and the read goes back here once the directory is read.

  const off_t argv_pos = hc_ftell (fp);

  if ((argv_pos == -1) || (hc_fseek (fp, 0, SEEK_END) == -1))
  {
    event_log_error (hashcat_ctx, "Cannot read %s", eff_restore_file);

    return -1;
  }

  const off_t file_size = hc_ftell (fp);

  const off_t tail_size = (off_t) (sizeof (u32) + sizeof (restore_cwd_magic));

  if (file_size < (argv_pos + tail_size))
  {
    event_log_error (hashcat_ctx, "No working directory within restore file %s", eff_restore_file);

    return -1;
  }

  if (hc_fseek (fp, file_size - tail_size, SEEK_SET) == -1)
  {
    event_log_error (hashcat_ctx, "Cannot read %s", eff_restore_file);

    return -1;
  }

  u32 cwd_len = 0;

  u8 magic[sizeof (restore_cwd_magic)];

  if (hc_fread (&cwd_len, sizeof (cwd_len), 1, fp) != 1)
  {
    event_log_error (hashcat_ctx, "Cannot read %s", eff_restore_file);

    return -1;
  }

  if (hc_fread (magic, sizeof (magic), 1, fp) != 1)
  {
    event_log_error (hashcat_ctx, "Cannot read %s", eff_restore_file);

    return -1;
  }

  if (memcmp (magic, restore_cwd_magic, sizeof (magic)) != 0)
  {
    event_log_error (hashcat_ctx, "No working directory within restore file %s", eff_restore_file);

    return -1;
  }

  if ((cwd_len == 0) || (cwd_len > (HCBUFSIZ_TINY - 2)))
  {
    event_log_error (hashcat_ctx, "Invalid working directory length within restore file %s", eff_restore_file);

    return -1;
  }

  // The writer ends every argument line with a newline and writes at least one, so the directory
  // starts right after a newline that is not part of the header. A length that is off by a few bytes
  // lands somewhere else.

  const off_t cwd_pos = file_size - tail_size - (off_t) cwd_len;

  if ((cwd_pos - 1) < argv_pos)
  {
    event_log_error (hashcat_ctx, "Invalid working directory length within restore file %s", eff_restore_file);

    return -1;
  }

  if (hc_fseek (fp, cwd_pos - 1, SEEK_SET) == -1)
  {
    event_log_error (hashcat_ctx, "Cannot read %s", eff_restore_file);

    return -1;
  }

  u8 sep = 0;

  if (hc_fread (&sep, sizeof (sep), 1, fp) != 1)
  {
    event_log_error (hashcat_ctx, "Cannot read %s", eff_restore_file);

    return -1;
  }

  if (sep != '\n')
  {
    event_log_error (hashcat_ctx, "Invalid working directory length within restore file %s", eff_restore_file);

    return -1;
  }

  char *cwd = (char *) hcmalloc (cwd_len + 1);

  if (hc_fread (cwd, cwd_len, 1, fp) != 1)
  {
    event_log_error (hashcat_ctx, "Cannot read %s", eff_restore_file);

    hcfree (cwd);

    return -1;
  }

  // A zero inside would end the string there, and everything that prints or enters the directory
  // would then use less of it than the file holds.

  if (memchr (cwd, 0, cwd_len) != NULL)
  {
    event_log_error (hashcat_ctx, "Invalid working directory within restore file %s", eff_restore_file);

    hcfree (cwd);

    return -1;
  }

  cwd[cwd_len] = 0;

  if (hc_fseek (fp, argv_pos, SEEK_SET) == -1)
  {
    event_log_error (hashcat_ctx, "Cannot read %s", eff_restore_file);

    hcfree (cwd);

    return -1;
  }

  hcfree (restore_ctx->cwd);

  restore_ctx->cwd = cwd;

  return 0;
}

static int read_restore (hashcat_ctx_t *hashcat_ctx, const bool with_argv, const bool with_chdir, const char *install_folder, const char *shared_folder)
{
  restore_ctx_t *restore_ctx = hashcat_ctx->restore_ctx;

  if (restore_ctx->enabled == false) return 0;

  char *eff_restore_file = restore_ctx->eff_restore_file;

  HCFILE fp;

  if (hc_fopen (&fp, eff_restore_file, "rb") == false)
  {
    event_log_error (hashcat_ctx, "Restore file '%s': %s", eff_restore_file, hc_fopen_strerror ());

    return -1;
  }

  restore_data_t *rd = restore_ctx->rd;

  if (hc_fread (rd, sizeof (restore_data_t), 1, &fp) != 1)
  {
    event_log_error (hashcat_ctx, "Cannot read %s", eff_restore_file);

    hc_fclose (&fp);

    return -1;
  }

  // This comes before anything else in the file is used. Under --restore-position the end of this
  // function enters the recorded directory and writes the pid file again.

  if (rd->version < RESTORE_VERSION_MIN)
  {
    event_log_error (hashcat_ctx, "Incompatible restore-file version.");

    hc_fclose (&fp);

    return -1;
  }

  restore_ctx->words_cur_hi = restore_read_words_cur_hi (rd);

  // cwd is read straight out of the file and everything below reads it as a string. Nothing in the
  // file guarantees a zero appears anywhere in those 256 bytes, and a path filling all of them would
  // run chdir and the error messages off the end of the struct.

  rd->cwd[sizeof (rd->cwd) - 1] = 0;

  hcfree (restore_ctx->cwd);

  restore_ctx->cwd = hcstrdup (rd->cwd);

  if ((rd->version >= RESTORE_VERSION_CWD) && (read_restore_cwd (hashcat_ctx, &fp) == -1))
  {
    hc_fclose (&fp);

    return -1;
  }

  // Under --restore-position only the position is wanted, so the argv in the file is never read and
  // never parsed. The read above overwrote argc and the argv pointer with what the file said, so
  // both are put back to this session's own command line, which is what gets written out again.

  if (with_argv == false)
  {
    rd->argc = restore_ctx->argc;
    rd->argv = restore_ctx->argv;

    hc_fclose (&fp);

    return check_restore_cwd (hashcat_ctx, with_chdir, install_folder, shared_folder);
  }

  // we only use these 2 checks to avoid "tainted string" warnings

  if (rd->argc < 1)
  {
    event_log_error (hashcat_ctx, "Unusually low number of arguments (argc) within restore file %s", eff_restore_file);

    hc_fclose (&fp);

    return -1;
  }

  if (rd->argc > 250) // some upper bound check is always good (with some dirs/dicts it could be a large string)
  {
    event_log_error (hashcat_ctx, "Unusually high number of arguments (argc) within restore file %s", eff_restore_file);

    hc_fclose (&fp);

    return -1;
  }

  // One more than argc, left as the NULL the C runtime puts at argv[argc] for main. Code that walks
  // this array reads that element when there are no positional arguments left, and a restore file
  // can say there are none.

  rd->argv = (char **) hccalloc (rd->argc + 1, sizeof (char *));

  char *buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

  if (buf == NULL)
  {
    event_log_error(hashcat_ctx, "hcmalloc: %s", strerror(errno));
    hc_fclose(&fp);
    hcfree(rd->argv);
    return -1;
  }

  for (u32 i = 0; i < rd->argc; i++)
  {
    if (hc_fgets (buf, HCBUFSIZ_LARGE - 1, &fp) == NULL)
    {
      event_log_error (hashcat_ctx, "Cannot read %s", eff_restore_file);

      hc_fclose (&fp);

      hcfree (buf);

      for (u32 j = 0; j < i; j++) hcfree (rd->argv[j]);

      hcfree (rd->argv);

      return -1;
    }

    // Every writer ends each argument with a newline, so a line without one is not a whole argument.
    // It is the end of a file cut short, a line longer than the buffer or a line holding a zero byte,
    // and cutting its last byte would give a command line the session never ran.

    const size_t len = strlen (buf);

    if ((len == 0) || (buf[len - 1] != '\n'))
    {
      if (hc_feof (&fp) != 0)
      {
        event_log_error (hashcat_ctx, "Truncated argument line within restore file %s", eff_restore_file);
      }
      else
      {
        event_log_error (hashcat_ctx, "Invalid argument line within restore file %s", eff_restore_file);
      }

      hc_fclose (&fp);

      hcfree (buf);

      for (u32 j = 0; j < i; j++) hcfree (rd->argv[j]);

      hcfree (rd->argv);

      return -1;
    }

    buf[len - 1] = 0;

    rd->argv[i] = hcstrdup (buf);
  }

  hcfree (buf);

  // Only here is the array complete. Both returns between the allocation and this point give the array
  // back before they return, so a flag set beside the allocation would still be true with nothing left
  // for it to describe.

  restore_ctx->rd_argv_owned = true;

  hc_fclose (&fp);

  return check_restore_cwd (hashcat_ctx, with_chdir, install_folder, shared_folder);
}

static int check_restore_cwd (hashcat_ctx_t *hashcat_ctx, const bool with_chdir, MAYBE_UNUSED const char *install_folder, const char *shared_folder)
{
  restore_ctx_t   *restore_ctx   = hashcat_ctx->restore_ctx;
  folder_config_t *folder_config = hashcat_ctx->folder_config;

  // Under --restore nothing is run and the directory is only printed, so a session whose directory
  // has since been moved or deleted still gets its command line shown rather than an error.

  if (with_chdir == false) return 0;

  // The directory can be up to 4094 bytes and grows when escaped, while the event log cuts a message
  // at HCBUFSIZ_SMALL. Every line that names it is therefore printed here directly, so it is never cut.
  // Warnings go where main_log_warning () sends them, which keeps a --stdout candidate stream clean.

  FILE *warn_fp = (hashcat_ctx->user_options->stdout_flag == true) ? stderr : stdout;

  if (hc_path_exist (restore_ctx->cwd) == false)
  {
    const int path_errno = errno;

    char *cwd = restore_str_escape (restore_ctx->cwd);

    fprintf (stderr, "%s: %s\n", cwd, strerror (path_errno));

    hcfree (cwd);

    return -1;
  }

  if (hc_path_is_directory (restore_ctx->cwd) == false)
  {
    const int path_errno = errno;

    char *cwd = restore_str_escape (restore_ctx->cwd);

    fprintf (stderr, "%s: %s\n", cwd, strerror (path_errno));

    hcfree (cwd);

    return -1;
  }

  if (strcmp (restore_ctx->cwd, folder_config->cwd) != 0) // check if we need to change the current working directory
  {
    char *cwd = restore_str_escape (restore_ctx->cwd);

    fprintf (warn_fp, "Changing current working directory to '%s'\n\n", cwd);

    fflush (warn_fp);

    hcfree (cwd);

    // The folders are set up again below from the ones the session was given. What the first set up
    // made of them would give a copy that runs from its own folder the installed layout. The install
    // folder is resolved before the chdir (), as the first set up resolved it, so that a relative one
    // names the same folder. One that did not resolve was taken as / then, and NULL is / as well.

    char *install_folder_real = NULL;

    #if defined (_POSIX)
    if (install_folder != NULL) install_folder_real = realpath (install_folder, NULL);
    #endif

    if (chdir (restore_ctx->cwd))
    {
      hcfree (install_folder_real);

      char *cwd_err = restore_str_escape (restore_ctx->cwd);

      fprintf (stderr, "Directory '%s' needed to restore the session was not found.\n", cwd_err);

      hcfree (cwd_err);

      event_log_warning (hashcat_ctx, "Either create the directory, or update the directory within the .restore file.");
      event_log_warning (hashcat_ctx, "Restore files can be analyzed and modified with analyze_hc_restore.pl:");
      event_log_warning (hashcat_ctx, "    https://github.com/philsmd/analyze_hc_restore");
      event_log_warning (hashcat_ctx, "Directory must contain all files and folders from the original command line.");
      event_log_warning (hashcat_ctx, NULL);

      return -1;
    }

    // if we are here, we also need to update the folder_config and .pid file:

    /**
     * updated folders
     */

    folder_config_destroy (hashcat_ctx);

    const int rc_folder_config_init = folder_config_init (hashcat_ctx, install_folder_real, shared_folder);

    hcfree (install_folder_real);

    if (rc_folder_config_init == -1) return -1;

    /**
     * updated pidfile
     */

    pidfile_ctx_destroy (hashcat_ctx);

    if (pidfile_ctx_init (hashcat_ctx) == -1) return -1;
  }

  return 0;
}

static void write_restore_failed (hashcat_ctx_t *hashcat_ctx, const char *path, const char *reason)
{
  restore_ctx_t *restore_ctx = hashcat_ctx->restore_ctx;

  if (restore_ctx->write_failed == false) event_log_error (hashcat_ctx, "%s: %s", path, reason);

  restore_ctx->write_failed = true;
}

static int write_restore (hashcat_ctx_t *hashcat_ctx, const u128 words_cur)
{
  const mask_ctx_t     *mask_ctx     = hashcat_ctx->mask_ctx;
  const restore_ctx_t  *restore_ctx  = hashcat_ctx->restore_ctx;
  const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;

  if (restore_ctx->enabled == false) return 0;

  restore_data_t *rd = restore_ctx->rd;

  rd->masks_pos = mask_ctx->masks_pos;
  rd->dicts_pos = straight_ctx->dicts_pos;
  rd->words_cur = u128_lo (words_cur);
  rd->version   = RESTORE_VERSION_CUR;

  // What goes into the file: the high half of the position in the argv slot, see restore_data_t.
  // The struct in memory keeps its own argv, which the lines below still write out.

  restore_data_t rd_disk = *rd;

  // The fixed field gets the working directory only when all of it fits, see read_restore_cwd ().

  const size_t cwd_len = strlen (restore_ctx->cwd);

  const bool cwd_fits = (cwd_len < sizeof (rd_disk.cwd));

  memset (rd_disk.cwd, 0, sizeof (rd_disk.cwd));

  if (cwd_fits == true) memcpy (rd_disk.cwd, restore_ctx->cwd, cwd_len);

  #ifdef U128_WIDE
  const u64 words_cur_hi = u128_hi (words_cur);

  memset (&rd_disk.argv, 0, sizeof (rd_disk.argv));
  memcpy (&rd_disk.argv, &words_cur_hi, sizeof (words_cur_hi));

  rd_disk.words_cur_check = restore_words_cur_check (rd_disk.words_cur, words_cur_hi);
  #endif

  char *new_restore_file = restore_ctx->new_restore_file;

  HCFILE fp;

  if (hc_fopen (&fp, new_restore_file, "wb") == false)
  {
    write_restore_failed (hashcat_ctx, new_restore_file, hc_fopen_strerror ());

    return -1;
  }

  if (setvbuf (fp.pfp, NULL, _IONBF, 0))
  {
    write_restore_failed (hashcat_ctx, new_restore_file, strerror (errno));

    hc_fclose (&fp);

    return -1;
  }

  // A full disk lets the open through and fails the writes. The stream is unbuffered, so each write
  // reports its own result, and cycle_restore () must not replace the last restore file with a short
  // one.

  bool written = (hc_fwrite (&rd_disk, sizeof (restore_data_t), 1, &fp) == 1);

  for (u32 i = 0; i < rd->argc; i++)
  {
    if (written == false) break;

    if (hc_fprintf (&fp, "%s", rd->argv[i]) < 0) written = false;

    if (hc_fputc ('\n', &fp) == EOF) written = false;
  }

  // The working directory goes last, with its length and the magic after it, see read_restore_cwd ().

  const u32 cwd_len32 = (u32) cwd_len;

  if ((written == true) && (hc_fwrite (restore_ctx->cwd,  cwd_len,                    1, &fp) != 1)) written = false;
  if ((written == true) && (hc_fwrite (&cwd_len32,        sizeof (cwd_len32),         1, &fp) != 1)) written = false;
  if ((written == true) && (hc_fwrite (restore_cwd_magic, sizeof (restore_cwd_magic), 1, &fp) != 1)) written = false;

  if (written == true) hc_fflush (&fp);

  if ((written == true) && (hc_fsync (&fp) == -1)) written = false;

  // no call has run since the one that failed, so errno is still the reason

  const int write_errno = errno;

  const int close_rc = hc_fclose (&fp);

  rd->masks_pos = 0;
  rd->dicts_pos = 0;
  rd->words_cur = 0;

  if (written == false)
  {
    write_restore_failed (hashcat_ctx, new_restore_file, strerror (write_errno));

    return -1;
  }

  if (close_rc == -1)
  {
    write_restore_failed (hashcat_ctx, new_restore_file, strerror (errno));

    return -1;
  }

  return 0;
}

// A new session takes the restore file name of an earlier one of the same name, and its first
// update would replace what that session left. The earlier file is moved aside instead, named after
// the time it was last written, so a run started again by mistake loses nothing of the session it
// interrupted. This runs once during startup rather than at the first update, which was a point in
// the middle of the run that moved with the speed of the attack. A file that cannot be moved aside
// turns the restore file off for this run rather than being replaced.

void restore_keep_earlier (hashcat_ctx_t *hashcat_ctx)
{
  restore_ctx_t        *restore_ctx  = hashcat_ctx->restore_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (restore_ctx->enabled == false) return;

  // A run under --restore-position continues the file it read, so that is the one it replaces.

  if (user_options->restore_position == true) return;

  const char *eff_restore_file = restore_ctx->eff_restore_file;

  struct stat st;

  if (stat (eff_restore_file, &st) == -1) return;

  struct tm tm;

  char stamp[32];

  if ((localtime_r (&st.st_mtime, &tm) == NULL) || (strftime (stamp, sizeof (stamp), "%Y-%m-%d_%H-%M-%S", &tm) == 0))
  {
    strncpy (stamp, "old", sizeof (stamp));
  }

  char *kept = NULL;

  hc_asprintf (&kept, "%s.%s", eff_restore_file, stamp);

  for (u32 i = 2; hc_path_exist (kept) == true; i++)
  {
    hcfree (kept);

    hc_asprintf (&kept, "%s.%s-%u", eff_restore_file, stamp, i);
  }

  if (rename (eff_restore_file, kept) == -1)
  {
    event_log_error (hashcat_ctx, "%s: %s", eff_restore_file, strerror (errno));
    event_log_error (hashcat_ctx, "This is the restore file of an earlier session, and it could not be moved aside. This run writes no restore file.");

    hcfree (kept);

    // restore_ctx_destroy () gives nothing back once the context is disabled.

    hcfree (restore_ctx->cwd);

    restore_ctx->cwd = NULL;

    restore_ctx->enabled = false;

    return;
  }

  event_log_warning (hashcat_ctx, "Moved the restore file of an earlier session %s to %s.", user_options->session, kept);
  event_log_warning (hashcat_ctx, "To continue that session, run hashcat with --restore-file-path %s --restore.", kept);
  event_log_warning (hashcat_ctx, NULL);

  hcfree (kept);
}

int cycle_restore (hashcat_ctx_t *hashcat_ctx)
{
  restore_ctx_t *restore_ctx = hashcat_ctx->restore_ctx;

  if (restore_ctx->enabled == false) return 0;

  const mask_ctx_t     *mask_ctx     = hashcat_ctx->mask_ctx;
  const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;

  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  // A u128 is two stores, so the position is read once and under the lock the device threads write
  // it under. A torn read would put the file 2^64 positions off.

  hc_thread_mutex_lock (status_ctx->mux_dispatcher);

  const u128 words_cur = status_ctx->words_cur;

  hc_thread_mutex_unlock (status_ctx->mux_dispatcher);

  // no updates, no need to write
  if ((restore_ctx->masks_pos_prev == mask_ctx->masks_pos)
   && (restore_ctx->dicts_pos_prev == straight_ctx->dicts_pos)
   && (restore_ctx->words_cur_prev == words_cur)) return 0;

  const char *eff_restore_file = restore_ctx->eff_restore_file;
  const char *new_restore_file = restore_ctx->new_restore_file;

  // The last restore file stays until a new one is written in full, so a write that fails costs the
  // progress since that file and not the session. The positions count as written only once they are,
  // so a failed write is tried again at the next update even if the positions have not moved.

  if (write_restore (hashcat_ctx, words_cur) == -1)
  {
    unlink (new_restore_file);

    return -1;
  }

  restore_ctx->write_failed = false;

  restore_ctx->masks_pos_prev = mask_ctx->masks_pos;
  restore_ctx->dicts_pos_prev = straight_ctx->dicts_pos;
  restore_ctx->words_cur_prev = words_cur;

  // The new file takes the place of the last one in a single step, so a crash leaves one of the two
  // and never neither. Deleting the last one first would leave a moment once a second with no restore
  // file, and a kill or a power loss in that moment would lose the session. POSIX rename () replaces
  // an existing file. Windows rename () refuses to, and MoveFileEx () is the call that does.

  #if defined (_WIN)
  if (MoveFileExA (new_restore_file, eff_restore_file, MOVEFILE_REPLACE_EXISTING) == 0)
  {
    event_log_warning (hashcat_ctx, "Rename file '%s' to '%s': error %d", new_restore_file, eff_restore_file, (int) GetLastError ());

    return 0;
  }
  #else
  if (rename (new_restore_file, eff_restore_file) == -1)
  {
    event_log_warning (hashcat_ctx, "Rename file '%s' to '%s': %s", new_restore_file, eff_restore_file, strerror (errno));

    return 0;
  }
  #endif

  restore_ctx->written = true;

  return 0;
}

void unlink_restore (hashcat_ctx_t *hashcat_ctx)
{
  restore_ctx_t *restore_ctx = hashcat_ctx->restore_ctx;
  status_ctx_t  *status_ctx  = hashcat_ctx->status_ctx;

  if (restore_ctx->enabled == false) return;

  if ((status_ctx->devices_status == STATUS_EXHAUSTED) && (status_ctx->run_thread_level1 == true)) // this is to check for [c]heckpoint
  {
    unlink (restore_ctx->eff_restore_file);
    unlink (restore_ctx->new_restore_file);
  }

  if (status_ctx->devices_status == STATUS_CRACKED)
  {
    unlink (restore_ctx->eff_restore_file);
    unlink (restore_ctx->new_restore_file);
  }

  // A run that ends in STATUS_BYPASS was told to leave the last item of its queue, so nothing is
  // left to continue. Its restore file would only resume the item it left. A stop asked for after
  // the bypass clears run_main_level2 and ends the queue early, and then the file stays.

  if ((status_ctx->devices_status == STATUS_BYPASS) && (status_ctx->run_main_level2 == true))
  {
    unlink (restore_ctx->eff_restore_file);
    unlink (restore_ctx->new_restore_file);
  }
}

// A restore file is a command line. It used to be read out of the file, parsed by user_options_getopt
// as if it had been typed, and run, with whatever the user actually typed thrown away first. Every
// option was reachable that way, including the ones that name the files hashcat writes and the one
// that names a Python source file the bridges compile and execute.
//
// That cannot be filtered. An --outfile in the file is there because one was given when the session
// started, so refusing it would break the feature the file exists for. So the file stops being a
// command line instead: --restore prints what it holds and stops, and the printed line carries
// --restore-position, under which hashcat takes the position out of the file and nothing else. No
// argv is parsed out of a file on any path, so there is no option that turns the old behaviour back
// on.

static void print_restore_command (hashcat_ctx_t *hashcat_ctx, const u32 argc, char **argv)
{
  const restore_ctx_t   *restore_ctx   = hashcat_ctx->restore_ctx;
  const folder_config_t *folder_config = hashcat_ctx->folder_config;
  const user_options_t  *user_options  = hashcat_ctx->user_options;

  event_log_warning (hashcat_ctx, "A restore file holds the whole command line of the session it belongs to, and hashcat does");
  event_log_warning (hashcat_ctx, "not run it for you. What this one holds is below.");
  event_log_warning (hashcat_ctx, NULL);

  bool pasteable = restore_str_is_pasteable (restore_ctx->cwd);

  for (u32 i = 1; i < argc; i++)
  {
    if (restore_str_is_pasteable (argv[i]) == true) continue;

    pasteable = false;

    break;
  }

  // The restore file is named on the printed line as an absolute path, because the line may begin by
  // changing to the directory the session was started in.

  char *restore_path = NULL;

  if (restore_path_is_absolute (restore_ctx->eff_restore_file) == true)
  {
    restore_path = hcstrdup (restore_ctx->eff_restore_file);
  }
  else
  {
    hc_asprintf (&restore_path, "%s/%s", folder_config->cwd, restore_ctx->eff_restore_file);
  }

  if (pasteable == false)
  {
    bool control = restore_str_has_control (restore_ctx->cwd);

    for (u32 i = 1; i < argc; i++)
    {
      if (restore_str_has_control (argv[i]) == false) continue;

      control = true;

      break;
    }

    if (control == true)
    {
      event_log_warning (hashcat_ctx, "Part of it is control bytes, so it is not printed as a command line to run. An argument");
      event_log_warning (hashcat_ctx, "typed at a prompt rarely holds one. Look at this file before you use it:");
      event_log_warning (hashcat_ctx, NULL);
      event_log_warning (hashcat_ctx, "    https://github.com/philsmd/analyze_hc_restore");
    }
    else
    {
      #if defined (_WIN)
      event_log_warning (hashcat_ctx, "Part of it is text outside ASCII, or a %%, !, double quote, $ or backtick that cmd.exe or");
      event_log_warning (hashcat_ctx, "PowerShell would act on, so it is not printed as a command line to run. Every argument is");
      event_log_warning (hashcat_ctx, "listed instead, with each byte outside ASCII written as \\xNN.");
      #else
      event_log_warning (hashcat_ctx, "Part of it is text outside ASCII, so it is not printed as a command line to run. Every");
      event_log_warning (hashcat_ctx, "argument is listed instead, with each byte outside ASCII written as \\xNN.");
      #endif
    }

    event_log_warning (hashcat_ctx, NULL);

    // The directory can be up to HCBUFSIZ_TINY - 2 bytes and every byte can escape to four, which is
    // more than the event log keeps of a message. It goes out with printf like the pasteable line
    // below, so it is never cut.

    char *cwd = restore_str_escape (restore_ctx->cwd);

    printf ("  directory    %s\n", cwd);

    fflush (stdout);

    hcfree (cwd);

    // The restore options a previous resume left in the file are dropped here as they are from the
    // pasteable line. Retyped after the two options below, a stale --restore-file-path would win.

    for (u32 i = 1; i < argc; i++)
    {
      if (restore_arg_is_ours (argv[i]) == true)
      {
        if (strcmp (argv[i], "--restore-file-path") == 0) i++;

        continue;
      }

      char *arg = restore_str_escape (argv[i]);

      event_log_warning (hashcat_ctx, "  argument %3u %s", i, arg);

      hcfree (arg);
    }

    event_log_warning (hashcat_ctx, NULL);
    event_log_warning (hashcat_ctx, "To resume, change to the directory above and type the command yourself, with these two options");
    event_log_warning (hashcat_ctx, "in front of the arguments listed:");
    event_log_warning (hashcat_ctx, NULL);

    char *path = restore_str_escape (restore_path);

    event_log_warning (hashcat_ctx, "  --restore-position --restore-file-path=%s", path);
    event_log_warning (hashcat_ctx, NULL);

    hcfree (path);
    hcfree (restore_path);

    return;
  }

  event_log_warning (hashcat_ctx, "Read it, then run it yourself if it is what you expect:");
  event_log_warning (hashcat_ctx, NULL);

  // argv[0] is in the file as well and the file is not trusted, so the name of the program to run is
  // never taken from it. It is the binary the user has just started.

  const char *hc_bin = (user_options->hc_bin == NULL) ? PROGNAME : user_options->hc_bin;

  char *bin_quoted  = restore_shell_quote (hc_bin);
  char *path_quoted = restore_shell_quote (restore_path);

  hcfree (restore_path);

  char **quoted = (char **) hccalloc (argc, sizeof (char *));

  size_t cmd_sz = strlen (bin_quoted) + strlen (path_quoted) + 64;

  for (u32 i = 1; i < argc; i++)
  {
    if (restore_arg_is_ours (argv[i]) == true)
    {
      // --restore-file-path carries its value in the argument after it, so both of them go.

      if (strcmp (argv[i], "--restore-file-path") == 0) i++;

      continue;
    }

    quoted[i] = restore_shell_quote (argv[i]);

    cmd_sz += strlen (quoted[i]) + 1;
  }

  char *cmd = (char *) hcmalloc (cmd_sz);

  size_t cmd_len = 0;

  cmd_len = restore_cmd_append (cmd, cmd_sz, cmd_len, bin_quoted);

  // The two options hashcat adds go in front of the arguments the user typed, not after them. A
  // command line may contain "--", and everything after that is an operand rather than an option:
  // appended at the end they would arrive as two more work arguments and the printed line would
  // fail with "--restore-position: No such file or directory". In front they are read as options
  // whatever the rest of the line looks like, and the order makes no difference anywhere else
  // because the options may appear in any position.

  cmd_len = restore_cmd_append (cmd, cmd_sz, cmd_len, " --restore-position --restore-file-path=");
  cmd_len = restore_cmd_append (cmd, cmd_sz, cmd_len, path_quoted);

  for (u32 i = 1; i < argc; i++)
  {
    if (quoted[i] == NULL) continue;

    cmd_len = restore_cmd_append (cmd, cmd_sz, cmd_len, " ");
    cmd_len = restore_cmd_append (cmd, cmd_sz, cmd_len, quoted[i]);
  }

  // The two lines below go out with printf rather than through the event log, which wraps a message
  // in colour on a terminal and cuts it at HCBUFSIZ_SMALL. Neither is wanted for a line whose whole
  // purpose is to be copied somewhere else intact.

  if (strcmp (restore_ctx->cwd, folder_config->cwd) != 0)
  {
    char *cwd_quoted = restore_shell_quote (restore_ctx->cwd);

    printf ("  cd %s\n", cwd_quoted);

    hcfree (cwd_quoted);
  }

  printf ("  %s\n", cmd);

  fflush (stdout);

  for (u32 i = 1; i < argc; i++)
  {
    hcfree (quoted[i]);
  }

  hcfree (quoted);
  hcfree (cmd);
  hcfree (path_quoted);
  hcfree (bin_quoted);

  event_log_warning (hashcat_ctx, NULL);
  event_log_warning (hashcat_ctx, "Everything on that line except the two restore options came out of the restore file.");
  event_log_warning (hashcat_ctx, NULL);
}

int restore_ctx_init (hashcat_ctx_t *hashcat_ctx, int argc, char **argv, const char *install_folder, const char *shared_folder)
{
  folder_config_t *folder_config = hashcat_ctx->folder_config;
  restore_ctx_t   *restore_ctx   = hashcat_ctx->restore_ctx;
  user_options_t  *user_options  = hashcat_ctx->user_options;

  restore_ctx->enabled = false;

  if (user_options->usage            > 0)     return 0;
  if (user_options->backend_info     > 0)     return 0;
  if (user_options->hash_info        > 0)     return 0;

  if (user_options->benchmark       == true)  return 0;
  if (user_options->keyspace        == true)  return 0;
  if (user_options->lookup          != NULL)  return 0;
  if (user_options->left            == true)  return 0;
  if (user_options->show            == true)  return 0;
  if (user_options->stdout_flag     == true)  return 0;
  if (user_options->speed_only      == true)  return 0;
  if (user_options->progress_only   == true)  return 0;
  if (user_options->version         == true)  return 0;
  if (user_options->identify        == true)  return 0;
  if (user_options->restore_enable  == false) return 0;

  if (argc ==    0) return 0;
  if (argv == NULL) return 0;

  if (user_options->restore_file_path == NULL)
  {
    hc_asprintf (&restore_ctx->eff_restore_file, "%s/%s.restore",     folder_config->session_dir, user_options->session);
    hc_asprintf (&restore_ctx->new_restore_file, "%s/%s.restore.new", folder_config->session_dir, user_options->session);
  }
  else
  {
    restore_ctx->eff_restore_file = hcstrdup (user_options->restore_file_path);
    hc_asprintf (&restore_ctx->new_restore_file, "%s.new", user_options->restore_file_path);
  }

  restore_ctx->argc = argc;
  restore_ctx->argv = argv;

  init_restore (hashcat_ctx);

  restore_ctx->enabled = true;

  restore_ctx->restore_execute = false;

  if ((user_options->restore == true) || (user_options->restore_position == true))
  {
    // Under --restore-position the argv in the file is never read. Under --restore nothing is run,
    // so the recorded directory is printed rather than entered.

    const bool with_argv  = (user_options->restore == true);
    const bool with_chdir = (user_options->restore == false);

    if (read_restore (hashcat_ctx, with_argv, with_chdir, install_folder, shared_folder) == -1) return -1;

    restore_data_t *rd = restore_ctx->rd;

    if (user_options->restore == false)
    {
      restore_ctx->restore_execute = true;
    }
    else
    {
      print_restore_command (hashcat_ctx, rd->argc, rd->argv);

      restore_ctx->print_only = true;

      return 0;
    }
  }

  restore_ctx->masks_pos_prev = -1;
  restore_ctx->dicts_pos_prev = -1;
  restore_ctx->words_cur_prev = -1;

  restore_ctx->write_failed = false;

  restore_ctx->written = false;

  return 0;
}

void restore_ctx_destroy (hashcat_ctx_t *hashcat_ctx)
{
  restore_ctx_t *restore_ctx = hashcat_ctx->restore_ctx;

  if (restore_ctx->enabled == false) return;

  hcfree (restore_ctx->eff_restore_file);
  hcfree (restore_ctx->new_restore_file);
  hcfree (restore_ctx->cwd);

  if ((restore_ctx->rd_argv_owned == true) && (restore_ctx->rd != NULL))
  {
    restore_data_t *rd = restore_ctx->rd;

    for (u32 i = 0; i < rd->argc; i++) hcfree (rd->argv[i]);

    hcfree (rd->argv);
  }

  hcfree (restore_ctx->rd);

  memset (restore_ctx, 0, sizeof (restore_ctx_t));
}
