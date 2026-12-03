/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "memory.h"
#include "event.h"
#include "shared.h"
#include "path.h"
#include "folder.h"
#include <libgen.h>
#include <limits.h>

#if defined (__APPLE__)
#include "event.h"
#elif defined (__OpenBSD__)
#define _OPENBSD_SOURCE
#include <stdlib.h>
#include <sys/sysctl.h>
#elif defined (__FreeBSD__) || defined (__NetBSD__) || defined (__DragonFly__)
#include <sys/param.h>
#include <sys/sysctl.h>
#elif defined (_WIN)
#include <initguid.h>
#include <knownfolders.h>
#include <shlobj.h>
#endif

static int get_exec_path (char *exec_path, const size_t exec_path_sz)
{
  #if defined (__linux__) || defined (__CYGWIN__)

  char *tmp = NULL;

  hc_asprintf (&tmp, "/proc/%d/exe", getpid ());

  const ssize_t len = readlink (tmp, exec_path, exec_path_sz - 1);

  hcfree (tmp);

  if (len == -1) return -1;

  #elif defined (_WIN)

  // The application manifest declares activeCodePage as UTF-8, so the process code page is UTF-8
  // before the CRT starts and the narrow call writes UTF-8 straight into exec_path. There is no wide
  // buffer to convert and no error path to free one on.
  //
  // GetModuleFileName answers nSize for a path that does not fit and leaves a truncated name behind,
  // so a full buffer is a failure here. Letting it through would build install_dir, and every folder
  // taken from it, out of half a path.

  const DWORD win_len = GetModuleFileNameA (NULL, exec_path, (DWORD) (exec_path_sz - 1));

  if (win_len == 0) return -1;

  if (win_len >= (DWORD) (exec_path_sz - 1)) return -1;

  size_t len = (size_t) win_len;

  // Started through a symbolic link, which is how winget puts a portable program on PATH, the name
  // can be the link's, while everything hashcat ships lies beside the file it points to. Only a link
  // is followed: on a mapped or substituted drive the final path is the network or the real one,
  // and those paths are fine as they are.

  const DWORD attr = GetFileAttributesA (exec_path);

  if ((attr != INVALID_FILE_ATTRIBUTES) && ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0))
  {
    const HANDLE file = CreateFileA (exec_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (file != INVALID_HANDLE_VALUE)
    {
      char final_path[1024];

      const DWORD final_len = GetFinalPathNameByHandleA (file, final_path, (DWORD) sizeof (final_path), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);

      CloseHandle (file);

      // The answer starts with \\?\, or \\?\UNC\ for a share, which is not how any other path in
      // this process is written. Without it the path is the drive or \\server\share form.

      if ((final_len > 0) && (final_len < (DWORD) sizeof (final_path)))
      {
        size_t skip = 0;

        if (strncmp (final_path, "\\\\?\\UNC\\", 8) == 0)
        {
          final_path[6] = '\\';

          skip = 6;
        }
        else if (strncmp (final_path, "\\\\?\\", 4) == 0)
        {
          skip = 4;
        }

        const size_t final_size = (size_t) final_len - skip;

        if (final_size < exec_path_sz)
        {
          memcpy (exec_path, &final_path[skip], final_size);

          len = final_size;
        }
      }
    }
  }

  #elif defined (__APPLE__)

  u32 size = (u32) exec_path_sz;

  if (_NSGetExecutablePath (exec_path, &size) != 0) return -1;

  const size_t len = strlen (exec_path);

  #elif defined (__FreeBSD__) || defined (__DragonFly__)

  int mib[4];

  mib[0] = CTL_KERN;
  mib[1] = KERN_PROC;
  mib[2] = KERN_PROC_PATHNAME;
  mib[3] = -1;

  size_t size = exec_path_sz;

  sysctl (mib, 4, exec_path, &size, NULL, 0);

  const size_t len = strlen (exec_path);

  #elif defined (__NetBSD__)

  int mib[4];

  mib[0] = CTL_KERN;
  mib[1] = KERN_PROC_ARGS;
  mib[2] = getpid ();
  mib[3] = KERN_PROC_PATHNAME;

  size_t size = exec_path_sz;

  sysctl (mib, 4, exec_path, &size, NULL, 0);

  const size_t len = strlen (exec_path);

  #elif defined (__OpenBSD__)

  int mib[4];

  mib[0] = CTL_KERN;
  mib[1] = KERN_PROC_ARGS;
  mib[2] = getpid ();
  mib[3] = KERN_PROC_ARGV;

  size_t size = 0;

  if (sysctl (mib, 4, NULL, &size, NULL, 0) == -1) return -1;

  char **argv = hcmalloc (size);

  if (!argv) return -1;

  if (sysctl (mib, 4, argv, &size, NULL, 0) == -1)
  {
    free (argv);

    return -1;
  }

  if (argv[0])
  {
    strncpy (exec_path, argv[0], exec_path_sz - 1);

    exec_path[exec_path_sz - 1] = '\0';
  }

  free (argv);

  const size_t len = strlen (exec_path);

  #else
  #error Your Operating System is not supported or detected
  #endif

  exec_path[len] = 0;

  return 0;
}

static void get_install_dir (char *install_dir, const char *exec_path)
{
  strncpy (install_dir, exec_path, HCBUFSIZ_TINY - 1);

  char *last_slash = NULL;

  if ((last_slash = strrchr (install_dir, '/')) != NULL)
  {
    *last_slash = 0;
  }
  else if ((last_slash = strrchr (install_dir, '\\')) != NULL)
  {
    *last_slash = 0;
  }
  else
  {
    install_dir[0] = '.';
    install_dir[1] = 0;
  }
}

#if defined (_WIN)

// A known folder in UTF-8, which is what every other path in this process is in. false when this
// user has no such folder, which is not an error: that folder then takes no part in the test below.

static bool get_known_folder (const KNOWNFOLDERID *id, const char *suffix, char *path, const size_t path_sz)
{
  PWSTR wide = NULL;

  const HRESULT hr = SHGetKnownFolderPath (id, KF_FLAG_DEFAULT, NULL, &wide);

  if (hr != S_OK)
  {
    CoTaskMemFree (wide);

    return false;
  }

  char narrow[HCBUFSIZ_TINY];

  const int narrow_len = WideCharToMultiByte (CP_UTF8, 0, wide, -1, narrow, (int) sizeof (narrow), NULL, NULL);

  CoTaskMemFree (wide);

  if (narrow_len == 0) return false;

  const int path_len = snprintf (path, path_sz, "%s%s", narrow, (suffix != NULL) ? suffix : "");

  if ((path_len < 0) || ((size_t) path_len >= path_sz)) return false;

  return true;
}

// Windows paths ignore case, and both sides come from the system, so folding ASCII is enough.

static bool path_is_below (const char *dir, const char *root)
{
  const size_t root_len = strlen (root);

  if (root_len == 0) return false;

  if (_strnicmp (dir, root, root_len) != 0) return false;

  if (dir[root_len] == 0)    return true;
  if (dir[root_len] == '\\') return true;
  if (dir[root_len] == '/')  return true;

  return false;
}

static bool below_known_folder (const char *dir, const KNOWNFOLDERID *id, const char *suffix)
{
  char root[HCBUFSIZ_TINY];

  if (get_known_folder (id, suffix, root, sizeof (root)) == false) return false;

  const bool below = path_is_below (dir, root);

  return below;
}

// An installed hashcat is one in the places installers and package managers put programs: Program
// Files, the per user Programs folder, and winget's packages folder. That folder belongs to whatever
// put hashcat there, and an upgrade or an uninstall would take a potfile in it along, so the user's
// data goes to their local application data folder instead, the way an installed hashcat on Linux
// uses the home directory. An unpacked copy anywhere else keeps everything beside hashcat.exe.

static bool win_installed (const char *install_dir)
{
  if (below_known_folder (install_dir, &FOLDERID_ProgramFiles,     NULL) == true) return true;
  if (below_known_folder (install_dir, &FOLDERID_ProgramFilesX86,  NULL) == true) return true;
  if (below_known_folder (install_dir, &FOLDERID_UserProgramFiles, NULL) == true) return true;
  if (below_known_folder (install_dir, &FOLDERID_LocalAppData,     "\\Microsoft\\WinGet\\Packages") == true) return true;

  return false;
}

static bool win_profile_dir (char *profile_dir, const size_t profile_dir_sz)
{
  const bool found = get_known_folder (&FOLDERID_LocalAppData, "\\hashcat", profile_dir, profile_dir_sz);

  return found;
}

// What a copy that kept everything beside hashcat.exe leaves there: its potfile, the restore files of
// its sessions, and its kernel cache, in cache\ since 8.0.0 and in kernels\ before. Any one of them is
// enough, because a copy that ran with --potfile-disable or --potfile-path has no potfile there.
//
// Nothing is copied or deleted, the same as for ~/.hashcat on Linux: say where things are now and let
// the user move what they want.

static void win_legacy_notice (hashcat_ctx_t *hashcat_ctx, const char *install_dir, const char *profile_dir)
{
  static const char *const legacy_names[] = { "hashcat.potfile", "*.restore", CACHE_FOLDER, "kernels" };

  const u32 legacy_cnt = sizeof (legacy_names) / sizeof (legacy_names[0]);

  bool found_any = false;

  for (u32 i = 0; i < legacy_cnt; i++)
  {
    char pattern[HCBUFSIZ_TINY];

    snprintf (pattern, sizeof (pattern), "%s\\%s", install_dir, legacy_names[i]);

    WIN32_FIND_DATAA find_data;

    const HANDLE find = FindFirstFileA (pattern, &find_data);

    if (find == INVALID_HANDLE_VALUE) continue;

    FindClose (find);

    if (found_any == false) event_log_warning (hashcat_ctx, "Found these beside hashcat.exe, which an installed hashcat no longer uses:");

    found_any = true;

    event_log_warning (hashcat_ctx, "  %s\\%s", install_dir, find_data.cFileName);
  }

  if (found_any == false) return;

  event_log_warning (hashcat_ctx, "They are left untouched. Everything hashcat keeps per user is now in");
  event_log_warning (hashcat_ctx, "  %s", profile_dir);
  event_log_warning (hashcat_ctx, "with sessions and the files it rebuilds by itself, the compiled kernels among them, below it.");
  event_log_warning (hashcat_ctx, "Move what you still want across, then delete them.");
  event_log_warning (hashcat_ctx, NULL);
}

#endif // _WIN

#if defined (_POSIX)

// Both answer false when the XDG variable is unset and there is no home directory to build the
// default from. home_dir can be NULL. An empty variable counts as unset, as the XDG spec has it.

static bool get_profile_dir (char *profile_dir, const char *home_dir)
{
  char *xdg_data_home = getenv ("XDG_DATA_HOME");

  if ((xdg_data_home != NULL) && (xdg_data_home[0] != 0))
  {
    snprintf (profile_dir, HCBUFSIZ_TINY, "%s/hashcat", xdg_data_home);
  }
  else
  {
    if (home_dir == NULL) return false;

    snprintf (profile_dir, HCBUFSIZ_TINY, "%s/.local/share/hashcat", home_dir);
  }

  return true;
}

static bool get_cache_dir (char *cache_dir, const char *home_dir)
{
  char *xdg_cache_home = getenv ("XDG_CACHE_HOME");

  if ((xdg_cache_home != NULL) && (xdg_cache_home[0] != 0))
  {
    snprintf (cache_dir, HCBUFSIZ_TINY, "%s/hashcat", xdg_cache_home);
  }
  else
  {
    if (home_dir == NULL) return false;

    snprintf (cache_dir, HCBUFSIZ_TINY, "%s/.cache/hashcat", home_dir);
  }

  return true;
}

static void get_session_dir (char *session_dir, const char *profile_dir)
{
  snprintf (session_dir, HCBUFSIZ_TINY, "%s/%s", profile_dir, SESSIONS_FOLDER);
}

// A user id with no entry in the user database, as under "docker run -u" with an id the image does
// not know, has no pw_dir. An entry can also leave its home field empty. HOME is asked then, which is
// also what the XDG directories are defined against. The answer is a copy for the caller to free, or
// NULL when neither names a directory.

static char *get_home_dir (void)
{
  struct passwd pw;
  struct passwd *pwp = NULL;

  char buf[HCBUFSIZ_TINY];

  memset (buf, 0, sizeof (buf));
  memset (&pw, 0, sizeof (pw));

  getpwuid_r (getuid (), &pw, buf, HCBUFSIZ_TINY, &pwp);

  const char *dir = NULL;

  if (pwp != NULL) dir = pwp->pw_dir;

  if ((dir == NULL) || (dir[0] == 0)) dir = getenv ("HOME");

  if (dir == NULL) return NULL;
  if (dir[0] == 0) return NULL;

  char *home_dir = hcstrdup (dir);

  return home_dir;
}
#endif // _POSIX

int count_dictionaries (char **dictionary_files)
{
  if (dictionary_files == NULL) return 0;

  int cnt = 0;

  for (int d = 0; dictionary_files[d] != NULL; d++)
  {
    cnt++;
  }

  return cnt;
}

char *first_file_in_directory (const char *path)
{
  DIR *d = NULL;

  if ((d = opendir (path)) != NULL)
  {
    char *first_file = NULL;

    #if 0

    struct dirent e;

    for (;;)
    {
      memset (&e, 0, sizeof (e));

      struct dirent *de = NULL;

      if (readdir_r (d, &e, &de) != 0) break;

      if (de == NULL) break;

    #else

    struct dirent *de = NULL;

    while ((de = readdir (d)) != NULL)
    {

    #endif

      if (de->d_name[0] == '.') continue;

      first_file = strdup (de->d_name);

      break;
    }

    closedir (d);

    return first_file;
  }

  return NULL;
}

// What scan_directory () had collected when an allocation failed, given back. A caller cannot tell a
// list cut short from a complete one, so it gets no list at all.

static void scan_directory_fail (char **files, const size_t num_files, char *tmp_path)
{
  for (size_t i = 0; i < num_files; i++) hcfree (files[i]);

  hcfree (files);
  hcfree (tmp_path);

  errno = ENOMEM;
}

// A directory that cannot be opened, or holds nothing, gives a list holding only the terminating NULL.
// NULL itself means the list did not fit in memory, with errno set to ENOMEM, and the caller has to
// stop rather than take it for an empty directory.

char **scan_directory (const char *path)
{
  char *tmp_path = hcstrdup (path);

  size_t tmp_path_len = strlen (tmp_path);

  while (tmp_path[tmp_path_len - 1] == '/' || tmp_path[tmp_path_len - 1] == '\\')
  {
    tmp_path[tmp_path_len - 1] = 0;

    tmp_path_len = strlen (tmp_path);
  }

  char **files = NULL;

  size_t num_files = 0;

  DIR *d = NULL;

  if ((d = opendir (tmp_path)) != NULL)
  {
    #if 0

    struct dirent e;

    for (;;)
    {
      memset (&e, 0, sizeof (e));

      struct dirent *de = NULL;

      if (readdir_r (d, &e, &de) != 0) break;

      if (de == NULL) break;

    #else

    struct dirent *de = NULL;

    while ((de = readdir (d)) != NULL)
    {

    #endif

      if (de->d_name[0] == '.') continue;

      char *path_file = NULL;

      hc_asprintf (&path_file, "%s/%s", tmp_path, de->d_name);

      DIR *d_test = NULL;

      if ((d_test = opendir (path_file)) != NULL)
      {
        closedir (d_test);

        hcfree (path_file);
      }
      else
      {
        char **files_new = (char **) hcrealloc (files, (num_files + 1) * sizeof (char *), sizeof (char *));

        if (files_new == NULL)
        {
          hcfree (path_file);

          closedir (d);

          scan_directory_fail (files, num_files, tmp_path);

          return NULL;
        }

        files = files_new;

        files[num_files] = path_file;

        num_files++;
      }
    }

    closedir (d);
  }
  else if (errno == ENOTDIR)
  {
    char **files_new = (char **) hcrealloc (files, (num_files + 1) * sizeof (char *), sizeof (char *));

    if (files_new == NULL)
    {
      scan_directory_fail (files, num_files, tmp_path);

      return NULL;
    }

    files = files_new;

    files[num_files] = hcstrdup (path);

    num_files++;
  }

  char **files_new = (char **) hcrealloc (files, (num_files + 1) * sizeof (char *), sizeof (char *));

  if (files_new == NULL)
  {
    scan_directory_fail (files, num_files, tmp_path);

    return NULL;
  }

  files = files_new;

  files[num_files] = NULL;

  hcfree (tmp_path);

  return files;
}

// The folders the module options need, which folder_config_init () keeps as shared_dir and
// cache_dir. The module options are collected before the command line is parsed, and
// folder_config_init () cannot run that early: it creates the per user folders and reads the rest of
// the command line. So the two decisions needed then are made here the same way, without creating
// anything. cache_path is what --cache-path names and profile_path what --profile-dir names, or NULL.

int folder_early_dirs (const folder_request_t *folder_request, MAYBE_UNUSED const char *install_folder, MAYBE_UNUSED const char *shared_folder, MAYBE_UNUSED const char *plugins_folder, const char *cache_path, const char *profile_path, const char *plugins_path, char **shared_dir, char **cache_dir, char **plugins_dir)
{
  *shared_dir  = NULL;
  *cache_dir   = NULL;
  *plugins_dir = NULL;

  const size_t exec_path_sz = 1024;

  char *exec_path = (char *) hcmalloc (exec_path_sz);

  if (get_exec_path (exec_path, exec_path_sz) == -1)
  {
    hcfree (exec_path);

    return -1;
  }

  char *install_dir = (char *) hcmalloc (HCBUFSIZ_TINY);

  #if defined (_POSIX)

  static const char SLASH[] = "/";

  if (install_folder == NULL) install_folder = SLASH;

  char *resolved_install_folder = realpath (install_folder, NULL);
  char *resolved_exec_path      = realpath (exec_path, NULL);

  hcfree (exec_path);

  if (resolved_install_folder == NULL) resolved_install_folder = hcstrdup (SLASH);

  if (resolved_exec_path == NULL)
  {
    hcfree (resolved_install_folder);
    hcfree (install_dir);

    return -1;
  }

  get_install_dir (install_dir, resolved_exec_path);

  const bool installed = ((folder_request->given == true) || (strcmp (install_dir, resolved_install_folder) == 0));

  hcfree (resolved_install_folder);
  hcfree (resolved_exec_path);

  // --profile-dir gives a copy that runs from its own folder the installed layout, so its cache is
  // where an installed hashcat keeps one, and the files it ships stay beside the executable

  if ((installed == true) || (profile_path != NULL))
  {
    *shared_dir = ((installed == true) && (shared_folder != NULL)) ? hcstrdup (shared_folder) : hcstrdup (install_dir);

    // the plugins folder of an installed copy is its own tree, and --plugins-dir names it directly

    if (plugins_path != NULL)
    {
      *plugins_dir = hcstrdup (plugins_path);
    }
    else if ((installed == true) && (plugins_folder != NULL))
    {
      *plugins_dir = hcstrdup (plugins_folder);
    }
    else
    {
      *plugins_dir = hcstrdup (*shared_dir);
    }

    // an installed hashcat caches per user, which needs a home or XDG_CACHE_HOME

    if (cache_path != NULL)
    {
      *cache_dir = hcstrdup (cache_path);
    }
    else
    {
      char *home_dir = get_home_dir ();

      char user_cache_dir[HCBUFSIZ_TINY];

      if (get_cache_dir (user_cache_dir, home_dir) == true) hc_asprintf (cache_dir, "%s/%s", user_cache_dir, CACHE_FOLDER);

      hcfree (home_dir);
    }

    hcfree (install_dir);

    return 0;
  }

  #else

  get_install_dir (install_dir, exec_path);

  hcfree (exec_path);

  char win_profile[HCBUFSIZ_TINY];

  const bool win_user = (folder_request->given == false) && (win_installed (install_dir) == true) && (win_profile_dir (win_profile, sizeof (win_profile)) == true);

  #endif

  // One folder holds everything, the executable's own, except for an installed hashcat on Windows,
  // which caches in the per user folder folder_config_init () gives it. A program that named its
  // folders only gets here on Windows, and folder_config_init () explains what it gets there.

  const char *shared_root = install_dir;
  const char *cache_root  = install_dir;

  #if defined (_WIN)
  if (win_user == true) cache_root = win_profile;
  #endif

  if ((folder_request->given == true) && (shared_folder != NULL))
  {
    shared_root = shared_folder;
    cache_root  = (folder_request->profile_folder != NULL) ? folder_request->profile_folder : shared_folder;
  }

  // on Windows the profile folder holds the cache, and --profile-dir replaces it

  if (profile_path != NULL) cache_root = profile_path;

  *shared_dir = hcstrdup (shared_root);

  *plugins_dir = (plugins_path != NULL) ? hcstrdup (plugins_path) : hcstrdup (shared_root);

  if (cache_path != NULL)
  {
    *cache_dir = hcstrdup (cache_path);
  }
  else
  {
    hc_asprintf (cache_dir, "%s/%s", cache_root, CACHE_FOLDER);
  }

  hcfree (install_dir);

  return 0;
}

int folder_config_init (hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const char *install_folder, MAYBE_UNUSED const char *shared_folder)
{
  folder_config_t *folder_config = hashcat_ctx->folder_config;
  const user_options_t *user_options = hashcat_ctx->user_options;

  const folder_request_t *folder_request = &folder_config->request;

  if ((folder_request->given == true) && (shared_folder == NULL))
  {
    event_log_error (hashcat_ctx, "hashcat_session_init_folders() needs a shared folder.");

    return -1;
  }

  /**
   * There's some buggy OpenCL runtime that do not support -I.
   * A workaround is to chdir() to the OpenCL folder,
   * then compile the kernels,
   * then chdir() back to where we came from so we need to save it first
   * - temporary disabled due to https://github.com/hashcat/hashcat/issues/2379
   */

  char *cwd = (char *) hcmalloc (HCBUFSIZ_TINY);

  if (getcwd (cwd, HCBUFSIZ_TINY - 1) == NULL)
  {
    event_log_error (hashcat_ctx, "getcwd(): %s", strerror (errno));

    hcfree (cwd);

    return -1;
  }

  /**
   * folders, as discussed on https://github.com/hashcat/hashcat/issues/20
   */

  const size_t exec_path_sz = 1024;

  char *exec_path = (char *) hcmalloc (exec_path_sz);

  const int rc = get_exec_path (exec_path, exec_path_sz);

  if (rc == -1)
  {
    event_log_error (hashcat_ctx, "get_exec_path() failed.");

    hcfree (cwd);

    hcfree (exec_path);

    return -1;
  }

  #if defined (_POSIX)

  static const char SLASH[] = "/";

  if (install_folder == NULL) install_folder = SLASH; // makes library use easier

  char *resolved_install_folder = realpath (install_folder, NULL);
  char *resolved_exec_path      = realpath (exec_path, NULL);

  if (resolved_install_folder == NULL) resolved_install_folder = hcstrdup (SLASH);

  /*
  This causes invalid error out if install_folder (/usr/local/bin) does not exist
  if (resolved_install_folder == NULL)
  {
    event_log_error (hashcat_ctx, "%s: %s", resolved_install_folder, strerror (errno));

    hcfree (cwd);

    hcfree (exec_path);

    hcfree (resolved_install_folder);

    return -1;
  }
  */

  if (resolved_exec_path == NULL)
  {
    event_log_error (hashcat_ctx, "%s: %s", exec_path, strerror (errno));

    hcfree (cwd);

    hcfree (exec_path);

    hcfree (resolved_install_folder);

    return -1;
  }

  char *install_dir = (char *) hcmalloc (HCBUFSIZ_TINY);

  get_install_dir (install_dir, resolved_exec_path);

  char *profile_dir = NULL;
  char *cache_dir   = NULL;
  char *session_dir = NULL;
  char *shared_dir  = NULL;
  char *plugins_dir = NULL;

  // A program that named its folders with hashcat_session_init_folders () gets the layout of an
  // installed hashcat wherever it runs from, and its own profile folder if it named one. --profile-dir
  // does the same for a copy that runs from its own folder, which keeps the files it ships there.

  const bool installed = ((folder_request->given == true) || (strcmp (install_dir, resolved_install_folder) == 0));

  const char *profile_path = user_options->profile_dir;

  if ((installed == true) || (profile_path != NULL))
  {
    profile_dir = (char *) hcmalloc (HCBUFSIZ_TINY);
    cache_dir   = (char *) hcmalloc (HCBUFSIZ_TINY);
    session_dir = (char *) hcmalloc (HCBUFSIZ_TINY);

    // Only a folder that nothing else names is built from the home directory, so a run that names
    // them all needs none. --cache-path takes the place of the cache folder further down.

    char *home_dir = get_home_dir ();

    bool have_profile = true;

    if (profile_path != NULL)
    {
      snprintf (profile_dir, HCBUFSIZ_TINY, "%s", profile_path);
    }
    else if (folder_request->profile_folder != NULL)
    {
      snprintf (profile_dir, HCBUFSIZ_TINY, "%s", folder_request->profile_folder);
    }
    else
    {
      have_profile = get_profile_dir (profile_dir, home_dir);
    }

    const bool have_cache = get_cache_dir (cache_dir, home_dir);

    const bool need_cache = (have_cache == false) && (user_options->cache_path == NULL);

    if ((have_profile == false) || (need_cache == true))
    {
      event_log_error (hashcat_ctx, "User id %u has no home directory: the user database names none, and HOME is not set.", (u32) getuid ());
      event_log_warning (hashcat_ctx, "Set HOME, or name both folders: --profile-dir or XDG_DATA_HOME, and --cache-path or XDG_CACHE_HOME.");
      event_log_warning (hashcat_ctx, NULL);

      hcfree (home_dir);

      hcfree (profile_dir);
      hcfree (cache_dir);
      hcfree (session_dir);

      hcfree (cwd);

      hcfree (exec_path);

      hcfree (resolved_install_folder);
      hcfree (resolved_exec_path);

      hcfree (install_dir);

      return -1;
    }

    get_session_dir (session_dir, profile_dir);

    // $HOME/.hashcat predates XDG support and used to win over it whenever it existed. It no longer
    // does, so anyone who still has one has just had their potfile, sessions and kernel cache move.
    //
    // Nothing is copied or deleted, because guessing which of two potfiles a user wants is not a
    // decision this should make silently. Say where things are now and let them move what they want.
    // A program with a profile folder of its own never kept anything there, and --profile-dir has
    // chosen where things are.

    char legacy_dir[HCBUFSIZ_TINY];

    snprintf (legacy_dir, sizeof (legacy_dir), "%s/%s", (home_dir != NULL) ? home_dir : "", DOT_HASHCAT);

    if ((home_dir != NULL) && (folder_request->profile_folder == NULL) && (profile_path == NULL) && (hc_path_is_directory (legacy_dir) == true))
    {
      event_log_warning (hashcat_ctx, "Found %s, which hashcat no longer uses.", legacy_dir);
      event_log_warning (hashcat_ctx, "It is left untouched. Everything hashcat keeps per user is now in");
      event_log_warning (hashcat_ctx, "  %s", profile_dir);
      event_log_warning (hashcat_ctx, "and the files it rebuilds by itself, the compiled kernels among them, are under");
      event_log_warning (hashcat_ctx, "  %s", cache_dir);
      event_log_warning (hashcat_ctx, "That is potfiles and sessions, and anything else you were asked to put there.");
      event_log_warning (hashcat_ctx, "Move what you still want across, then delete the old directory.");
      event_log_warning (hashcat_ctx, NULL);
    }

    hcfree (home_dir);

    shared_dir = (installed == true) ? hcstrdup (shared_folder) : hcstrdup (install_dir);

    // an installed copy keeps its plugins in the plugins folder the build named, everywhere else they
    // stay beside the shared files, and --plugins-dir overrides both

    if (user_options->plugins_dir != NULL)
    {
      plugins_dir = hcstrdup (user_options->plugins_dir);
    }
    else if ((installed == true) && (folder_config->plugins_folder != NULL))
    {
      plugins_dir = hcstrdup (folder_config->plugins_folder);
    }
    else
    {
      plugins_dir = hcstrdup (shared_dir);
    }

    hc_mkdir_rec (profile_dir, 0700);
    hc_mkdir     (session_dir, 0700);

    if (have_cache == true) hc_mkdir_rec (cache_dir, 0700);
  }
  else
  {
    profile_dir = install_dir;
    cache_dir   = install_dir;
    session_dir = install_dir;
    shared_dir  = install_dir;

    plugins_dir = (user_options->plugins_dir != NULL) ? hcstrdup (user_options->plugins_dir) : install_dir;
  }

  hcfree (resolved_install_folder);
  hcfree (resolved_exec_path);

  #else

  char *install_dir = hcmalloc (HCBUFSIZ_TINY);

  get_install_dir (install_dir, exec_path);

  char *profile_dir = install_dir;
  char *cache_dir   = install_dir;
  char *session_dir = install_dir;
  char *shared_dir  = install_dir;

  // Windows keeps everything in one folder, plugins included; only --plugins-dir names another

  char *plugins_dir = (user_options->plugins_dir != NULL) ? hcstrdup (user_options->plugins_dir) : install_dir;

  // Windows keeps everything in one folder. A program that named its folders gets its profile folder
  // for that, or the shared folder when it named none, and the shared files from the shared folder.
  // Each is its own allocation, which is what folder_config_destroy () expects of a folder that is
  // not install_dir.

  char win_profile[HCBUFSIZ_TINY];

  if (user_options->profile_dir != NULL)
  {
    // --profile-dir takes the place of the per user folder of an installed copy, with the sessions
    // and the cache below it. The files hashcat ships stay where they are.

    profile_dir = hcstrdup (user_options->profile_dir);
    cache_dir   = hcstrdup (user_options->profile_dir);

    hc_asprintf (&session_dir, "%s\\%s", profile_dir, SESSIONS_FOLDER);

    if (folder_request->given == true) shared_dir = hcstrdup (shared_folder);

    hc_mkdir (session_dir, 0700);
  }
  else if (folder_request->given == true)
  {
    const char *profile_folder = (folder_request->profile_folder != NULL) ? folder_request->profile_folder : shared_folder;

    profile_dir = hcstrdup (profile_folder);
    cache_dir   = hcstrdup (profile_folder);
    session_dir = hcstrdup (profile_folder);
    shared_dir  = hcstrdup (shared_folder);

    hc_mkdir_rec (profile_dir, 0700);
  }
  else if ((win_installed (install_dir) == true) && (win_profile_dir (win_profile, sizeof (win_profile)) == true))
  {
    // An installed copy, see win_installed (). The layout is the Linux one: the profile folder for
    // the potfile and the rest of what a user keeps, a sessions folder below it, and the cache below
    // it too, where Linux has a separate cache root. The files hashcat ships stay beside hashcat.exe.

    profile_dir = hcstrdup (win_profile);
    cache_dir   = hcstrdup (win_profile);

    hc_asprintf (&session_dir, "%s\\%s", profile_dir, SESSIONS_FOLDER);

    // from a run before this copy kept its data per user, or from a copy that was unpacked there

    win_legacy_notice (hashcat_ctx, install_dir, profile_dir);

    hc_mkdir_rec (profile_dir, 0700);
    hc_mkdir     (session_dir, 0700);
  }

  #endif

  hcfree (exec_path);

  /**
   * There are a lot of problems related to bad support of -I parameters when building the kernel.
   * Each OpenCL runtime handles it slightly differently.
   * The most problematic is with new AMD drivers on Windows, which cannot handle quote characters!
   * The best workaround found so far is to modify the TMP variable (only inside hashcat process) before the runtime is loaded.
   */

  char *cpath = NULL;

  #if defined (_WIN)

  hc_asprintf (&cpath, "%s\\OpenCL\\", shared_dir);

  char *cpath_real = NULL;

  hc_asprintf (&cpath_real, "%s\\OpenCL\\", shared_dir);

  #else

  hc_asprintf (&cpath, "%s/OpenCL/", shared_dir);

  char *cpath_real = (char *) hcmalloc (PATH_MAX);

  if (realpath (cpath, cpath_real) == NULL)
  {
    event_log_error (hashcat_ctx, "%s: %s", cpath, strerror (errno));

    hcfree (cwd);

    hcfree (shared_dir);

    // Attention: since hcfree () doesn't set the pointer to NULL, we need to do it externally such that
    // we prevent double-freeing the same memory address (this happens if e.g. profile_dir == session_dir)

    if (profile_dir == shared_dir) profile_dir = NULL;
    if (cache_dir   == shared_dir) cache_dir   = NULL;
    if (session_dir == shared_dir) session_dir = NULL;

    shared_dir = NULL;

    hcfree (profile_dir);

    if (session_dir == profile_dir) session_dir = NULL;
    if (cache_dir   == profile_dir) cache_dir   = NULL;

    profile_dir = NULL;

    hcfree (cache_dir);

    if (session_dir == cache_dir) session_dir = NULL;

    cache_dir = NULL;

    hcfree (session_dir);

    session_dir = NULL;

    hcfree (cpath_real);

    cpath_real = NULL;

    return -1;
  }

  #endif

  hcfree (cpath);

  //if (getenv ("TMP") == NULL)
  /* temporary disabled due to https://github.com/hashcat/hashcat/issues/2379
  if (true)
  {
    char *tmp;

    hc_asprintf (&tmp, "TMP=%s", cpath_real);

    putenv (tmp);
  }
  */

  // not escaping here, using quotes later
  // naive_escape (cpath_real, PATH_MAX,  ' ', '\\');

  #if defined (_WIN)

  naive_replace (cpath_real, '\\', '/');

  #endif

  /**
   * everything hashcat can rebuild lives under one folder, and --cache-path moves the lot
   */

  char *cache_root = NULL;

  if (user_options->cache_path != NULL)
  {
    // The user named this directory, so it is taken as given rather than extended. Startup has
    // already checked that it is there, and creating it here would turn a typo into a directory.

    cache_root = hcstrdup (user_options->cache_path);
  }
  else
  {
    hc_asprintf (&cache_root, "%s/%s", cache_dir, CACHE_FOLDER);

    hc_mkdir_rec (cache_root, 0700);
  }

  // A name that could not be built leaves the directory as it was rather than a NULL every path below
  // would be written against.
  //
  // cache_dir is its own allocation here whenever it is not still install_dir under another name.
  // Replacing it with cache_root without freeing that allocation first would leak it, and freeing it
  // when it is install_dir would free memory the struct still needs later.

  if (cache_root != NULL)
  {
    if (cache_dir != install_dir) hcfree (cache_dir);

    cache_dir = cache_root;
  }

  /**
   * kernel cache, we need to make sure folder exist
   */

  char *kernels_folder = NULL;

  hc_asprintf (&kernels_folder, "%s/kernels", cache_dir);

  hc_mkdir (kernels_folder, 0700);

  hcfree (kernels_folder);

  /**
   * store for later use
   */

  folder_config->cwd          = cwd;
  folder_config->install_dir  = install_dir;
  folder_config->profile_dir  = profile_dir;
  folder_config->cache_dir    = cache_dir;
  folder_config->session_dir  = session_dir;
  folder_config->shared_dir   = shared_dir;
  folder_config->plugins_dir  = plugins_dir;
  folder_config->cpath_real   = cpath_real;

  return 0;
}

void folder_request_init (hashcat_ctx_t *hashcat_ctx, const char *profile_folder)
{
  folder_request_t *folder_request = &hashcat_ctx->folder_config->request;

  folder_request->given          = true;
  folder_request->profile_folder = (profile_folder != NULL) ? hcstrdup (profile_folder) : NULL;
}

void folder_request_destroy (hashcat_ctx_t *hashcat_ctx)
{
  folder_request_t *folder_request = &hashcat_ctx->folder_config->request;

  hcfree (folder_request->profile_folder);

  memset (folder_request, 0, sizeof (folder_request_t));
}

void folder_config_destroy (hashcat_ctx_t *hashcat_ctx)
{
  folder_config_t *folder_config = hashcat_ctx->folder_config;

  hcfree (folder_config->cpath_real);
  hcfree (folder_config->cwd);

  // cache_dir is always its own allocation now, where it used to be install_dir under another name.

  if (folder_config->cache_dir != folder_config->install_dir) hcfree (folder_config->cache_dir);

  // profile_dir, session_dir and shared_dir are each their own allocation when the running binary
  // is in the install folder, and install_dir under another name everywhere else, same as cache_dir
  // used to be.

  if (folder_config->profile_dir != folder_config->install_dir) hcfree (folder_config->profile_dir);
  if (folder_config->session_dir != folder_config->install_dir) hcfree (folder_config->session_dir);
  if (folder_config->shared_dir  != folder_config->install_dir) hcfree (folder_config->shared_dir);
  if (folder_config->plugins_dir != folder_config->install_dir) hcfree (folder_config->plugins_dir);

  hcfree (folder_config->install_dir);

  const folder_request_t request = folder_config->request;

  const char *plugins_folder = folder_config->plugins_folder;

  memset (folder_config, 0, sizeof (folder_config_t));

  folder_config->request        = request;
  folder_config->plugins_folder = plugins_folder;
}

int hc_mkdir (const char *name, MAYBE_UNUSED const int mode)
{
  #if defined (_WIN)
  return _mkdir (name);
  #else
  return mkdir (name, mode);
  #endif
}

int hc_mkdir_rec (const char *path, MAYBE_UNUSED const int mode)
{
  if (hc_mkdir (path, mode) == 0) return 0;

  if (errno == EEXIST) return 0;

  // dirname () may return static storage, as it does on macOS, and the recursive call below makes its
  // own dirname () call, which would overwrite this parent before the call that creates it. So the
  // parent is copied out first.

  char *fullpath = hcstrdup (path);

  char *subpath = hcstrdup (dirname (fullpath));

  hcfree (fullpath);

  const int rc_parent = hc_mkdir_rec (subpath, mode);

  hcfree (subpath);

  if (rc_parent == -1) return -1;

  if (hc_mkdir (path, mode) == -1)
  {
    if (errno != EEXIST) return -1;
  }

  return 0;
}
