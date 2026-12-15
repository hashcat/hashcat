/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "memory.h"
#include "event.h"
#include "convert.h"
#include "logfile.h"
#include "interface.h"
#include "shared.h"
#include "path.h"
#include "filehandling.h"
#include "usage.h"
#include "backend.h"
#include "user_options.h"
#include "outfile.h"
#include "rp.h"
#include "rp_cpu.h"
#include "terminal.h"

#include "feed_ctx.h"
#include "feed.h"
#include "mpsp.h"
#include "recipe.h"
#include "module_options.h"
#include "user_options_table.h"
#include "status_rc.h"

#ifdef WITH_BRAIN
#include "brain.h"
#endif

static char *const SEPARATOR = ":";

static const char *const ENCODING_FROM = "utf-8";
static const char *const ENCODING_TO   = "utf-8";

static const char *const RULE_BUF_R = ":";
static const char *const RULE_BUF_L = ":";

static const char *const DEF_MASK_CS_1 = "?l?d?u";
static const char *const DEF_MASK_CS_2 = "?l?d";
static const char *const DEF_MASK_CS_3 = "?l?d*!$@_";

int user_options_init (hashcat_ctx_t *hashcat_ctx)
{
  user_options_t *user_options = hashcat_ctx->user_options;

  user_options->advice                     = ADVICE;
  user_options->attack_mode                = ATTACK_MODE;
  user_options->autodetect                 = AUTODETECT;
  user_options->backend_devices            = NULL;
  user_options->backend_devices_virtmulti  = BACKEND_DEVICES_VIRTMULTI;
  user_options->backend_devices_virthost   = BACKEND_DEVICES_VIRTHOST;
  user_options->backend_ignore_cuda        = BACKEND_IGNORE_CUDA;
  user_options->backend_ignore_hip         = BACKEND_IGNORE_HIP;
  #if defined (__APPLE__)
  user_options->backend_ignore_metal       = BACKEND_IGNORE_METAL;
  #endif
  user_options->backend_ignore_opencl      = BACKEND_IGNORE_OPENCL;
  user_options->backend_info               = BACKEND_INFO;
  user_options->backend_vector_width       = BACKEND_VECTOR_WIDTH;
  user_options->benchmark_all              = BENCHMARK_ALL;
  user_options->benchmark_json             = BENCHMARK_JSON;
  user_options->benchmark_max              = BENCHMARK_MAX;
  user_options->benchmark_min              = BENCHMARK_MIN;
  user_options->benchmark_pure             = BENCHMARK_PURE;
  user_options->benchmark                  = BENCHMARK;
  user_options->bitmap_max                 = BITMAP_MAX;
  user_options->bitmap_min                 = BITMAP_MIN;
  user_options->cache_path                 = NULL;
  user_options->profile_dir                = NULL;
  user_options->plugins_dir                = NULL;
  #ifdef WITH_BRAIN
  user_options->brain_client               = BRAIN_CLIENT;
  user_options->brain_feed                 = false;
  user_options->brain_client_features      = BRAIN_CLIENT_FEATURES;
  user_options->brain_client_features_chgd = false;
  user_options->brain_host                 = NULL;
  user_options->brain_port                 = BRAIN_PORT;
  user_options->brain_server               = BRAIN_SERVER;
  user_options->brain_server_timer         = BRAIN_SERVER_TIMER;
  user_options->brain_session              = BRAIN_SESSION;
  user_options->brain_server_dump_dir      = NULL;
  user_options->brain_session_whitelist    = NULL;
  #endif
  user_options->color_cracked              = COLOR_CRACKED;
  user_options->bridge_parameter1          = NULL;
  user_options->bridge_parameter2          = NULL;
  user_options->bridge_parameter3          = NULL;
  user_options->bridge_parameter4          = NULL;
  user_options->cpu_affinity               = NULL;
  user_options->custom_charset_1           = NULL;
  user_options->custom_charset_2           = NULL;
  user_options->custom_charset_3           = NULL;
  user_options->custom_charset_4           = NULL;
  user_options->custom_charset_5           = NULL;
  user_options->custom_charset_6           = NULL;
  user_options->custom_charset_7           = NULL;
  user_options->custom_charset_8           = NULL;
  user_options->debug_file                 = NULL;
  user_options->debug_mode                 = DEBUG_MODE;
  user_options->deprecated_check           = DEPRECATED_CHECK;
  user_options->dynamic_x                  = DYNAMIC_X;
  user_options->encoding_from              = ENCODING_FROM;
  user_options->encoding_to                = ENCODING_TO;
  user_options->encrypt_with_pubkey        = NULL;
  user_options->force                      = FORCE;
  user_options->hash_copy                  = HASH_COPY;
  user_options->hwmon                      = HWMON;
  user_options->hwmon_temp_abort           = HWMON_TEMP_ABORT;
  user_options->hash_info                  = HASH_INFO;
  user_options->hash_mode                  = HASH_MODE;
  user_options->hash_recipe                = NULL;
  user_options->hex_charset                = HEX_CHARSET;
  user_options->hex_salt                   = HEX_SALT;
  user_options->hex_wordlist               = HEX_WORDLIST;
  user_options->hook_threads               = HOOK_THREADS;
  user_options->identify                   = IDENTIFY;
  user_options->increment                  = (increment_t) INCREMENT;
  user_options->increment_max              = INCREMENT_MAX;
  user_options->increment_min              = INCREMENT_MIN;
  user_options->induction_dir              = NULL;
  user_options->json                       = JSON;
  user_options->keep_guessing              = KEEP_GUESSING;
  user_options->kernel_accel               = KERNEL_ACCEL;
  user_options->kernel_loops               = KERNEL_LOOPS;
  user_options->kernel_threads             = KERNEL_THREADS;
  user_options->keyspace                   = KEYSPACE;
  user_options->total_candidates           = TOTAL_CANDIDATES;
  user_options->left                       = LEFT;
  user_options->length_sort_disable        = LENGTH_SORT_DISABLE;
  user_options->limit                      = LIMIT;
  user_options->logfile                    = LOGFILE;
  user_options->lookup                     = NULL;
  user_options->lookup_alias               = NULL;
  user_options->loopback                   = LOOPBACK;
  user_options->machine_readable           = MACHINE_READABLE;
  user_options->module_cache_rebuild       = MODULE_CACHE_REBUILD;
  user_options->markov_classic             = MARKOV_CLASSIC;
  user_options->markov                     = MARKOV;
  user_options->markov_hcstat2             = NULL;
  user_options->markov_inverse             = MARKOV_INVERSE;
  user_options->markov_threshold           = MARKOV_THRESHOLD;
  user_options->metal_compiler_runtime     = METAL_COMPILER_RUNTIME;
  user_options->opencl_device_types        = NULL;
  user_options->optimized_kernel           = OPTIMIZED_KERNEL;
  user_options->multiply_accel             = MULTIPLY_ACCEL;
  user_options->outfile_autohex            = OUTFILE_AUTOHEX;
  user_options->outfile_check_dir          = NULL;
  user_options->outfile_check_timer        = OUTFILE_CHECK_TIMER;
  user_options->outfile_format             = OUTFILE_FORMAT;
  user_options->outfile_json               = OUTFILE_JSON;
  user_options->outfile                    = NULL;
  user_options->potfile                    = POTFILE;
  user_options->potfile_path               = NULL;
  user_options->progress_only              = PROGRESS_ONLY;
  user_options->quiet                      = QUIET;
  user_options->reject_masks               = NULL;
  user_options->remove                     = REMOVE;
  user_options->remove_timer               = REMOVE_TIMER;
  user_options->restore_enable             = RESTORE_ENABLE;
  user_options->restore_file_path          = NULL;
  user_options->restore                    = RESTORE;
  user_options->restore_position           = RESTORE_POSITION;
  user_options->rp_files_concat            = false;
  user_options->restore_timer              = RESTORE_TIMER;
  user_options->rp_gen_func_max            = RP_GEN_FUNC_MAX;
  user_options->rp_gen_func_min            = RP_GEN_FUNC_MIN;
  user_options->rp_gen_func_sel            = NULL;
  user_options->rp_gen                     = RP_GEN;
  user_options->rp_gen_seed                = RP_GEN_SEED;
  user_options->rule_buf_l                 = RULE_BUF_L;
  user_options->rule_buf_r                 = RULE_BUF_R;
  user_options->runtime                    = RUNTIME;
  user_options->self_test                  = SELF_TEST;
  user_options->separator                  = SEPARATOR;
  user_options->session                    = PROGNAME;
  user_options->session_alloc              = NULL;
  user_options->show                       = SHOW;
  user_options->skip                       = SKIP;
  user_options->slow_candidates            = SLOW_CANDIDATES;
  user_options->speed_only                 = SPEED_ONLY;
  user_options->status                     = STATUS;
  user_options->status_json                = STATUS_JSON;
  user_options->pipeline_stats             = PIPELINE_STATS;
  user_options->task_time_breakdown        = TASK_TIME_BREAKDOWN;
  user_options->status_timer               = STATUS_TIMER;
  user_options->stdin_count                = STDIN_COUNT;
  user_options->stdin_timeout_abort        = STDIN_TIMEOUT_ABORT;
  user_options->stdin_timeout_flush        = STDIN_TIMEOUT_FLUSH;
  user_options->stdout_flag                = STDOUT_FLAG;
  user_options->usage                      = USAGE;
  user_options->username                   = USERNAME;
  user_options->version                    = VERSION;
  user_options->wordlist_autohex           = WORDLIST_AUTOHEX;
  user_options->rp_files_cnt               = 0;
  user_options->rp_files                   = (char **) hccalloc (256, sizeof (char *));
  user_options->hc_bin                     = PROGNAME;
  user_options->hc_argc                    = 0;
  user_options->hc_argv                    = NULL;

  return 0;
}

void user_options_destroy (hashcat_ctx_t *hashcat_ctx)
{
  user_options_t *user_options = hashcat_ctx->user_options;

  hcfree (user_options->rp_files);

  hcfree (user_options->hc_argv_alias);

  hcfree (user_options->lookup_alias);
  hcfree (user_options->session_alloc);

  option_table_destroy (hashcat_ctx);

  module_options_destroy (hashcat_ctx);

  //do not reset this, it might be used from main.c
  //memset (user_options, 0, sizeof (user_options_t));
}

// The module options are collected before the command line is parsed, because the parse needs them.
// Four core options control how they are collected: --cache-path, --profile-dir and --plugins-dir
// decide where to look and where the cache file is, and --module-cache-rebuild has it built again.
// Those four are read here first, the way getopt reads a long option, an unambiguous start of its name
// included, and the parse reads them again later.
//
// --version is read here as well, for the opposite reason: it answers with a string the build already
// holds, so the collecting can be skipped rather than steered. prescan_version_requested () below says
// when that is safe.

static const char *const PRESCAN_CORE_NAMES[] =
{
  #define OPTION(id, name, letter, idx, arg) name,
  #include "options.def"
  #undef OPTION
  NULL
};

static bool prescan_match (const char *typed, const size_t typed_len, const char *name)
{
  if (typed_len < 3) return false;

  const size_t name_len = strlen (name);

  const size_t start_len = typed_len - 2;

  if (start_len > name_len) return false;

  if (strncmp (&typed[2], name, start_len) != 0) return false;

  if (start_len == name_len) return true;

  // getopt refuses a start that another option shares, and then the parse refuses the run

  for (u32 i = 0; PRESCAN_CORE_NAMES[i] != NULL; i++)
  {
    if (strcmp (PRESCAN_CORE_NAMES[i], name) == 0) continue;

    if (strncmp (PRESCAN_CORE_NAMES[i], &typed[2], start_len) == 0) return false;
  }

  return true;
}

// Whether the command line asks for the version and asks nothing else.
//
// Asking nothing else is the point of it. A value that getopt would hand to another option must not be
// read as an option here, and whether a line is well formed, whether two actions contradict each other
// and whether an option is allowed beside another are all the parse's to answer, with the whole option
// table in front of it. None of that can be decided before the modules have been asked, so the fast
// answer is given only for the line somebody types when they want the version and nothing more. Every
// other line reaches the parse exactly as it did before, and gets the parse's answer.

static bool prescan_version_requested (int argc, char **argv)
{
  if (argc < 2) return false;

  for (int i = 1; i < argc; i++)
  {
    if (strcmp (argv[i], "--version") == 0) continue;
    if (strcmp (argv[i], "-V") == 0) continue;

    return false;
  }

  return true;
}

void user_options_prescan (hashcat_ctx_t *hashcat_ctx, int argc, char **argv)
{
  user_options_t *user_options = hashcat_ctx->user_options;

  if (prescan_version_requested (argc, argv) == true) user_options->version = true;

  for (int i = 1; i < argc; i++)
  {
    char *arg = argv[i];

    if (strcmp (arg, "--") == 0) break;

    if ((arg[0] != '-') || (arg[1] != '-')) continue;

    const size_t typed_len = strcspn (arg, "=");

    if (prescan_match (arg, typed_len, "module-cache-rebuild") == true)
    {
      user_options->module_cache_rebuild = true;

      continue;
    }

    const bool is_cache   = prescan_match (arg, typed_len, "cache-path");
    const bool is_profile = prescan_match (arg, typed_len, "profile-dir");
    const bool is_plugins = prescan_match (arg, typed_len, "plugins-dir");

    if ((is_cache == false) && (is_profile == false) && (is_plugins == false)) continue;

    char *value = NULL;

    if (arg[typed_len] == '=')
    {
      value = &arg[typed_len + 1];
    }
    else if ((i + 1) < argc)
    {
      value = argv[i + 1];

      i++;
    }

    // an empty one is refused by the parse, and until then it names no directory

    if ((value == NULL) || (value[0] == 0)) continue;

    if (is_cache   == true) user_options->cache_path  = value;
    if (is_profile == true) user_options->profile_dir = value;
    if (is_plugins == true) user_options->plugins_dir = value;
  }
}

int user_options_getopt (hashcat_ctx_t *hashcat_ctx, int argc, char **argv)
{
  user_options_t *user_options = hashcat_ctx->user_options;

  int c = -1;

  int option_index;

  // Which arguments are options is hashcat's decision and not the environment's. getopt reorders the
  // command line so that an option is an option wherever it stands, and every example hashcat gives
  // relies on that: "hashcat -m 0 hash.txt wordlist -r rules/best64.rule" has an option after two
  // work arguments. POSIXLY_CORRECT turns the reordering off, and then everything from the first
  // work argument on is handed to the attack instead of being parsed, silently. "-a 8 --stdout feed
  // --limit 2" prints two candidates normally and runs to exhaustion with the variable set.
  //
  // It is removed rather than read, because getopt only asks whether the name exists and a value of
  // "0" or "" would still mean yes. This changes nothing outside hashcat's own process.

  #if defined (_WIN)
  _putenv_s ("POSIXLY_CORRECT", "");
  #else
  unsetenv ("POSIXLY_CORRECT");
  #endif

  // The module options belong to the command line as much as the core ones, so they are collected
  // first. A frontend that has found its install folders has done that already, see main.c.

  if (module_options_init (hashcat_ctx, NULL, NULL, NULL, 0) == -1) return -1;

  // The option table reads the command line first and refuses anything it cannot parse, so the loop
  // below only ever gets options it can set. The module options are set from what the table read.

  if (option_table_parse (hashcat_ctx, argc, argv) == -1) return -1;

  const char          *short_options = option_table_short_options (hashcat_ctx);
  const struct option *long_options  = option_table_long_options  (hashcat_ctx);

  optind = 1;
  optopt = 0;

  option_index = 0;

  while ((c = getopt_long (argc, argv, short_options, long_options, &option_index)) != -1)
  {
    switch (c)
    {
      case IDX_HELP:                      user_options->usage++;                                                     break;
      case IDX_VERSION:                   user_options->version                   = true;                            break;
      case IDX_RESTORE:                   user_options->restore                   = true;                            break;
      case IDX_RESTORE_POSITION:          user_options->restore_position          = true;                            break;
      case IDX_QUIET:                     user_options->quiet                     = true;                            break;
      case IDX_SHOW:                      user_options->show                      = true;                            break;
      case IDX_DEPRECATED_CHECK_DISABLE:  user_options->deprecated_check          = false;                           break;
      case IDX_LEFT:                      user_options->left                      = true;                            break;
      case IDX_ADVICE_DISABLE:            user_options->advice                    = false;                           break;
      case IDX_USERNAME:                  user_options->username                  = true;                            break;
      case IDX_DYNAMIC_X:                 user_options->dynamic_x                 = true;                            break;
      case IDX_REMOVE:                    user_options->remove                    = true;                            break;
      case IDX_REMOVE_TIMER:              user_options->remove_timer              = hc_strtoul (optarg, NULL, 10);
                                          user_options->remove_timer_chgd         = true;                            break;
      case IDX_POTFILE_DISABLE:           user_options->potfile                   = false;                           break;
      case IDX_POTFILE_PATH:              user_options->potfile_path              = optarg;                          break;
      case IDX_REJECT_MASKS:              user_options->reject_masks              = optarg;                          break;
      case IDX_DEBUG_MODE:                user_options->debug_mode                = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_DEBUG_FILE:                user_options->debug_file                = optarg;                          break;
      case IDX_ENCODING_FROM:             user_options->encoding_from             = optarg;                          break;
      case IDX_ENCODING_TO:               user_options->encoding_to               = optarg;                          break;
      case IDX_INDUCTION_DIR:             user_options->induction_dir             = optarg;                          break;
      case IDX_JSON:                      user_options->json                      = true;                            break;
      case IDX_OUTFILE_CHECK_DIR:         user_options->outfile_check_dir         = optarg;                          break;
      case IDX_HASH_INFO:                 user_options->hash_info++;                                                 break;
      case IDX_FORCE:                     user_options->force                     = true;                            break;
      case IDX_SELF_TEST_DISABLE:         user_options->self_test                 = false;                           break;
      case IDX_SKIP:                      hc_strtou128 (optarg, &user_options->skip);
                                          user_options->skip_chgd                 = true;                            break;
      case IDX_LIMIT:                     hc_strtou128 (optarg, &user_options->limit);
                                          user_options->limit_chgd                = true;                            break;
      case IDX_KEEP_GUESSING:             user_options->keep_guessing             = true;                            break;
      case IDX_KEYSPACE:                  user_options->keyspace                  = true;                            break;
      case IDX_TOTAL_CANDIDATES:          user_options->total_candidates          = true;                            break;
      case IDX_BENCHMARK:                 user_options->benchmark                 = true;                            break;
      case IDX_BENCHMARK_ALL:             user_options->benchmark_all             = true;                            break;
      case IDX_BENCHMARK_JSON:            user_options->benchmark_json            = true;                            break;
      case IDX_BENCHMARK_MAX:             user_options->benchmark_max             = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_BENCHMARK_MIN:             user_options->benchmark_min             = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_BENCHMARK_PURE:            user_options->benchmark                 = true;
                                          user_options->benchmark_pure            = true;                            break;
      case IDX_STDOUT_FLAG:               user_options->stdout_flag               = true;                            break;
      case IDX_STDIN_COUNT:               user_options->stdin_count               = hc_strtoull (optarg, NULL, 10);
                                          user_options->stdin_count_chgd          = true;                            break;
      case IDX_STDIN_TIMEOUT_ABORT:       user_options->stdin_timeout_abort       = hc_strtoul (optarg, NULL, 10);
                                          user_options->stdin_timeout_abort_chgd  = true;                            break;
      case IDX_STDIN_TIMEOUT_FLUSH:       user_options->stdin_timeout_flush       = hc_strtoul (optarg, NULL, 10);
                                          user_options->stdin_timeout_flush_chgd  = true;                            break;
      case IDX_IDENTIFY:                  user_options->identify                  = true;                            break;
      case IDX_SPEED_ONLY:                user_options->speed_only                = true;                            break;
      case IDX_LENGTH_SORT_DISABLE:       user_options->length_sort_disable       = true;                            break;
      case IDX_PROGRESS_ONLY:             user_options->progress_only             = true;                            break;
      case IDX_RESTORE_DISABLE:           user_options->restore_enable            = false;                           break;
      case IDX_RESTORE_FILE_PATH:         user_options->restore_file_path         = optarg;                          break;
      case IDX_CACHE_PATH:                user_options->cache_path                = optarg;                          break;
      case IDX_PROFILE_DIR:               user_options->profile_dir               = optarg;                          break;
      case IDX_PLUGINS_DIR:               user_options->plugins_dir               = optarg;                          break;
      case IDX_STATUS:                    user_options->status                    = true;                            break;
      case IDX_STATUS_JSON:               user_options->status_json               = true;                            break;
      case IDX_PIPELINE_STATS:            user_options->pipeline_stats            = true;                            break;
      case IDX_TASK_TIME_BREAKDOWN:       user_options->task_time_breakdown       = true;                            break;
      case IDX_STATUS_TIMER:              user_options->status_timer              = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_MACHINE_READABLE:          user_options->machine_readable          = true;                            break;
      case IDX_MODULE_CACHE_REBUILD:      user_options->module_cache_rebuild      = true;                            break;
      case IDX_LOOKUP:                    user_options->lookup                    = optarg;                          break;
      case IDX_HASH_RECIPE:               user_options->hash_recipe               = optarg;                          break;
      case IDX_LOOPBACK:                  user_options->loopback                  = true;                            break;
      case IDX_SESSION:                   user_options->session                   = optarg;
                                          user_options->session_chgd              = true;                            break;
      case IDX_HASH_MODE:                 user_options->hash_mode                 = hc_strtoul (optarg, NULL, 10);
                                          user_options->hash_mode_chgd            = true;                            break;
      case IDX_RUNTIME:                   user_options->runtime                   = hc_strtoul (optarg, NULL, 10);
                                          user_options->runtime_chgd              = true;                            break;
      case IDX_METAL_COMPILER_RUNTIME:    user_options->metal_compiler_runtime    = hc_strtoul (optarg, NULL, 10);
                                          user_options->metal_compiler_runtime_chgd = true;                          break;
      case IDX_ATTACK_MODE:               user_options->attack_mode               = hc_strtoul (optarg, NULL, 10);
                                          user_options->attack_mode_chgd          = true;                            break;
      case IDX_RP_FILE:                   user_options->rp_files[user_options->rp_files_cnt++] = optarg;             break;
      case IDX_RP_FILE_CONCAT:            user_options->rp_files_concat           = true;                            break;
      case IDX_RP_GEN:                    user_options->rp_gen                    = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_RP_GEN_FUNC_MIN:           user_options->rp_gen_func_min           = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_RP_GEN_FUNC_MAX:           user_options->rp_gen_func_max           = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_RP_GEN_FUNC_SEL:           user_options->rp_gen_func_sel           = optarg;                          break;
      case IDX_RP_GEN_SEED:               user_options->rp_gen_seed               = hc_strtoul (optarg, NULL, 10);
                                          user_options->rp_gen_seed_chgd          = true;                            break;
      case IDX_RULE_BUF_L:                user_options->rule_buf_l                = optarg;
                                          user_options->rule_buf_l_chgd           = true;                            break;
      case IDX_RULE_BUF_R:                user_options->rule_buf_r                = optarg;
                                          user_options->rule_buf_r_chgd           = true;                            break;
      case IDX_MARKOV_DISABLE:            user_options->markov                    = false;                           break;
      case IDX_MARKOV_CLASSIC:            user_options->markov_classic            = true;                            break;
      case IDX_MARKOV_INVERSE:            user_options->markov_inverse            = true;                            break;
      case IDX_MARKOV_THRESHOLD:          user_options->markov_threshold          = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_MARKOV_HCSTAT2:            user_options->markov_hcstat2            = optarg;                          break;
      case IDX_OUTFILE:                   user_options->outfile                   = optarg;
                                          user_options->outfile_chgd              = true;                            break;
      case IDX_OUTFILE_FORMAT:            user_options->outfile_format            = outfile_format_parse (optarg);
                                          user_options->outfile_format_chgd       = true;                            break;
      case IDX_OUTFILE_JSON:              user_options->outfile_json              = true;                            break;
      case IDX_OUTFILE_AUTOHEX_DISABLE:   user_options->outfile_autohex           = false;                           break;
      case IDX_OUTFILE_CHECK_TIMER:       user_options->outfile_check_timer       = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_WORDLIST_AUTOHEX_DISABLE:  user_options->wordlist_autohex          = false;                           break;

      // -w chose one of four launch budgets and the frugality margin that went with it. There is one
      // budget now, so there is nothing left for it to select. Every tutorial, wiki page and cracking
      // front end in the world passes it, so it is still accepted and now does nothing. Warning about
      // it would put a line on the screen of every one of those runs for no benefit.

      case IDX_WORKLOAD_PROFILE:                                                                     break;
      case IDX_HEX_CHARSET:               user_options->hex_charset               = true;                            break;
      case IDX_HEX_SALT:                  user_options->hex_salt                  = true;                            break;
      case IDX_HEX_WORDLIST:              user_options->hex_wordlist              = true;                            break;
      case IDX_BRIDGE_PARAMETER1:         user_options->bridge_parameter1         = optarg;                          break;
      case IDX_BRIDGE_PARAMETER2:         user_options->bridge_parameter2         = optarg;                          break;
      case IDX_BRIDGE_PARAMETER3:         user_options->bridge_parameter3         = optarg;                          break;
      case IDX_BRIDGE_PARAMETER4:         user_options->bridge_parameter4         = optarg;                          break;
      case IDX_CPU_AFFINITY:              user_options->cpu_affinity              = optarg;                          break;
      case IDX_BACKEND_IGNORE_CUDA:       user_options->backend_ignore_cuda       = true;                            break;
      case IDX_BACKEND_IGNORE_HIP:        user_options->backend_ignore_hip        = true;                            break;
      #if defined (__APPLE__)
      case IDX_BACKEND_IGNORE_METAL:      user_options->backend_ignore_metal      = true;                            break;
      #endif
      case IDX_BACKEND_IGNORE_OPENCL:     user_options->backend_ignore_opencl     = true;                            break;
      case IDX_BACKEND_INFO:              user_options->backend_info++;                                              break;
      case IDX_BACKEND_DEVICES:           user_options->backend_devices           = optarg;                          break;
      case IDX_BACKEND_DEVICES_VIRTMULTI: user_options->backend_devices_virtmulti = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_BACKEND_DEVICES_VIRTHOST:  user_options->backend_devices_virthost  = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_BACKEND_VECTOR_WIDTH:      user_options->backend_vector_width      = hc_strtoul (optarg, NULL, 10);
                                          user_options->backend_vector_width_chgd = true;                            break;
      case IDX_BYPASS_DELAY:              user_options->bypass_delay              = hc_strtoul (optarg, NULL, 10);
                                          user_options->bypass_delay_chgd         = true;                            break;
      case IDX_BYPASS_ETA:                user_options->bypass_eta                = hc_strtoul (optarg, NULL, 10);
                                          user_options->bypass_eta_chgd           = true;                            break;
      case IDX_BYPASS_THRESHOLD:          user_options->bypass_threshold          = hc_strtoul (optarg, NULL, 10);
                                          user_options->bypass_threshold_chgd     = true;                            break;
      case IDX_OPENCL_DEVICE_TYPES:       user_options->opencl_device_types       = optarg;                          break;
      case IDX_OPTIMIZED_KERNEL_ENABLE:   user_options->optimized_kernel          = true;                            break;
      case IDX_MULTIPLY_ACCEL_DISABLE:    user_options->multiply_accel            = false;                           break;
      case IDX_KERNEL_ACCEL:              user_options->kernel_accel              = hc_strtoul (optarg, NULL, 10);
                                          user_options->kernel_accel_chgd         = true;                            break;
      case IDX_KERNEL_LOOPS:              user_options->kernel_loops              = hc_strtoul (optarg, NULL, 10);
                                          user_options->kernel_loops_chgd         = true;                            break;
      case IDX_KERNEL_THREADS:            user_options->kernel_threads            = hc_strtoul (optarg, NULL, 10);
                                          user_options->kernel_threads_chgd       = true;                            break;
      case IDX_HWMON_DISABLE:             user_options->hwmon                     = false;                           break;
      case IDX_HWMON_TEMP_ABORT:          user_options->hwmon_temp_abort          = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_LOGFILE_DISABLE:           user_options->logfile                   = false;                           break;
      case IDX_SEPARATOR:                 user_options->separator                 = optarg;
                                          user_options->separator_chgd            = true;                            break;
      case IDX_BITMAP_MIN:                user_options->bitmap_min                = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_BITMAP_MAX:                user_options->bitmap_max                = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_HOOK_THREADS:              user_options->hook_threads              = hc_strtoul (optarg, NULL, 10);   break;
      case IDX_INCREMENT:                 user_options->increment++;                                                 break;
      case IDX_INCREMENT_INVERSE:         user_options->increment                 = INCREMENT_INVERSED;              break;
      case IDX_INCREMENT_MIN:             user_options->increment_min             = hc_strtoul (optarg, NULL, 10);
                                          user_options->increment_min_chgd        = true;                            break;
      case IDX_INCREMENT_MAX:             user_options->increment_max             = hc_strtoul (optarg, NULL, 10);
                                          user_options->increment_max_chgd        = true;                            break;
      case IDX_CUSTOM_CHARSET_1:          user_options->custom_charset_1          = optarg;                          break;
      case IDX_CUSTOM_CHARSET_2:          user_options->custom_charset_2          = optarg;                          break;
      case IDX_CUSTOM_CHARSET_3:          user_options->custom_charset_3          = optarg;                          break;
      case IDX_CUSTOM_CHARSET_4:          user_options->custom_charset_4          = optarg;                          break;
      case IDX_CUSTOM_CHARSET_5:          user_options->custom_charset_5          = optarg;                          break;
      case IDX_CUSTOM_CHARSET_6:          user_options->custom_charset_6          = optarg;                          break;
      case IDX_CUSTOM_CHARSET_7:          user_options->custom_charset_7          = optarg;                          break;
      case IDX_CUSTOM_CHARSET_8:          user_options->custom_charset_8          = optarg;                          break;
      case IDX_SLOW_CANDIDATES:           user_options->slow_candidates           = true;                            break;
      #ifdef WITH_BRAIN
      case IDX_BRAIN_CLIENT:              user_options->brain_client              = true;                            break;
      case IDX_BRAIN_FEED:                user_options->brain_feed                = true;                            break;
      case IDX_BRAIN_CLIENT_FEATURES:     user_options->brain_client_features     = hc_strtoul (optarg, NULL, 10);
                                          user_options->brain_client_features_chgd = true;                           break;
      case IDX_BRAIN_SERVER:              user_options->brain_server              = true;                            break;
      case IDX_BRAIN_SERVER_TIMER:        user_options->brain_server_timer        = hc_strtoul (optarg, NULL, 10);
                                          user_options->brain_server_timer_chgd   = true;                            break;
      case IDX_BRAIN_PASSWORD:            user_options->brain_password            = optarg;
                                          user_options->brain_password_chgd       = true;                            break;
      case IDX_BRAIN_HOST:                user_options->brain_host                = optarg;
                                          user_options->brain_host_chgd           = true;                            break;
      case IDX_BRAIN_PORT:                user_options->brain_port                = hc_strtoul (optarg, NULL, 10);
                                          user_options->brain_port_chgd           = true;                            break;
      case IDX_BRAIN_SESSION:             user_options->brain_session             = hc_strtoul (optarg, NULL, 16);   break;
      case IDX_BRAIN_SESSION_WHITELIST:   user_options->brain_session_whitelist   = optarg;                          break;
      case IDX_BRAIN_SERVER_DUMP_DIR:     user_options->brain_server_dump_dir     = optarg;                          break;
      #endif
      case IDX_COLOR_CRACKED:             user_options->color_cracked             = true;                            break;
      case IDX_HASH_COPY:                 user_options->hash_copy                 = true;                            break;
      case IDX_ENCRYPT_WITH_PUBKEY:       user_options->encrypt_with_pubkey       = optarg;                          break;
    }
  }

  // -ii is --increment-inverse, and a -i after --increment-inverse keeps it inverse rather than
  // counting past the end of the enum

  if (user_options->increment > INCREMENT_INVERSED) user_options->increment = INCREMENT_INVERSED;

  user_options->hc_bin = argv[0];

  user_options->hc_argc = argc - optind;
  user_options->hc_argv = argv + optind;

  return 0;
}

// -B, --benchmark-all and --benchmark-json turn benchmark mode on by themselves, and a benchmark range
// runs every mode inside it. The --json umbrella is applied in user_options_postprocess, after this,
// so it does not force one. hashcat_session_init () calls this as well, for a program that fills
// user_options itself and never runs user_options_sanity ().

void user_options_benchmark_imply (hashcat_ctx_t *hashcat_ctx)
{
  user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->benchmark_pure == true) user_options->benchmark = true;
  if (user_options->benchmark_all  == true) user_options->benchmark = true;
  if (user_options->benchmark_json == true) user_options->benchmark = true;

  if (user_options->benchmark == false) return;

  if ((user_options->benchmark_min != BENCHMARK_MIN) || (user_options->benchmark_max != BENCHMARK_MAX)) user_options->benchmark_all = true;
}

int user_options_sanity (hashcat_ctx_t *hashcat_ctx)
{
  user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->hc_argc < 0)
  {
    event_log_error (hashcat_ctx, "hc_argc %d is invalid.", user_options->hc_argc);

    return -1;
  }

  if (user_options->hc_argv == NULL)
  {
    event_log_error (hashcat_ctx, "hc_argv is NULL.");

    return -1;
  }

  // Every rule about which options go together, and in which action and attack mode an option has an
  // effect, is in the option table. What is left here is the argument count, which depends on the
  // positional arguments rather than on the options.

  if (option_table_check (hashcat_ctx) == -1) return -1;

  // the table has checked that a separator is one character or 0xHH

  if ((user_options->separator_chgd == true) && (strlen (user_options->separator) == 4))
  {
    const u8 sep = hex_to_u8 ((u8 *) (&(user_options->separator[2])));

    user_options->separator[0] = sep;
    user_options->separator[1] = 0;
  }

  user_options_benchmark_imply (hashcat_ctx);

  // argc / argv checks

  bool show_error = true;

  if (user_options->version == true)
  {
    show_error = false;
  }
  else if (user_options->module_cache_rebuild == true)
  {
    show_error = false;
  }
  else if (user_options->usage > 0)
  {
    show_error = false;
  }
  #ifdef WITH_BRAIN
  else if (user_options->brain_feed == true)
  {
    // reads stdin and exits, so it takes no hash file and no attack arguments

    show_error = false;
  }
  else if (user_options->brain_server == true)
  {
    show_error = false;
  }
  #endif
  else if (user_options->benchmark == true)
  {
    if (user_options->hc_argc == 0)
    {
      show_error = false;
    }
  }
  else if (user_options->hash_info > 0)
  {
    if (user_options->hc_argc == 0)
    {
      show_error = false;
    }
  }
  else if (user_options->backend_info > 0)
  {
    if (user_options->hc_argc == 0)
    {
      show_error = false;
    }
  }
  else if (user_options->restore == true)
  {
    if (user_options->hc_argc == 0)
    {
      show_error = false;
    }
  }
  else if (user_options->keyspace == true || user_options->total_candidates == true || user_options->lookup != NULL)
  {
    if (user_options->attack_mode == ATTACK_MODE_STRAIGHT)
    {
      // Several wordlists are one keyspace, so sizing a run has to accept as many of them as running it
      // does. One argument is still the minimum: no argument at all is stdin, which has no keyspace.

      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_COMBI)
    {
      if (user_options->hc_argc == 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_BF)
    {
      if (user_options->hc_argc == 1)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_PCFG)
    {
      // Nothing is required. No ruleset runs the pair hashcat ships, and anything given is a ruleset
      // or a setting, which is what the feed reads either way.

      show_error = false;
    }
    else if (user_options->attack_mode == ATTACK_MODE_TABLE)
    {
      // at least one wordlist and the table, and settings after them

      if (user_options->hc_argc >= 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_PRINCE)
    {
      // at least the wordlist, and settings after it

      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_TOKENMASK)
    {
      // the mask, and settings after it

      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_HYBRID1)
    {
      // at least one wordlist, and the mask

      if (user_options->hc_argc >= 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_HYBRID)
    {
      // a ?q in the mask names a second wordlist, so -a 12 takes one argument more than -a 6 does

      if ((user_options->hc_argc == 2) || (user_options->hc_argc == 3))
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_HYBRID2)
    {
      // the mask, and at least one wordlist

      if (user_options->hc_argc >= 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_GENERIC)
    {
      // a feed takes as many arguments as it wants, and the wordlist feed takes one per source

      if (user_options->hc_argc >= 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
    {
      if (user_options->hc_argc == 1)
      {
        show_error = false;
      }
    }
  }
  else if (user_options->stdout_flag == true)
  {
    if (user_options->attack_mode == ATTACK_MODE_STRAIGHT)
    {
      // all argc possible because of stdin mode

      show_error = false;
    }
    else if (user_options->attack_mode == ATTACK_MODE_COMBI)
    {
      if (user_options->hc_argc == 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_BF)
    {
      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_PCFG)
    {
      // Nothing is required. No ruleset runs the pair hashcat ships, and anything given is a ruleset
      // or a setting, which is what the feed reads either way.

      show_error = false;
    }
    else if (user_options->attack_mode == ATTACK_MODE_TABLE)
    {
      // at least one wordlist and the table, and settings after them

      if (user_options->hc_argc >= 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_PRINCE)
    {
      // at least the wordlist, and settings after it

      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_TOKENMASK)
    {
      // the mask, and settings after it

      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_HYBRID1)
    {
      // at least one wordlist, and the mask

      if (user_options->hc_argc >= 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_HYBRID)
    {
      // the mask, the wordlist the ?w names, and the wordlist the ?q names when the mask has one

      if ((user_options->hc_argc == 2) || (user_options->hc_argc == 3))
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_HYBRID2)
    {
      // the mask, and at least one wordlist

      if (user_options->hc_argc >= 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_GENERIC)
    {
      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
    {
      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }
    }
  }
  else
  {
    if (user_options->attack_mode == ATTACK_MODE_STRAIGHT)
    {
      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }

    }
    else if (user_options->attack_mode == ATTACK_MODE_COMBI)
    {
      if (user_options->hc_argc == 3)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_BF)
    {
      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_PCFG)
    {
      // The hash file, and after it nothing at all, a ruleset, or several rulesets and settings.
      // Nothing after it runs the pair hashcat ships.

      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_TABLE)
    {
      // the hash file, at least one wordlist, and the table

      if (user_options->hc_argc >= 3)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_PRINCE)
    {
      // the hash file and the wordlist

      if (user_options->hc_argc >= 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_TOKENMASK)
    {
      // the hash file and the mask, with settings after it

      if (user_options->hc_argc >= 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_HYBRID1)
    {
      // the hash file, at least one wordlist, and the mask

      if (user_options->hc_argc >= 3)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_HYBRID)
    {
      // the hash file, the mask, the wordlist the ?w names, and the wordlist the ?q names when the
      // mask has one

      if ((user_options->hc_argc == 3) || (user_options->hc_argc == 4))
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_HYBRID2)
    {
      // the hash file, the mask, and at least one wordlist

      if (user_options->hc_argc >= 3)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_GENERIC)
    {
      if (user_options->hc_argc >= 2)
      {
        show_error = false;
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
    {
      // The hash file on its own is the shorter form, where the words are the hash file's own first
      // fields. A wordlist after it is the older form, where the two files are lined up by line number.

      if (user_options->hc_argc >= 1)
      {
        show_error = false;
      }
    }
  }

  if (show_error == true)
  {
    usage_mini_print (user_options->hc_bin);

    return -1;
  }

  return 0;
}

void user_options_session_auto (hashcat_ctx_t *hashcat_ctx)
{
  const char *mode = NULL;
  user_options_t *user_options = hashcat_ctx->user_options;

  // Use dedicated session names for these operations
  // when --session is not explicitly specified

  if (strcmp (user_options->session, PROGNAME) == 0)
  {
    if (user_options->benchmark == true)
    {
      user_options->session = "benchmark";
      return;
    }

    if (user_options->speed_only == true)
    {
      user_options->session = "speed_only";
      return;
    }

    if (user_options->progress_only == true)
    {
      user_options->session = "progress_only";
      return;
    }

    if (user_options->stdout_flag == true)
    {
      user_options->session = "stdout";
      return;
    }

    if (user_options->backend_info > 0)
    {
      user_options->session = "backend_info";
      return;
    }
  }

  if (user_options->hash_info > 0)
  {
    mode = "hash_info";
  }

  if (user_options->usage > 0)
  {
    mode = "usage";
  }

  if (user_options->total_candidates == true)
  {
    mode = "candidates";
  }

  if (user_options->keyspace == true)
  {
    mode = "keyspace";
  }

  if (user_options->lookup != NULL)
  {
    mode = "lookup";
  }

  if (user_options->show == true)
  {
    mode = "show";
  }

  if (user_options->left == true)
  {
    mode = "left";
  }

  if (user_options->identify == true)
  {
    mode = "identify";
  }

  if (mode != NULL)
  {
    // Operations such as --show and --left should work without requiring
    // users to manually specify a different session name when hashcat is
    // already running.
    //
    // Append the operation name to avoid session conflicts, whether
    // --session is explicitly specified or the default name is used.

    hc_asprintf (&user_options->session_alloc, "%s.%s", user_options->session, mode);

    user_options->session = user_options->session_alloc;
  }
}

// -a 1, -a 6 and -a 7 are -a 12 masks with the ?w in a fixed place, and -a 4 is -a 8 with the feed
// name already known, so all four are rewritten into the mode that runs them here and everything
// below this sees only -a 12 or -a 8. The options stay on the command line because every tutorial,
// script and wiki page in the world uses them.
//
//   -a 1 hash d1 d2      ->  -a 12 hash '?w?q' d1 d2
//   -a 6 hash dict mask  ->  -a 12 hash '?w' + mask dict
//   -a 7 hash mask dict  ->  -a 12 hash mask + '?w' dict
//   -a 4 hash ruleset    ->  -a 8 hash pcfg ruleset
//
// Only the mode and the order of the arguments are settled here. The ?w itself goes on in
// mask_append_final (), once per mask, which is what lets a mask file get it per line and
// --increment get it per length.
//
// -a 7 already writes its mask first, so it moves nothing. -a 6 writes its mask last and its two
// swap. -a 1 has no mask at all and gains one. -a 4 moves nothing either and gains the feed name.
//
// hc_argv is argv + optind and the restore file is written from those same pointers, so the rewrite
// allocates its own vector rather than writing through that one. Writing through it would put the
// rewritten text in the restore file next to the untouched -a 6, and the next resume would alias it
// a second time.

static void user_options_alias_attack_mode (hashcat_ctx_t *hashcat_ctx)
{
  user_options_t *user_options = hashcat_ctx->user_options;

  const u32 attack_mode = user_options->attack_mode;

  // -a 3 is rewritten only when it was given rules. Without them the mask belongs on the device,
  // which is what makes brute force fast, and nothing here should touch it. With them no kernel can
  // both walk the mask and apply the rule, so the mask becomes a feed and the straight kernel
  // amplifies its candidates.

  const bool rules_given = (user_options->rp_files_cnt > 0) || (user_options->rp_gen > 0);

  const bool mask_takes_rules = (attack_mode == ATTACK_MODE_BF) && (rules_given == true);

  // -a 1, -a 6 and -a 7 are rewritten into -a 12 below whether or not there are rules. With rules
  // they are rewritten once more, into -a 8 with the hybrid feed, and -a 12 itself joins them there:
  // it is the one shape that has nothing to do here otherwise.

  const bool hybrid_is_typed = (attack_mode == ATTACK_MODE_COMBI) || (attack_mode == ATTACK_MODE_HYBRID1) || (attack_mode == ATTACK_MODE_HYBRID2) || (attack_mode == ATTACK_MODE_HYBRID);

  const bool hybrid_takes_rules = (hybrid_is_typed == true) && (rules_given == true);

  if ((attack_mode != ATTACK_MODE_COMBI) && (attack_mode != ATTACK_MODE_HYBRID1) && (attack_mode != ATTACK_MODE_HYBRID2) && (attack_mode != ATTACK_MODE_PCFG) && (attack_mode != ATTACK_MODE_TABLE) && (attack_mode != ATTACK_MODE_PRINCE) && (attack_mode != ATTACK_MODE_TOKENMASK) && (mask_takes_rules == false) && (hybrid_takes_rules == false)) return;

  // The argument count was checked against the mode the user typed, so anything that did not pass
  // that check is left alone for the error to be reported the way it always was.

  const int hc_argc = user_options->hc_argc;

  // -a 4 alone is a whole command line, because the ruleset is optional, so it has to reach the
  // rewrite with nothing after it. Every other mode here needs at least one argument.

  if ((hc_argc < 1) && (attack_mode != ATTACK_MODE_PCFG)) return;

  // Two spare slots for the feed name and the terminator, and a third for the setting --lookup is
  // carried in as. Only the -a 4 branch below uses the third.

  char **hc_argv = (char **) hccalloc (hc_argc + 3, sizeof (char *));

  int hc_argc_new = 0;

  // the hash file, or the first work argument when there is no hash file

  const bool has_hash_file = (user_options->benchmark == false) && (user_options->hash_info == 0) && (user_options->backend_info == 0) && (user_options->keyspace == false) && (user_options->total_candidates == false) && (user_options->lookup == NULL) && (user_options->stdout_flag == false);

  int work_from = 0;

  if (has_hash_file == true)
  {
    hc_argv[hc_argc_new] = user_options->hc_argv[0];

    hc_argc_new++;

    work_from = 1;
  }

  // A feed reads its own name first. Every arm below writes the mask before anything else, so the
  // name goes in here rather than three times over.

  if (hybrid_takes_rules == true)
  {
    hc_argv[hc_argc_new] = "hybrid";

    hc_argc_new++;
  }

  const int work_cnt = hc_argc - work_from;

  if (attack_mode == ATTACK_MODE_COMBI)
  {
    if (work_cnt != 2) { hcfree (hc_argv); return; }

    hc_argv[hc_argc_new + 0] = "?w?q";
    hc_argv[hc_argc_new + 1] = user_options->hc_argv[work_from + 0];
    hc_argv[hc_argc_new + 2] = user_options->hc_argv[work_from + 1];

    hc_argc_new += 3;

    user_options->marker_policy = MARKER_POLICY_NONE;

    user_options->attack_mode = ATTACK_MODE_HYBRID;
  }
  else if (attack_mode == ATTACK_MODE_HYBRID1)
  {
    if (work_cnt < 2) { hcfree (hc_argv); return; }

    hc_argv[hc_argc_new] = user_options->hc_argv[hc_argc - 1];

    hc_argc_new++;

    for (int i = work_from; i < (hc_argc - 1); i++)
    {
      hc_argv[hc_argc_new] = user_options->hc_argv[i];

      hc_argc_new++;
    }

    user_options->marker_policy = MARKER_POLICY_PREFIX_W;

    user_options->attack_mode = ATTACK_MODE_HYBRID;
  }
  else if (attack_mode == ATTACK_MODE_HYBRID2)
  {
    if (work_cnt < 2) { hcfree (hc_argv); return; }

    for (int i = work_from; i < hc_argc; i++)
    {
      hc_argv[hc_argc_new] = user_options->hc_argv[i];

      hc_argc_new++;
    }

    user_options->marker_policy = MARKER_POLICY_SUFFIX_W;

    user_options->attack_mode = ATTACK_MODE_HYBRID;
  }
  else if (attack_mode == ATTACK_MODE_HYBRID)
  {
    // Already the shape every other hybrid mode is rewritten into, so the mask and the dictionaries
    // are copied as they were typed and the feed name in front of them is the whole of the change.

    if (work_cnt < 2) { hcfree (hc_argv); return; }

    for (int i = work_from; i < hc_argc; i++)
    {
      hc_argv[hc_argc_new] = user_options->hc_argv[i];

      hc_argc_new++;
    }
  }
  else if (attack_mode == ATTACK_MODE_BF)
  {
    // The whole rewrite is the feed name in front of the work arguments, the same shape -a 4 and
    // -a 5 take. What follows it is what the mask processor reads either way: a mask, several masks,
    // or the mask files holding them. -a 3 with no work argument at all keeps its default mask,
    // because the feed name alone leaves the queue empty and that is what DEF_MASK answers.

    hc_argv[hc_argc_new] = "mask";

    hc_argc_new++;

    for (int i = work_from; i < hc_argc; i++)
    {
      hc_argv[hc_argc_new] = user_options->hc_argv[i];

      hc_argc_new++;
    }

    user_options->attack_mode = ATTACK_MODE_GENERIC;
  }
  else
  {
    // -a 4, -a 5, -a 10 and -a 13 are feed attacks whose feed is already known, so the whole rewrite is
    // the feed name in front of the work arguments. What follows it is what that feed reads either way:
    // for pcfg a ruleset and settings, for table the wordlists and the table, for prince a wordlist, and
    // for tokenmask the mask.

    char *feed_name = "table";

    if (attack_mode == ATTACK_MODE_PCFG)
    {
      feed_name = "pcfg";
    }
    else if (attack_mode == ATTACK_MODE_PRINCE)
    {
      feed_name = "prince";
    }
    else if (attack_mode == ATTACK_MODE_TOKENMASK)
    {
      feed_name = "tokenmask";
    }

    hc_argv[hc_argc_new] = feed_name;

    hc_argc_new++;

    for (int i = work_from; i < hc_argc; i++)
    {
      hc_argv[hc_argc_new] = user_options->hc_argv[i];

      hc_argc_new++;
    }

    // --lookup is the one spelling of the question, and this is the mode that already answers it. The
    // answer is the feed's to give: it depends on which engine the run got and on device-tuned sizing,
    // and neither leaves the feed. So the option is carried in as the setting the feed already reads,
    // rather than reimplemented next to it out of tables the core does not have.
    //
    // Appended last, so a lookup= the user typed themselves is the one further to the left and this
    // one wins, which is what a command line option should do against a positional setting.

    if ((user_options->lookup != NULL) && (attack_mode == ATTACK_MODE_PCFG))
    {
      hc_asprintf (&user_options->lookup_alias, "lookup=%s", user_options->lookup);

      hc_argv[hc_argc_new] = user_options->lookup_alias;

      hc_argc_new++;
    }

    user_options->attack_mode = ATTACK_MODE_GENERIC;
  }

  // The arms above left the hybrid shapes at -a 12, which is what they are without rules. With them
  // the attack is a feed, and that is -a 8. The marker policy each arm set stays as it is: it is how
  // the mask gets its ?w, and that happens inside the mask processor either way.

  if (hybrid_takes_rules == true) user_options->attack_mode = ATTACK_MODE_GENERIC;

  user_options->hc_argv_alias = hc_argv;

  user_options->hc_argv = hc_argv;
  user_options->hc_argc = hc_argc_new;
}

void user_options_preprocess (hashcat_ctx_t *hashcat_ctx)
{
  user_options_t *user_options = hashcat_ctx->user_options;

  // What the user asked for, before anything below rewrites it. Everything that has to answer for the
  // command line rather than for the attack that runs reads this.

  user_options->attack_mode_typed = user_options->attack_mode;

  user_options_alias_attack_mode (hashcat_ctx);

  // some options can influence or overwrite other options

  // A mask and a PCFG ruleset are no wordlist, but both reach the candidates through the path that
  // decodes one once rules are given or a feed runs, and would have every candidate read as hex.

  if ((user_options->attack_mode_typed == ATTACK_MODE_BF) || (user_options->attack_mode_typed == ATTACK_MODE_PCFG)) user_options->hex_wordlist = false;

  if (user_options->hwmon == false)
  {
    // some algorithm, such as SCRYPT and Argon2, depend on accurate free memory values
    // the only way to get them is through low-level APIs such as nvml via hwmon
    // we have --backend-keep-free message now

    //user_options->hwmon = true;
  }

  if (user_options->stdout_flag)
  {
    user_options->hwmon               = false;
    user_options->left                = false;
    user_options->logfile             = false;
    user_options->outfile_check_timer = 0;
    user_options->potfile             = false;
    user_options->restore_enable      = false;
    user_options->restore             = false;
    user_options->restore_position    = false;
    user_options->restore_timer       = 0;
    user_options->show                = false;
    user_options->status              = false;
    user_options->status_timer        = 0;
    user_options->bitmap_min          = 1;
    user_options->bitmap_max          = 1;
  }

  // Before the actions below turn the client off: --keyspace and --speed-only measure the path the
  // candidate feature puts a cracking run on, so they keep that path, while -b drops it again.

  #ifdef WITH_BRAIN
  if (user_options->brain_client == true)
  {
    // Only the candidate feature needs a plaintext on the host, and that is the only reason the
    // brain ever wanted the slow candidate path. Keyspace reservation works from an offset and a
    // length alone, so a client asking for that feature by itself keeps device-side generation and
    // the mask stays on the GPU. This is decided here rather than once the salt count is known,
    // because kernel selection, base_source and the vector width all read slow_candidates during
    // session init, long before a hash list exists.

    if (user_options->brain_client_features & BRAIN_CLIENT_FEATURE_HASHES)
    {
      user_options->slow_candidates = true;
    }
  }
  #endif

  if (user_options->keyspace         == true
   || user_options->total_candidates == true
   || user_options->lookup           != NULL
   || user_options->speed_only       == true
   || user_options->progress_only    == true
   || user_options->identify         == true
   || user_options->usage             > 0
   || user_options->hash_info         > 0
   || user_options->backend_info      > 0)
  {
    //user_options->hwmon               = false;
    user_options->left                = false;
    user_options->logfile             = false;
    user_options->outfile_check_timer = 0;
    user_options->potfile             = false;
    user_options->restore_enable      = false;
    user_options->restore             = false;
    user_options->restore_position    = false;
    user_options->restore_timer       = 0;
    user_options->show                = false;
    user_options->status              = false;
    user_options->status_timer        = 0;
    // A measuring run has to build the bitmap the real attack would build. Without it every
    // candidate falls through to the hash table search and the measurement describes an attack
    // nobody is going to launch. progress_only is only promoted to speed_only further down, so
    // testing speed_only alone leaves it clamped.

    if ((user_options->speed_only == false) && (user_options->progress_only == false))
    {
      user_options->bitmap_min          = 1;
      user_options->bitmap_max          = 1;
    }

    // a measuring run takes the mask as given, only a cracking run walks the increment queue

    if ((user_options->speed_only == true) || (user_options->progress_only == true)) user_options->increment = INCREMENT_NONE;

    #ifdef WITH_BRAIN
    user_options->brain_client        = false;
    #endif
  }

  if (user_options->benchmark == true)
  {
    user_options->attack_mode         = ATTACK_MODE_BF;
    user_options->hwmon_temp_abort    = 0;
    user_options->increment           = INCREMENT_NONE;
    user_options->left                = false;
    user_options->logfile             = false;
    user_options->potfile             = false;
    user_options->progress_only       = false;
    user_options->restore_enable      = false;
    user_options->restore             = false;
    user_options->restore_position    = false;
    user_options->restore_timer       = 0;
    user_options->show                = false;
    user_options->speed_only          = true;
    user_options->status              = false;
    user_options->status_timer        = 0;
    user_options->bitmap_min          = 1;
    user_options->bitmap_max          = 1;
    user_options->slow_candidates     = false;
    #ifdef WITH_BRAIN
    user_options->brain_client        = false;
    #endif

    // -b reports the fastest number a mode can produce, which is the optimized kernel wherever one
    // exists. -B is the same benchmark against the kernel a real attack gets by default.

    if (user_options->benchmark_pure == false)
    {
      user_options->optimized_kernel  = true;
    }
  }

  // --show and --left answer from the potfile, which a run that keeps guessing never reads, so the
  // option only a cracking run takes is dropped for them

  if ((user_options->show == true) || (user_options->left == true)) user_options->keep_guessing = false;

  if (user_options->hash_info > 0)
  {
    user_options->quiet = true;
  }

  if (user_options->usage > 0)
  {
    user_options->quiet = true;
  }

  if (user_options->progress_only == true)
  {
    user_options->speed_only = true;
  }

  if (user_options->total_candidates == true)
  {
    user_options->quiet = true;
  }

  if (user_options->lookup != NULL)
  {
    user_options->quiet = true;
  }

  if (user_options->keyspace == true)
  {
    user_options->quiet = true;
  }

  if (user_options->slow_candidates == true)
  {
    user_options->backend_vector_width = 1;
  }

  if (user_options->total_candidates == true)
  {
    user_options->keyspace = true;
  }

  // Every mode, -a 4 included, and there is no exception to it: --lookup never takes a hash file.
  // The feed's answer depends on which engine the run gets and on device-tuned sizing, and none of
  // that comes from a device -- the engine follows from -m and -S, and the sizing is a plugin call
  // with no device in it. Verified by asking the same question both ways and getting the same -s.
  //
  // --lookup sizes every round of the queue and then reports where one candidate falls in it, which
  // is what --keyspace already does minus the reporting. Borrowing it rather than repeating it is
  // also what keeps the two answers in the same units: a --lookup that named an offset --keyspace
  // did not count would send the user somewhere the run never goes.

  if (user_options->lookup != NULL)
  {
    user_options->keyspace = true;
  }

  if (user_options->stdout_flag == true)
  {
    user_options->force                 = true;
    user_options->hash_mode             = 2000;
    user_options->kernel_accel          = 1024;
    user_options->backend_vector_width  = 1;
    user_options->outfile_format        = OUTFILE_FMT_PLAIN;
    user_options->quiet                 = true;

    if (user_options->attack_mode == ATTACK_MODE_STRAIGHT)
    {
      user_options->kernel_loops = KERNEL_RULES;
    }
    else if (user_options->attack_mode == ATTACK_MODE_COMBI)
    {
      user_options->kernel_loops = KERNEL_COMBS;
    }
    else if (user_options->attack_mode == ATTACK_MODE_BF)
    {
      user_options->kernel_loops = KERNEL_BFS;
    }
    else if ((user_options->attack_mode == ATTACK_MODE_HYBRID1) || (user_options->attack_mode == ATTACK_MODE_HYBRID))
    {
      user_options->kernel_loops = KERNEL_COMBS;
    }
    else if (user_options->attack_mode == ATTACK_MODE_HYBRID2)
    {
      user_options->kernel_loops = KERNEL_COMBS;
    }
    else if (user_options->attack_mode == ATTACK_MODE_GENERIC)
    {
      user_options->kernel_loops = KERNEL_RULES;
    }
    else if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
    {
      user_options->kernel_loops = KERNEL_RULES;
    }
  }

  if (user_options->backend_info > 0)
  {
    user_options->backend_devices = NULL;
    user_options->quiet           = true;

    if (user_options->opencl_device_types == NULL) user_options->opencl_device_types = "1,2";
  }

  if (user_options->left == true)
  {
    user_options->outfile_format = OUTFILE_FMT_HASH;
  }

  if (user_options->show == true || user_options->left == true)
  {
    user_options->attack_mode = ATTACK_MODE_NONE;
    user_options->quiet       = true;
  }

  // this allows the user to use --show and --left while cracking (i.e. while another instance of hashcat is running)
  if (user_options->show == true || user_options->left == true)
  {
    user_options->restore_enable = false;

    user_options->restore = false;

    user_options->restore_position = false;
  }

  // From here on --limit is where the window ends. An end past the type's range lies past every
  // keyspace, and so does the largest value. The sum therefore stops there rather than wrapping to a
  // position near the start.

  if (user_options->skip != 0 && user_options->limit != 0)
  {
    if (overflow_check_u128_add (user_options->limit, user_options->skip) == true)
    {
      user_options->limit = U128_MAX;
    }
    else
    {
      user_options->limit += user_options->skip;
    }
  }

  if (user_options->markov_threshold == 0)
  {
    user_options->markov_threshold = 0x100;
  }

  #if !defined (WITH_HWMON)
  user_options->hwmon = false;
  #endif // WITH_HWMON

  if (user_options->hwmon == false)
  {
    user_options->hwmon_temp_abort = 0;
  }

  // default mask

  if (user_options->attack_mode == ATTACK_MODE_BF)
  {
    if (user_options->hash_info > 0)
    {

    }
    else if (user_options->backend_info > 0)
    {

    }
    else if (user_options->speed_only == true)
    {

    }
    else if (user_options->keyspace == true)
    {
      if (user_options->hc_argc == 0)
      {
        user_options->custom_charset_1 = DEF_MASK_CS_1;
        user_options->custom_charset_2 = DEF_MASK_CS_2;
        user_options->custom_charset_3 = DEF_MASK_CS_3;

        user_options->increment = INCREMENT_NORMAL;
      }
    }
    else if (user_options->stdout_flag == true)
    {
      if (user_options->hc_argc == 0)
      {
        user_options->custom_charset_1 = DEF_MASK_CS_1;
        user_options->custom_charset_2 = DEF_MASK_CS_2;
        user_options->custom_charset_3 = DEF_MASK_CS_3;

        user_options->increment = INCREMENT_NORMAL;
      }
    }
    else
    {
      if (user_options->hc_argc == 1)
      {
        user_options->custom_charset_1 = DEF_MASK_CS_1;
        user_options->custom_charset_2 = DEF_MASK_CS_2;
        user_options->custom_charset_3 = DEF_MASK_CS_3;

        user_options->increment = INCREMENT_NORMAL;
      }
    }
  }

  // association limitations

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
  {
    user_options->potfile = false;
  }

  if (user_options->stdout_flag == false && user_options->benchmark == false && user_options->keyspace == false)
  {
    if (user_options->hash_mode == 0 && user_options->hash_mode_chgd == false)
    {
      user_options->autodetect = true;
    }

    // --identify names every mode the hash fits, which is what autodetect finds, so it ignores -m

    if (user_options->identify == true) user_options->autodetect = true;
  }
}

void user_options_postprocess (hashcat_ctx_t *hashcat_ctx)
{
  user_options_t       *user_options       = hashcat_ctx->user_options;
  user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  // --json is the umbrella switch: it turns on the per-surface JSON flags so every
  // output goes out as JSON. The surfaces that key off machine_readable (hash-info,
  // backend-info) and the ones with no dedicated flag (keyspace, identify) read
  // user_options->json directly. --show is reached before this runs, so its explicit
  // --outfile-json guard still rejects that pairing while allowing --json.

  if (user_options->json == true)
  {
    user_options->status_json    = true;
    user_options->outfile_json   = true;
    user_options->benchmark_json = true;
  }

  // automatic status

  if (user_options_extra->wordlist_mode == WL_MODE_STDIN)
  {
    user_options->status = true;

    // A pipe is restorable, and --skip works on it, as long as it is fed the same candidates in the
    // same order. "cat wordlist.txt | hashcat --skip 1000" is a thing people run and a thing an
    // overlay hands out, so it is the user's job to feed the same stream again and hashcat's job to
    // start where it was asked to. It reaches a position by reading and throwing away everything
    // before it, in generic_ctx_base_discard (), because a stream cannot be seeked.
    //
    // Reading stdin through a feed is what made this work at all. The old producer never advanced the
    // restore point, so a restore file was written saying zero and restoring re-read the new pipe
    // from the start whatever it was told.
  }

  // Whether the hash file has to be split into username and hash is settled in
  // user_options_extra_init_late (), because the answer depends on the module and the module is not
  // loaded yet.
}

void user_options_info (hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->quiet == true) return;

  if (user_options->benchmark == false) return;

  if (user_options->machine_readable == false)
  {
    event_log_info (hashcat_ctx, "Benchmark relevant options:");
    event_log_info (hashcat_ctx, "===========================");

    if (user_options->benchmark_all == true)
    {
      event_log_info (hashcat_ctx, "* --benchmark-all");
    }

    if (user_options->benchmark_pure == true)
    {
      event_log_info (hashcat_ctx, "* --benchmark-pure");
    }

    if (user_options->hash_mode_chgd == false)
    {
      if (user_options->benchmark_max != BENCHMARK_MAX)
      {
        event_log_info (hashcat_ctx, "* --benchmark-max=%u", user_options->benchmark_max);
      }

      if (user_options->benchmark_min != BENCHMARK_MIN)
      {
        event_log_info (hashcat_ctx, "* --benchmark-min=%u", user_options->benchmark_min);
      }
    }

    if (user_options->force == true)
    {
      event_log_info (hashcat_ctx, "* --force");
    }

    if (user_options->backend_devices)
    {
      event_log_info (hashcat_ctx, "* --backend-devices=%s", user_options->backend_devices);
    }

    if (user_options->backend_devices_virtmulti)
    {
      event_log_info (hashcat_ctx, "* --backend-devices-virtmulti=%u", user_options->backend_devices_virtmulti);
    }

    if (user_options->backend_devices_virthost)
    {
      event_log_info (hashcat_ctx, "* --backend-devices-virthost=%u", user_options->backend_devices_virthost);
    }

    if (user_options->opencl_device_types)
    {
      event_log_info (hashcat_ctx, "* --opencl-device-types=%s", user_options->opencl_device_types);
    }

    if (user_options->optimized_kernel == true)
    {
      event_log_info (hashcat_ctx, "* --optimized-kernel-enable");
    }

    if (user_options->multiply_accel == false)
    {
      event_log_info (hashcat_ctx, "* --multiply-accel-disable");
    }

    if (user_options->backend_vector_width_chgd == true)
    {
      event_log_info (hashcat_ctx, "* --backend-vector-width=%u", user_options->backend_vector_width);
    }

    if (user_options->kernel_accel_chgd == true)
    {
      event_log_info (hashcat_ctx, "* --kernel-accel=%u", user_options->kernel_accel);
    }

    if (user_options->kernel_loops_chgd == true)
    {
      event_log_info (hashcat_ctx, "* --kernel-loops=%u", user_options->kernel_loops);
    }

    if (user_options->kernel_threads_chgd == true)
    {
      event_log_info (hashcat_ctx, "* --kernel-threads=%u", user_options->kernel_threads);
    }

    event_log_info (hashcat_ctx, NULL);
  }
  else
  {
    if (user_options->benchmark_all == true)
    {
      event_log_info (hashcat_ctx, "# option: --benchmark-all");
    }

    if (user_options->benchmark_pure == true)
    {
      event_log_info (hashcat_ctx, "# option: --benchmark-pure");
    }

    if (user_options->benchmark_max != BENCHMARK_MAX)
    {
      event_log_info (hashcat_ctx, "# option: --benchmark-max=%u", user_options->benchmark_max);
    }

    if (user_options->benchmark_min != BENCHMARK_MIN)
    {
      event_log_info (hashcat_ctx, "# option: --benchmark-min=%u", user_options->benchmark_min);
    }

    if (user_options->force == true)
    {
      event_log_info (hashcat_ctx, "# option: --force");
    }

    if (user_options->backend_devices)
    {
      event_log_info (hashcat_ctx, "# option: --backend-devices=%s", user_options->backend_devices);
    }

    if (user_options->backend_devices_virtmulti)
    {
      event_log_info (hashcat_ctx, "# option: --backend-devices-virtmulti=%u", user_options->backend_devices_virtmulti);
    }

    if (user_options->backend_devices_virthost)
    {
      event_log_info (hashcat_ctx, "# option: --backend-devices-virthost=%u", user_options->backend_devices_virthost);
    }

    if (user_options->opencl_device_types)
    {
      event_log_info (hashcat_ctx, "# option: --opencl-device-types=%s", user_options->opencl_device_types);
    }

    if (user_options->optimized_kernel == true)
    {
      event_log_info (hashcat_ctx, "# option: --optimized-kernel-enable");
    }

    if (user_options->multiply_accel == false)
    {
      event_log_info (hashcat_ctx, "# option: --multiply-accel-disable");
    }

    if (user_options->backend_vector_width_chgd == true)
    {
      event_log_info (hashcat_ctx, "# option: --backend-vector-width=%u", user_options->backend_vector_width);
    }

    if (user_options->kernel_accel_chgd == true)
    {
      event_log_info (hashcat_ctx, "# option: --kernel-accel=%u", user_options->kernel_accel);
    }

    if (user_options->kernel_loops_chgd == true)
    {
      event_log_info (hashcat_ctx, "# option: --kernel-loops=%u", user_options->kernel_loops);
    }

    if (user_options->kernel_threads_chgd == true)
    {
      event_log_info (hashcat_ctx, "# option: --kernel-threads=%u", user_options->kernel_threads);
    }

  }
}

// Which producer fills a batch of base words for this run. The attack mode is not the answer: it says
// what the user asked for and goes on saying it, and several modes can take their base words from more
// than one place.
//
// A wordlist reaches the generic feed wherever the feed can express what the mode was asked to do. The
// feed seeks, so a device jumps straight to its own range instead of reading and discarding every word
// another device already took. It also lays several dictionaries end to end into one keyspace, which is
// what makes --skip and --limit work across all of them.
//
// Two things are excluded, and both are the same reason rather than an oversight. Reading candidates
// from stdin has no feed equivalent. Neither has an induction round: a feed is handed its sources once,
// in global_init (), which runs before the first round, so a second round would re-read the original
// wordlist instead of the words --loopback or --induction-dir just produced. Those runs take the
// wordlist reader, which is correct and only slower.
//
// HASHCAT_A0_LEGACY_READER=1 puts the wordlist reader back. It is there because this is a large change
// to the most used attack modes, not because either path is expected to be wrong.

// How much of the attack one instance covers. Everything is one keyspace unless the run is really a
// queue of attacks, and only two things are: an induction round, whose dictionary does not exist
// until the round before it is read, and -a 9 over more than one dictionary, where each one is its
// own attack over the same salts.

static u32 user_options_extra_base_scope (hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  // Only the attacks induct_ctx_init () inducts for. Any other attack ignores --induction-dir, and
  // asking it for rounds left it with no dictionary for the first one.

  const bool inducts = (user_options->attack_mode == ATTACK_MODE_STRAIGHT) || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION);

  if ((inducts == true) && (user_options->loopback      == true)) return BASE_SCOPE_PER_ROUND;
  if ((inducts == true) && (user_options->induction_dir != NULL)) return BASE_SCOPE_PER_ROUND;

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
  {
    // An account name becomes several words, and each of them is a round over the same hashes. Asked
    // before the argument count, because that count is zero here.

    if (user_options_extra->association_autosplit == true) return BASE_SCOPE_PER_ROUND;

    if (user_options_extra->hc_workc != 1) return BASE_SCOPE_PER_ROUND;

    if (hc_path_is_directory (user_options_extra->hc_workv[0]) == true) return BASE_SCOPE_PER_ROUND;
  }

  return BASE_SCOPE_ALL_SOURCES;
}

static u32 user_options_extra_base_source (hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  const u32 attack_mode = user_options->attack_mode;

  if (attack_mode == ATTACK_MODE_BF)      return BASE_SOURCE_MASK;
  if (attack_mode == ATTACK_MODE_GENERIC) return BASE_SOURCE_FEED;

  const bool reads_words = (attack_mode == ATTACK_MODE_STRAIGHT) || (attack_mode == ATTACK_MODE_COMBI) || (attack_mode == ATTACK_MODE_HYBRID1) || (attack_mode == ATTACK_MODE_HYBRID2) || (attack_mode == ATTACK_MODE_HYBRID) || (attack_mode == ATTACK_MODE_ASSOCIATION);

  if (reads_words == false) return BASE_SOURCE_NONE;

  // -a 7 is the one mode whose base words are not settled here. The optimized kernel builds mask plus
  // word and takes its base from the dictionary; the pure kernel builds word plus mask and takes its
  // base from the mask. Which kernel it will be is decided inside hashconfig_init, which has not run,
  // so the answer given here is the pure one and user_options_extra_init_late () upgrades it once the
  // kernel type is known.
  //
  // --slow-candidates builds every candidate on the host, which can put the mask in front. It has no
  // producer for a mask base, so there the dictionary is the base whatever the kernel.

  if (user_options->attack_mode_typed == ATTACK_MODE_HYBRID2)
  {
    if (user_options->slow_candidates == true) return BASE_SOURCE_FEED;

    return BASE_SOURCE_MASK;
  }

  return BASE_SOURCE_FEED;
}

// Finish base_source once the hash mode is known. Two attack modes have something left to decide and
// both of them need to know which kernel it will be, and OPTI_TYPE_OPTIMIZED_KERNEL is written inside
// hashconfig_init and by nothing after it, so this is the earliest the question can be answered.
//
// Every reader of base_source runs later than this. induct_ctx_init only ever looks at -a 0 and -a 9,
// user_options_check_files works from the attack mode alone, the one early reader of wordlist_mode
// tests for stdin which neither of these can be, and straight_ctx_init, combinator_ctx_init,
// mask_ctx_init and generic_ctx_init are all further down outer_loop.

void user_options_extra_init_late (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t   *hashconfig         = hashcat_ctx->hashconfig;
  const module_ctx_t   *module_ctx         = hashcat_ctx->module_ctx;
  const user_options_t *user_options       = hashcat_ctx->user_options;
  user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  // Whether -a 9 splitting its own hash file has to split it into username and hash.
  //
  // For most modes the account name in front of the hash is the only thing hashcat knows about whoever
  // chose the password, and --username is what cuts it off, so it is turned on rather than reinvented.
  // A module that answers module_hash_hints itself knows something better, and its hash file may have
  // no account name at all: a WPA capture is one line of its own format and splitting it at the first
  // separator would destroy it.
  //
  // So the module decides, and this is where it can be asked: hashconfig_init () has loaded it and the
  // hash file has not been read yet. Deciding it earlier and taking it back here would need a record of
  // what the user asked for, which is a piece of state kept only to undo a decision made too soon.
  // Nothing here ever turns --username off, so there is nothing to remember.

  if (user_options_extra->association_autosplit == true)
  {
    if (module_ctx->module_hash_hints == default_hash_hints) hashcat_ctx->user_options->username = true;
  }

  const bool optimized_kernel = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL) != 0;

  // -a 7 builds mask plus word. The optimized kernel can put the amplifier in front of the base word,
  // so it takes its base from the dictionary; the pure kernel can only append, so the mask has to be
  // the base and the dictionary the amplifier.

  if (user_options->attack_mode_typed == ATTACK_MODE_HYBRID2)
  {
    if (user_options_extra->base_source != BASE_SOURCE_MASK) return;

    if (optimized_kernel == false) return;

    user_options_extra->base_source   = BASE_SOURCE_FEED;
    user_options_extra->wordlist_mode = WL_MODE_GENERIC;

    return;
  }

  // -a 12 is the same question asked of the mask rather than of the attack mode. A mask that ends in
  // ?w builds mask plus word, which is what -a 7 builds, so under a pure kernel it wants the same
  // answer: the mask is the base and the wordlist is the amplifier. A prefix in front of the base
  // word cannot be precomputed into the hash context and would be fed again for every candidate.
  //
  // A ?q is out, because a second word behind the first one leaves the mask no longer at the end. It
  // is out by the argument count rather than by looking, since a ?q is what the third argument is for.
  //
  // The mask is the first work argument and it is read here rather than asked of mask_ctx, which has
  // not parsed it yet. Reading it is not guessing: its position is what says it is the mask.

  if (user_options->attack_mode != ATTACK_MODE_HYBRID) return;

  if (optimized_kernel == true) return;

  // --slow-candidates picks its producer by base_source too and has no mask producer

  if (user_options->slow_candidates == true) return;

  // an induction round reads a dictionary that did not exist at init, so the base word source is a
  // queue of feeds and cannot be the mask

  if (user_options_extra->base_scope != BASE_SCOPE_ALL_SOURCES) return;

  if (user_options_extra->hc_workc != 2) return;

  // the wordlist becomes the amplifier, and an amplifier is one instance read from start to end and
  // rewound per chunk, so unlike a base word source it cannot be a folder

  if (hc_path_is_file (user_options_extra->hc_workv[1]) == false) return;

  // Whether every mask this run will use ends in ?w. A mask the user typed has to be read to find
  // out, and a mask that was rewritten from another attack mode has not been given its ?w yet, so
  // there the policy that will put it there is the answer.

  bool ends_with_w = false;

  if      (user_options->marker_policy == MARKER_POLICY_SUFFIX_W) ends_with_w = true;
  else if (user_options->marker_policy == MARKER_POLICY_PREFIX_W) ends_with_w = false;
  else                                                            ends_with_w = mask_arg_ends_with_marker (user_options_extra->hc_workv[0], 'w');

  if (ends_with_w == false) return;

  user_options_extra->base_source   = BASE_SOURCE_MASK;
  user_options_extra->wordlist_mode = WL_MODE_MASK;

  // The wordlist has moved from the base loop to the amplifier loop and every producer picks its rule
  // by role, so the rule that governs the wordlist has to move with it. For -a 7 that word is the
  // defined right hand side and -k governs it. For -a 12 the wordlist rode in on a ?w and keeps -j
  // wherever its mask puts the marker; a word meant to take -k is written as a ?q instead.

  if (user_options->attack_mode_typed == ATTACK_MODE_HYBRID2)
  {
    user_options_extra->rule_buf_amp = user_options->rule_buf_r;
    user_options_extra->rule_len_amp = user_options_extra->rule_len_r;
  }
  else
  {
    user_options_extra->rule_buf_amp = user_options->rule_buf_l;
    user_options_extra->rule_len_amp = user_options_extra->rule_len_l;
  }
}

void user_options_extra_init (hashcat_ctx_t *hashcat_ctx)
{
  user_options_t       *user_options       = hashcat_ctx->user_options;
  user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  // separator

  if (user_options->separator)
  {
    user_options_extra->separator = user_options->separator[0];
  }

  // attack-kern

  user_options_extra->attack_kern = ATTACK_KERN_NONE;

  switch (user_options->attack_mode)
  {
    case ATTACK_MODE_STRAIGHT:      user_options_extra->attack_kern = ATTACK_KERN_STRAIGHT; break;
    case ATTACK_MODE_COMBI:         user_options_extra->attack_kern = ATTACK_KERN_COMBI;    break;
    case ATTACK_MODE_BF:            user_options_extra->attack_kern = ATTACK_KERN_BF;       break;
    case ATTACK_MODE_HYBRID1:       user_options_extra->attack_kern = ATTACK_KERN_COMBI;    break;
    case ATTACK_MODE_HYBRID2:       user_options_extra->attack_kern = ATTACK_KERN_COMBI;    break;
    case ATTACK_MODE_HYBRID:        user_options_extra->attack_kern = ATTACK_KERN_COMBI;    break;
    case ATTACK_MODE_GENERIC:       user_options_extra->attack_kern = ATTACK_KERN_STRAIGHT; break;
    case ATTACK_MODE_ASSOCIATION:   user_options_extra->attack_kern = ATTACK_KERN_STRAIGHT; break;
  }

  // rules

  user_options_extra->rule_len_l = (int) strlen (user_options->rule_buf_l);
  user_options_extra->rule_len_r = (int) strlen (user_options->rule_buf_r);

  // The base word is the left hand side of a candidate, so -j is its rule and -k the amplifier's.

  user_options_extra->rule_buf_base = user_options->rule_buf_l;
  user_options_extra->rule_len_base = user_options_extra->rule_len_l;

  user_options_extra->rule_buf_amp  = user_options->rule_buf_r;
  user_options_extra->rule_len_amp  = user_options_extra->rule_len_r;

  // The two word markers carry the two rules: ?w is the base word and takes -j, ?q is the amplifier
  // word and takes -k, which is what the defaults above already say and what -a 1 and -a 12 both use.
  //
  // -a 7 is the exception. It appends a single word to a mask and that word is defined to be the right
  // hand side, so -k names it even though it rides in on a ?w. The optimized kernel makes that word the
  // base, so the base rule has to carry the -k; the pure kernel makes it the amplifier, where -k is
  // already the default. This is settled here, before the kernel type is known, and it must be: the
  // pure kernel counts that dictionary twice, once in combinator_ctx_init and once per round in
  // straight_ctx_update_loop, and the two counts divide into each other, so both use the same rule.

  if (user_options->attack_mode_typed == ATTACK_MODE_HYBRID2)
  {
    user_options_extra->rule_buf_base = user_options->rule_buf_r;
    user_options_extra->rule_len_base = user_options_extra->rule_len_r;
  }

  // --dynamic-x

  user_options_extra->dynamicx_num    = -1;
  user_options_extra->dynamicx_layout = 0;

  // hc_hash and hc_work*

  user_options_extra->hc_hash  = NULL;
  user_options_extra->hc_workv = NULL;
  user_options_extra->hc_workc = 0;

  if (user_options->benchmark == true)
  {

  }
  else if (user_options->hash_info > 0)
  {

  }
  else if (user_options->backend_info > 0)
  {

  }
  else if (user_options->keyspace == true)
  {
    user_options_extra->hc_workc = user_options->hc_argc;
    user_options_extra->hc_workv = user_options->hc_argv;
  }
  else if (user_options->stdout_flag == true)
  {
    user_options_extra->hc_workc = user_options->hc_argc;
    user_options_extra->hc_workv = user_options->hc_argv;
  }
  else
  {
    user_options_extra->hc_hash  = user_options->hc_argv[0];
    user_options_extra->hc_workc = user_options->hc_argc - 1;
    user_options_extra->hc_workv = user_options->hc_argv + 1;
  }

  // -a 9 with a hash file and nothing else takes its words out of that file. One argument means nothing
  // to -a 9 today, it is a usage error, so no flag is needed to ask for this and nothing changes meaning.
  //
  // --keyspace and --stdout have no hash file at all, and their single argument is the wordlist, which
  // is why hc_hash rather than the argument count is what this asks.
  //
  // A key=value argument is a setting rather than a wordlist, and settings are how every attack-mode 8
  // feed is configured. So a run that names only settings is still taking its words out of the hash
  // file, and phases= can say which phases of the attack to run.

  user_options_extra->association_autosplit = false;

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
  {
    if (user_options_extra->hc_hash != NULL)
    {
      u32 sources = 0;

      for (int i = 0; i < user_options_extra->hc_workc; i++)
      {
        if (feed_param_is_setting (user_options_extra->hc_workv[i]) == true) continue;

        sources++;
      }

      if (sources == 0) user_options_extra->association_autosplit = true;
    }
  }

  // base_source, and how much of the attack one instance of it covers

  user_options_extra->base_source = user_options_extra_base_source (hashcat_ctx);
  user_options_extra->base_scope  = user_options_extra_base_scope  (hashcat_ctx);

  // Whether the last work argument belongs to the ?q rather than to the base word. Settled once here
  // so that the argument split, the file checks and the wordlist list cannot answer it differently.

  user_options_extra->hybrid_q = false;

  // Whether the mask names a second word, which is asked of the command line rather than of the mask
  // because it has to be answered before any mask is parsed: the wordlist it names has to be counted
  // first. The hybrid feed reads its own name in front of the same arguments, so there everything is
  // one place further along.

  const mask_feed_kind_t mask_feed = mask_feed_kind (user_options);

  if ((user_options->attack_mode == ATTACK_MODE_HYBRID) || (mask_feed == MASK_FEED_HYBRID))
  {
    const int named = user_options_extra->hc_workc - ((mask_feed == MASK_FEED_HYBRID) ? 1 : 0);

    if (user_options->attack_mode_typed == ATTACK_MODE_COMBI)
    {
      user_options_extra->hybrid_q = true;
    }
    else if (user_options->attack_mode_typed == ATTACK_MODE_HYBRID)
    {
      user_options_extra->hybrid_q = (named == 3);
    }
  }

  // wordlist_mode says the same thing base_source does and is kept because a lot of code reads it. It
  // is derived here rather than worked out a second time.

  user_options_extra->wordlist_mode = WL_MODE_NONE;

  switch (user_options_extra->base_source)
  {
    case BASE_SOURCE_MASK: user_options_extra->wordlist_mode = WL_MODE_MASK;    break;
    case BASE_SOURCE_FEED: user_options_extra->wordlist_mode = WL_MODE_GENERIC; break;
  }

  // -a 0 with no wordlist reads its candidates from a pipe, and that is a feed like any other. It is
  // the one whose plugin hashcat picks rather than the user, so base_source cannot tell it apart from
  // a wordlist and this is where the difference is kept: which plugin to open, whether to print the
  // stdin prompt, and that the run is not restorable.

  if ((user_options->attack_mode == ATTACK_MODE_STRAIGHT) && (user_options_extra->hc_workc == 0))
  {
    user_options_extra->wordlist_mode = WL_MODE_STDIN;
  }
}

void user_options_extra_destroy (hashcat_ctx_t *hashcat_ctx)
{
  user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  memset (user_options_extra, 0, sizeof (user_options_extra_t));
}

// Settle which rule belongs to the base word and which to the amplifier, once the attack mode has
// finished deciding what its base word is.
//
// Finish the base and amplifier rules for -a 1, which is the only mode that cannot answer earlier.
//
// It takes the larger of its two dictionaries as the base so that the base loop is the long one, and
// that choice is made by counting both, in combinator_ctx_init. The rule follows the dictionary rather
// than the loop, so a base-right attack reads its base words with -k and its amplifier words with -j.
//
// Everything that reads either side runs after this: the producers, the counters in
// straight_ctx_update_loop and the amplifier readers are all inside the attack loop. The two counts
// combinator_ctx_init itself makes are the ones that pick the base, and they are deliberately made
// before the choice exists, both with -j, which is what they were made with before this existed.

void user_options_extra_init_rules (hashcat_ctx_t *hashcat_ctx)
{
  const combinator_ctx_t *combinator_ctx     = hashcat_ctx->combinator_ctx;
  const user_options_t   *user_options       = hashcat_ctx->user_options;
  user_options_extra_t   *user_options_extra = hashcat_ctx->user_options_extra;

  // What the user typed, because -a 1 is rewritten into a -a 12 mask and this is about which of the
  // two wordlists they named first.

  if (user_options->attack_mode_typed != ATTACK_MODE_COMBI) return;

  if (combinator_ctx->roles_swapped == false) return;

  user_options_extra->rule_buf_base = user_options->rule_buf_r;
  user_options_extra->rule_len_base = user_options_extra->rule_len_r;

  user_options_extra->rule_buf_amp  = user_options->rule_buf_l;
  user_options_extra->rule_len_amp  = user_options_extra->rule_len_l;
}

// Which of the hash mode's length bounds a base word is judged against. See base_length_t for why the
// three cases are what they are.

u32 user_options_extra_base_length (hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION) return BASE_LENGTH_NONE;

  if (user_options_extra->attack_kern == ATTACK_KERN_COMBI) return BASE_LENGTH_MAX;

  return BASE_LENGTH_BOTH;
}

u64 user_options_extra_amplifier (hashcat_ctx_t *hashcat_ctx)
{
  const combinator_ctx_t     *combinator_ctx     = hashcat_ctx->combinator_ctx;
  const mask_ctx_t           *mask_ctx           = hashcat_ctx->mask_ctx;
  const straight_ctx_t       *straight_ctx       = hashcat_ctx->straight_ctx;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options->slow_candidates == true)
  {
    return 1;
  }

  if (user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT)
  {
    if (straight_ctx->kernel_rules_cnt)
    {
      return straight_ctx->kernel_rules_cnt;
    }
  }
  else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)
  {
    if (combinator_ctx->combs_cnt)
    {
      return combinator_ctx->combs_cnt;
    }
  }
  else if (user_options_extra->attack_kern == ATTACK_KERN_BF)
  {
    if (mask_ctx->bfs_cnt)
    {
      return mask_ctx->bfs_cnt;
    }
  }
  else if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
  {
    // An amplifying feed expands one base word into a cell of candidates on the device, the same way
    // rules expand a word, so the work item --skip and --limit count is the base word and the
    // device engine has to divide out of the keyspace here as every other one does.
    //
    // Without this the count is left in candidates while thread_seek () is handed a base word index.
    // The two differ by the mean cell, which on a rockyou grammar is 5434, so --keyspace answers
    // 1.3e15 for a stream that ends at 2.4e11 and every --skip past that exits Exhausted having done
    // no work at all. It also left the rejected counters short by the same factor, since both of the
    // other callers multiply a base word count by this to reach candidates.

    if (hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_avg)
    {
      // And where the engine applies the rules itself, a base word is worth its cell once per rule, so
      // the two amplifiers multiply rather than one of them replacing the other.

      if (hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].global_ctx.dev_rules == true)
      {
        return (u64) hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_avg * (u64) straight_ctx->kernel_rules_cnt;
      }

      return hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_avg;
    }
  }

  return 1;
}

// Whether the base words of this run are counted in candidates by the feed itself rather than at the
// mean cell. Only the device engine amplifies by a cell that differs from one base word to the next,
// and only a feed that exports global_dev_cands () can say what a stretch of them holds.

bool user_options_extra_base_cands_exact (const hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  const generic_ctx_t *generic_ctx = &hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE];

  if (user_options->slow_candidates == true) return false;

  if (user_options_extra->attack_kern != ATTACK_KERN_PCFG) return false;

  if (generic_ctx->dev_avg == 0) return false;

  if (generic_ctx->global_dev_cands == NULL) return false;

  return true;
}

// The candidates the first base_words base words of the run stand for, for one salt. This is what a
// --skip, a --limit, a seek or a restore point is booked at.
//
// The mean cell is right only where the base words passed over average it. A token mask under
// --increment is where they do not: its one position mask carries 36 candidates a base word over the
// Arabic tokens and its longer masks 46656, so a --skip past the short masks would take the mean of
// the whole run off the total, and the progress would read 1679616/1594713. A feed that can count its
// cells answers here, and every other run is counted at the mean cell as before. overflow is set, and
// the product returned anyway, when the count does not fit.

u128 user_options_extra_base_cands (hashcat_ctx_t *hashcat_ctx, const u128 base_words, bool *overflow)
{
  u128 cells = GENERIC_KEYSPACE_UNKNOWN_U128;

  if (user_options_extra_base_cands_exact (hashcat_ctx) == true)
  {
    generic_ctx_t *generic_ctx = &hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE];

    cells = generic_ctx->global_dev_cands (&generic_ctx->global_ctx, base_words);
  }

  if (cells == GENERIC_KEYSPACE_UNKNOWN_U128)
  {
    const u64 amplifier = user_options_extra_amplifier (hashcat_ctx);

    if (overflow_check_u128_mul (base_words, amplifier) == true) overflow[0] = true;

    const u128 candidates = base_words * amplifier;

    return candidates;
  }

  // Where the engine applies the rules itself, every candidate of a cell is tried once per rule, as
  // user_options_extra_amplifier () multiplies the mean cell.

  const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;

  const bool dev_rules = hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].global_ctx.dev_rules;

  const u64 rules = (dev_rules == true) ? straight_ctx->kernel_rules_cnt : 1;

  if (overflow_check_u128_mul (cells, rules) == true) overflow[0] = true;

  const u128 candidates = cells * rules;

  return candidates;
}

int user_options_check_files (hashcat_ctx_t *hashcat_ctx)
{
  folder_config_t      *folder_config      = hashcat_ctx->folder_config;
  logfile_ctx_t        *logfile_ctx        = hashcat_ctx->logfile_ctx;
  outcheck_ctx_t       *outcheck_ctx       = hashcat_ctx->outcheck_ctx;
  outfile_ctx_t        *outfile_ctx        = hashcat_ctx->outfile_ctx;
  pidfile_ctx_t        *pidfile_ctx        = hashcat_ctx->pidfile_ctx;
  potfile_ctx_t        *potfile_ctx        = hashcat_ctx->potfile_ctx;
  user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;
  user_options_t       *user_options       = hashcat_ctx->user_options;

  // public key

  if (user_options->encrypt_with_pubkey != NULL)
  {
    if (hc_path_read (user_options->encrypt_with_pubkey) == false)
    {
      event_log_error (hashcat_ctx, "%s: %s", user_options->encrypt_with_pubkey, strerror (errno));

      if (hc_path_exist (user_options->encrypt_with_pubkey) == false)
      {
        const int path_errno = errno;

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));
      }

      return -1;
    }
  }

  // brain

  #ifdef WITH_BRAIN
  if (user_options->brain_host)
  {
    struct addrinfo hints;

    memset (&hints, 0, sizeof (hints));

    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *address_info = NULL;

    const int rc_getaddrinfo = getaddrinfo (user_options->brain_host, NULL, &hints, &address_info);

    if (rc_getaddrinfo != 0)
    {
      fprintf (stderr, "%s: %s\n", user_options->brain_host, gai_strerror (rc_getaddrinfo));

      return -1;
    }

    freeaddrinfo (address_info);
  }
  #endif

  // common folders

  #if defined (_WIN)
  if (hc_path_read (".") == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", ".", strerror (errno));

    return -1;
  }
  #else
  if (hc_path_read (folder_config->cwd) == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", folder_config->cwd, strerror (errno));

    return -1;
  }
  #endif

  if (hc_path_read (folder_config->install_dir) == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", folder_config->install_dir, strerror (errno));

    return -1;
  }

  if (hc_path_read (folder_config->profile_dir) == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", folder_config->profile_dir, strerror (errno));

    return -1;
  }

  if (hc_path_write (folder_config->session_dir) == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", folder_config->session_dir, strerror (errno));

    return -1;
  }

  if (hc_path_read (folder_config->shared_dir) == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", folder_config->shared_dir, strerror (errno));

    return -1;
  }

  if (hc_path_read (folder_config->plugins_dir) == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", folder_config->plugins_dir, strerror (errno));

    return -1;
  }

  if (hc_path_read (folder_config->cpath_real) == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", folder_config->cpath_real, strerror (errno));

    return -1;
  }

  // hashfile - can be NULL

  if (user_options_extra->hc_hash != NULL)
  {
    if (hc_path_exist (user_options_extra->hc_hash) == true)
    {
      if (hc_path_is_directory (user_options_extra->hc_hash) == true)
      {
        event_log_error (hashcat_ctx, "%s: A directory cannot be used as a hashfile argument.", user_options_extra->hc_hash);

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }

      if (hc_path_read (user_options_extra->hc_hash) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", user_options_extra->hc_hash, strerror (errno));

        return -1;
      }

      if (hc_path_has_bom (user_options_extra->hc_hash) == true)
      {
        event_log_warning (hashcat_ctx, "%s: Byte Order Mark (BOM) was detected", user_options_extra->hc_hash);

        //return -1;
      }
    }
    else
    {
      const int path_errno = errno;

      if (path_access_denied (path_errno) == true)
      {
        event_log_error (hashcat_ctx, "%s: %s", user_options_extra->hc_hash, strerror (path_errno));

        return -1;
      }
    }
  }

  // -a 0 with no wordlist reads its candidates from stdin. A terminal there means nothing is piped in,
  // and the usual cause is a wordlist named where the hash file belongs. Stopping here comes before
  // that wordlist is counted and parsed as a hash file, which takes minutes for a large one.

  const bool reads_candidates_from_stdin = (user_options_extra->hc_hash != NULL) && (user_options_extra->wordlist_mode == WL_MODE_STDIN) && (user_options->show == false) && (user_options->left == false) && (user_options->identify == false);

  if ((reads_candidates_from_stdin == true) && (is_stdin_terminal () == true))
  {
    event_log_error (hashcat_ctx, "No wordlist was given, and stdin is a terminal.");

    event_log_warning (hashcat_ctx, "'%s' was taken as the hash or hash file.", user_options_extra->hc_hash);
    event_log_warning (hashcat_ctx, "Attack mode 0 without a wordlist reads its candidates from stdin. Name the hash");
    event_log_warning (hashcat_ctx, "file first and the wordlist after it, or pipe the candidates in.");
    event_log_warning (hashcat_ctx, NULL);

    status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

    return -1;
  }

  // arguments - checks must depend on attack_mode

  if ((user_options->attack_mode == ATTACK_MODE_STRAIGHT) || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION))
  {
    for (int i = 0; i < user_options_extra->hc_workc; i++)
    {
      char *wlfile = user_options_extra->hc_workv[i];

      // -a 9 taking its words out of the hash file has no wordlist to name, and what it takes instead
      // is settings. A setting is not a path and must not be looked for as one.

      if (user_options_extra->association_autosplit == true)
      {
        if (feed_param_is_setting (wlfile) == true) continue;
      }

      if (hc_path_exist (wlfile) == false)
      {
        const int path_errno = errno;

        event_log_error (hashcat_ctx, "%s: %s", wlfile, strerror (path_errno));

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));

        return -1;
      }
    }

    for (int i = 0; i < (int) user_options->rp_files_cnt; i++)
    {
      char *rp_file = user_options->rp_files[i];

      if (hc_path_exist (rp_file) == false)
      {
        const int path_errno = errno;

        event_log_error (hashcat_ctx, "%s: %s", rp_file, strerror (path_errno));

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));

        return -1;
      }

      if (hc_path_is_directory (rp_file) == true)
      {
        event_log_error (hashcat_ctx, "%s: A directory cannot be used as a rulefile argument.", rp_file);

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }

      if (hc_path_read (rp_file) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", rp_file, strerror (errno));

        return -1;
      }

      if (hc_path_has_bom (rp_file) == true)
      {
        event_log_warning (hashcat_ctx, "%s: Byte Order Mark (BOM) was detected", rp_file);

        //return -1;
      }
    }
  }
  else if (user_options->attack_mode == ATTACK_MODE_COMBI)
  {
    // mode easy mode here because both files must exist and readable

    if (user_options_extra->hc_workc == 2)
    {
      char *dictfile1 = user_options_extra->hc_workv[0];
      char *dictfile2 = user_options_extra->hc_workv[1];

      if (hc_path_exist (dictfile1) == false)
      {
        const int path_errno = errno;

        event_log_error (hashcat_ctx, "%s: %s", dictfile1, strerror (path_errno));

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));

        return -1;
      }

      if (hc_path_is_directory (dictfile1) == true)
      {
        event_log_error (hashcat_ctx, "%s: A directory cannot be used as a wordlist argument.", dictfile1);

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }

      if (hc_path_read (dictfile1) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", dictfile1, strerror (errno));

        return -1;
      }

      if (hc_path_has_bom (dictfile1) == true)
      {
        event_log_warning (hashcat_ctx, "%s: Byte Order Mark (BOM) was detected", dictfile1);

        //return -1;
      }

      if (hc_path_exist (dictfile2) == false)
      {
        const int path_errno = errno;

        event_log_error (hashcat_ctx, "%s: %s", dictfile2, strerror (path_errno));

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));

        return -1;
      }

      if (hc_path_is_directory (dictfile2) == true)
      {
        event_log_error (hashcat_ctx, "%s: A directory cannot be used as a wordlist argument.", dictfile2);

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }

      if (hc_path_read (dictfile2) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", dictfile2, strerror (errno));

        return -1;
      }

      if (hc_path_has_bom (dictfile2) == true)
      {
        event_log_warning (hashcat_ctx, "%s: Byte Order Mark (BOM) was detected", dictfile2);

        //return -1;
      }
    }
  }
  else if (user_options->attack_mode == ATTACK_MODE_BF)
  {
    // if the file exist it's a maskfile and then it must be readable

    if (user_options_extra->hc_workc == 1)
    {
      char *maskfile = user_options_extra->hc_workv[0];

      if (hc_path_exist (maskfile) == true)
      {
        if (hc_path_is_directory (maskfile) == true)
        {
          event_log_error (hashcat_ctx, "%s: A directory cannot be used as a maskfile argument.", maskfile);

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

          return -1;
        }

        if (hc_path_read (maskfile) == false)
        {
          event_log_error (hashcat_ctx, "%s: %s", maskfile, strerror (errno));

          return -1;
        }

        if (hc_path_has_bom (maskfile) == true)
        {
          event_log_warning (hashcat_ctx, "%s: Byte Order Mark (BOM) was detected", maskfile);

          //return -1;
        }

        if ((user_options->custom_charset_1)
         || (user_options->custom_charset_2)
         || (user_options->custom_charset_3)
         || (user_options->custom_charset_4)
         || (user_options->custom_charset_5)
         || (user_options->custom_charset_6)
         || (user_options->custom_charset_7)
         || (user_options->custom_charset_8))
        {
          event_log_error (hashcat_ctx, "Using --custom-charsetX with mask files is misleading. Put custom charsets in the mask file instead.");

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

          return -1;
        }
      }
      else
      {
        const int path_errno = errno;

        if (path_access_denied (path_errno) == true)
        {
          event_log_error (hashcat_ctx, "%s: %s", maskfile, strerror (path_errno));

          return -1;
        }
      }
    }
  }
  else if ((user_options->attack_mode == ATTACK_MODE_HYBRID1) || (user_options->attack_mode == ATTACK_MODE_HYBRID))
  {
    // -a 6 names its wordlist first and its mask last, and -a 12 names its mask first and then its
    // wordlists. What -a 12 adds is a second wordlist when the mask carries a ?q. That one is read by
    // a single feed instance rather than a wordlist reader, so unlike the base it cannot be a folder.

    const bool hybrid = (user_options->attack_mode == ATTACK_MODE_HYBRID);

    const bool has_second_dict = (hybrid == true) && (user_options_extra->hybrid_q == true);

    if (has_second_dict == true)
    {
      char *dictfile2 = user_options_extra->hc_workv[user_options_extra->hc_workc - 1];

      if (hc_path_exist (dictfile2) == false)
      {
        const int path_errno = errno;

        event_log_error (hashcat_ctx, "%s: %s", dictfile2, strerror (path_errno));

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));

        return -1;
      }

      if (hc_path_is_directory (dictfile2) == true)
      {
        event_log_error (hashcat_ctx, "%s: A directory cannot be used as a wordlist argument.", dictfile2);

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }

      if (hc_path_read (dictfile2) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", dictfile2, strerror (errno));

        return -1;
      }

      if (hc_path_has_bom (dictfile2) == true)
      {
        event_log_warning (hashcat_ctx, "%s: Byte Order Mark (BOM) was detected", dictfile2);
      }
    }

    if ((user_options_extra->hc_workc >= 2) || (has_second_dict == true))
    {
      char *wlfile = user_options_extra->hc_workv[(hybrid == true) ? 1 : 0];

      char *maskfile = user_options_extra->hc_workv[(hybrid == true) ? 0 : (user_options_extra->hc_workc - 1)];

      // for wordlist: can be folder

      if (hc_path_exist (wlfile) == false)
      {
        const int path_errno = errno;

        event_log_error (hashcat_ctx, "%s: %s", wlfile, strerror (path_errno));

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));

        return -1;
      }

      // for mask: if the file exist it's a maskfile and then it must be readable

      if (hc_path_exist (maskfile) == true)
      {
        if (hc_path_is_directory (maskfile) == true)
        {
          event_log_error (hashcat_ctx, "%s: A directory cannot be used as a maskfile argument.", maskfile);

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

          return -1;
        }

        if (hc_path_read (maskfile) == false)
        {
          event_log_error (hashcat_ctx, "%s: %s", maskfile, strerror (errno));

          return -1;
        }

        if (hc_path_has_bom (maskfile) == true)
        {
          event_log_warning (hashcat_ctx, "%s: Byte Order Mark (BOM) was detected", maskfile);

          //return -1;
        }

        if ((user_options->custom_charset_1)
         || (user_options->custom_charset_2)
         || (user_options->custom_charset_3)
         || (user_options->custom_charset_4)
         || (user_options->custom_charset_5)
         || (user_options->custom_charset_6)
         || (user_options->custom_charset_7)
         || (user_options->custom_charset_8))
        {
          event_log_error (hashcat_ctx, "Using --custom-charsetX with mask files is misleading. Put custom charsets in the mask file instead.");

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

          return -1;
        }
      }
      else
      {
        const int path_errno = errno;

        if (path_access_denied (path_errno) == true)
        {
          event_log_error (hashcat_ctx, "%s: %s", maskfile, strerror (path_errno));

          return -1;
        }
      }
    }
  }
  else if (user_options->attack_mode == ATTACK_MODE_HYBRID2)
  {
    if (user_options_extra->hc_workc == 2)
    {
      char *wlfile = user_options_extra->hc_workv[1];

      char *maskfile = user_options_extra->hc_workv[0];

      // for wordlist: can be folder

      if (hc_path_exist (wlfile) == false)
      {
        const int path_errno = errno;

        event_log_error (hashcat_ctx, "%s: %s", wlfile, strerror (path_errno));

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));

        return -1;
      }

      // for mask: if the file exist it's a maskfile and then it must be readable

      if (hc_path_exist (maskfile) == true)
      {
        if (hc_path_is_directory (maskfile) == true)
        {
          event_log_error (hashcat_ctx, "%s: A directory cannot be used as a maskfile argument.", maskfile);

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

          return -1;
        }

        if (hc_path_read (maskfile) == false)
        {
          event_log_error (hashcat_ctx, "%s: %s", maskfile, strerror (errno));

          return -1;
        }

        if (hc_path_has_bom (maskfile) == true)
        {
          event_log_warning (hashcat_ctx, "%s: Byte Order Mark (BOM) was detected", maskfile);

          //return -1;
        }

        if ((user_options->custom_charset_1)
         || (user_options->custom_charset_2)
         || (user_options->custom_charset_3)
         || (user_options->custom_charset_4)
         || (user_options->custom_charset_5)
         || (user_options->custom_charset_6)
         || (user_options->custom_charset_7)
         || (user_options->custom_charset_8))
        {
          event_log_error (hashcat_ctx, "Using --custom-charsetX with mask files is misleading. Put custom charsets in the mask file instead.");

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

          return -1;
        }
      }
      else
      {
        const int path_errno = errno;

        if (path_access_denied (path_errno) == true)
        {
          event_log_error (hashcat_ctx, "%s: %s", maskfile, strerror (path_errno));

          return -1;
        }
      }
    }
  }
  else if (user_options->attack_mode == ATTACK_MODE_GENERIC)
  {
    // The first argument is a plugin name and only falls back to being a path, so it is checked
    // against the shipped feeds first. A name that matches neither is reported as the path it would
    // have been, because that is the form the user typed.
    //
    // There may be no argument at all. --backend-info and --hash-info answer without running an
    // attack, so they leave hc_workv null whatever else is on the command line, and reading
    // hc_workv[0] read through it. --benchmark leaves it null for the same reason but always runs
    // attack mode 3, so it cannot get this far today.

    if (user_options_extra->hc_workc > 0)
    {
      char *plugin_name = user_options_extra->hc_workv[0];

      bool by_name = false;

      char *library_filename = generic_resolve (folder_config, plugin_name, &by_name);

      hcfree (library_filename);

      if (by_name == false)
      {
        if (hc_path_exist (plugin_name) == false)
        {
          const int path_errno = errno;

          event_log_error (hashcat_ctx, "%s: %s", plugin_name, strerror (path_errno));

          status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));

          return -1;
        }

        if (hc_path_is_directory (plugin_name) == true)
        {
          event_log_error (hashcat_ctx, "%s: A directory cannot be used as first plugin argument.", plugin_name);

          status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

          return -1;
        }

        if (hc_path_read (plugin_name) == false)
        {
          event_log_error (hashcat_ctx, "%s: %s", plugin_name, strerror (errno));

          return -1;
        }
      }
    }

    for (int i = 0; i < (int) user_options->rp_files_cnt; i++)
    {
      char *rp_file = user_options->rp_files[i];

      if (hc_path_exist (rp_file) == false)
      {
        const int path_errno = errno;

        event_log_error (hashcat_ctx, "%s: %s", rp_file, strerror (path_errno));

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));

        return -1;
      }

      if (hc_path_is_directory (rp_file) == true)
      {
        event_log_error (hashcat_ctx, "%s: A directory cannot be used as a rulefile argument.", rp_file);

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }

      if (hc_path_read (rp_file) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", rp_file, strerror (errno));

        return -1;
      }

      if (hc_path_has_bom (rp_file) == true)
      {
        event_log_warning (hashcat_ctx, "%s: Byte Order Mark (BOM) was detected", rp_file);

        //return -1;
      }
    }
  }

  // logfile

  if (logfile_ctx->enabled == true)
  {
    if (hc_path_exist (logfile_ctx->logfile) == true)
    {
      if (hc_path_is_directory (logfile_ctx->logfile) == true)
      {
        event_log_error (hashcat_ctx, "%s: A directory cannot be used as a logfile argument.", logfile_ctx->logfile);

        return -1;
      }

      if (hc_path_write (logfile_ctx->logfile) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", logfile_ctx->logfile, strerror (errno));

        return -1;
      }

      // The log is opened for every line it gets, and an xz or zstd one would refuse each of them.

      const char *container = hc_path_container_name (logfile_ctx->logfile);

      if ((strcmp (container, "xz") == 0) || (strcmp (container, "zstd") == 0))
      {
        event_log_error (hashcat_ctx, "%s: Cannot append to an existing %s file. Decompress it or choose another file.", logfile_ctx->logfile, container);

        return -1;
      }
    }
    else
    {
      if (hc_path_create (logfile_ctx->logfile) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", logfile_ctx->logfile, strerror (errno));

        return -1;
      }
    }
  }

  // outfile_check

  if (outcheck_ctx->enabled == true)
  {
    if (hc_path_exist (outcheck_ctx->root_directory) == true)
    {
      if (hc_path_is_directory (outcheck_ctx->root_directory) == false)
      {
        event_log_error (hashcat_ctx, "Directory specified in outfile-check '%s' is not a directory.", outcheck_ctx->root_directory);

        if (user_options->outfile_check_dir != NULL) status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }
    }
  }

  // outfile - can be NULL

  if (outfile_ctx->filename != NULL)
  {
    if (hc_path_exist (outfile_ctx->filename) == true)
    {
      if (hc_path_is_directory (outfile_ctx->filename) == true)
      {
        event_log_error (hashcat_ctx, "%s: A directory cannot be used as an outfile.", outfile_ctx->filename);

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }

      if (hc_path_write (outfile_ctx->filename) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", outfile_ctx->filename, strerror (errno));

        return -1;
      }

      // A crack goes only to an outfile that is a plain file, so a compressed one would lose every
      // crack. --stdout can append to a gzip file. Nothing can append to xz or zstd.

      const char *container = hc_path_container_name (outfile_ctx->filename);

      const bool stdout_gzip = (user_options->stdout_flag == true) && (strcmp (container, "gzip") == 0);

      if ((container[0] != 0) && (stdout_gzip == false))
      {
        event_log_error (hashcat_ctx, "%s: Cannot append to an existing %s file. Decompress it or choose another file.", outfile_ctx->filename, container);

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }
    }
    else
    {
      if (hc_path_create (outfile_ctx->filename) == false)
      {
        const int path_errno = errno;

        event_log_error (hashcat_ctx, "%s: %s", outfile_ctx->filename, strerror (path_errno));

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));

        return -1;
      }
    }
  }

  // check for outfile vs. hashfile

  if (hc_same_files (outfile_ctx->filename, user_options_extra->hc_hash) == true)
  {
    event_log_error (hashcat_ctx, "Outfile and hashfile cannot point to the same file.");

    status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

    return -1;
  }

  // check for outfile vs. cached wordlists

  if ((user_options->attack_mode == ATTACK_MODE_STRAIGHT) || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION))
  {
    for (int i = 0; i < user_options_extra->hc_workc; i++)
    {
      char *wlfile = user_options_extra->hc_workv[i];

      if (hc_same_files (outfile_ctx->filename, wlfile) == true)
      {
        event_log_error (hashcat_ctx, "Outfile and wordlist cannot point to the same file.");

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }
    }
  }
  else if (user_options->attack_mode == ATTACK_MODE_COMBI)
  {
    if (user_options_extra->hc_workc == 2)
    {
      char *dictfile1 = user_options_extra->hc_workv[0];
      char *dictfile2 = user_options_extra->hc_workv[1];

      if (hc_same_files (outfile_ctx->filename, dictfile1) == true)
      {
        event_log_error (hashcat_ctx, "Outfile and wordlist cannot point to the same file.");

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }

      if (hc_same_files (outfile_ctx->filename, dictfile2) == true)
      {
        event_log_error (hashcat_ctx, "Outfile and wordlist cannot point to the same file.");

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }
    }
  }
  else if (user_options->attack_mode == ATTACK_MODE_HYBRID1)
  {
    if (user_options_extra->hc_workc == 2)
    {
      char *wlfile = user_options_extra->hc_workv[0];

      if (hc_same_files (outfile_ctx->filename, wlfile) == true)
      {
        event_log_error (hashcat_ctx, "Outfile and wordlist cannot point to the same file.");

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }
    }
  }
  else if (user_options->attack_mode == ATTACK_MODE_HYBRID)
  {
    // The mask is the first work argument and everything behind it is a wordlist: one of them, or two
    // when the mask carries a ?q.

    for (int i = 1; i < user_options_extra->hc_workc; i++)
    {
      char *wlfile = user_options_extra->hc_workv[i];

      if (hc_same_files (outfile_ctx->filename, wlfile) == true)
      {
        event_log_error (hashcat_ctx, "Outfile and wordlist cannot point to the same file.");

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }
    }
  }
  else if (user_options->attack_mode == ATTACK_MODE_HYBRID2)
  {
    if (user_options_extra->hc_workc == 2)
    {
      char *wlfile = user_options_extra->hc_workv[1];

      if (hc_same_files (outfile_ctx->filename, wlfile) == true)
      {
        event_log_error (hashcat_ctx, "Outfile and wordlist cannot point to the same file.");

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }
    }
  }
  else if (user_options->attack_mode == ATTACK_MODE_GENERIC)
  {
    for (int i = 0; i < user_options_extra->hc_workc; i++)
    {
      char *plugin = user_options_extra->hc_workv[i];

      if (hc_same_files (outfile_ctx->filename, plugin) == true)
      {
        event_log_error (hashcat_ctx, "Outfile and plugin cannot point to the same file.");

        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }
    }
  }
  // pidfile

  if (hc_path_exist (pidfile_ctx->filename) == true)
  {
    if (hc_path_is_directory (pidfile_ctx->filename) == true)
    {
      event_log_error (hashcat_ctx, "%s: A directory cannot be used as a pidfile argument.", pidfile_ctx->filename);

      return -1;
    }

    if (hc_path_write (pidfile_ctx->filename) == false)
    {
      event_log_error (hashcat_ctx, "%s: %s", pidfile_ctx->filename, strerror (errno));

      return -1;
    }
  }
  else
  {
    if (hc_path_create (pidfile_ctx->filename) == false)
    {
      event_log_error (hashcat_ctx, "%s: %s", pidfile_ctx->filename, strerror (errno));

      return -1;
    }
  }

  // potfile

  if (potfile_ctx->enabled == true)
  {
    if (hc_path_exist (potfile_ctx->filename) == true)
    {
      if (hc_path_is_directory (potfile_ctx->filename) == true)
      {
        event_log_error (hashcat_ctx, "%s: A directory cannot be used as a potfile argument.", potfile_ctx->filename);

        if (user_options->potfile_path != NULL) status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        return -1;
      }

      if (hc_path_write (potfile_ctx->filename) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", potfile_ctx->filename, strerror (errno));

        return -1;
      }
    }
    else
    {
      if (hc_path_create (potfile_ctx->filename) == false)
      {
        const int path_errno = errno;

        event_log_error (hashcat_ctx, "%s: %s", potfile_ctx->filename, strerror (path_errno));

        if (user_options->potfile_path != NULL) status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));

        return -1;
      }
    }
  }

  // single kernel and module existence check to detect "7z e" errors

  char *modulefile = (char *) hcmalloc (HCBUFSIZ_TINY);

  module_filename (folder_config, 0, modulefile, HCBUFSIZ_TINY);

  if (hc_path_exist (modulefile) == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", modulefile, strerror (errno));

    event_log_warning (hashcat_ctx, "If you are using the hashcat binary package, this may be an extraction issue.");
    event_log_warning (hashcat_ctx, "For example, using \"7z e\" instead of using \"7z x\".");
    event_log_warning (hashcat_ctx, NULL);

    hcfree (modulefile);

    return -1;
  }

  hcfree (modulefile);

  // --help, -I, --hash-info without -m and autodetect run without a hash-mode of their own. A module
  // that could not be loaded when the options were collected, which was reported then, does not stop
  // them here.

  const bool mode_needed = (user_options->usage == 0) && (user_options->backend_info == 0) && (user_options->autodetect == false) && ((user_options->hash_info == 0) || (user_options->hash_mode_chgd == true));

  const bool module_skipped = (mode_needed == false) && (module_options_broken (user_options, user_options->hash_mode) == true);

  if (module_skipped == false)
  {
    const bool quiet_save = user_options->quiet;

    user_options->quiet = true;

    const int rc = hashconfig_init (hashcat_ctx);

    user_options->quiet = quiet_save;

    if (rc == -1)
    {
      // The module of hash-mode 0 was found above, so the modules are installed and a missing one means
      // that -m names a hash-mode that does not exist.

      char *mode_modulefile = (char *) hcmalloc (HCBUFSIZ_TINY);

      module_filename (folder_config, module_hash_mode_resolve (user_options->hash_mode), mode_modulefile, HCBUFSIZ_TINY);

      if (hc_path_exist (mode_modulefile) == false)
      {
        const int path_errno = errno;

        event_log_error (hashcat_ctx, "Invalid hash-mode '%u' selected.", user_options->hash_mode);

        status_set_rc_error (hashcat_ctx, path_missing_rc (path_errno));
      }

      hcfree (mode_modulefile);

      return -1;
    }

    // The module is loaded, so the options that only some modules read can be held against it. Under
    // autodetect the mode is not known yet: the detection skips the modes that do not take them, and
    // hashcat_session_execute () checks them again for the mode it picked.

    if (user_options->autodetect == false)
    {
      if (option_table_check_module (hashcat_ctx, OPTION_MODULE_SAY | OPTION_MODULE_RANGE) == -1)
      {
        status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

        hashconfig_destroy (hashcat_ctx);

        return -1;
      }
    }

    hashconfig_destroy (hashcat_ctx);
  }

  // same check but for an backend kernel

  char *kernelfile = (char *) hcmalloc (HCBUFSIZ_TINY);

  generate_source_kernel_filename (false, ATTACK_EXEC_OUTSIDE_KERNEL, ATTACK_KERN_STRAIGHT, 4000, 0, folder_config->shared_dir, kernelfile);

  if (kernel_path_fits (hashcat_ctx, kernelfile) == false)
  {
    hcfree (kernelfile);

    return -1;
  }

  if (hc_path_read (kernelfile) == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", kernelfile, strerror (errno));

    event_log_warning (hashcat_ctx, "If you are using the hashcat binary package, this may be an extraction issue.");
    event_log_warning (hashcat_ctx, "For example, using \"7z e\" instead of using \"7z x\".");
    event_log_warning (hashcat_ctx, NULL);

    hcfree (kernelfile);

    return -1;
  }

  hcfree (kernelfile);

  // loopback - can't check at this point

  // tuning file check already done

  // debugfile check already done

  // the files the module options name are checked by the modules that registered them, see
  // module_options_check ()

  /**
   * default building options
   */

  /* temporary disabled due to https://github.com/hashcat/hashcat/issues/2379
  if (chdir (folder_config->cpath_real) == -1)
  {
    event_log_error (hashcat_ctx, "%s: %s", folder_config->cpath_real, strerror (errno));

    return -1;
  }
  */

  // include check
  // this test needs to be done manually because of macOS opencl runtime
  // if there's a problem with permission, its not reporting back and erroring out silently

  const char *files_names[] =
  {
    "inc_cipher_aes.cl",
    "inc_cipher_serpent.cl",
    "inc_cipher_twofish.cl",
    "inc_common.cl",
    "inc_comp_multi_bs.cl",
    "inc_comp_multi.cl",
    "inc_comp_single_bs.cl",
    "inc_comp_single.cl",
    "inc_rp_optimized.cl",
    "inc_rp_optimized.h",
    "inc_simd.cl",
    "inc_scalar.cl",
    "inc_types.h",
    "inc_vendor.h",
    NULL
  };

  for (int i = 0; files_names[i] != NULL; i++)
  {
    char *temp_filename = NULL;

    hc_asprintf (&temp_filename, "%s/%s", folder_config->cpath_real, files_names[i]);

    if (hc_path_read (temp_filename) == false)
    {
      event_log_error (hashcat_ctx, "%s: %s", temp_filename, strerror (errno));

      hcfree (temp_filename);

      return -1;
    }

    hcfree (temp_filename);
  }

  // return back to the folder we came from initially (workaround)

  /* temporary disabled due to https://github.com/hashcat/hashcat/issues/2379
  #if defined (_WIN)
  if (chdir ("..") == -1)
  {
    event_log_error (hashcat_ctx, "%s: %s", "..", strerror (errno));

    return -1;
  }
  #else
  if (chdir (folder_config->cwd) == -1)
  {
    event_log_error (hashcat_ctx, "%s: %s", folder_config->cwd, strerror (errno));

    return -1;
  }
  #endif
  */

  option_table_debug_derive (hashcat_ctx);

  return 0;
}

void user_options_logger (hashcat_ctx_t *hashcat_ctx)
{
  user_options_t *user_options = hashcat_ctx->user_options;
  logfile_ctx_t  *logfile_ctx  = hashcat_ctx->logfile_ctx;

  #ifdef WITH_BRAIN
  logfile_top_string (user_options->brain_server_dump_dir);
  logfile_top_string (user_options->brain_session_whitelist);
  #endif
  logfile_top_string (user_options->encrypt_with_pubkey);
  logfile_top_string (user_options->bridge_parameter1);
  logfile_top_string (user_options->bridge_parameter2);
  logfile_top_string (user_options->bridge_parameter3);
  logfile_top_string (user_options->bridge_parameter4);
  logfile_top_string (user_options->hash_recipe);
  logfile_top_string (user_options->cache_path);
  logfile_top_string (user_options->profile_dir);
  logfile_top_string (user_options->cpu_affinity);
  logfile_top_string (user_options->custom_charset_1);
  logfile_top_string (user_options->custom_charset_2);
  logfile_top_string (user_options->custom_charset_3);
  logfile_top_string (user_options->custom_charset_4);
  logfile_top_string (user_options->custom_charset_5);
  logfile_top_string (user_options->custom_charset_6);
  logfile_top_string (user_options->custom_charset_7);
  logfile_top_string (user_options->custom_charset_8);
  logfile_top_string (user_options->debug_file);
  logfile_top_string (user_options->encoding_from);
  logfile_top_string (user_options->encoding_to);
  logfile_top_string (user_options->induction_dir);
  logfile_top_string (user_options->markov_hcstat2);
  logfile_top_string (user_options->backend_devices);
  logfile_top_string (user_options->opencl_device_types);
  logfile_top_string (user_options->outfile);
  logfile_top_string (user_options->outfile_check_dir);
  logfile_top_string (user_options->potfile_path);
  logfile_top_string (user_options->reject_masks);
  logfile_top_string (user_options->restore_file_path);
  logfile_top_string (user_options->rp_files[0]);
  logfile_top_string (user_options->rp_gen_func_sel);
  logfile_top_string (user_options->rule_buf_l);
  logfile_top_string (user_options->rule_buf_r);
  logfile_top_string (user_options->session);
  logfile_top_string (user_options->separator);
  #ifdef WITH_BRAIN
  logfile_top_string (user_options->brain_host);
  #endif

  logfile_top_uint128 (user_options->limit);
  logfile_top_uint128 (user_options->skip);

  logfile_top_uint64 (user_options->stdin_count);
  logfile_top_uint   (user_options->attack_mode);
  logfile_top_uint   (user_options->backend_devices_virtmulti);
  logfile_top_uint   (user_options->backend_devices_virthost);
  logfile_top_uint   (user_options->benchmark);
  logfile_top_uint   (user_options->benchmark_all);
  logfile_top_uint   (user_options->benchmark_json);
  logfile_top_uint   (user_options->benchmark_max);
  logfile_top_uint   (user_options->benchmark_min);
  logfile_top_uint   (user_options->benchmark_pure);
  logfile_top_uint   (user_options->bitmap_max);
  logfile_top_uint   (user_options->bitmap_min);
  logfile_top_uint   (user_options->debug_mode);
  logfile_top_uint   (user_options->dynamic_x);
  logfile_top_uint   (user_options->hash_info);
  logfile_top_uint   (user_options->force);
  logfile_top_uint   (user_options->hwmon);
  logfile_top_uint   (user_options->hwmon_temp_abort);
  logfile_top_uint   (user_options->hash_mode);
  logfile_top_uint   (user_options->hex_charset);
  logfile_top_uint   (user_options->hex_salt);
  logfile_top_uint   (user_options->hex_wordlist);
  logfile_top_uint   (user_options->hook_threads);
  logfile_top_uint   (user_options->identify);
  logfile_top_uint   (user_options->increment);
  logfile_top_uint   (user_options->increment_max);
  logfile_top_uint   (user_options->increment_min);
  logfile_top_uint   (user_options->keep_guessing);
  logfile_top_uint   (user_options->kernel_accel);
  logfile_top_uint   (user_options->kernel_loops);
  logfile_top_uint   (user_options->kernel_threads);
  logfile_top_uint   (user_options->keyspace);
  logfile_top_uint   (user_options->total_candidates);
  logfile_top_uint   (user_options->left);
  logfile_top_uint   (user_options->length_sort_disable);
  logfile_top_uint   (user_options->logfile);
  logfile_top_uint   (user_options->loopback);
  logfile_top_uint   (user_options->machine_readable);
  logfile_top_uint   (user_options->module_cache_rebuild);
  logfile_top_uint   (user_options->markov_classic);
  logfile_top_uint   (user_options->markov);
  logfile_top_uint   (user_options->markov_inverse);
  logfile_top_uint   (user_options->markov_threshold);
  logfile_top_uint   (user_options->metal_compiler_runtime);
  logfile_top_uint   (user_options->multiply_accel);
  logfile_top_uint   (user_options->backend_info);
  logfile_top_uint   (user_options->backend_vector_width);
  logfile_top_uint   (user_options->optimized_kernel);
  logfile_top_uint   (user_options->outfile_autohex);
  logfile_top_uint   (user_options->outfile_check_timer);
  logfile_top_uint   (user_options->outfile_format);
  logfile_top_uint   (user_options->outfile_json);
  logfile_top_uint   (user_options->wordlist_autohex);
  logfile_top_uint   (user_options->potfile);
  logfile_top_uint   (user_options->progress_only);
  logfile_top_uint   (user_options->quiet);
  logfile_top_uint   (user_options->remove);
  logfile_top_uint   (user_options->remove_timer);
  logfile_top_uint   (user_options->restore);
  logfile_top_uint   (user_options->restore_enable);
  logfile_top_uint   (user_options->restore_position);
  logfile_top_uint   (user_options->restore_timer);
  logfile_top_uint   (user_options->rp_files_cnt);
  logfile_top_uint   (user_options->rp_gen);
  logfile_top_uint   (user_options->rp_gen_func_max);
  logfile_top_uint   (user_options->rp_gen_func_min);
  logfile_top_uint   (user_options->rp_gen_seed);
  logfile_top_uint   (user_options->rp_files_concat);
  logfile_top_uint   (user_options->runtime);
  logfile_top_uint   (user_options->self_test);
  logfile_top_uint   (user_options->slow_candidates);
  logfile_top_uint   (user_options->show);
  logfile_top_uint   (user_options->speed_only);
  logfile_top_uint   (user_options->status);
  logfile_top_uint   (user_options->json);
  logfile_top_uint   (user_options->status_json);
  logfile_top_uint   (user_options->status_timer);
  logfile_top_uint   (user_options->stdout_flag);
  logfile_top_uint   (user_options->usage);
  logfile_top_uint   (user_options->username);
  logfile_top_uint   (user_options->version);
  #ifdef WITH_BRAIN
  logfile_top_uint   (user_options->brain_client);
  logfile_top_uint   (user_options->brain_client_features);
  logfile_top_uint   (user_options->brain_server);
  logfile_top_uint   (user_options->brain_server_timer);
  logfile_top_uint   (user_options->brain_port);
  logfile_top_uint   (user_options->brain_session);
  #endif

  module_options_logger (hashcat_ctx);
}
