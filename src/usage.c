/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "memory.h"
#include "shared.h"
#include "path.h"
#include "interface.h"
#include "module_options.h"
#include "usage.h"

static const char *const USAGE_MINI[] =
{
  "Usage: hashcat [options]... hash|hashfile|hccapxfile [dictionary|mask|directory]...",
  "",
  "Try --help for more help.",
  NULL
};

// Where --help lists the options the modules registered, see module_options_usage (). The table has no
// rows of its own for them, because which hash-modes read them is up to the modules. The marker is
// found by its text, not by its address: a toolchain that folds identical constants, as clang with
// LTO does, can give an empty marker the address of every blank line in the table.
//
// The separators in this table stand at offsets 33, 40 and 91, in the header, in the rule and in every
// row. module_options_usage () pads its rows to the same offsets from a format string of its own, so
// re-padding this table means changing that format string as well.

static const char USAGE_MODULE_OPTIONS[] = "<module options>";

static const char *const USAGE_BIG_PRE_HASHMODES[] =
{
  "Usage: hashcat [options]... hash|hashfile|hccapxfile [dictionary|mask|directory]...",
  "",
  "- [ Options ] -",
  "",
  " Options Short / Long            | Type | Description                                      | Example",
  "=================================+======+==================================================+=======================================",
  " -m, --hash-type                 | Num  | Hash-type, references below (else autodetect)    | -m 1000",
  "     --hash-recipe               | Str  | Hash recipe for hash-mode 4000                   | --hash-recipe 'md5(md5(salt) . pass)'",
  " -a, --attack-mode               | Num  | Attack-mode, see references below                | -a 3",
  " -V, --version                   |      | Print version                                    |",
  " -h, --help                      |      | Print help. Use -hh for all supported hash-modes | -h or -hh",
  "     --quiet                     |      | Suppress output                                  |",
  "     --hex-charset               |      | Assume charset is given in hex                   |",
  "     --hex-salt                  |      | Assume salt is given in hex                      |",
  "     --hex-wordlist              |      | Assume words in wordlist are given in hex        |",
  "     --force                     |      | Ignore warnings                                  |",
  "     --deprecated-check-disable  |      | Enable deprecated plugins                        |",
  "     --pipeline-stats            |      | Show where each launch's time goes, per device   |",
  "     --task-time-breakdown       |      | Show where the run's wall clock went, by stage   |",
  "     --status                    |      | Enable automatic update of the status screen     |",
  "     --status-json               |      | Enable JSON format for status output             |",
  "     --json                      |      | Enable JSON format for all output                |",
  "     --status-timer              | Num  | Sets seconds between status screen updates to X  | --status-timer=1",
  "     --stdin-count               | Num  | Expected number of lines on stdin, for the ETA   | --stdin-count=1000000",
  "     --stdin-timeout-abort       | Num  | Abort if stdin gives no input for X seconds      | --stdin-timeout-abort=300",
  "     --stdin-timeout-flush       | Num  | Crack a partial batch after X idle seconds       | --stdin-timeout-flush=5",
  "     --machine-readable          |      | Display the status view in machine-readable form |",
  "     --keep-guessing             |      | Keep guessing the hash after it has been cracked |",
  "     --self-test-disable         |      | Disable self-test functionality on startup       |",
  "     --loopback                  |      | Add new plains to induct directory               |",
  "     --markov-hcstat2            | File | Specify hcstat2 file to use                      | --markov-hcstat2=my.hcstat2",
  "     --markov-disable            |      | Disable markov-chains, use classic brute-force   |",
  "     --markov-classic            |      | Enables classic markov-chains, no per-position   |",
  "     --markov-inverse            |      | Enables inverse markov-chains, no per-position   |",
  " -t, --markov-threshold          | Num  | Stop accepting new markov-chains above X         | -t 50",
  "     --metal-compiler-runtime    | Num  | Abort Metal kernel build after X seconds         | --metal-compiler-runtime=180",
  "     --runtime                   | Num  | Abort session after X seconds of runtime         | --runtime=10",
  "     --session                   | Str  | Define specific session name                     | --session=mysession",
  "     --restore                   |      | Show how to resume --session, then stop          |",
  "     --restore-disable           |      | Do not write restore file                        |",
  "     --restore-file-path         | File | Specific path to restore file                    | --restore-file-path=x.restore",
  "     --restore-position          |      | Take only the position from the restore file     |",
  " -o, --outfile                   | File | Define outfile for recovered hash                | -o outfile.txt",
  "     --outfile-format            | Str  | Outfile format to use, separated with commas     | --outfile-format=1,3",
  "     --outfile-json              |      | Force JSON format in outfile format              |",
  "     --outfile-autohex-disable   |      | Disable the use of $HEX[] in output plains       |",
  "     --outfile-check-timer       | Num  | Sets seconds between outfile checks to X         | --outfile-check-timer=30",
  "     --wordlist-autohex-disable  |      | Disable $HEX[] conversion from the wordlist      |",
  " -p, --separator                 | Char | Separator char for hashlists and outfile         | -p :",
  "     --stdout                    |      | Do not crack, print the candidates instead       |",
  "     --show                      |      | Compare hashlist with potfile, show cracked      |",
  "     --left                      |      | Compare hashlist with potfile, show uncracked    |",
  "     --username                  |      | Enable ignoring of usernames in hashfile         |",
  "     --dynamic-x                 |      | Load hashes written in John's $dynamic_X$ format |",
  "     --remove                    |      | Enable removal of hashes once they are cracked   |",
  "     --remove-timer              | Num  | Update input hash file each X seconds            | --remove-timer=30",
  "     --potfile-disable           |      | Do not write potfile                             |",
  "     --potfile-path              | File | Specific path to potfile                         | --potfile-path=my.pot",
  "     --encoding-from             | Code | Force internal wordlist encoding from X          | --encoding-from=iso-8859-15",
  "     --encoding-to               | Code | Force internal wordlist encoding to X            | --encoding-to=utf-32le",
  "     --debug-mode                | Num  | Defines the debug mode, needs rules or a feed    | --debug-mode=4",
  "     --debug-file                | File | Output file for debugging rules                  | --debug-file=good.log",
  "     --induction-dir             | Dir  | Specify the induction directory for loopback     | --induction=inducts",
  "     --outfile-check-dir         | Dir  | Directory to monitor for 3rd party outfiles      | --outfile-check-dir=x",
  "     --cache-path                | Dir  | Specify the directory hashcat caches in          | --cache-path=/mnt/hccache",
  "     --profile-dir               | Dir  | Installed layout with potfiles and sessions here | --profile-dir=/mnt/hcdata",
  "     --plugins-dir               | Dir  | Load modules, bridges and feeds from here        | --plugins-dir=/mnt/hcplugins",
  "     --logfile-disable           |      | Disable the logfile                              |",
  USAGE_MODULE_OPTIONS,
  " -b, --benchmark                 |      | Run benchmark of selected hash-modes             |",
  " -B, --benchmark-pure            |      | Benchmark the selected hash-modes, pure kernels  |",
  "     --benchmark-all             |      | Run benchmark of all hash-modes (requires -b)    |",
  "     --benchmark-json            |      | Enable JSON format for benchmark output          |",
  "     --benchmark-min             | Num  | Set benchmark min hash-mode (requires -b)        | --benchmark-min=100",
  "     --benchmark-max             | Num  | Set benchmark max hash-mode (requires -b)        | --benchmark-max=1000",
  "     --speed-only                |      | Return expected speed of the attack, then quit   |",
  "     --progress-only             |      | Return the ideal progress step size and time     |",
  "     --bitmap-min                | Num  | Sets minimum bits allowed for bitmaps to X       | --bitmap-min=24",
  "     --bitmap-max                | Num  | Sets maximum bits allowed for bitmaps to X       | --bitmap-max=24",
  "     --bridge-parameter1         | Str  | Sets the generic parameter 1 for a Bridge        |",
  "     --bridge-parameter2         | Str  | Sets the generic parameter 2 for a Bridge        |",
  "     --bridge-parameter3         | Str  | Sets the generic parameter 3 for a Bridge        |",
  "     --bridge-parameter4         | Str  | Sets the generic parameter 4 for a Bridge        |",
  "     --cpu-affinity              | Str  | Locks to CPU devices, separated with commas      | --cpu-affinity=1,2,3",
  "     --hook-threads              | Num  | Sets number of threads for a hook, per unit      | --hook-threads=8",
  " -H, --hash-info                 |      | Show information for each hash-mode              | -H or -HH",
  "     --example-hashes            |      | Alias of --hash-info                             |",
  "     --backend-ignore-cuda       |      | Do not try to open CUDA interface on startup     |",
  "     --backend-ignore-hip        |      | Do not try to open HIP interface on startup      |",
  "     --backend-ignore-metal      |      | Do not try to open Metal interface on startup    |",
  "     --backend-ignore-opencl     |      | Do not try to open OpenCL interface on startup   |",
  " -I, --backend-info              |      | Show system/environment/backend API info         | -I or -II",
  " -d, --backend-devices           | Str  | Backend devices to use, separated with commas    | -d 1",
  " -Y, --backend-devices-virtmulti | Num  | Spawn X virtual instances on a real device       | -Y 8",
  " -R, --backend-devices-virthost  | Num  | Sets the real device behind the virtual ones     | -R 2",
  " -D, --opencl-device-types       | Str  | OpenCL device-types to use, comma separated      | -D 1",
  " -O, --optimized-kernel-enable   |      | Enable optimized kernels, limits password length |",
  " -M, --multiply-accel-disable    |      | Do not multiply kernel-accel by processor count  |",
  " -n, --kernel-accel              | Num  | Manual workload tuning, outerloop step size X    | -n 64",
  " -u, --kernel-loops              | Num  | Manual workload tuning, innerloop step size X    | -u 256",
  " -T, --kernel-threads            | Num  | Manual workload tuning, set thread count to X    | -T 64",
  "     --backend-vector-width      | Num  | Manually override backend vector-width to X      | --backend-vector-width=4",
  "     --length-sort-disable       |      | Disable ordering candidates by password length   |",
  "     --hwmon-disable             |      | Disable hwmon reads and temperature triggers     |",
  "     --hwmon-temp-abort          | Num  | Abort if temperature reaches X degrees Celsius   | --hwmon-temp-abort=100",
  " -s, --skip                      | Num  | Skip X words from the start                      | -s 1000000",
  " -l, --limit                     | Num  | Limit X words from the start + skipped words     | -l 1000000",
  "     --keyspace                  |      | Show keyspace base:mod values and quit           |",
  "     --total-candidates          |      | Show total candidate count (base*mod) and quit   |",
  "     --lookup                    | Str  | Show where this attack reaches candidate X, quit | --lookup=hashcat",
  " -j, --rule-left                 | Rule | Single rule applied to each left wordlist word   | -j 'c'",
  " -k, --rule-right                | Rule | Single rule applied to each right wordlist word  | -k '^-'",
  " -r, --rules-file                | File | Multiple rules applied to each wordlist word     | -r rules/best66.rule",
  "     --rules-concat              |      | Use the -r files as one list, not as a chain     |",
  " -g, --generate-rules            | Num  | Generate X random rules                          | -g 10000",
  "     --generate-rules-func-min   | Num  | Force min X functions per rule                   |",
  "     --generate-rules-func-max   | Num  | Force max X functions per rule                   |",
  "     --generate-rules-func-sel   | Str  | Pool of rule operators for the random engine     | --generate-rules-func-sel=ioTlc",
  "     --generate-rules-seed       | Num  | Force RNG seed set to X                          |",
  " -1, --custom-charset1           | CS   | User-defined charset ?1                          | -1 ?l?d?u",
  " -2, --custom-charset2           | CS   | User-defined charset ?2                          | -2 ?l?d?s",
  " -3, --custom-charset3           | CS   | User-defined charset ?3                          |",
  " -4, --custom-charset4           | CS   | User-defined charset ?4                          |",
  " -5, --custom-charset5           | CS   | User-defined charset ?5                          |",
  " -6, --custom-charset6           | CS   | User-defined charset ?6                          |",
  " -7, --custom-charset7           | CS   | User-defined charset ?7                          |",
  " -8, --custom-charset8           | CS   | User-defined charset ?8                          |",
  "     --identify                  |      | Shows all supported algorithms for input hashes  | --identify my.hash",
  " -i, --increment                 |      | Enable mask increment mode                       |",
  " -ii,--increment-inverse         |      | Increment from right-to-left                     |",
  "     --increment-min             | Num  | Start mask incrementing at X                     | --increment-min=4",
  "     --increment-max             | Num  | Stop mask incrementing at X                      | --increment-max=8",
  " -S, --slow-candidates           |      | Enable slower but advanced candidate generators  |",
  "     --exclude-masks             | Str  | Skip -S candidates a finished mask already tried | --exclude-masks=done.hcmask",
  "     --bypass-delay              | Num  | Seconds delay between checking bypass threshold  | --bypass-delay=5",
  "     --bypass-threshold          | Num  | Minimum amount of founds to avoid being bypassed | --bypass-threshold=5",
  "     --bypass-eta                | Num  | Bypass queue items estimated longer (seconds)    | --bypass-eta=3600",
  #ifdef WITH_BRAIN
  "     --brain-server              |      | Enable brain server                              |",
  "     --brain-server-timer        | Num  | Dump the brain server each X seconds (min:60)    | --brain-server-timer=300",
  "     --brain-server-dump-dir     | Dir  | Directory the brain server keeps its dumps in    | --brain-server-dump-dir=/var/lib/brain",
  " -z, --brain-client              |      | Enable brain client, -S unless features=2        |",
  "     --brain-feed                |      | Hash stdin into a brain, needs --brain-session   |",
  "     --brain-client-features     | Num  | Define brain client features, see below          | --brain-client-features=3",
  "     --brain-host                | Str  | Brain server host (IP or domain)                 | --brain-host=127.0.0.1",
  "     --brain-port                | Port | Brain server port (default 6863)                 | --brain-port=6863",
  "     --brain-password            | Str  | Brain server authentication password             | --brain-password=bZfhCvGUSjRq",
  "     --brain-session             | Hex  | Overrides automatically calculated brain session | --brain-session=0x2ae611db",
  "     --brain-session-whitelist   | Hex  | Allow given sessions only, separated with commas | --brain-session-whitelist=0x2ae611db",
  #endif
  "     --color-cracked             |      | Enables color output for cracked hashes          |",
  "     --hash-copy                 |      | Output hashes identically to the input hash      |",
  "     --encrypt-with-pubkey       | File | Encrypt recovered plains with an RSA public key  | --encrypt-with-pubkey=public.pem",
  "",
  NULL
};

static const char *const USAGE_BIG_HEADER_HASHMODES[] =
{
  "- [ Hash Modes ] -",
  "",
  "      # | Name                                                       | Category",
  "  ======+============================================================+======================================",
  NULL
};

static const char *const USAGE_BIG_NO_HASHMODES[] =
{
  "- [ Hash Modes ] -",
  "",
  "  please use -hh to show all supported Hash Modes"
  "",
  "",
  NULL
};

static const char *const USAGE_BIG_POST_HASHMODES[] =
{
  #ifdef WITH_BRAIN
  "- [ Brain Client Features ] -",
  "",
  "  # | Features",
  " ===+===========================================",
  "  1 | Send hashed passwords",
  "  2 | Send attack positions",
  "  3 | Send hashed passwords and attack positions",
  "",
  "Feature 1 needs every candidate on the host and therefore activates -S. Feature 2 works from",
  "keyspace positions alone, so --brain-client-features=2 leaves candidate generation on the",
  "device. That is the one to use for a fast hash.",
  "",
  #endif
  "- [ Outfile Formats ] -",
  "",
  "  # | Format",
  " ===+===================",
  "  1 | hash[:salt]",
  "  2 | plain",
  "  3 | hex_plain",
  "  4 | crack_pos",
  "  5 | timestamp absolute",
  "  6 | timestamp relative",
  "",
  "- [ Debugging Modes ] -",
  "",
  "  # | Format",
  " ===+===================================================",
  "  1 | Finding-Rule",
  "  2 | Original-Word",
  "  3 | Original-Word:Finding-Rule",
  "  4 | Original-Word:Finding-Rule:Processed-Word",
  "  5 | Original-Word:Finding-Rule:Processed-Word:Wordlist",
  "  6 | Original-Word:What-The-Feed-Did:Processed-Word",
  "",
  "  Finding-Rule needs -r or -g, except in attack modes 4, 5 and 8, where the feed fills it in.",
  "",
  "- [ Attack Modes ] -",
  "",
  "  # | Mode",
  " ===+=============================================",
  "  0 | Straight",
  "  1 | Combination",
  "  3 | Brute-force",
  "  4 | PCFG, a trained grammar makes the candidates",
  "  5 | Table, each token is replaced from a table",
  "  6 | Hybrid Wordlist + Mask",
  "  7 | Hybrid Mask + Wordlist",
  "  8 | Generic",
  "  9 | Association",
  " 10 | PRINCE, chains of wordlist words make the candidates",
  " 12 | Hybrid, the mask positions the word",
  " 13 | Token Mask, each position draws a whole token from its charset",
  "",
  "- [ Built-in Charsets ] -",
  "",
  "  ? | Charset",
  " ===+====================================",
  "  l | abcdefghijklmnopqrstuvwxyz [a-z]",
  "  u | ABCDEFGHIJKLMNOPQRSTUVWXYZ [A-Z]",
  "  d | 0123456789                 [0-9]",
  "  h | 0123456789abcdef           [0-9a-f]",
  "  H | 0123456789ABCDEF           [0-9A-F]",
  "  s |  !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
  "  a | ?l?u?d?s",
  "  b | 0x00 - 0xff",
  "",
  "- [ Attack-Mode 12 Markers ] -",
  "",
  "  ? | Marker",
  " ===+==================================================",
  "  w | the word from the wordlist, required, once",
  "  q | a word from a second wordlist, optional, after ?w",
  "",
  "  The ?w word takes the -j rule and the ?q word takes the -k rule.",
  "",
  "- [ OpenCL Device Types ] -",
  "",
  "  # | Device Type",
  " ===+============",
  "  1 | CPU",
  "  2 | GPU",
  "",
  "Hardware reached through an assimilation bridge is selected by the hash-mode, never by -D.",
  "",
  "- [ License ] -",
  "",
  "  hashcat is licensed under the MIT license",
  "  Copyright and license terms are listed in docs/license.txt",
  "",
  "- [ Basic Examples ] -",
  "",
  "  Attack-          | Hash- |",
  "  Mode             | Type  | Example command",
  " ==================+=======+===============================================================================================",
  "  Wordlist         | $P$   | hashcat -a 0 -m 400 example400.hash example.dict",
  "  Wordlist + Rules | MD5   | hashcat -a 0 -m 0 example0.hash example.dict -r rules/best66.rule",
  "  Brute-Force      | MD5   | hashcat -a 3 -m 0 example0.hash ?a?a?a?a?a?a",
  "  PCFG             | MD5   | hashcat -a 4 -m 0 example0.hash",
  "  PCFG + ruleset   | MD5   | hashcat -a 4 -m 0 example0.hash /path/to/ruleset",
  "  Table            | MD5   | hashcat -a 5 -m 0 example0.hash example.dict tables/leetspeak-common.table tables/toggle.table",
  "  PRINCE           | MD5   | hashcat -a 10 -m 0 example0.hash example.dict",
  "  Token Mask       | MD5   | hashcat -a 13 -m 0 example0.hash ?1?1?1 -1 tokensets/emoji.tokenset",
  "  Combinator       | MD5   | hashcat -a 1 -m 0 example0.hash example.dict example.dict",
  "  Generic          | $1$   | hashcat -a 8 -m 500 example500.hash feeds/feed_wordlist.so 1word.dict -r rules/best66.rule",
  "  Association      | $1$   | hashcat -a 9 -m 500 example500.hash 1word.dict -r rules/best66.rule",
  "  Association      | $1$   | hashcat -a 9 -m 500 user500.hash -r rules/best66.rule",
  "  Hybrid           | MD5   | hashcat -a 12 -m 0 example0.hash ?d?w?d?d example.dict",
  "  Hybrid, two dict | MD5   | hashcat -a 12 -m 0 example0.hash ?w-?q! example.dict example.dict",
  "  Hybrid + Rules   | MD5   | hashcat -a 7 -m 0 example0.hash ?d?d example.dict -r rules/best66.rule",
  "",
  "If you still have no idea what just happened, try the following pages:",
  "",
  "* https://hashcat.net/wiki/#howtos_videos_papers_articles_etc_in_the_wild",
  "* https://hashcat.net/faq/",
  "",
  "If you think you need help by a real human come to the hashcat Discord:",
  "",
  "* https://hashcat.net/discord",
  NULL
};

int sort_by_usage (const void *p1, const void *p2)
{
  const usage_sort_t *u1 = (const usage_sort_t *) p1;
  const usage_sort_t *u2 = (const usage_sort_t *) p2;

  if (u1->hash_category > u2->hash_category) return  1;
  if (u1->hash_category < u2->hash_category) return -1;

  const bool first1_is_lc = ((u1->hash_name[0] >= 'a') && (u1->hash_name[0] <= 'z')) ? true :  false;
  const bool first2_is_lc = ((u2->hash_name[0] >= 'a') && (u2->hash_name[0] <= 'z')) ? true :  false;

  if (first1_is_lc != first2_is_lc)
  {
    if (first1_is_lc) return  1;
    else              return -1;
  }

  const int rc_name = strncmp (u1->hash_name + 1, u2->hash_name + 1, 20); // yes, strange...

  if (rc_name > 0) return  1;
  if (rc_name < 0) return -1;

  if (u1->hash_mode > u2->hash_mode) return  1;
  if (u1->hash_mode < u2->hash_mode) return -1;

  return 0;
}

void usage_mini_print (const char *progname)
{
  for (int i = 0; USAGE_MINI[i] != NULL; i++)
  {
    printf (USAGE_MINI[i], progname);

    fwrite (EOL, strlen (EOL), 1, stdout);
  }

  #if defined (_WIN)
  printf ("\n");
  printf ("For more info, see https://hashcat.net/faq/ubernoobs\n");
  printf ("\n");
  printf ("Press any key to exit\n");

  getch ();
  #endif
}

void usage_big_print (hashcat_ctx_t *hashcat_ctx)
{
  const folder_config_t *folder_config = hashcat_ctx->folder_config;
  const hashconfig_t    *hashconfig    = hashcat_ctx->hashconfig;
        user_options_t  *user_options  = hashcat_ctx->user_options;

  int usage_sort_cnt = 0;

  usage_sort_t *usage_sort_buf = NULL;

  if (user_options->usage > 1)
  {
    char *modulefile = (char *) hcmalloc (HCBUFSIZ_TINY);

    usage_sort_buf = (usage_sort_t *) hccalloc (MODULE_HASH_MODES_MAXIMUM, sizeof (usage_sort_t));

    for (int i = 0; i < MODULE_HASH_MODES_MAXIMUM; i++)
    {
      user_options->hash_mode = i;

      module_filename (folder_config, i, modulefile, HCBUFSIZ_TINY);

      if (hc_path_exist (modulefile) == false) continue;

      // an old number loads the module of its new number, so a module file left under it by an
      // earlier build or install would list the hash-mode twice

      if (module_hash_mode_resolve ((u32) i) != (u32) i) continue;

      // a module that could not be loaded was reported when the options were collected

      if (module_options_broken (user_options, (u32) i) == true) continue;

      const int rc = hashconfig_init (hashcat_ctx);

      if (rc == 0)
      {
        usage_sort_buf[usage_sort_cnt].hash_mode     = hashconfig->hash_mode;
        usage_sort_buf[usage_sort_cnt].hash_name     = hcstrdup (hashconfig->hash_name);
        usage_sort_buf[usage_sort_cnt].hash_category = hashconfig->hash_category;

        usage_sort_cnt++;
      }

      hashconfig_destroy (hashcat_ctx);
    }

    hcfree (modulefile);

    qsort (usage_sort_buf, usage_sort_cnt, sizeof (usage_sort_t), sort_by_usage);
  }

  for (int i = 0; USAGE_BIG_PRE_HASHMODES[i] != NULL; i++)
  {
    if (strcmp (USAGE_BIG_PRE_HASHMODES[i], USAGE_MODULE_OPTIONS) == 0)
    {
      module_options_usage (user_options);

      continue;
    }

    printf ("%s", USAGE_BIG_PRE_HASHMODES[i]);

    fwrite (EOL, strlen (EOL), 1, stdout);
  }

  //hc_fwrite (EOL, strlen (EOL), 1, stdout);

  if (user_options->usage > 1)
  {
    for (int i = 0; USAGE_BIG_HEADER_HASHMODES[i] != NULL; i++)
    {
      printf ("%s", USAGE_BIG_HEADER_HASHMODES[i]);

      fwrite (EOL, strlen (EOL), 1, stdout);
    }

    for (int i = 0; i < usage_sort_cnt; i++)
    {
      printf ("%7u | %-58s | %s", usage_sort_buf[i].hash_mode, usage_sort_buf[i].hash_name, strhashcategory (usage_sort_buf[i].hash_category));

      fwrite (EOL, strlen (EOL), 1, stdout);
    }

    fwrite (EOL, strlen (EOL), 1, stdout);

    for (int i = 0; i < usage_sort_cnt; i++)
    {
      hcfree (usage_sort_buf[i].hash_name);
    }

    hcfree (usage_sort_buf);
  }
  else
  {
    for (int i = 0; USAGE_BIG_NO_HASHMODES[i] != NULL; i++)
    {
      printf ("%s", USAGE_BIG_NO_HASHMODES[i]);

      fwrite (EOL, strlen (EOL), 1, stdout);
    }
  }

  for (int i = 0; USAGE_BIG_POST_HASHMODES[i] != NULL; i++)
  {
    printf ("%s", USAGE_BIG_POST_HASHMODES[i]);

    fwrite (EOL, strlen (EOL), 1, stdout);
  }

  fwrite (EOL, strlen (EOL), 1, stdout);
}
