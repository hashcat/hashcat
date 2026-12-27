/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "bitops.h"
#include "paw64.h"
#include "emu_inc_hash_sha256.h"
#include "timer.h"
#include "memory.h"
#include "thread.h"
#include "convert.h"
#include "shared.h"
#include "filehandling.h"
#include "system.h"
#include "path.h"
#include "hashes.h"
#include "event.h"
#include "interface.h"
#include "module_options.h"
#include "mpsp.h"
#include "brain.h"

static bool keep_running = true;

static hc_timer_t timer_logging;

static hc_thread_mutex_t mux_display;

int brain_logging (FILE *stream, const int client_idx, const char *format, ...)
{
  const double ms = hc_timer_get (timer_logging);

  hc_timer_set (&timer_logging);

  hc_thread_mutex_lock (mux_display);

  struct timeval v;

  gettimeofday (&v, NULL);

  fprintf (stream, "%u.%06u | %6.2fs | %3d | ", (u32) v.tv_sec, (u32) v.tv_usec, ms / 1000, client_idx);

  va_list ap;

  va_start (ap, format);

  const int len = vfprintf (stream, format, ap);

  va_end (ap);

  // A server's output is usually redirected to a file, which makes it block buffered. Without this
  // the last few kilobytes are lost on a crash, and following the log live shows nothing until a
  // block happens to fill.

  fflush (stream);

  hc_thread_mutex_unlock (mux_display);

  return len;
}

// The brain keeps one entry per candidate for as long as the session lives, so what decides whether
// it earns its keep is the candidate rate rather than how slow the algorithm sounds. Salts divide
// that rate: bcrypt over six thousand salts offers the brain eight candidates a second, while raw
// MD5 over one salt offers sixty million. The first is worth remembering and the second is not.
//
// A fast hash with few salts is refused the hash feature, which is the one that stores a candidate.
// The attack feature keeps working: it stores one record per reserved range rather than one per
// candidate, so it costs the server nothing at any speed, and it is what keeps a fleet from covering
// the same keyspace twice. Nothing is aborted and the client stays a client.

void brain_client_check_features (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const hashes_t       *hashes       = hashcat_ctx->hashes;
  user_options_t       *user_options = hashcat_ctx->user_options;

  // a hash the user asked for by hand is a hash the user gets

  if (user_options->brain_client_features_chgd == true) return;

  if ((user_options->brain_client_features & BRAIN_CLIENT_FEATURE_HASHES) == 0) return;

  // a slow hash is never near the break even, whatever its salt count

  if (hashconfig->attack_exec != ATTACK_EXEC_INSIDE_KERNEL) return;

  if (hashes->salts_cnt >= BRAIN_CLIENT_MIN_SALTS) return;

  user_options->brain_client_features = BRAIN_CLIENT_FEATURE_ATTACKS;

  event_log_warning (hashcat_ctx, "Hash-mode %u computes in kernel and has %u salt(s), so candidates are produced far faster", hashconfig->hash_mode, hashes->salts_cnt);
  event_log_warning (hashcat_ctx, "than the brain can usefully remember them. Storing them would cost the brain server more time");
  event_log_warning (hashcat_ctx, "and memory than testing them costs this client.");
  event_log_warning (hashcat_ctx, NULL);
  event_log_warning (hashcat_ctx, "The candidate feature was switched off. Keyspace coordination is still on, so several");
  event_log_warning (hashcat_ctx, "clients on this session still avoid each other's work.");
  event_log_warning (hashcat_ctx, NULL);

  // Switching the feature off here cannot switch the slow candidate path off with it. That choice is
  // made from the command line alone, before a hash list exists, because kernel selection and the
  // base word source are settled during session init and both read it. So this run keeps generating
  // every candidate on the host for a feature that no longer looks at one, and the only way out is
  // to say so and let the user ask for the remaining feature by name.

  if (user_options->slow_candidates == true)
  {
    event_log_warning (hashcat_ctx, "Candidates are still being generated on the host, which is what the candidate feature");
    event_log_warning (hashcat_ctx, "needed and what this attack no longer has a use for. Re-run with");
    event_log_warning (hashcat_ctx, "--brain-client-features=2 to keep keyspace coordination and let the device generate.");
    event_log_warning (hashcat_ctx, NULL);
  }

  event_log_warning (hashcat_ctx, "Use --brain-client-features to overrule this.");
  event_log_warning (hashcat_ctx, NULL);
}

u32 brain_compute_session (hashcat_ctx_t *hashcat_ctx)
{
  hashes_t       *hashes       = hashcat_ctx->hashes;
  hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->brain_session != 0) return user_options->brain_session;

  const u64 seed = (const u64) hashconfig->hash_mode;

  paw64_ctx_t state;

  paw64_init (&state, seed);

  if (hashconfig->opts_type & OPTS_TYPE_BINARY_HASHFILE)
  {
    // digest

    u32  digests_cnt = hashes->digests_cnt;
    u32 *digests_buf = (u32 *) hashes->digests_buf;

    paw64_update (&state, digests_buf, (u64) digests_cnt * hashconfig->dgst_size);

    // salt

    u32     salts_cnt = hashes->salts_cnt;
    salt_t *salts_buf = hashes->salts_buf;

    for (u32 salts_idx = 0; salts_idx < salts_cnt; salts_idx++)
    {
      salt_t *salt = salts_buf + salts_idx;

      paw64_update (&state, &salt->salt_iter, sizeof (salt->salt_iter));
      paw64_update (&state,  salt->salt_buf,  sizeof (salt->salt_buf));
    }

    // esalt

    if (hashconfig->esalt_size > 0)
    {
      void *esalts_buf = hashes->esalts_buf;

      paw64_update (&state, esalts_buf, digests_cnt * hashconfig->esalt_size);
    }
  }
  else
  {
    // using hash_encode is an easy workaround for dealing with optimizations
    // like OPTI_TYPE_PRECOMPUTE_MERKLE which cause different hashes in digests_buf
    // in case -O is used

    string_sized_t *string_sized_buf = (string_sized_t *) hccalloc (hashes->digests_cnt, sizeof (string_sized_t));

    int string_sized_cnt = 0;

    u8 *out_buf = (u8 *) hcmalloc (HCBUFSIZ_LARGE);

    u32 salts_cnt = hashes->salts_cnt;

    for (u32 salts_idx = 0; salts_idx < salts_cnt; salts_idx++)
    {
      salt_t *salt_buf = &hashes->salts_buf[salts_idx];

      for (u32 digest_idx = 0; digest_idx < salt_buf->digests_cnt; digest_idx++)
      {
        const int out_len = hash_encode (hashcat_ctx->user_options, hashcat_ctx->hashconfig, hashcat_ctx->hashes, hashcat_ctx->module_ctx, (char *) out_buf, HCBUFSIZ_LARGE, salts_idx, digest_idx);

        string_sized_buf[string_sized_cnt].buf = (char *) hcmalloc (out_len + 1);
        string_sized_buf[string_sized_cnt].len = out_len;

        memcpy (string_sized_buf[string_sized_cnt].buf, out_buf, out_len);

        string_sized_cnt++;
      }
    }

    hcfree (out_buf);

    qsort (string_sized_buf, string_sized_cnt, sizeof (string_sized_t), sort_by_string_sized);

    for (int i = 0; i < string_sized_cnt; i++)
    {
      paw64_update (&state, string_sized_buf[i].buf, string_sized_buf[i].len);

      hcfree (string_sized_buf[i].buf);
    }

    hcfree (string_sized_buf);
  }

  const u32 session = (const u32) paw64_final (&state);

  return session;
}

// What a mask attack is besides its work arguments: the mask the round is walking, and every option
// that changes what that mask produces or in what order. A mask walked through a feed needs the same,
// because its work arguments only name the queue the masks come from.

static void brain_compute_attack_mask (paw64_ctx_t *state, const hashcat_ctx_t *hashcat_ctx)
{
  const mask_ctx_t     *mask_ctx     = hashcat_ctx->mask_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  const char *mask = mask_ctx->mask;

  paw64_update (state, mask, strlen (mask));

  const int hex_charset = user_options->hex_charset;

  paw64_update (state, &hex_charset, sizeof (hex_charset));

  const int markov_classic   = user_options->markov_classic;
  const int markov           = user_options->markov;
  const int markov_inverse   = user_options->markov_inverse;
  const int markov_threshold = user_options->markov_threshold;

  paw64_update (state, &markov_classic,   sizeof (markov_classic));
  paw64_update (state, &markov,           sizeof (markov));
  paw64_update (state, &markov_inverse,   sizeof (markov_inverse));
  paw64_update (state, &markov_threshold, sizeof (markov_threshold));

  if (user_options->markov_hcstat2)
  {
    const char *markov_hcstat2 = filename_from_filepath (user_options->markov_hcstat2);

    paw64_update (state, markov_hcstat2, strlen (markov_hcstat2));
  }

  if (user_options->custom_charset_1)
  {
    const char *custom_charset_1 = user_options->custom_charset_1;

    paw64_update (state, custom_charset_1, strlen (custom_charset_1));
  }

  if (user_options->custom_charset_2)
  {
    const char *custom_charset_2 = user_options->custom_charset_2;

    paw64_update (state, custom_charset_2, strlen (custom_charset_2));
  }

  if (user_options->custom_charset_3)
  {
    const char *custom_charset_3 = user_options->custom_charset_3;

    paw64_update (state, custom_charset_3, strlen (custom_charset_3));
  }

  if (user_options->custom_charset_4)
  {
    const char *custom_charset_4 = user_options->custom_charset_4;

    paw64_update (state, custom_charset_4, strlen (custom_charset_4));
  }

  if (user_options->custom_charset_5)
  {
    const char *custom_charset_5 = user_options->custom_charset_5;

    paw64_update (state, custom_charset_5, strlen (custom_charset_5));
  }

  if (user_options->custom_charset_6)
  {
    const char *custom_charset_6 = user_options->custom_charset_6;

    paw64_update (state, custom_charset_6, strlen (custom_charset_6));
  }

  if (user_options->custom_charset_7)
  {
    const char *custom_charset_7 = user_options->custom_charset_7;

    paw64_update (state, custom_charset_7, strlen (custom_charset_7));
  }

  if (user_options->custom_charset_8)
  {
    const char *custom_charset_8 = user_options->custom_charset_8;

    paw64_update (state, custom_charset_8, strlen (custom_charset_8));
  }
}

u32 brain_compute_attack (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const straight_ctx_t       *straight_ctx       = hashcat_ctx->straight_ctx;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  paw64_ctx_t state;

  paw64_init (&state, user_options->brain_session);

  const int hash_mode   = hashconfig->hash_mode;
  const int attack_mode = user_options->attack_mode;

  paw64_update (&state, &hash_mode,   sizeof (hash_mode));
  paw64_update (&state, &attack_mode, sizeof (attack_mode));

  // The attack identity is what the "attacks" feature is keyed on, and that feature trades in ranges:
  // a client reserves a start and a length, and the brain answers with how much of that an earlier
  // client already covered. So the identity has to say what the range covers, and --skip and --limit
  // are what decide that. Two runs of the same command with different --limit reach different parts
  // of the keyspace and are not the same attack.
  //
  // Leaving them out is the dangerous direction. The brain would take a run that only ever tries one
  // candidate as covering the whole command, and hand that coverage to the next client.
  //
  // The "hashes" feature does not care either way. It is keyed on the session and asks about one
  // candidate at a time, so where in the keyspace a candidate came from never enters into it.
  //
  // --skip used to be left out here, but by accident: it was cleared as soon as the first round had
  // taken it, which was long before this ran.

  // The low 32 bits of each go in as an int, which is how every identity so far was built, so an
  // attack whose --skip and --limit fit in 32 bits keeps the identity it always had. What lies above
  // them goes in only when there is any, as four u64 halves whatever width a u128 has, so two attacks
  // whose --skip or --limit differ only above 2^32 are no longer one.

  const int skip  = (int) u128_lo (user_options->skip);
  const int limit = (int) u128_lo (user_options->limit);

  paw64_update (&state, &skip,  sizeof (skip));
  paw64_update (&state, &limit, sizeof (limit));

  const u128 skip_hi  = user_options->skip  >> 32;
  const u128 limit_hi = user_options->limit >> 32;

  if ((skip_hi != 0) || (limit_hi != 0))
  {
    const u64 hi[4] = { u128_lo (skip_hi), u128_hi (skip_hi), u128_lo (limit_hi), u128_hi (limit_hi) };

    paw64_update (&state, hi, sizeof (hi));
  }

  // A range is a pair of positions, and what a position counts is not the same on both producers. The
  // slow path walks candidates, so one position is one candidate. The device-side path walks base
  // words and lets the kernel amplify each into a whole mask or ruleset, so one position is many. The
  // two therefore describe different keyspaces with the same numbers, and a range reserved by one
  // would be read by the other as covering a completely different part of the attack.
  //
  // This only became reachable once a client asking for keyspace coordination alone stopped being
  // forced onto the slow path. Before that every brain client walked candidates and the unit was
  // never in question.

  const int slow_candidates = user_options->slow_candidates;

  paw64_update (&state, &slow_candidates, sizeof (slow_candidates));

  const int hex_salt = user_options->hex_salt;

  paw64_update (&state, &hex_salt, sizeof (hex_salt));

  const u32 opti_type = hashconfig->opti_type;

  paw64_update (&state, &opti_type, sizeof (opti_type));

  // OPTS_TYPE_LOOP_PREPARE_CHUNKED only decides how many launches some of the work is split into. The
  // candidates are the same with it and without it, so it stays out and the scrypt modes keep the
  // identity they had before they set it.

  const u64 opts_type = hashconfig->opts_type & ~OPTS_TYPE_LOOP_PREPARE_CHUNKED;

  paw64_update (&state, &opts_type, sizeof (opts_type));

  // The module options that have to keep two runs apart name a brain slot, and only the ones the
  // hash-mode in use registered fill one, so a module that is missing or only registers options of
  // its own cannot change the identity. Every slot goes in, an unfilled one as BRAIN_SLOT_UNUSED.

  u32 brain_slots[BRAIN_SLOTS_MAX];

  for (u32 i = 0; i < BRAIN_SLOTS_MAX; i++) brain_slots[i] = BRAIN_SLOT_UNUSED;

  const module_options_t *module_options = user_options->module_options;

  const u32 module_options_cnt = (module_options == NULL) ? 0 : module_options->entries_cnt;

  // an old hash-mode number loads the module of its new number, which is the one that registered

  const u32 module_hash_mode = module_hash_mode_resolve (hashconfig->hash_mode);

  for (u32 i = 0; i < module_options_cnt; i++)
  {
    const module_option_entry_t *entry = &module_options->entries[i];

    const u32 slot = entry->row.brain_slot;

    if (slot == 0) continue;

    if (slot > BRAIN_SLOTS_MAX) continue;

    if (module_option_registered (entry, module_hash_mode) == false) continue;

    brain_slots[slot - 1] = (u32) entry->value;
  }

  paw64_update (&state, brain_slots, sizeof (brain_slots));

  if (user_options_extra->base_source == BASE_SOURCE_FEED)
  {
    // Two clients are running the same attack when they load the same feeds with the same arguments,
    // so the plugin name and everything after it go into the hash. The arguments are what the feed
    // reads from, a wordlist path for one feed and a model for another, and hashcat cannot say which,
    // so all of them are taken as given.
    //
    // Every live instance, not only the base one. -a 1's amplifier is a second dictionary and it
    // decides the candidates as much as the first does, so a run that leaves it out calls two
    // different attacks the same and lets the brain refuse the second one as already covered.

    for (int role = 0; role < GENERIC_ROLE_CNT; role++)
    {
      const generic_ctx_t *generic_ctx = &hashcat_ctx->generic_ctx[role];

      if (generic_ctx->enabled == false) continue;

      // The terminator goes in with the argument. Without it the arguments are concatenated and the
      // hash cannot tell where one ended, so "wordlist a b" and "wordlist ab" are the same attack to
      // the brain, and so are two feeds whose settings only differ in where one argument stops and
      // the next begins. A NUL is the one byte an argument cannot contain, which is what makes the
      // concatenation reversible again.

      for (int i = 0; i < generic_ctx->workc; i++)
      {
        const char *workv = generic_ctx->workv[i];

        paw64_update (&state, workv, strlen (workv) + 1);
      }

      // A feed that reads a file is a different attack once that file changes, and its path does not
      // say so. What the feed reads from does, and the feed is the only thing that can know it: the
      // wordlist feed already works one out to name the seek database it caches, from the file's size,
      // its modification time and both of its ends.

      paw64_update (&state, &generic_ctx->global_ctx.source_ident, sizeof (generic_ctx->global_ctx.source_ident));
    }

    const int wordlist_autohex = user_options->wordlist_autohex;

    paw64_update (&state, &wordlist_autohex, sizeof (wordlist_autohex));

    if (user_options->encoding_from)
    {
      const char *encoding_from = user_options->encoding_from;

      paw64_update (&state, encoding_from, strlen (encoding_from));
    }

    if (user_options->encoding_to)
    {
      const char *encoding_to = user_options->encoding_to;

      paw64_update (&state, encoding_to, strlen (encoding_to));
    }

    if (user_options->rule_buf_l)
    {
      const char *rule_buf_l = user_options->rule_buf_l;

      paw64_update (&state, rule_buf_l, strlen (rule_buf_l));
    }

    const int loopback = user_options->loopback;

    paw64_update (&state, &loopback, sizeof (loopback));

    // The rules are part of the attack, not a detail of it. Two runs over the same feed with
    // different rules produce different candidates, so leaving these out makes the brain call them
    // the same attack and refuse the second one as already done.

    paw64_update (&state, straight_ctx->kernel_rules_buf, straight_ctx->kernel_rules_cnt * sizeof (kernel_rule_t));

    // -a 3 and the hybrid modes given rules walk their masks through a feed, one mask per round, and
    // the work arguments above name only the queue. Without the round's own mask every round is the
    // same attack, and the brain refuses the start of each later mask as covered by the first.

    if (mask_is_feed (user_options) == true) brain_compute_attack_mask (&state, hashcat_ctx);
  }
  else if (user_options->attack_mode == ATTACK_MODE_STRAIGHT)
  {
    if (straight_ctx->dict)
    {
      const u64 wordlist_hash = brain_compute_attack_wordlist (straight_ctx->dict);

      paw64_update (&state, &wordlist_hash, sizeof (wordlist_hash));
    }

    const int hex_wordlist = user_options->hex_wordlist;

    paw64_update (&state, &hex_wordlist, sizeof (hex_wordlist));

    const int wordlist_autohex = user_options->wordlist_autohex;

    paw64_update (&state, &wordlist_autohex, sizeof (wordlist_autohex));

    if (user_options->encoding_from)
    {
      const char *encoding_from = user_options->encoding_from;

      paw64_update (&state, encoding_from, strlen (encoding_from));
    }

    if (user_options->encoding_to)
    {
      const char *encoding_to = user_options->encoding_to;

      paw64_update (&state, encoding_to, strlen (encoding_to));
    }

    if (user_options->rule_buf_l)
    {
      const char *rule_buf_l = user_options->rule_buf_l;

      paw64_update (&state, rule_buf_l, strlen (rule_buf_l));
    }

    if (user_options->rule_buf_r)
    {
      const char *rule_buf_r = user_options->rule_buf_r;

      paw64_update (&state, rule_buf_r, strlen (rule_buf_r));
    }

    const int loopback = user_options->loopback;

    paw64_update (&state, &loopback, sizeof (loopback));

    paw64_update (&state, straight_ctx->kernel_rules_buf, straight_ctx->kernel_rules_cnt * sizeof (kernel_rule_t));
  }
  else if (user_options->attack_mode == ATTACK_MODE_BF)
  {
    brain_compute_attack_mask (&state, hashcat_ctx);
  }
  else if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
  {
    if (straight_ctx->dict)
    {
      const u64 wordlist_hash = brain_compute_attack_wordlist (straight_ctx->dict);

      paw64_update (&state, &wordlist_hash, sizeof (wordlist_hash));
    }

    const int hex_wordlist = user_options->hex_wordlist;

    paw64_update (&state, &hex_wordlist, sizeof (hex_wordlist));

    const int wordlist_autohex = user_options->wordlist_autohex;

    paw64_update (&state, &wordlist_autohex, sizeof (wordlist_autohex));

    if (user_options->encoding_from)
    {
      const char *encoding_from = user_options->encoding_from;

      paw64_update (&state, encoding_from, strlen (encoding_from));
    }

    if (user_options->encoding_to)
    {
      const char *encoding_to = user_options->encoding_to;

      paw64_update (&state, encoding_to, strlen (encoding_to));
    }

    if (user_options->rule_buf_l)
    {
      const char *rule_buf_l = user_options->rule_buf_l;

      paw64_update (&state, rule_buf_l, strlen (rule_buf_l));
    }

    paw64_update (&state, straight_ctx->kernel_rules_buf, straight_ctx->kernel_rules_cnt * sizeof (kernel_rule_t));
  }

  const u32 brain_attack = (const u32) paw64_final (&state);

  return brain_attack;
}

u64 brain_compute_attack_wordlist (const char *filename)
{
  paw64_ctx_t state;

  paw64_init (&state, 0);

  #define FBUFSZ 8192

  char buf[FBUFSZ];

  HCFILE fp;

  hc_fopen (&fp, filename, "rb");

  while (!hc_feof (&fp))
  {
    memset (buf, 0, sizeof (buf));

    const size_t nread = hc_fread (buf, 1, FBUFSZ, &fp);

    // a decode error is (size_t) -1, and handing that to paw64_update reads the whole address space

    if (nread == (size_t) -1) break;

    paw64_update (&state, buf, nread);
  }

  hc_fclose (&fp);

  const u64 hash = paw64_final (&state);

  return hash;
}

u64 brain_auth_hash (const u32 challenge, const char *pw_buf, const int pw_len)
{
  // This is a password stretch, not an identity, so it deliberately does not use paw64.
  //
  // paw64 is fast because every other caller wants it to be, and speed is exactly the wrong
  // property here. A party that observes one handshake can attack the brain password offline, and
  // every halving of the cost per guess halves their cost too. Replacing the checksum with SHA-256
  // makes each of the iterations below roughly 20 times dearer for them at no cost to the honest
  // client, which pays for one handshake and not for billions.
  //
  // The construction is SHA-256 applied once to the challenge followed by the password, then
  // iterated over its own digest. It is still not a password hashing function: it has no memory
  // hardness and the only salt is the challenge. SECURITY.md says so and that has not changed.

  u8 buf[BRAIN_AUTH_BUFSZ];

  memset (buf, 0, sizeof (buf));

  memcpy (buf, &challenge, sizeof (challenge));

  const int pw_cpy = MIN (pw_len, (const int) (BRAIN_AUTH_BUFSZ - sizeof (challenge)));

  memcpy (buf + sizeof (challenge), pw_buf, pw_cpy);

  sha256_ctx_t ctx;

  sha256_init        (&ctx);
  sha256_update_swap (&ctx, (const u32 *) buf, (const int) sizeof (challenge) + pw_cpy);
  sha256_final       (&ctx);

  for (int i = 0; i < BRAIN_AUTH_ITERATIONS; i++)
  {
    u32 d[8];

    for (int j = 0; j < 8; j++) d[j] = byte_swap_32 (ctx.h[j]);

    sha256_init        (&ctx);
    sha256_update_swap (&ctx, d, (const int) sizeof (d));
    sha256_final       (&ctx);
  }

  const u64 response = ((u64) ctx.h[0] << 32) | (u64) ctx.h[1];

  return response;
}

u32 brain_auth_challenge (void)
{
  srand (time (NULL));

  u32 val = rand (); // just a fallback value

  #if defined (_WIN)

  // from

  HCRYPTPROV hCryptProv;

  if (CryptAcquireContext (&hCryptProv, NULL, NULL, PROV_RSA_FULL, 0) == true)
  {
    if (CryptGenRandom (hCryptProv, sizeof (val), (BYTE *) &val) == true)
    {
      // all good
    }
    else
    {
      brain_logging (stderr, 0, "CryptGenRandom: %d\n", (int) GetLastError ());

      return val;
    }

    CryptReleaseContext (hCryptProv, 0);
  }
  else
  {
    brain_logging (stderr, 0, "CryptAcquireContext: %d\n", (int) GetLastError ());

    return val;
  }

  #else

  static const char *const urandom = "/dev/urandom";

  HCFILE fp;

  if (hc_fopen (&fp, urandom, "rb") == false)
  {
    brain_logging (stderr, 0, "%s: %s\n", urandom, hc_fopen_strerror ());

    return val;
  }

  if (hc_fread (&val, sizeof (val), 1, &fp) != 1)
  {
    brain_logging (stderr, 0, "%s: %s\n", urandom, strerror (errno));

    hc_fclose (&fp);

    return val;
  }

  hc_fclose (&fp);

  #endif

  return val;
}

// Renders whatever brain_connect returned into the caller's buffer. Windows does not report socket
// failures as errno values, so it needs its own lookup.

static const char *brain_connect_reason (const int rc, char *buf, const size_t buf_sz)
{
  #if defined (_WIN)

  memset (buf, 0, buf_sz);

  FormatMessage (FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, rc, MAKELANGID (LANG_NEUTRAL, SUBLANG_DEFAULT), buf, buf_sz, NULL);

  if (buf[0] == 0) snprintf (buf, buf_sz, "error %d", rc);

  return buf;

  #else

  snprintf (buf, buf_sz, "%s", strerror (rc));

  return buf;

  #endif
}

// Returns 0 when the connection is up, otherwise the errno-style reason it is not. This is only ever
// called by the client, and the client reports through hashcat's own event log, so nothing here logs
// on its own. The timeout has no errno of its own, so it borrows ETIMEDOUT.

int brain_connect (int sockfd, const struct sockaddr *addr, socklen_t addrlen, const int timeout)
{
  #if defined (_WIN)

  if (timeout == 99999999)
  {
    // timeout not support on windows
  }

  if (connect (sockfd, addr, addrlen) == SOCKET_ERROR)
  {
    const int err = WSAGetLastError ();

    return (err == 0) ? ECONNREFUSED : err;
  }

  #else

  const int old_mode = fcntl (sockfd, F_GETFL, 0);

  if (fcntl (sockfd, F_SETFL, old_mode | O_NONBLOCK) == -1) return errno;

  connect (sockfd, addr, addrlen);

  const int rc_select = select_write_timeout (sockfd, timeout);

  if (rc_select == -1) return errno;

  if (rc_select == 0) return ETIMEDOUT;

  int so_error = 0;

  socklen_t len = sizeof (so_error);

  if (getsockopt (sockfd, SOL_SOCKET, SO_ERROR, &so_error, &len) == -1) return errno;

  if (fcntl (sockfd, F_SETFL, old_mode) == -1) return errno;

  if (so_error != 0) return so_error;

  #endif

  return 0;
}

bool brain_send (int sockfd, void *buf, size_t len, int flags, hc_device_param_t *device_param, const status_ctx_t *status_ctx)
{
  char *ptr = (char *) buf;

  ssize_t s_pos;
  ssize_t s_len = len;

  for (s_pos = 0; s_pos < s_len - BRAIN_LINK_CHUNK_SIZE; s_pos += BRAIN_LINK_CHUNK_SIZE)
  {
    if (brain_send_all (sockfd, ptr + s_pos, BRAIN_LINK_CHUNK_SIZE, flags, device_param, status_ctx) == false) return false;

    if (status_ctx) if (status_ctx->run_thread_level1 == false) return false;
  }

  if (brain_send_all (sockfd, ptr + s_pos, s_len - s_pos, flags, device_param, status_ctx) == false) return false;

  if (status_ctx) if (status_ctx->run_thread_level1 == false) return false;

  return true;
}

bool brain_recv (int sockfd, void *buf, size_t len, int flags, hc_device_param_t *device_param, const status_ctx_t *status_ctx)
{
  char *ptr = (char *) buf;

  ssize_t s_pos;
  ssize_t s_len = len;

  for (s_pos = 0; s_pos < s_len - BRAIN_LINK_CHUNK_SIZE; s_pos += BRAIN_LINK_CHUNK_SIZE)
  {
    if (brain_recv_all (sockfd, ptr + s_pos, BRAIN_LINK_CHUNK_SIZE, flags, device_param, status_ctx) == false) return false;

    if (status_ctx) if (status_ctx->run_thread_level1 == false) return false;
  }

  if (brain_recv_all (sockfd, ptr + s_pos, s_len - s_pos, flags, device_param, status_ctx) == false) return false;

  if (status_ctx) if (status_ctx->run_thread_level1 == false) return false;

  return true;
}

// One transfer into the device's speed ring for its direction, which returns what it moved for
// the device's total. A transfer that failed moved nothing, so it adds nothing. The position wraps
// before it reaches LINK_SPEED_COUNT, the size of the ring.

static u64 brain_link_speed_add (link_speed_t *link_speed, const ssize_t nbytes)
{
  const u64 moved = (nbytes > 0) ? (u64) nbytes : 0;

  link_speed->bytes[link_speed->pos] = (ssize_t) moved;

  link_speed->pos++;

  if (link_speed->pos >= LINK_SPEED_COUNT) link_speed->pos = 0;

  return moved;
}

static bool brain_send_all_chunks (int sockfd, void *buf, size_t len, int flags, hc_device_param_t *device_param, const status_ctx_t *status_ctx)
{
  // A caller that wants no accounting passes no device, and every use below is already guarded on it.
  // Reaching through the null pointer for the address alone was still undefined.

  link_speed_t *link_speed = (device_param) ? &device_param->brain_link_send_speed : NULL;

  if (device_param)
  {
    hc_timer_set (&link_speed->timer[link_speed->pos]);
  }

  ssize_t nsend = send (sockfd, buf, len, flags);

  if (device_param)
  {
    device_param->brain_link_send_bytes += brain_link_speed_add (link_speed, nsend);
  }

  if (nsend <= 0) return false;

  if (status_ctx && status_ctx->run_thread_level1 == false) return false;

  while (nsend < (ssize_t) len)
  {
    char *buf_new = (char *) buf;

    if (device_param)
    {
      hc_timer_set (&link_speed->timer[link_speed->pos]);
    }

    ssize_t nsend_new = send (sockfd, buf_new + nsend, len - nsend, flags);

    if (device_param)
    {
      device_param->brain_link_send_bytes += brain_link_speed_add (link_speed, nsend_new);
    }

    if (nsend_new <= 0) return false;

    if (status_ctx && status_ctx->run_thread_level1 == false) break;

    nsend += nsend_new;
  }

  return true;
}

// A device counts as sending or receiving while a transfer runs and not after it, however the
// transfer ends, so the status screen does not go on reporting a device as sending to a brain it
// has lost.

bool brain_send_all (int sockfd, void *buf, size_t len, int flags, hc_device_param_t *device_param, const status_ctx_t *status_ctx)
{
  if (device_param) device_param->brain_link_send_active = true;

  const bool sent = brain_send_all_chunks (sockfd, buf, len, flags, device_param, status_ctx);

  if (device_param) device_param->brain_link_send_active = false;

  return sent;
}

static bool brain_recv_all_chunks (int sockfd, void *buf, size_t len, int flags, hc_device_param_t *device_param, const status_ctx_t *status_ctx)
{
  link_speed_t *link_speed = (device_param) ? &device_param->brain_link_recv_speed : NULL;

  if (device_param)
  {
    hc_timer_set (&link_speed->timer[link_speed->pos]);
  }

  ssize_t nrecv = recv (sockfd, buf, len, flags);

  if (device_param)
  {
    device_param->brain_link_recv_bytes += brain_link_speed_add (link_speed, nrecv);
  }

  if (nrecv <= 0) return false;

  if (status_ctx && status_ctx->run_thread_level1 == false) return false;

  while (nrecv < (ssize_t) len)
  {
    char *buf_new = (char *) buf;

    if (device_param)
    {
      hc_timer_set (&link_speed->timer[link_speed->pos]);
    }

    ssize_t nrecv_new = recv (sockfd, buf_new + nrecv, len - nrecv, flags);

    if (device_param)
    {
      device_param->brain_link_recv_bytes += brain_link_speed_add (link_speed, nrecv_new);
    }

    if (nrecv_new <= 0) return false;

    if (status_ctx && status_ctx->run_thread_level1 == false) break;

    nrecv += nrecv_new;
  }

  return true;
}

bool brain_recv_all (int sockfd, void *buf, size_t len, int flags, hc_device_param_t *device_param, const status_ctx_t *status_ctx)
{
  if (device_param) device_param->brain_link_recv_active = true;

  const bool received = brain_recv_all_chunks (sockfd, buf, len, flags, device_param, status_ctx);

  if (device_param) device_param->brain_link_recv_active = false;

  return received;
}

// A failed brain link is retried on every batch, so reporting every attempt buries the terminal in
// hundreds of identical lines. This reports the first failure of an outage and then stays quiet
// until the link comes back up. It goes through hashcat's event log, not brain_logging: that one
// writes the brain SERVER's timestamped format straight to stderr, which is wrong for a client and
// never reaches the session log.

// A socket is closed in any process hashcat starts, for the reason HC_O_NOINHERIT gives in
// filehandling.c: the Python bridge runs one interpreter per CPU thread, and a brain client's socket is
// hashcat's conversation with the server, not theirs. SOCK_CLOEXEC would do it in the socket () call but
// does not exist on macOS, so the flag is set afterwards.

static void sock_no_inherit (MAYBE_UNUSED const int fd)
{
  #if defined (_WIN)
  SetHandleInformation ((HANDLE) (intptr_t) fd, HANDLE_FLAG_INHERIT, 0);
  #else
  fcntl (fd, F_SETFD, FD_CLOEXEC);
  #endif
}

// Winsock sockets are not file descriptors, so close () leaves them open on Windows

static void sock_close (const int fd)
{
  #if defined (_WIN)
  closesocket (fd);
  #else
  close (fd);
  #endif
}

// A write to a socket whose peer has closed its end raises SIGPIPE, and the default action for that
// signal ends the whole process. One conversation going away must not take hashcat with it, so every
// send below passes SEND_FLAGS, which is MSG_NOSIGNAL where the platform has it. macOS and the BSDs
// have no such send flag and carry SO_NOSIGPIPE instead. This sets it once per socket, so it also
// covers a send site that forgets the flag.

static void sock_no_sigpipe (MAYBE_UNUSED const int fd)
{
  #if defined (SO_NOSIGPIPE)
  const int one = 1;

  setsockopt (fd, SOL_SOCKET, SO_NOSIGPIPE, (const char *) &one, sizeof (one));
  #endif
}

static void brain_client_report (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const char *format, ...)
{
  if (device_param->brain_link_reported == true) return;

  device_param->brain_link_reported = true;

  char buf[HCBUFSIZ_TINY];

  va_list ap;

  va_start (ap, format);

  vsnprintf (buf, sizeof (buf), format, ap);

  va_end (ap);

  event_log_error (hashcat_ctx, "%s", buf);
}

bool brain_client_connect (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, brain_link_t *link, const status_ctx_t *status_ctx, const char *host, const int port, const char *password, u32 brain_session, u32 brain_attack, i64 passwords_max, u64 *highest)
{
  // The link holds no descriptor until the handshake is through, and every failure below closes the
  // socket and leaves it that way. So a caller that carries on after a refusal cannot send over a
  // closed descriptor, and one that disconnects does not close it a second time.

  link->client_fd = -1;

  // The byte totals and the speed rings are not cleared: a device holds one link per pipeline slot,
  // the second opens once a batch needs it, and clearing there would throw away what the run had
  // already transferred over the first.

  const int brain_link_client_fd = socket (AF_INET, SOCK_STREAM, 0);

  if (brain_link_client_fd == -1)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: socket: %s", (host == NULL) ? "127.0.0.1" : host, port, strerror (errno));

    return false;
  }

  sock_no_inherit (brain_link_client_fd);
  sock_no_sigpipe (brain_link_client_fd);

  #if defined (__linux__)
  const int one = 1;

  if (setsockopt (brain_link_client_fd, SOL_TCP, TCP_NODELAY, &one, sizeof (one)) == -1)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: setsockopt: %s", (host == NULL) ? "127.0.0.1" : host, port, strerror (errno));

    sock_close (brain_link_client_fd);

    return false;
  }
  #else

  #endif

  struct addrinfo hints;

  memset (&hints, 0, sizeof (hints));

  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;

  char port_str[8];

  memset (port_str, 0, sizeof (port_str));

  snprintf (port_str, sizeof (port_str), "%i", port);

  const char *host_real = (host == NULL) ? "127.0.0.1" : host;

  bool connected = false;

  int rc_connect = ECONNREFUSED;

  struct addrinfo *address_info;

  const int rc_getaddrinfo = getaddrinfo (host_real, port_str, &hints, &address_info);

  if (rc_getaddrinfo == 0)
  {
    struct addrinfo *address_info_ptr;

    for (address_info_ptr = address_info; address_info_ptr != NULL; address_info_ptr = address_info_ptr->ai_next)
    {
      rc_connect = brain_connect (brain_link_client_fd, address_info_ptr->ai_addr, address_info_ptr->ai_addrlen, BRAIN_CLIENT_CONNECT_TIMEOUT);

      if (rc_connect == 0)
      {
        connected = true;

        break;
      }
    }

    freeaddrinfo (address_info);
  }
  else
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: %s", host_real, port, gai_strerror (rc_getaddrinfo));

    sock_close (brain_link_client_fd);

    return false;
  }

  if (connected == false)
  {
    char reason[256];

    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d is not reachable: %s", host_real, port, brain_connect_reason (rc_connect, reason, sizeof (reason)));

    sock_close (brain_link_client_fd);

    return false;
  }

  u32 brain_link_version = BRAIN_LINK_VERSION_CUR;

  if (brain_send (brain_link_client_fd, &brain_link_version, sizeof (brain_link_version), SEND_FLAGS, NULL, NULL) == false)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: send: %s", host_real, port, strerror (errno));

    sock_close (brain_link_client_fd);

    return false;
  }

  u32 brain_link_version_ok = 0;

  if (brain_recv (brain_link_client_fd, &brain_link_version_ok, sizeof (brain_link_version_ok), 0, NULL, NULL) == false)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: receive: %s", host_real, port, strerror (errno));

    sock_close (brain_link_client_fd);

    return false;
  }

  if (brain_link_version_ok == 0)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d rejected our link version %u", host_real, port, BRAIN_LINK_VERSION_CUR);

    sock_close (brain_link_client_fd);

    return false;
  }

  u32 challenge = 0;

  if (brain_recv (brain_link_client_fd, &challenge, sizeof (challenge), 0, NULL, NULL) == false)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: receive: %s", host_real, port, strerror (errno));

    sock_close (brain_link_client_fd);

    return false;
  }

  u64 response = brain_auth_hash (challenge, password, strlen (password));

  if (brain_send (brain_link_client_fd, &response, sizeof (response), SEND_FLAGS, NULL, NULL) == false)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: send: %s", host_real, port, strerror (errno));

    sock_close (brain_link_client_fd);

    return false;
  }

  u32 password_ok = 0;

  if (brain_recv (brain_link_client_fd, &password_ok, sizeof (password_ok), 0, NULL, NULL) == false)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: receive: %s", host_real, port, strerror (errno));

    sock_close (brain_link_client_fd);

    return false;
  }

  if (password_ok == 0)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d rejected the password", host_real, port);

    sock_close (brain_link_client_fd);

    return false;
  }

  if (brain_send (brain_link_client_fd, &brain_session, sizeof (brain_session), SEND_FLAGS, device_param, status_ctx) == false)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: send: %s", host_real, port, strerror (errno));

    sock_close (brain_link_client_fd);

    return false;
  }

  if (brain_send (brain_link_client_fd, &brain_attack, sizeof (brain_attack), SEND_FLAGS, device_param, status_ctx) == false)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: send: %s", host_real, port, strerror (errno));

    sock_close (brain_link_client_fd);

    return false;
  }

  if (brain_send (brain_link_client_fd, &passwords_max, sizeof (passwords_max), SEND_FLAGS, device_param, status_ctx) == false)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: send: %s", host_real, port, strerror (errno));

    sock_close (brain_link_client_fd);

    return false;
  }

  if (brain_recv (brain_link_client_fd, highest, sizeof (u64), 0, NULL, NULL) == false)
  {
    brain_client_report (hashcat_ctx, device_param, "Brain server %s port %d: receive: %s", host_real, port, strerror (errno));

    sock_close (brain_link_client_fd);

    return false;
  }

  link->client_fd = brain_link_client_fd;

  // the link is up, so a later outage is a new one and deserves its own message

  device_param->brain_link_reported = false;

  return true;
}

void brain_client_disconnect (brain_link_t *link)
{
  if (link->client_fd > 2)
  {
    sock_close (link->client_fd);
  }

  link->client_fd = -1;
}

bool brain_client_reserve (hc_device_param_t *device_param, const brain_link_t *link, const status_ctx_t *status_ctx, u64 words_off, u64 work, u64 *overlap)
{
  // Nothing is reserved until the reply has been read and checked, so a caller that carries on after
  // a failure skips nothing. A partial read would otherwise leave whatever arrived in there.

  *overlap = 0;

  const int brain_link_client_fd = link->client_fd;

  if (brain_link_client_fd == -1) return false;

  u8 operation = BRAIN_OPERATION_ATTACK_RESERVE;

  if (brain_send (brain_link_client_fd, &operation, sizeof (operation), SEND_FLAGS, device_param, status_ctx) == false) return false;
  if (brain_send (brain_link_client_fd, &words_off, sizeof (words_off), SEND_FLAGS, device_param, status_ctx) == false) return false;
  if (brain_send (brain_link_client_fd, &work,           sizeof (work), SEND_FLAGS, device_param, status_ctx) == false) return false;

  u64 reply = 0;

  if (brain_recv (brain_link_client_fd, &reply, sizeof (reply), 0, device_param, status_ctx) == false) return false;

  // The overlap is the leading part of the range we asked for that the server has already covered,
  // so it can never be longer than the range. A larger one wraps the work count in every caller: the
  // mask dispatcher hands that count to the device as its work item count and the launch reads far
  // outside the buffers it was given. The reply is refused like any other dead link, and the chunk
  // is then tested with no dedup rather than not at all.

  if (reply > work) return false;

  *overlap = reply;

  return true;
}

bool brain_client_commit (hc_device_param_t *device_param, const brain_link_t *link, const status_ctx_t *status_ctx)
{
  if (device_param->pws_cnt == 0) return true;

  const int brain_link_client_fd = link->client_fd;

  if (brain_link_client_fd == -1) return false;

  u8 operation = BRAIN_OPERATION_COMMIT;

  // No device, so the one byte below is not counted and the link accounting is left to the thread
  // that does the rest of the talking. This is the only client call the launch thread makes, and
  // everything else on this link goes over it from the producer thread, see brain_link_t.

  if (brain_send (brain_link_client_fd, &operation, sizeof (operation), SEND_FLAGS, NULL, status_ctx) == false) return false;

  return true;
}

bool brain_client_lookup (hc_device_param_t *device_param, const brain_link_t *link, const status_ctx_t *status_ctx)
{
  if (device_param->pws_pre_cnt == 0) return true;

  const int brain_link_client_fd = link->client_fd;

  if (brain_link_client_fd == -1) return false;

  char *recvbuf = (char *) device_param->brain_link_in_buf;
  char *sendbuf = (char *) device_param->brain_link_out_buf;

  int in_size  = 0;
  int out_size = device_param->pws_pre_cnt * BRAIN_HASH_SIZE;

  u8 operation = BRAIN_OPERATION_HASH_LOOKUP;

  if (brain_send (brain_link_client_fd, &operation, sizeof (operation), SEND_FLAGS, device_param, status_ctx) == false) return false;
  if (brain_send (brain_link_client_fd, &out_size,   sizeof (out_size), SEND_FLAGS, device_param, status_ctx) == false) return false;
  if (brain_send (brain_link_client_fd, sendbuf,              out_size, SEND_FLAGS, device_param, status_ctx) == false) return false;

  if (brain_recv (brain_link_client_fd, &in_size,     sizeof (in_size),          0, device_param, status_ctx) == false) return false;

  // the same signed length, in the direction where the server is the one sending it

  if (in_size <= 0) return false;

  if (in_size > (int) device_param->size_brain_link_in) return false;

  // one verdict for each candidate sent, because the caller reads one for each

  if (in_size != (int) device_param->pws_pre_cnt) return false;

  if (brain_recv (brain_link_client_fd, recvbuf,      (size_t) in_size,          0, device_param, status_ctx) == false) return false;

  return true;
}

void brain_client_generate_hash (u64 *hash, const char *line_buf, const size_t line_len)
{
  const u64 seed = 0;

  hash[0] = paw64 (line_buf, line_len, seed);
}

// Which shard a hash belongs to. The sort order compares hash[1] first, so taking the top bits of
// that word keeps the shards in sort order: shard 0 holds the smallest hashes, and a sorted array
// walks the shards in turn without ever going back.

u32 brain_server_shard_idx (const u32 *hash)
{
  const u32 shard_idx = hash[1] >> (32 - BRAIN_SERVER_SHARD_BITS);

  return shard_idx;
}

// Reserves an address range without asking for any memory to back it. On POSIX an anonymous mapping
// is already demand zero, so a page costs nothing until it is written and there is nothing further
// to do. Windows separates the two, so the range is only reserved here and committed below.

void *brain_server_arena_reserve (const u64 size)
{
  #if defined (_WIN)

  void *buf = VirtualAlloc (NULL, size, MEM_RESERVE, PAGE_NOACCESS);

  return buf;

  #else

  #ifndef MAP_NORESERVE
  #define MAP_NORESERVE 0
  #endif

  void *buf = mmap (NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);

  if (buf == MAP_FAILED) return NULL;

  return buf;

  #endif
}

void brain_server_arena_release (void *buf, const u64 size)
{
  if (buf == NULL) return;

  #if defined (_WIN)

  (void) size;

  VirtualFree (buf, 0, MEM_RELEASE);

  #else

  munmap (buf, size);

  #endif
}

// Makes room for `need` entries in a buffer that already owns its address range. Nothing moves and
// nothing is copied, so a shard growing never disturbs the shard next to it. The ceiling is the only
// thing that can fail, and it is per shard rather than shared, which is the price of not reallocating.

bool brain_server_shard_commit (brain_server_hash_long_t *buf, i64 *alloc, const i64 need, const i64 ceiling)
{
  if (need <= *alloc) return true;

  if (need > ceiling) return false;

  i64 new_alloc = *alloc;

  while (new_alloc < need) new_alloc += (new_alloc / 8) + BRAIN_SERVER_COMMIT_STEP;

  new_alloc = MIN (new_alloc, ceiling);

  #if defined (_WIN)

  if (VirtualAlloc (buf, new_alloc * sizeof (brain_server_hash_long_t), MEM_COMMIT, PAGE_READWRITE) == NULL) return false;

  #else

  (void) buf;

  #endif

  *alloc = new_alloc;

  return true;
}

// Merges the sorted src into the sorted dst, dropping duplicates, and returns the new dst count.
// dst must already hold room for dst_cnt + src_cnt.
//
// It runs backwards so that dst can be its own destination. The write index starts above the read
// index and the two never cross, so no second buffer is needed. Duplicates leave a gap at the front
// which is closed at the end.

i64 brain_server_merge_sorted (brain_server_hash_long_t *dst, const i64 dst_cnt, const brain_server_hash_long_t *src, const i64 src_cnt)
{
  if (src_cnt == 0) return dst_cnt;

  if (dst_cnt == 0)
  {
    for (i64 idx = 0; idx < src_cnt; idx++)
    {
      dst[idx].hash[0] = src[idx].hash[0];
      dst[idx].hash[1] = src[idx].hash[1];
    }

    return src_cnt;
  }

  const i64 cnt_total = dst_cnt + src_cnt;

  i64 dst_left = dst_cnt - 1;
  i64 src_left = src_cnt - 1;
  i64 dupes    = 0;

  for (i64 idx = cnt_total - 1; idx >= dupes; idx--)
  {
    int rc = 0;

    if ((dst_left >= 0) && (src_left >= 0))
    {
      rc = brain_server_sort_hash (dst[dst_left].hash, src[src_left].hash);
    }
    else if (dst_left >= 0)
    {
      rc = 1;
    }
    else
    {
      rc = -1;
    }

    brain_server_hash_long_t *next = &dst[idx];

    if (rc == -1)
    {
      next->hash[0] = src[src_left].hash[0];
      next->hash[1] = src[src_left].hash[1];

      src_left--;
    }
    else if (rc == 1)
    {
      next->hash[0] = dst[dst_left].hash[0];
      next->hash[1] = dst[dst_left].hash[1];

      dst_left--;
    }
    else
    {
      next->hash[0] = dst[dst_left].hash[0];
      next->hash[1] = dst[dst_left].hash[1];

      src_left--;
      dst_left--;

      dupes++;
    }
  }

  const i64 new_cnt = cnt_total - dupes;

  if (dupes)
  {
    for (i64 idx = 0; idx < new_cnt; idx++)
    {
      dst[idx].hash[0] = dst[dupes + idx].hash[0];
      dst[idx].hash[1] = dst[dupes + idx].hash[1];
    }
  }

  return new_cnt;
}

// Folds a shard's overflow into its main array. This is the only operation whose cost is the size of
// the shard, and the overflow threshold is what decides how rarely it runs.
//
// The caller holds the shard mutex.

bool brain_server_shard_compact (brain_server_db_shard_t *shard)
{
  if (shard->over_cnt == 0) return true;

  if (brain_server_shard_commit (shard->long_buf, &shard->long_alloc, shard->long_cnt + shard->over_cnt, BRAIN_SERVER_SHARD_ENTRIES) == false) return false;

  shard->long_cnt = brain_server_merge_sorted (shard->long_buf, shard->long_cnt, shard->over_buf, shard->over_cnt);

  shard->over_cnt = 0;

  return true;
}

// How large this shard lets its overflow grow before folding it in.

i64 brain_server_shard_overflow_max (const brain_server_db_shard_t *shard)
{
  i64 over_max = shard->long_cnt / BRAIN_SERVER_OVERFLOW_DIV;

  over_max = MAX (over_max, BRAIN_SERVER_OVERFLOW_MIN);
  over_max = MIN (over_max, BRAIN_SERVER_OVERFLOW_MAX);

  return over_max;
}

// Adds a sorted run of hashes, all belonging to one shard, to that shard's overflow.

bool brain_server_shard_add (brain_server_db_shard_t *shard, const brain_server_hash_long_t *src, const i64 src_cnt)
{
  // A run at least as large as the overflow goes straight into the main array. Sending it through
  // the overflow would only merge it twice, and it is what would otherwise decide how large the
  // overflow has to be.

  const i64 over_max = brain_server_shard_overflow_max (shard);

  if (src_cnt >= over_max)
  {
    if (brain_server_shard_compact (shard) == false) return false;

    if (brain_server_shard_commit (shard->long_buf, &shard->long_alloc, shard->long_cnt + src_cnt, BRAIN_SERVER_SHARD_ENTRIES) == false) return false;

    shard->long_cnt = brain_server_merge_sorted (shard->long_buf, shard->long_cnt, src, src_cnt);

    return true;
  }

  if (brain_server_shard_commit (shard->over_buf, &shard->over_alloc, shard->over_cnt + src_cnt, BRAIN_SERVER_OVER_ENTRIES) == false) return false;

  shard->over_cnt = brain_server_merge_sorted (shard->over_buf, shard->over_cnt, src, src_cnt);

  if (shard->over_cnt < over_max) return true;

  const bool rc = brain_server_shard_compact (shard);

  return rc;
}

// Whether a hash is already known to the shard. The caller holds the shard mutex.

bool brain_server_shard_find (const brain_server_db_shard_t *shard, const u32 *hash)
{
  if (brain_server_find_hash_long (hash, shard->long_buf, shard->long_cnt) != -1) return true;
  if (brain_server_find_hash_long (hash, shard->over_buf, shard->over_cnt) != -1) return true;

  return false;
}

void brain_server_db_hash_init (brain_server_db_hash_t *brain_server_db_hash, const u32 brain_session)
{
  brain_server_db_hash->brain_session = brain_session;
  brain_server_db_hash->write_hashes  = false;

  brain_server_db_hash->shard_buf = (brain_server_db_shard_t *) hccalloc (BRAIN_SERVER_SHARD_CNT, sizeof (brain_server_db_shard_t));

  if (brain_server_db_hash->shard_buf == NULL) return;

  // One reservation for every shard's main array and one for every shard's overflow, each shard
  // taking a fixed slice. Two mappings for the whole session rather than two thousand, which keeps
  // the kernel's mapping count where it was.

  const u64 long_size = (u64) BRAIN_SERVER_SHARD_CNT * (u64) BRAIN_SERVER_SHARD_ENTRIES * sizeof (brain_server_hash_long_t);
  const u64 over_size = (u64) BRAIN_SERVER_SHARD_CNT * (u64) BRAIN_SERVER_OVER_ENTRIES  * sizeof (brain_server_hash_long_t);

  brain_server_db_hash->long_arena = brain_server_arena_reserve (long_size);
  brain_server_db_hash->over_arena = brain_server_arena_reserve (over_size);

  if ((brain_server_db_hash->long_arena == NULL) || (brain_server_db_hash->over_arena == NULL))
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    return;
  }

  brain_server_hash_long_t *long_base = (brain_server_hash_long_t *) brain_server_db_hash->long_arena;
  brain_server_hash_long_t *over_base = (brain_server_hash_long_t *) brain_server_db_hash->over_arena;

  for (int shard_idx = 0; shard_idx < BRAIN_SERVER_SHARD_CNT; shard_idx++)
  {
    brain_server_db_shard_t *shard = &brain_server_db_hash->shard_buf[shard_idx];

    shard->long_buf = long_base + ((i64) shard_idx * BRAIN_SERVER_SHARD_ENTRIES);
    shard->over_buf = over_base + ((i64) shard_idx * BRAIN_SERVER_OVER_ENTRIES);

    hc_thread_mutex_init (shard->mux);
  }
}

// Total entries across every shard. Only used for the status line, so it is read without taking the
// shard mutexes: a count that is a few entries stale in a log message is not worth the contention.

i64 brain_server_db_hash_cnt (brain_server_db_hash_t *brain_server_db_hash)
{
  i64 cnt = 0;

  for (int shard_idx = 0; shard_idx < BRAIN_SERVER_SHARD_CNT; shard_idx++)
  {
    const brain_server_db_shard_t *shard = &brain_server_db_hash->shard_buf[shard_idx];

    cnt += shard->long_cnt + shard->over_cnt;
  }

  return cnt;
}

void brain_server_db_hash_free (brain_server_db_hash_t *brain_server_db_hash)
{
  if (brain_server_db_hash->shard_buf)
  {
    for (int shard_idx = 0; shard_idx < BRAIN_SERVER_SHARD_CNT; shard_idx++)
    {
      hc_thread_mutex_delete (brain_server_db_hash->shard_buf[shard_idx].mux);
    }

    hcfree (brain_server_db_hash->shard_buf);
  }

  const u64 long_size = (u64) BRAIN_SERVER_SHARD_CNT * (u64) BRAIN_SERVER_SHARD_ENTRIES * sizeof (brain_server_hash_long_t);
  const u64 over_size = (u64) BRAIN_SERVER_SHARD_CNT * (u64) BRAIN_SERVER_OVER_ENTRIES  * sizeof (brain_server_hash_long_t);

  brain_server_arena_release (brain_server_db_hash->long_arena, long_size);
  brain_server_arena_release (brain_server_db_hash->over_arena, over_size);

  brain_server_db_hash->long_arena    = NULL;
  brain_server_db_hash->over_arena    = NULL;
  brain_server_db_hash->shard_buf     = NULL;
  brain_server_db_hash->write_hashes  = false;
  brain_server_db_hash->brain_session = 0;
}

void brain_server_db_attack_init (brain_server_db_attack_t *brain_server_db_attack, const u32 brain_attack)
{
  brain_server_db_attack->brain_attack = brain_attack;

  brain_server_db_attack->ab            = 0;
  brain_server_db_attack->short_cnt     = 0;
  brain_server_db_attack->short_buf     = NULL;
  brain_server_db_attack->short_alloc   = 0;
  brain_server_db_attack->long_cnt      = 0;
  brain_server_db_attack->long_buf      = NULL;
  brain_server_db_attack->long_alloc    = 0;
  brain_server_db_attack->write_attacks = false;

  hc_thread_mutex_init (brain_server_db_attack->mux_ar);
  hc_thread_mutex_init (brain_server_db_attack->mux_ag);
}

bool brain_server_db_attack_realloc (brain_server_db_attack_t *brain_server_db_attack, const i64 new_long_cnt, const i64 new_short_cnt)
{
  if ((brain_server_db_attack->long_cnt + new_long_cnt) > brain_server_db_attack->long_alloc)
  {
    const i64 realloc_size_total = (i64) mydivc64 ((const u64) new_long_cnt, (const u64) BRAIN_SERVER_REALLOC_ATTACK_SIZE) * BRAIN_SERVER_REALLOC_ATTACK_SIZE;

    brain_server_attack_long_t *long_buf = (brain_server_attack_long_t *) hcrealloc (brain_server_db_attack->long_buf, brain_server_db_attack->long_alloc * sizeof (brain_server_attack_long_t), realloc_size_total * sizeof (brain_server_attack_long_t));

    if (long_buf == NULL) return false;

    brain_server_db_attack->long_buf    = long_buf;
    brain_server_db_attack->long_alloc += realloc_size_total;
  }

  if ((brain_server_db_attack->short_cnt + new_short_cnt) > brain_server_db_attack->short_alloc)
  {
    const i64 realloc_size_total = (i64) mydivc64 ((const u64) new_short_cnt, (const u64) BRAIN_SERVER_REALLOC_ATTACK_SIZE) * BRAIN_SERVER_REALLOC_ATTACK_SIZE;

    brain_server_attack_short_t *short_buf = (brain_server_attack_short_t *) hcrealloc (brain_server_db_attack->short_buf, brain_server_db_attack->short_alloc * sizeof (brain_server_attack_short_t), realloc_size_total * sizeof (brain_server_attack_short_t));

    if (short_buf == NULL) return false;

    brain_server_db_attack->short_buf    = short_buf;
    brain_server_db_attack->short_alloc += realloc_size_total;
  }

  return true;
}

void brain_server_db_attack_free (brain_server_db_attack_t *brain_server_db_attack)
{
  hc_thread_mutex_delete (brain_server_db_attack->mux_ag);
  hc_thread_mutex_delete (brain_server_db_attack->mux_ar);

  hcfree (brain_server_db_attack->long_buf);
  hcfree (brain_server_db_attack->short_buf);

  brain_server_db_attack->ab            = 0;
  brain_server_db_attack->long_cnt      = 0;
  brain_server_db_attack->long_buf      = NULL;
  brain_server_db_attack->long_alloc    = 0;
  brain_server_db_attack->short_cnt     = 0;
  brain_server_db_attack->short_buf     = NULL;
  brain_server_db_attack->short_alloc   = 0;
  brain_server_db_attack->brain_attack  = 0;
  brain_server_db_attack->write_attacks = false;
}

u64 brain_server_highest_attack (const brain_server_db_attack_t *buf)
{
  const brain_server_attack_long_t  *long_buf  = buf->long_buf;
  const brain_server_attack_short_t *short_buf = buf->short_buf;

  const u64 long_cnt  = buf->long_cnt;
  const u64 short_cnt = buf->short_cnt;

  u64 highest_long  = brain_server_highest_attack_long  (long_buf,  long_cnt,  0);
  u64 highest_short = brain_server_highest_attack_short (short_buf, short_cnt, 0);

  u64 highest = MAX (highest_long, highest_short);

  highest_long  = brain_server_highest_attack_long  (long_buf,  long_cnt,  highest);
  highest_short = brain_server_highest_attack_short (short_buf, short_cnt, highest);

  highest = MAX (highest_long, highest_short);

  return highest;
}

u64 brain_server_highest_attack_long (const brain_server_attack_long_t *buf, const i64 cnt, const u64 start)
{
  u64 highest = start;

  for (i64 idx = 0; idx < cnt; idx++)
  {
    const u64 offset = buf[idx].offset;
    const u64 length = buf[idx].length;

    if (offset > highest) break;

    const u64 next = offset + length;

    highest = MAX (highest, next);
  }

  return highest;
}

u64 brain_server_highest_attack_short (const brain_server_attack_short_t *buf, const i64 cnt, const u64 start)
{
  u64 highest = start;

  for (i64 idx = 0; idx < cnt; idx++)
  {
    const u64 offset = buf[idx].offset;
    const u64 length = buf[idx].length;

    if (offset > highest) break;

    const u64 next = offset + length;

    highest = MAX (highest, next);
  }

  return highest;
}

u64 brain_server_find_attack_long (const brain_server_attack_long_t *buf, const i64 cnt, const u64 offset, const u64 length)
{
  const u64 end = offset + length;

  u64 overlap = 0;

  for (i64 idx = 0; idx < cnt; idx++)
  {
    const u64 element_length = buf[idx].length;

    if (element_length == 0) continue;

    const u64 element_start = buf[idx].offset;
    const u64 element_end   = element_start + element_length;

    const u64 start = offset + overlap;

    if (element_start > start) break; // we can't ever do it since this list is sorted

    if (element_end > start)
    {
      const u64 limited_end = MIN (end, element_end);

      overlap += limited_end - start;

      if (overlap == length) break;
    }
  }

  return overlap;
}

u64 brain_server_find_attack_short (const brain_server_attack_short_t *buf, const i64 cnt, const u64 offset, const u64 length)
{
  const u64 end = offset + length;

  u64 overlap = 0;

  for (i64 idx = 0; idx < cnt; idx++)
  {
    const u64 element_length = buf[idx].length;

    if (element_length == 0) continue;

    const u64 element_start = buf[idx].offset;
    const u64 element_end   = element_start + element_length;

    const u64 start = offset + overlap;

    if (element_start > start) break; // we can't ever do it since this list is sorted

    if (element_end > start)
    {
      const u64 limited_end = MIN (end, element_end);

      overlap += limited_end - start;

      if (overlap == length) break;
    }
  }

  return overlap;
}

int brain_server_sort_db_hash (const void *v1, const void *v2)
{
  const brain_server_db_hash_t *d1 = (const brain_server_db_hash_t *) v1;
  const brain_server_db_hash_t *d2 = (const brain_server_db_hash_t *) v2;

  if (d1->brain_session > d2->brain_session) return  1;
  if (d1->brain_session < d2->brain_session) return -1;

  return 0;
}

int brain_server_sort_db_attack (const void *v1, const void *v2)
{
  const brain_server_db_attack_t *d1 = (const brain_server_db_attack_t *) v1;
  const brain_server_db_attack_t *d2 = (const brain_server_db_attack_t *) v2;

  if (d1->brain_attack > d2->brain_attack) return  1;
  if (d1->brain_attack < d2->brain_attack) return -1;

  return 0;
}

int brain_server_sort_hash (const void *v1, const void *v2)
{
  const u32 *d1 = (const u32 *) v1;
  const u32 *d2 = (const u32 *) v2;

  if (d1[1] > d2[1]) return  1;
  if (d1[1] < d2[1]) return -1;
  if (d1[0] > d2[0]) return  1;
  if (d1[0] < d2[0]) return -1;

  return 0;
}

int brain_server_sort_attack_long (const void *v1, const void *v2)
{
  const brain_server_attack_long_t *d1 = (const brain_server_attack_long_t *) v1;
  const brain_server_attack_long_t *d2 = (const brain_server_attack_long_t *) v2;

  if (d1->offset > d2->offset) return  1;
  if (d1->offset < d2->offset) return -1;

  return 0;
}

int brain_server_sort_attack_short (const void *v1, const void *v2)
{
  const brain_server_attack_short_t *d1 = (const brain_server_attack_short_t *) v1;
  const brain_server_attack_short_t *d2 = (const brain_server_attack_short_t *) v2;

  if (d1->offset > d2->offset) return  1;
  if (d1->offset < d2->offset) return -1;

  return 0;
}

int brain_server_sort_hash_long (const void *v1, const void *v2)
{
  const brain_server_hash_long_t *d1 = (const brain_server_hash_long_t *) v1;
  const brain_server_hash_long_t *d2 = (const brain_server_hash_long_t *) v2;

  return brain_server_sort_hash (d1->hash, d2->hash);
}

int brain_server_sort_hash_unique (const void *v1, const void *v2)
{
  const brain_server_hash_unique_t *d1 = (const brain_server_hash_unique_t *) v1;
  const brain_server_hash_unique_t *d2 = (const brain_server_hash_unique_t *) v2;

  return brain_server_sort_hash (d1->hash, d2->hash);
}

bool brain_server_read_hash_dumps (brain_server_dbs_t *brain_server_dbs, const char *path)
{
  brain_server_dbs->hash_cnt = 0;

  /* temporary disabled due to https://github.com/hashcat/hashcat/issues/2379
  if (chdir (path) == -1)
  {
    brain_logging (stderr, 0, "%s: %s\n", path, strerror (errno));

    return false;
  }
  */

  DIR *dirp = opendir (path);

  if (dirp == NULL)
  {
    brain_logging (stderr, 0, "%s: %s\n", path, strerror (errno));

    return false;
  }

  struct dirent *entry;

  while ((entry = readdir (dirp)) != NULL)
  {
    char *file = entry->d_name;

    const size_t len = strlen (file);

    if (len != 19) continue;

    if (file[ 0] != 'b') continue;
    if (file[ 1] != 'r') continue;
    if (file[ 2] != 'a') continue;
    if (file[ 3] != 'i') continue;
    if (file[ 4] != 'n') continue;
    if (file[ 5] != '.') continue;

    if (file[14] != '.') continue;
    if (file[15] != 'l') continue;
    if (file[16] != 'd') continue;
    if (file[17] != 'm') continue;
    if (file[18] != 'p') continue;

    const u32 brain_session = byte_swap_32 (hex_to_u32 ((const u8 *) file + 6));

    // hash_buf holds BRAIN_SERVER_SESSIONS_MAX entries and the loop that fills it from the dump
    // directory was not bounded, unlike the one a connecting client goes through

    if (brain_server_dbs->hash_cnt >= BRAIN_SERVER_SESSIONS_MAX)
    {
      brain_logging (stderr, 0, "More than %d session dumps found, the rest are ignored\n", BRAIN_SERVER_SESSIONS_MAX);

      break;
    }

    brain_server_db_hash_t *brain_server_db_hash = &brain_server_dbs->hash_buf[brain_server_dbs->hash_cnt];

    brain_server_db_hash_init (brain_server_db_hash, brain_session);

    // readdir () gives the name alone, and the directory is not necessarily the current one

    char file_path[HCBUFSIZ_TINY];

    snprintf (file_path, sizeof (file_path), "%s/%s", path, file);

    if (brain_server_read_hash_dump (brain_server_db_hash, file_path) == false) continue;

    brain_server_dbs->hash_cnt++;
  }

  closedir (dirp);

  return true;
}

bool brain_server_write_hash_dumps (brain_server_dbs_t *brain_server_dbs, const char *path)
{
  for (i64 idx = 0; idx < brain_server_dbs->hash_cnt; idx++)
  {
    brain_server_db_hash_t *brain_server_db_hash = &brain_server_dbs->hash_buf[idx];

    char file[HCBUFSIZ_TINY];

    memset (file, 0, sizeof (file));

    snprintf (file, sizeof (file), "%s/brain.%08x.ldmp", path, brain_server_db_hash->brain_session);

    // No session-wide lock. The write takes and drops one shard mutex at a time, so a client waits
    // for one shard rather than for the whole file.

    brain_server_write_hash_dump (brain_server_db_hash, file);
  }

  return true;
}

bool brain_server_read_hash_dump (brain_server_db_hash_t *brain_server_db_hash, const char *file)
{
  hc_timer_t timer_dump;

  hc_timer_set (&timer_dump);

  // read from file

  struct stat sb;

  memset (&sb, 0, sizeof (struct stat));

  if (stat (file, &sb) == -1)
  {
    brain_logging (stderr, 0, "%s: %s\n", file, strerror (errno));

    return false;
  }

  HCFILE fp;

  if (hc_fopen (&fp, file, "rb") == false)
  {
    brain_logging (stderr, 0, "%s: %s\n", file, hc_fopen_strerror ());

    return false;
  }

  const i64 temp_cnt = (i64) ((u64) sb.st_size / sizeof (brain_server_hash_long_t));

  // The file is one sorted array, which is shard order, so it is read in blocks and each block is
  // appended to the shards it covers. Nothing has to be merged and no copy of the whole file is
  // ever held.

  const i64 block_max = 1024 * 1024;

  brain_server_hash_long_t *block_buf = (brain_server_hash_long_t *) hcmalloc (block_max * sizeof (brain_server_hash_long_t));

  if (block_buf == NULL)
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    hc_fclose (&fp);

    return false;
  }

  i64 read_cnt = 0;

  while (read_cnt < temp_cnt)
  {
    const i64 want = MIN (block_max, temp_cnt - read_cnt);

    const size_t nread = hc_fread (block_buf, sizeof (brain_server_hash_long_t), want, &fp);

    if (nread != (size_t) want)
    {
      brain_logging (stderr, 0, "%s: only %" PRIu64 " bytes read\n", file, (u64) (read_cnt + (i64) nread) * sizeof (brain_server_hash_long_t));

      hcfree (block_buf);

      hc_fclose (&fp);

      return false;
    }

    i64 pos = 0;

    while (pos < want)
    {
      const u32 shard_idx = brain_server_shard_idx (block_buf[pos].hash);

      i64 end = pos + 1;

      while ((end < want) && (brain_server_shard_idx (block_buf[end].hash) == shard_idx)) end++;

      brain_server_db_shard_t *shard = &brain_server_db_hash->shard_buf[shard_idx];

      if (brain_server_shard_commit (shard->long_buf, &shard->long_alloc, shard->long_cnt + (end - pos), BRAIN_SERVER_SHARD_ENTRIES) == false)
      {
        brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

        hcfree (block_buf);

        hc_fclose (&fp);

        return false;
      }

      for (i64 idx = pos; idx < end; idx++)
      {
        shard->long_buf[shard->long_cnt].hash[0] = block_buf[idx].hash[0];
        shard->long_buf[shard->long_cnt].hash[1] = block_buf[idx].hash[1];

        shard->long_cnt++;
      }

      pos = end;
    }

    read_cnt += want;
  }

  hcfree (block_buf);

  brain_server_db_hash->write_hashes = false;

  hc_fclose (&fp);

  const double ms = hc_timer_get (timer_dump);

  brain_logging (stdout, 0, "Read %" PRIu64 " bytes from session 0x%08x in %.2f ms\n", (u64) sb.st_size, brain_server_db_hash->brain_session, ms);

  return true;
}

bool brain_server_write_hash_dump (brain_server_db_hash_t *brain_server_db_hash, const char *file)
{
  if (brain_server_db_hash->write_hashes == false) return true;

  hc_timer_t timer_dump;

  hc_timer_set (&timer_dump);

  // write to file

  HCFILE fp;

  if (hc_fopen (&fp, file, "wb") == false)
  {
    brain_logging (stderr, 0, "%s: %s\n", file, hc_fopen_strerror ());

    return false;
  }

  // One shard at a time, each under its own mutex. Shards are in sort order, so writing them in
  // sequence produces the same single sorted array the unsharded server wrote.

  i64 write_cnt = 0;

  for (int shard_idx = 0; shard_idx < BRAIN_SERVER_SHARD_CNT; shard_idx++)
  {
    brain_server_db_shard_t *shard = &brain_server_db_hash->shard_buf[shard_idx];

    i64 want = 0;

    size_t nwrite = 0;

    hc_thread_mutex_lock (shard->mux);

    // the overflow has to go in too, and folding it in is what puts it in order

    if (brain_server_shard_compact (shard) == true)
    {
      want = shard->long_cnt;

      nwrite = hc_fwrite (shard->long_buf, sizeof (brain_server_hash_long_t), want, &fp);
    }
    else
    {
      want = -1;
    }

    hc_thread_mutex_unlock (shard->mux);

    if (want == -1)
    {
      brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

      hc_fclose (&fp);

      return false;
    }

    if (nwrite != (size_t) want)
    {
      brain_logging (stderr, 0, "%s: only %" PRIu64 " bytes written\n", file, (u64) write_cnt * sizeof (brain_server_hash_long_t));

      hc_fclose (&fp);

      return false;
    }

    write_cnt += want;
  }

  hc_fclose (&fp);

  brain_server_db_hash->write_hashes = false;

  // stats

  const double ms = hc_timer_get (timer_dump);

  struct stat sb;

  memset (&sb, 0, sizeof (struct stat));

  if (stat (file, &sb) == -1)
  {
    brain_logging (stderr, 0, "%s: %s\n", file, strerror (errno));

    return false;
  }

  brain_logging (stdout, 0, "Wrote %" PRIu64 " bytes from session 0x%08x in %.2f ms\n", (u64) sb.st_size, brain_server_db_hash->brain_session, ms);

  return true;
}

bool brain_server_read_attack_dumps (brain_server_dbs_t *brain_server_dbs, const char *path)
{
  brain_server_dbs->attack_cnt = 0;

  /* temporary disabled due to https://github.com/hashcat/hashcat/issues/2379
  if (chdir (path) == -1)
  {
    brain_logging (stderr, 0, "%s: %s\n", path, strerror (errno));

    return false;
  }
  */

  DIR *dirp = opendir (path);

  if (dirp == NULL)
  {
    brain_logging (stderr, 0, "%s: %s\n", path, strerror (errno));

    return false;
  }

  struct dirent *entry = NULL;

  while ((entry = readdir (dirp)) != NULL)
  {
    char *file = entry->d_name;

    const size_t len = strlen (file);

    if (len != 19) continue;

    if (file[ 0] != 'b') continue;
    if (file[ 1] != 'r') continue;
    if (file[ 2] != 'a') continue;
    if (file[ 3] != 'i') continue;
    if (file[ 4] != 'n') continue;
    if (file[ 5] != '.') continue;

    if (file[14] != '.') continue;
    if (file[15] != 'a') continue;
    if (file[16] != 'd') continue;
    if (file[17] != 'm') continue;
    if (file[18] != 'p') continue;

    const u32 brain_attack = byte_swap_32 (hex_to_u32 ((const u8 *) file + 6));

    if (brain_server_dbs->attack_cnt >= BRAIN_SERVER_ATTACKS_MAX)
    {
      brain_logging (stderr, 0, "More than %d attack dumps found, the rest are ignored\n", BRAIN_SERVER_ATTACKS_MAX);

      break;
    }

    brain_server_db_attack_t *brain_server_db_attack = &brain_server_dbs->attack_buf[brain_server_dbs->attack_cnt];

    brain_server_db_attack_init (brain_server_db_attack, brain_attack);

    char file_path[HCBUFSIZ_TINY];

    snprintf (file_path, sizeof (file_path), "%s/%s", path, file);

    if (brain_server_read_attack_dump (brain_server_db_attack, file_path) == false) continue;

    brain_server_dbs->attack_cnt++;
  }

  closedir (dirp);

  return true;
}

bool brain_server_write_attack_dumps (brain_server_dbs_t *brain_server_dbs, const char *path)
{
  for (i64 idx = 0; idx < brain_server_dbs->attack_cnt; idx++)
  {
    brain_server_db_attack_t *brain_server_db_attack = &brain_server_dbs->attack_buf[idx];

    hc_thread_mutex_lock (brain_server_db_attack->mux_ag);

    char file[HCBUFSIZ_TINY];

    memset (file, 0, sizeof (file));

    snprintf (file, sizeof (file), "%s/brain.%08x.admp", path, brain_server_db_attack->brain_attack);

    brain_server_write_attack_dump (brain_server_db_attack, file);

    hc_thread_mutex_unlock (brain_server_db_attack->mux_ag);
  }

  return true;
}

bool brain_server_read_attack_dump (brain_server_db_attack_t *brain_server_db_attack, const char *file)
{
  hc_timer_t timer_dump;

  hc_timer_set (&timer_dump);

  // read from file

  struct stat sb;

  memset (&sb, 0, sizeof (struct stat));

  if (stat (file, &sb) == -1)
  {
    brain_logging (stderr, 0, "%s: %s\n", file, strerror (errno));

    return false;
  }

  HCFILE fp;

  if (hc_fopen (&fp, file, "rb") == false)
  {
    brain_logging (stderr, 0, "%s: %s\n", file, hc_fopen_strerror ());

    return false;
  }

  i64 temp_cnt = (u64) sb.st_size / sizeof (brain_server_attack_long_t);

  if (brain_server_db_attack_realloc (brain_server_db_attack, temp_cnt, 0) == false)
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    hc_fclose (&fp);

    return false;
  }

  const size_t nread = hc_fread (brain_server_db_attack->long_buf, sizeof (brain_server_attack_long_t), temp_cnt, &fp);

  if (nread != (size_t) temp_cnt)
  {
    brain_logging (stderr, 0, "%s: only %" PRIu64 " bytes read\n", file, (u64) nread * sizeof (brain_server_attack_long_t));

    hc_fclose (&fp);

    return false;
  }

  brain_server_db_attack->long_cnt      = temp_cnt;
  brain_server_db_attack->write_attacks = false;

  hc_fclose (&fp);

  const double ms = hc_timer_get (timer_dump);

  brain_logging (stdout, 0, "Read %" PRIu64 " bytes from attack 0x%08x in %.2f ms\n", (u64) sb.st_size, brain_server_db_attack->brain_attack, ms);

  return true;
}

bool brain_server_write_attack_dump (brain_server_db_attack_t *brain_server_db_attack, const char *file)
{
  if (brain_server_db_attack->write_attacks == false) return true;

  hc_timer_t timer_dump;

  hc_timer_set (&timer_dump);

  // write to file

  HCFILE fp;

  if (hc_fopen (&fp, file, "wb") == false)
  {
    brain_logging (stderr, 0, "%s: %s\n", file, hc_fopen_strerror ());

    return false;
  }

  // storing should not include reserved attacks only finished

  const size_t nwrite = hc_fwrite (brain_server_db_attack->long_buf, sizeof (brain_server_attack_long_t), brain_server_db_attack->long_cnt, &fp);

  if (nwrite != (size_t) brain_server_db_attack->long_cnt)
  {
    brain_logging (stderr, 0, "%s: only %" PRIu64 " bytes written\n", file, (u64) nwrite * sizeof (brain_server_attack_long_t));

    hc_fclose (&fp);

    return false;
  }

  hc_fclose (&fp);

  brain_server_db_attack->write_attacks = false;

  // stats

  const double ms = hc_timer_get (timer_dump);

  struct stat sb;

  memset (&sb, 0, sizeof (struct stat));

  if (stat (file, &sb) == -1)
  {
    brain_logging (stderr, 0, "%s: %s\n", file, strerror (errno));

    return false;
  }

  brain_logging (stdout, 0, "Wrote %" PRIu64 " bytes from attack 0x%08x in %.2f ms\n", (u64) sb.st_size, brain_server_db_attack->brain_attack, ms);

  return true;
}

int brain_server_get_client_idx (brain_server_dbs_t *brain_server_dbs)
{
  for (int i = 1; i < BRAIN_SERVER_CLIENTS_MAX; i++)
  {
    if (brain_server_dbs->client_slots[i] == 0)
    {
      brain_server_dbs->client_slots[i] = 1;

      return i;
    }
  }

  return -1;
}

// Shuts down the receiving side of every client socket, so a client thread that waits in recv () or
// select () returns at once rather than at its own timeout. The sending side stays open. A reply a
// thread still sends must not fail, because where neither MSG_NOSIGNAL nor SO_NOSIGPIPE exists, the
// failed send raises SIGPIPE and ends the server.

static void brain_server_wake_clients (const brain_server_dbs_t *brain_server_dbs, const brain_server_client_options_t *brain_server_client_options)
{
  for (int client_idx = 1; client_idx < BRAIN_SERVER_CLIENTS_MAX; client_idx++)
  {
    if (brain_server_dbs->client_slots[client_idx] == 0) continue;

    #if defined (_WIN)
    shutdown (brain_server_client_options[client_idx].client_fd, SD_RECEIVE);
    #else
    shutdown (brain_server_client_options[client_idx].client_fd, SHUT_RD);
    #endif
  }
}

// Waits until every client thread has given its slot back, the last thing a client thread does with
// the server's tables. Returns false if one is still running after BRAIN_SERVER_STOP_TIMEOUT. The
// wait counts its steps instead of reading a clock, which can step back on old macOS builds.

static bool brain_server_wait_clients (const brain_server_dbs_t *brain_server_dbs)
{
  for (int step = 0; step < (BRAIN_SERVER_STOP_TIMEOUT * 10); step++)
  {
    bool busy = false;

    for (int client_idx = 1; client_idx < BRAIN_SERVER_CLIENTS_MAX; client_idx++)
    {
      if (brain_server_dbs->client_slots[client_idx] == 0) continue;

      busy = true;

      break;
    }

    if (busy == false) return true;

    usleep (100000);
  }

  return false;
}

i64 brain_server_find_hash_long (const u32 *search, const brain_server_hash_long_t *buf, const i64 cnt)
{
  for (i64 l = 0, r = cnt; r; r >>= 1)
  {
    const i64 m = r >> 1;
    const i64 c = l + m;

    const int cmp = brain_server_sort_hash_long (search, buf + c);

    if (cmp > 0)
    {
      l += m + 1;

      r--;
    }

    if (cmp == 0) return c;
  }

  return -1;
}

// Both signals mean the same thing to a server: stop listening, write every database out, exit.
//
// SIGTERM is what a service manager, a container stop and a plain kill all send. Without it here the
// default action ends the process where it stands, and everything the brain has learned since the
// last dump, or everything it ever learned if the periodic dump is off, is gone.

void brain_server_handle_signal (int signo)
{
  if ((signo != SIGINT) && (signo != SIGTERM)) return;

  keep_running = false;
}

HC_THREAD_FUNC brain_server_handle_dumps (void *p)
{
  brain_server_dumper_options_t *brain_server_dumper_options = (brain_server_dumper_options_t *) p;

  brain_server_dbs_t *brain_server_dbs = brain_server_dumper_options->brain_server_dbs;

  u32 brain_server_timer = brain_server_dumper_options->brain_server_timer;

  const char *dump_dir = brain_server_dumper_options->dump_dir;

  if (brain_server_timer == 0) return 0;

  u32 i = 0;

  while (keep_running == true)
  {
    if (i == brain_server_timer)
    {
      brain_server_write_hash_dumps   (brain_server_dbs, dump_dir);
      brain_server_write_attack_dumps (brain_server_dbs, dump_dir);

      i = 0;
    }
    else
    {
      i++;
    }

    sleep (1);
  }

  return 0;
}

// A receive deadline on one client socket, in milliseconds. 0 removes it, which is what both
// platforms read as "block until something arrives".
//
// A recv () that times out returns no bytes, and the handshake reads below take that as a failed
// read. The client's error path then frees the slot and closes the fd.

static bool brain_server_set_recv_timeout (const int client_fd, const u32 msec)
{
  #if defined (_WIN)

  const DWORD timeout = (DWORD) msec;

  #else

  struct timeval timeout;

  timeout.tv_sec  = msec / 1000;
  timeout.tv_usec = (msec % 1000) * 1000;

  #endif

  if (setsockopt (client_fd, SOL_SOCKET, SO_RCVTIMEO, (const char *) &timeout, sizeof (timeout)) == -1) return false;

  return true;
}

// A read during the handshake. SO_RCVTIMEO limits a single recv () and starts over with the next
// one. A read takes one recv () for every piece the peer sends, so a peer that sends one byte at a
// time would get a full timeout for every byte. Each recv () here waits only for what is left of
// BRAIN_SERVER_HANDSHAKE_TIMEOUT since the handshake began, however the peer splits its bytes.

static bool brain_server_recv_handshake (const int client_fd, void *buf, const size_t len, const hc_timer_t handshake_start)
{
  char *ptr = (char *) buf;

  size_t pos = 0;

  while (pos < len)
  {
    // hc_timer_get () falls back to the wall clock on old macOS builds, and that can step back. A
    // negative elapsed time counts as none, so no wait is longer than the whole deadline.

    const double elapsed = hc_timer_get (handshake_start);

    const double left = (BRAIN_SERVER_HANDSHAKE_TIMEOUT * 1000.0) - MAX (elapsed, 0.0);

    // A timeout of 0 would mean none at all. The deadline has no errno of its own, so it borrows
    // EAGAIN, which is what recv () reports when SO_RCVTIMEO runs out. The log then gives the same
    // reason however the deadline was missed.

    if (left < 1)
    {
      errno = EAGAIN;

      return false;
    }

    if (brain_server_set_recv_timeout (client_fd, (u32) left) == false) return false;

    const ssize_t nrecv = recv (client_fd, &ptr[pos], len - pos, 0);

    if (nrecv <= 0) return false;

    pos += (size_t) nrecv;
  }

  return true;
}

HC_THREAD_FUNC brain_server_handle_client (void *p)
{
  brain_server_client_options_t *brain_server_client_options = (brain_server_client_options_t *) p;

  const int   client_idx            = brain_server_client_options->client_idx;
  const int   client_fd             = brain_server_client_options->client_fd;
  const char *auth_password         = brain_server_client_options->auth_password;
  const u32  *session_whitelist_buf = brain_server_client_options->session_whitelist_buf;
  const int   session_whitelist_cnt = brain_server_client_options->session_whitelist_cnt;

  brain_server_dbs_t *brain_server_dbs = brain_server_client_options->brain_server_dbs;

  // client configuration

  sock_no_sigpipe (client_fd);

  #if defined (__linux__)
  const int one = 1;

  if (setsockopt (client_fd, SOL_TCP, TCP_NODELAY, &one, sizeof (one)) == -1)
  {
    brain_logging (stderr, client_idx, "setsockopt: %s\n", strerror (errno));

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }
  #else

  #endif

  // The handshake is on the clock from here. The slot this connection holds was taken before any of
  // it ran, so a peer that never finishes authenticating used to keep the slot indefinitely, and 255
  // such peers filled the server without ever supplying a password.

  hc_timer_t handshake_start;

  hc_timer_set (&handshake_start);

  u32 brain_link_version = 0;

  if (brain_server_recv_handshake (client_fd, &brain_link_version, sizeof (brain_link_version), handshake_start) == false)
  {
    brain_logging (stderr, client_idx, "brain_recv: %s\n", strerror (errno));

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  u32 brain_link_version_ok = (brain_link_version >= (u32) BRAIN_LINK_VERSION_MIN) ? 1 : 0;

  if (brain_send (client_fd, &brain_link_version_ok, sizeof (brain_link_version_ok), SEND_FLAGS, NULL, NULL) == false)
  {
    brain_logging (stderr, client_idx, "brain_send: %s\n", strerror (errno));

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  if (brain_link_version_ok == 0)
  {
    brain_logging (stderr, client_idx, "Invalid version\n");

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  u32 challenge = brain_auth_challenge ();

  if (brain_send (client_fd, &challenge, sizeof (challenge), SEND_FLAGS, NULL, NULL) == false)
  {
    brain_logging (stderr, client_idx, "brain_send: %s\n", strerror (errno));

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  u64 response = 0;

  if (brain_server_recv_handshake (client_fd, &response, sizeof (response), handshake_start) == false)
  {
    brain_logging (stderr, client_idx, "brain_recv: %s\n", strerror (errno));

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  u64 auth_hash = brain_auth_hash (challenge, auth_password, strlen (auth_password));

  u32 password_ok = (auth_hash == response) ? 1 : 0;

  if (brain_send (client_fd, &password_ok, sizeof (password_ok), SEND_FLAGS, NULL, NULL) == false)
  {
    brain_logging (stderr, client_idx, "brain_send: %s\n", strerror (errno));

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  if (password_ok == 0)
  {
    brain_logging (stderr, client_idx, "Invalid password\n");

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  // Authenticated, so the deadline comes off. A cracking client waits on its own run between
  // requests, which on a slow hash is minutes, and cutting it off there would be a worse bug than
  // the one the deadline is for.

  if (brain_server_set_recv_timeout (client_fd, 0) == false)
  {
    brain_logging (stderr, client_idx, "setsockopt: %s\n", strerror (errno));

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  u32 brain_session = 0;

  if (brain_recv (client_fd, &brain_session, sizeof (brain_session), 0, NULL, NULL) == false)
  {
    brain_logging (stderr, client_idx, "brain_recv: %s\n", strerror (errno));

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  if (session_whitelist_cnt > 0)
  {
    bool found = false;

    for (int idx = 0; idx < session_whitelist_cnt; idx++)
    {
      if (session_whitelist_buf[idx] == brain_session)
      {
        found = true;

        break;
      }
    }

    if (found == false)
    {
      brain_logging (stderr, client_idx, "Invalid brain session: 0x%08x\n", brain_session);

      brain_server_dbs->client_slots[client_idx] = 0;

      sock_close (client_fd);

      return 0;
    }
  }

  u32 brain_attack = 0;

  if (brain_recv (client_fd, &brain_attack, sizeof (brain_attack), 0, NULL, NULL) == false)
  {
    brain_logging (stderr, client_idx, "brain_recv: %s\n", strerror (errno));

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  i64 passwords_max = 0;

  if (brain_recv (client_fd, &passwords_max, sizeof (passwords_max), 0, NULL, NULL) == false)
  {
    brain_logging (stderr, client_idx, "brain_recv: %s\n", strerror (errno));

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  // passwords_max is signed and decides the size of three allocations. A negative one turns each of
  // them into an enormous request.

  if ((passwords_max <= 0) || (passwords_max >= BRAIN_LINK_CANDIDATES_MAX))
  {
    brain_logging (stderr, client_idx, "Invalid candidate allocation buffer size\n");

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  brain_logging (stdout, client_idx, "Session: 0x%08x, Attack: 0x%08x, Kernel-power: %" PRIu64 "\n", brain_session, brain_attack, passwords_max);

  // so far so good

  hc_thread_mutex_lock (brain_server_dbs->mux_dbs);

  // long term memory

  brain_server_db_hash_t key_hash;

  key_hash.brain_session = brain_session;

  #if defined (_WIN)
  unsigned int find_hash_cnt = (unsigned int) brain_server_dbs->hash_cnt;
  #else
  size_t find_hash_cnt = (size_t) brain_server_dbs->hash_cnt;
  #endif

  brain_server_db_hash_t *brain_server_db_hash = (brain_server_db_hash_t *) lfind (&key_hash, brain_server_dbs->hash_buf, &find_hash_cnt, sizeof (brain_server_db_hash_t), brain_server_sort_db_hash);

  if (brain_server_db_hash == NULL)
  {
    if (brain_server_dbs->hash_cnt >= BRAIN_SERVER_SESSIONS_MAX)
    {
      brain_logging (stderr, 0, "too many sessions\n");

      hc_thread_mutex_unlock (brain_server_dbs->mux_dbs);

      brain_server_dbs->client_slots[client_idx] = 0;

      sock_close (client_fd);

      return 0;
    }

    brain_server_db_hash = &brain_server_dbs->hash_buf[brain_server_dbs->hash_cnt];

    brain_server_db_hash_init (brain_server_db_hash, brain_session);

    brain_server_dbs->hash_cnt++;
  }

  // attack memory

  brain_server_db_attack_t key_attack;

  key_attack.brain_attack = brain_attack;

  #if defined (_WIN)
  unsigned int find_attack_cnt = (unsigned int) brain_server_dbs->attack_cnt;
  #else
  size_t find_attack_cnt = (size_t) brain_server_dbs->attack_cnt;
  #endif

  brain_server_db_attack_t *brain_server_db_attack = (brain_server_db_attack_t *) lfind (&key_attack, brain_server_dbs->attack_buf, &find_attack_cnt, sizeof (brain_server_db_attack_t), brain_server_sort_db_attack);

  if (brain_server_db_attack == NULL)
  {
    if (brain_server_dbs->attack_cnt >= BRAIN_SERVER_ATTACKS_MAX)
    {
      brain_logging (stderr, 0, "too many attacks\n");

      hc_thread_mutex_unlock (brain_server_dbs->mux_dbs);

      brain_server_dbs->client_slots[client_idx] = 0;

      sock_close (client_fd);

      return 0;
    }

    brain_server_db_attack = &brain_server_dbs->attack_buf[brain_server_dbs->attack_cnt];

    brain_server_db_attack_init (brain_server_db_attack, brain_attack);

    brain_server_dbs->attack_cnt++;
  }

  hc_thread_mutex_unlock (brain_server_dbs->mux_dbs);

  // highest position of that attack, read under the same lock that RESERVE and COMMIT hold while
  // they realloc short_buf and long_buf

  hc_thread_mutex_lock (brain_server_db_attack->mux_ag);

  u64 highest = brain_server_highest_attack (brain_server_db_attack);

  hc_thread_mutex_unlock (brain_server_db_attack->mux_ag);

  if (brain_send (client_fd, &highest, sizeof (highest), SEND_FLAGS, NULL, NULL) == false)
  {
    brain_logging (stderr, client_idx, "brain_send: %s\n", strerror (errno));

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  // recv

  const size_t recv_size = passwords_max * BRAIN_HASH_SIZE;

  u32 *recv_buf = (u32 *) hcmalloc (recv_size);

  if (recv_buf == NULL)
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  // send

  const size_t send_size = passwords_max * sizeof (char);

  u8 *send_buf = (u8  *) hcmalloc (send_size); // we can reduce this to 1/8 if we use bits instead of bytes

  if (send_buf == NULL)
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  // temp

  brain_server_hash_unique_t *temp_buf = (brain_server_hash_unique_t *) hccalloc (passwords_max, sizeof (brain_server_hash_unique_t));

  if (temp_buf == NULL)
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  // short global alloc

  brain_server_db_short_t *brain_server_db_short = (brain_server_db_short_t *) hcmalloc (sizeof (brain_server_db_short_t));

  brain_server_db_short->short_cnt = 0;
  brain_server_db_short->short_buf = (brain_server_hash_long_t *) hccalloc (passwords_max, sizeof (brain_server_hash_long_t));

  if (brain_server_db_short->short_buf == NULL)
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    brain_server_dbs->client_slots[client_idx] = 0;

    sock_close (client_fd);

    return 0;
  }

  // main loop

  while (keep_running == true)
  {
    // wait for client to send data, but not too long

    const int rc_select = select_read_timeout (client_fd, 1);

    if (rc_select == -1) break;

    if (rc_select == 0) continue;

    // there's data

    u8 operation = 0;

    if (brain_recv (client_fd, &operation, sizeof (operation), 0, NULL, NULL) == false) break;

    // U = update
    // R = request
    // C = commit

    /**
     * L = lookup
     *
     * In this section the client sends a number of password hashes (max = passwords_max).
     * The goal is to check them against the long-term memory
     * to find out if the password is either reserved by any client (can be the same, too)
     * or if it was already checked in the past and then to send a reject.
     * This is a complicated process as we have to deal with lots of duplicate data
     * and with lots of clients both at the same time.
     * We also have to be very fast in looking up the information otherwise the clients
     * lose too much performance.
     * Once a client sends a commit message, all short-term data related to the client
     * is moved to the long-term memory.
     * To do that in the commit section, we're storing each hash in the short-term memory
     * along with client_fd.
     * The short-term memory itself is limited in size. That's possible because each client
     * tells the server in the handshake the maximum number of passwords it will send
     * before it will either disconnect or send a commit signal.
     * The first procedure for each package of hashes sent by the client is to sort them.
     * This is done in the client thread and without any mutex barriers, therefore the server
     * is able to use multiple threads for this action.
     * This is the only time in the entire process when data is being sorted because
     * of a smart way of using the data in the following process up to
     * and later even in the commit process.
     * We need to make sure that a hash which is stored in the short-term memory is not
     * already in both the short-term and the long-term memory otherwise we end up in a
     * corrupted database.
     * Therefor, as a first step after the data has been sorted, we need to remove all duplicates.
     * Such duplicates can occur easily in hashcat, for example if hashcat uses a 's' rule.
     * If such a 's' rule searches for a character which does not exist in the base word
     * the password is not changed.
     * If we have multiple of such rules we create lots of duplicates.
     * As to this point there was no need to use any mutex.
     * But from now on we need a mutex because we will access two shared memory regions
     * which both can be written to from any other client.
     * We'll check the both databases and remove any existing hashes before the go into
     * the short-term memory but at the same time, update the send[] buffer in case we
     * need to reject the hash.
     * This is possible because along with the hash, we also keep track of its original position
     * in the client stream.
     * No we ne'll add the remaining hashes to the short-term memory.
     * This process needs no additional sorting, but we need to update the hashes
     * at the correct position because this is important for the binary tree search.
     * So we can not simply append it to the end.
     * We do not need to care about the short-term memory size because it was preallocated
     * and it is safe the client does not send more hashes that max_passwords.
     * The trick here is, since all data at this point is sorted, to merge them in a reverse order.
     * Using the reverse order allows us to reuse the existing memory, we do not need to
     * have two buffer allocated. This is more important to the long-term memory which is
     * using the same technique but has an always growing size.
     * Basically what we do is that we will use the hashes of the current one of the new hash array
     * and the current one of the short-term memory as a representation of a pure number.
     * We take the larger on (a comparison can always be only smaller or larger, not equal)
     * and store it at the highest array index. We repeat this process till both buffers
     * have iterate through all of their elements.
     * It's like a broken zipper.
     */

    if (operation == BRAIN_OPERATION_ATTACK_RESERVE)
    {
      u64 offset = 0;
      u64 length = 0;

      if (brain_recv (client_fd, &offset, sizeof (offset), 0, NULL, NULL) == false) break;
      if (brain_recv (client_fd, &length, sizeof (length), 0, NULL, NULL) == false) break;

      // time the lookups for debugging

      hc_timer_t timer_reserved;

      hc_timer_set (&timer_reserved);

      hc_thread_mutex_lock (brain_server_db_attack->mux_ag);

      u64 overlap = 0;

      overlap += brain_server_find_attack_short (brain_server_db_attack->short_buf, brain_server_db_attack->short_cnt, offset, length);
      overlap += brain_server_find_attack_long  (brain_server_db_attack->long_buf,  brain_server_db_attack->long_cnt,  offset + overlap, length - overlap);

      if (overlap < length)
      {
        if (brain_server_db_attack_realloc (brain_server_db_attack, 0, 1) == true)
        {
          brain_server_db_attack->short_buf[brain_server_db_attack->short_cnt].offset     = offset + overlap;
          brain_server_db_attack->short_buf[brain_server_db_attack->short_cnt].length     = length - overlap;
          brain_server_db_attack->short_buf[brain_server_db_attack->short_cnt].client_idx = client_idx;

          brain_server_db_attack->short_cnt++;

          qsort (brain_server_db_attack->short_buf, brain_server_db_attack->short_cnt, sizeof (brain_server_attack_short_t), brain_server_sort_attack_short);
        }
      }

      hc_thread_mutex_unlock (brain_server_db_attack->mux_ag);

      if (brain_send (client_fd, &overlap, sizeof (overlap), SEND_FLAGS, NULL, NULL) == false) break;

      const double ms = hc_timer_get (timer_reserved);

      brain_logging (stdout, client_idx, "R | %8.2f ms | Offset: %" PRIu64 ", Length: %" PRIu64 ", Overlap: %" PRIu64 "\n", ms, offset, length, overlap);
    }
    else if (operation == BRAIN_OPERATION_COMMIT)
    {
      // time the lookups for debugging

      hc_timer_t timer_commit;

      hc_timer_set (&timer_commit);

      hc_thread_mutex_lock (brain_server_db_attack->mux_ag);

      i64 new_attacks = 0;

      for (i64 idx = 0; idx < brain_server_db_attack->short_cnt; idx++)
      {
        if (brain_server_db_attack->short_buf[idx].client_idx == client_idx)
        {
          if (brain_server_db_attack_realloc (brain_server_db_attack, 1, 0) == true)
          {
            brain_server_db_attack->long_buf[brain_server_db_attack->long_cnt].offset = brain_server_db_attack->short_buf[idx].offset;
            brain_server_db_attack->long_buf[brain_server_db_attack->long_cnt].length = brain_server_db_attack->short_buf[idx].length;

            brain_server_db_attack->long_cnt++;

            qsort (brain_server_db_attack->long_buf, brain_server_db_attack->long_cnt, sizeof (brain_server_attack_long_t), brain_server_sort_attack_long);
          }
          else
          {
            brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);
          }

          brain_server_db_attack->short_buf[idx].offset     = 0;
          brain_server_db_attack->short_buf[idx].length     = 0;
          brain_server_db_attack->short_buf[idx].client_idx = 0;

          new_attacks++;
        }
      }

      brain_server_db_attack->write_attacks = true;

      hc_thread_mutex_unlock (brain_server_db_attack->mux_ag);

      if (new_attacks)
      {
        const double ms_attacks = hc_timer_get (timer_commit);

        brain_logging (stdout, client_idx, "C | %8.2f ms | Attacks: %" PRIi64 "\n", ms_attacks, new_attacks);
      }

      // time the lookups for debugging

      hc_timer_set (&timer_commit);

      // The client's buffer is sorted, and shards follow the sort order, so it already arrives as
      // one contiguous run per shard. Each run is handed to its own shard under that shard's mutex,
      // which is the only lock a commit ever takes.

      if (brain_server_db_short->short_cnt)
      {
        i64 pos = 0;

        while (pos < brain_server_db_short->short_cnt)
        {
          const u32 shard_idx = brain_server_shard_idx (brain_server_db_short->short_buf[pos].hash);

          i64 end = pos + 1;

          while ((end < brain_server_db_short->short_cnt) && (brain_server_shard_idx (brain_server_db_short->short_buf[end].hash) == shard_idx)) end++;

          brain_server_db_shard_t *shard = &brain_server_db_hash->shard_buf[shard_idx];

          hc_thread_mutex_lock (shard->mux);

          const bool rc = brain_server_shard_add (shard, &brain_server_db_short->short_buf[pos], end - pos);

          hc_thread_mutex_unlock (shard->mux);

          if (rc == false) brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

          pos = end;
        }

        brain_server_db_hash->write_hashes = true;
      }


      if (brain_server_db_short->short_cnt)
      {
        const double ms_hashes = hc_timer_get (timer_commit);

        brain_logging (stdout, client_idx, "C | %8.2f ms | Hashes: %" PRIi64 "\n", ms_hashes, brain_server_db_short->short_cnt);
      }

      brain_server_db_short->short_cnt = 0;
    }
    else if (operation == BRAIN_OPERATION_HASH_LOOKUP)
    {
      int in_size = 0;

      if (brain_recv (client_fd, &in_size, sizeof (in_size), 0, NULL, NULL) == false) break;

      // in_size comes from the peer and is signed. A negative one is below the upper bound rather
      // than above it, and becomes an enormous size_t at the recv below, which then writes as much
      // as the peer cares to send past the end of recv_buf.

      if (in_size <= 0)
      {
        brain_logging (stderr, client_idx, "Invalid in_size value\n");

        break;
      }

      if (in_size > (int) recv_size) break;

      if (brain_recv (client_fd, recv_buf, (size_t) in_size, 0, NULL, NULL) == false) break;

      const int hashes_cnt = in_size / BRAIN_HASH_SIZE;

      if (hashes_cnt == 0)
      {
        brain_logging (stderr, client_idx, "Zero passwords\n");

        break;
      }

      if ((brain_server_db_short->short_cnt + hashes_cnt) > passwords_max)
      {
        brain_logging (stderr, client_idx, "Too many passwords\n");

        break;
      }

      // time the lookups for debugging

      hc_timer_t timer_lookup;

      hc_timer_set (&timer_lookup);

      // make it easier to work with

      for (int hash_idx = 0, recv_idx = 0; hash_idx < hashes_cnt; hash_idx += 1, recv_idx += 2)
      {
        temp_buf[hash_idx].hash[0] = recv_buf[recv_idx + 0];
        temp_buf[hash_idx].hash[1] = recv_buf[recv_idx + 1];

        temp_buf[hash_idx].hash_idx = hash_idx;

        send_buf[hash_idx] = 0;
      }


      // unique temp memory

      i64 temp_cnt = 0;

      qsort (temp_buf, hashes_cnt, sizeof (brain_server_hash_unique_t), brain_server_sort_hash_unique);


      brain_server_hash_unique_t *prev = temp_buf + temp_cnt;

      for (i64 temp_idx = 1; temp_idx < hashes_cnt; temp_idx++)
      {
        brain_server_hash_unique_t *cur = temp_buf + temp_idx;

        if ((cur->hash[0] == prev->hash[0]) && (cur->hash[1] == prev->hash[1]))
        {
          send_buf[cur->hash_idx] = 1;
        }
        else
        {
          temp_cnt++;

          prev = temp_buf + temp_cnt;

          prev->hash[0] = cur->hash[0];
          prev->hash[1] = cur->hash[1];

          prev->hash_idx = cur->hash_idx; // we need this in a later stage
        }
      }

      temp_cnt++;


      // check if they are in long term memory
      //
      // temp_buf is sorted, so it walks the shards in order. One shard is locked at a time and the
      // whole run that belongs to it is answered before moving on, which also keeps the upper levels
      // of that shard's binary search hot in cache for the rest of the run.

      if (temp_cnt > 0)
      {
        i64 temp_idx_new = 0;

        i64 pos = 0;

        while (pos < temp_cnt)
        {
          const u32 shard_idx = brain_server_shard_idx (temp_buf[pos].hash);

          i64 end = pos + 1;

          while ((end < temp_cnt) && (brain_server_shard_idx (temp_buf[end].hash) == shard_idx)) end++;

          brain_server_db_shard_t *shard = &brain_server_db_hash->shard_buf[shard_idx];

          hc_thread_mutex_lock (shard->mux);

          for (i64 temp_idx = pos; temp_idx < end; temp_idx++)
          {
            brain_server_hash_unique_t *cur = &temp_buf[temp_idx];

            if (brain_server_shard_find (shard, cur->hash) == true)
            {
              send_buf[cur->hash_idx] = 1;

              continue;
            }

            brain_server_hash_unique_t *save = temp_buf + temp_idx_new;

            temp_idx_new++;

            save->hash[0] = cur->hash[0];
            save->hash[1] = cur->hash[1];

            save->hash_idx = cur->hash_idx; // we need this in a later stage
          }

          hc_thread_mutex_unlock (shard->mux);

          pos = end;
        }

        temp_cnt = temp_idx_new;
      }


      // check if they are in short term memory

      if (temp_cnt > 0)
      {
        i64 temp_idx_new = 0;

        for (i64 temp_idx = 0; temp_idx < temp_cnt; temp_idx++)
        {
          brain_server_hash_unique_t *cur = &temp_buf[temp_idx];

          const i64 r = brain_server_find_hash_long (cur->hash, brain_server_db_short->short_buf, brain_server_db_short->short_cnt);

          if (r != -1)
          {
            send_buf[cur->hash_idx] = 1;
          }
          else
          {
            brain_server_hash_unique_t *save = temp_buf + temp_idx_new;

            temp_idx_new++;

            save->hash[0] = cur->hash[0];
            save->hash[1] = cur->hash[1];

            save->hash_idx = cur->hash_idx; // we need this in a later stage
          }
        }

        temp_cnt = temp_idx_new;
      }


      // update remaining

      if (temp_cnt > 0)
      {
        if (brain_server_db_short->short_cnt == 0)
        {
          for (i64 idx = 0; idx < temp_cnt; idx++)
          {
            brain_server_db_short->short_buf[idx].hash[0] = temp_buf[idx].hash[0];
            brain_server_db_short->short_buf[idx].hash[1] = temp_buf[idx].hash[1];
          }

          brain_server_db_short->short_cnt = temp_cnt;
        }
        else
        {
          const i64 cnt_total = brain_server_db_short->short_cnt + temp_cnt;

          i64 short_left  = brain_server_db_short->short_cnt - 1;
          i64 unique_left = temp_cnt - 1;

          for (i64 idx = cnt_total - 1; idx >= 0; idx--)
          {
            const brain_server_hash_long_t  *short_entry  = brain_server_db_short->short_buf + short_left;
            const brain_server_hash_unique_t *unique_entry = temp_buf + unique_left;

            int rc = 0;

            if ((short_left >= 0) && (unique_left >= 0))
            {
              rc = brain_server_sort_hash (short_entry->hash, unique_entry->hash);
            }
            else if (short_left >= 0)
            {
              rc = 1;
            }
            else if (unique_left >= 0)
            {
              rc = -1;
            }
            else
            {
              brain_logging (stderr, client_idx, "unexpected remaining buffers in compare: %" PRIi64 " - %" PRIi64 "\n", short_left, unique_left);
            }

            brain_server_hash_long_t *next = brain_server_db_short->short_buf + idx;

            if (rc == -1)
            {
              next->hash[0] = unique_entry->hash[0];
              next->hash[1] = unique_entry->hash[1];

              unique_left--;
            }
            else if (rc == 1)
            {
              next->hash[0] = short_entry->hash[0];
              next->hash[1] = short_entry->hash[1];

              short_left--;
            }
            else
            {
              brain_logging (stderr, client_idx, "unexpected zero comparison in commit\n");
            }
          }

          if ((short_left != -1) || (unique_left != -1))
          {
            brain_logging (stderr, client_idx, "unexpected remaining buffers in commit: %" PRIi64 " - %" PRIi64 "\n", short_left, unique_left);
          }

          brain_server_db_short->short_cnt = cnt_total;
        }
      }


      // opportunity to set counters for stats

      int local_lookup_new = 0;

      for (i64 hashes_idx = 0; hashes_idx < hashes_cnt; hashes_idx++)
      {
        if (send_buf[hashes_idx] == 0)
        {
          local_lookup_new++;
        }
      }

      // needs anti-flood fix

      const double ms = hc_timer_get (timer_lookup);

      brain_logging (stdout, client_idx, "L | %8.2f ms | Long: %" PRIi64 ", Inc: %d, New: %d\n", ms, brain_server_db_hash_cnt (brain_server_db_hash), hashes_cnt, local_lookup_new);

      // send

      int out_size = hashes_cnt;

      if (brain_send (client_fd, &out_size, sizeof (out_size), SEND_FLAGS, NULL, NULL) == false) break;
      if (brain_send (client_fd, send_buf,           out_size, SEND_FLAGS, NULL, NULL) == false) break;
    }
    else
    {
      break;
    }
  }

  // client reservations

  hc_thread_mutex_lock (brain_server_db_attack->mux_ag);

  for (i64 idx = 0; idx < brain_server_db_attack->short_cnt; idx++)
  {
    if (brain_server_db_attack->short_buf[idx].client_idx == client_idx)
    {
      brain_server_db_attack->short_buf[idx].offset     = 0;
      brain_server_db_attack->short_buf[idx].length     = 0;
      brain_server_db_attack->short_buf[idx].client_idx = 0;
    }
  }

  hc_thread_mutex_unlock (brain_server_db_attack->mux_ag);

  // short free

  hcfree (brain_server_db_short->short_buf);
  hcfree (brain_server_db_short);

  // free local memory

  hcfree (send_buf);
  hcfree (temp_buf);
  hcfree (recv_buf);

  brain_logging (stdout, client_idx, "Disconnected\n");

  brain_server_dbs->client_slots[client_idx] = 0;

  sock_close (client_fd);

  return 0;
}

// Read candidates from stdin, hash them, and hand them to a RUNNING brain server.
//
// It goes through the client protocol rather than writing the database file directly, and that is
// the whole point: a server a team is already cracking against can be extended while it runs, with
// nothing stopped and no file to keep in step. A lookup is what inserts. The server records every
// hash it has not seen before, and the commit that follows moves them out of the client's short term
// memory into the session's long term database.
//
// stdin only, because hashcat already knows how to turn any attack into a candidate stream:
//
//   hashcat --stdout -a 0 rockyou.txt -r best64.rule | hashcat --brain-feed --brain-session 0x2ae611db --brain-password x
//
// Feeding through --stdout also means the hashes stored are of the FINAL candidate, after rules and
// after a mask has been expanded, which is exactly what a cracking client looks up. Hashing a raw
// wordlist instead would store words a rule-driven run never asks about.
//
// The session has to be given, because it is what says which database these candidates belong in and
// it is normally computed from the hash list, which a feeder does not have. hashcat prints it on the
// status line of any brain run as Brain Session/Attack.

// Winsock has to be started once per process before any socket call is made, and POSIX has no
// equivalent step, so an entry point that opens a socket and forgets this works everywhere except
// Windows. brain_feed () forgot, and every socket call it made failed with WSANOTINITIALISED.

static int brain_sockets_boot (void)
{
  #if defined (_WIN)
  WSADATA wsaData;

  WORD wVersionRequested = MAKEWORD (2,2);

  if (WSAStartup (wVersionRequested, &wsaData) != NO_ERROR)
  {
    fprintf (stderr, "WSAStartup: %s\n", strerror (errno));

    return -1;
  }
  #endif

  return 0;
}

int brain_feed (hashcat_ctx_t *hashcat_ctx)
{
  if (brain_sockets_boot () == -1) return -1;

  user_options_t *user_options = hashcat_ctx->user_options;

  hc_device_param_t device_param;

  memset (&device_param, 0, sizeof (device_param));

  // The feed is not a pipeline, so it holds the one link it needs on its own stack.

  brain_link_t link;

  link.client_fd = -1;

  device_param.size_brain_link_in  = BRAIN_FEED_CHUNK * sizeof (u8);
  device_param.size_brain_link_out = BRAIN_FEED_CHUNK * BRAIN_HASH_SIZE;

  device_param.brain_link_in_buf  = (u8 *)  hcmalloc (device_param.size_brain_link_in);
  device_param.brain_link_out_buf = (u32 *) hcmalloc (device_param.size_brain_link_out);

  const u32 brain_session = user_options->brain_session;

  u64 highest = 0;

  // passwords_max is what the server checks a lookup against, and it counts what has accumulated
  // since the last commit. A whole chunk is committed at a time, so one chunk is the true maximum.

  if (brain_client_connect (hashcat_ctx, &device_param, &link, NULL, user_options->brain_host, user_options->brain_port, user_options->brain_password, brain_session, 0, BRAIN_FEED_CHUNK, &highest) == false)
  {
    brain_client_disconnect (&link);

    hcfree (device_param.brain_link_in_buf);
    hcfree (device_param.brain_link_out_buf);

    return -1;
  }

  event_log_info (hashcat_ctx, "Feeding brain session 0x%08x, reading candidates from stdin.", brain_session);
  event_log_info (hashcat_ctx, NULL);

  char *line_buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

  u64 read_cnt  = 0;
  u64 fed_cnt   = 0;
  u64 known_cnt = 0;
  u64 long_cnt  = 0;

  bool ok = true;

  while (true)
  {
    char *rc_fgets = fgets (line_buf, HCBUFSIZ_LARGE - 1, stdin);

    const bool eof = (rc_fgets == NULL) ? true : false;

    if (eof == false)
    {
      size_t line_len = in_superchop (line_buf);

      read_cnt++;

      // --stdout writes a candidate it cannot print as $HEX[...], and the wordlist reader decodes that
      // form before a client hashes the candidate. Stored as spelled, it is an entry no client asks
      // about, and the candidate is tested again on every run. --wordlist-autohex-disable keeps the
      // spelling here, as it does in the reader.

      if (user_options->wordlist_autohex == true)
      {
        if (is_hexify ((const u8 *) line_buf, line_len) == true)
        {
          line_len = exec_unhexify ((const u8 *) line_buf, line_len, (u8 *) line_buf, line_len);
        }
      }

      // Mirror what the wordlist reader accepts, so that feeding a list and then cracking that same
      // list feed the brain and query it with the identical set of candidates. The reader drops a word
      // longer than PW_MAX once it is decoded and keeps everything shorter, an empty line included, so
      // this does the same. Storing an over-length word would only add an entry no cracking client can
      // ever ask about, and skipping the empty one would leave a candidate that a client does ask about
      // un-deduplicated.

      if (line_len > PW_MAX)
      {
        long_cnt++;
      }
      else
      {
        u32 *out_buf = device_param.brain_link_out_buf;

        brain_client_generate_hash ((u64 *) &out_buf[device_param.pws_pre_cnt * 2], line_buf, line_len);

        device_param.pws_pre_cnt++;
      }
    }

    const bool full = (device_param.pws_pre_cnt >= BRAIN_FEED_CHUNK) ? true : false;

    if ((full == true) || ((eof == true) && (device_param.pws_pre_cnt > 0)))
    {
      const u64 cnt = device_param.pws_pre_cnt;

      // The two calls key off DIFFERENT counters: lookup reads pws_pre_cnt, commit reads pws_cnt and
      // returns true without sending anything when it is zero. Setting only the first is a commit
      // that silently does nothing, which looks exactly like a successful feed that stores nothing.

      device_param.pws_cnt = cnt;

      if (brain_client_lookup (&device_param, &link, NULL) == false)
      {
        event_log_error (hashcat_ctx, "Brain server stopped answering after %" PRIu64 " candidates. Nothing since the last commit was stored.", fed_cnt);

        ok = false;

        break;
      }

      // The lookup answered with a byte per candidate saying whether the server had already seen it.
      // Counting them is what tells a user their feed is landing where they think it is.

      for (u64 i = 0; i < cnt; i++)
      {
        if (device_param.brain_link_in_buf[i] == 1) known_cnt++;
      }

      if (brain_client_commit (&device_param, &link, NULL) == false)
      {
        event_log_error (hashcat_ctx, "Brain server refused the commit after %" PRIu64 " candidates.", fed_cnt);

        ok = false;

        break;
      }

      device_param.pws_pre_cnt = 0;

      fed_cnt += cnt;
    }

    if (eof == true) break;
  }

  brain_client_disconnect (&link);

  hcfree (line_buf);
  hcfree (device_param.brain_link_in_buf);
  hcfree (device_param.brain_link_out_buf);

  if (ok == false) return -1;

  // Every line read has to be accounted for. Two numbers that differ with nothing saying why reads as
  // a lost candidate, so the skipped count is named whenever it is not zero.

  event_log_info (hashcat_ctx, "Fed %" PRIu64 " candidates from %" PRIu64 " lines into brain session 0x%08x, %" PRIu64 " were already known.", fed_cnt, read_cnt, brain_session, known_cnt);

  if (long_cnt > 0)
  {
    event_log_info (hashcat_ctx, "Skipped %" PRIu64 " line(s) longer than %d bytes, which hashcat would not have used as candidates either.", long_cnt, PW_MAX);
  }

  event_log_info (hashcat_ctx, NULL);

  return 0;
}

// brain_server () is part of the library interface, and its signature stays as released.
// brain_server_dump_folder () takes the dump folder as well, with NULL for the current directory.

int brain_server (const char *listen_host, const int listen_port, const char *brain_password, const char *brain_session_whitelist, const u32 brain_server_timer)
{
  const int rc = brain_server_dump_folder (listen_host, listen_port, brain_password, brain_session_whitelist, brain_server_timer, NULL);

  return rc;
}

int brain_server_dump_folder (const char *listen_host, const int listen_port, const char *brain_password, const char *brain_session_whitelist, const u32 brain_server_timer, const char *dump_folder)
{
  if (brain_sockets_boot () == -1) return -1;

  hc_timer_set (&timer_logging);

  hc_thread_mutex_init (mux_display);

  // The dumps are read from and written to the current directory unless --brain-server-dump-dir
  // names another one. It is checked here, because the first write comes only after the first
  // --brain-server-timer interval and would fail with the server long since running.

  const char *dump_dir = (dump_folder == NULL) ? "." : dump_folder;

  if (hc_path_is_directory (dump_dir) == false)
  {
    brain_logging (stderr, 0, "%s: Not a directory\n", dump_dir);

    return -1;
  }

  // generate random brain password if not specified by user

  char *auth_password = NULL;

  if (brain_password == NULL)
  {
    #define BRAIN_PASSWORD_SZ 20

    auth_password = (char *) hcmalloc (BRAIN_PASSWORD_SZ);

    snprintf (auth_password, BRAIN_PASSWORD_SZ, "%08x%08x", brain_auth_challenge (), brain_auth_challenge ());

    brain_logging (stdout, 0, "Generated authentication password: %s\n", auth_password);
  }
  else
  {
    auth_password = (char *) brain_password;
  }

  // socket stuff

  const int server_fd = socket (AF_INET, SOCK_STREAM, 0);

  if (server_fd == -1)
  {
    brain_logging (stderr, 0, "socket: %s\n", strerror (errno));

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  #if defined (__linux__)
  const int one = 1;

  if (setsockopt (server_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one)) == -1)
  {
    brain_logging (stderr, 0, "setsockopt: %s\n", strerror (errno));

    sock_close (server_fd);

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  if (setsockopt (server_fd, SOL_TCP, TCP_NODELAY, &one, sizeof (one)) == -1)
  {
    brain_logging (stderr, 0, "setsockopt: %s\n", strerror (errno));

    sock_close (server_fd);

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }
  #else

  #endif

  struct sockaddr_in sa;

  memset (&sa, 0, sizeof (sa));

  size_t salen = sizeof (sa);

  sa.sin_family = AF_INET;
  sa.sin_port = htons (listen_port);
  sa.sin_addr.s_addr = INADDR_ANY;

  if (listen_host)
  {
    struct addrinfo hints;

    memset (&hints, 0, sizeof (hints));

    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *address_info = NULL;

    const int rc_getaddrinfo = getaddrinfo (listen_host, NULL, &hints, &address_info);

    if (rc_getaddrinfo == 0)
    {
      struct sockaddr_in *tmp = (struct sockaddr_in *) address_info->ai_addr;

      sa.sin_addr.s_addr = tmp->sin_addr.s_addr;

      freeaddrinfo (address_info);
    }
    else
    {
      brain_logging (stderr, 0, "%s: %s\n", listen_host, gai_strerror (rc_getaddrinfo));

      sock_close (server_fd);

      if (brain_password == NULL) hcfree (auth_password);

      return -1;
    }
  }

  if (bind (server_fd, (struct sockaddr *) &sa, salen) == -1)
  {
    brain_logging (stderr, 0, "bind: %s\n", strerror (errno));

    sock_close (server_fd);

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  if (listen (server_fd, 5) == -1)
  {
    brain_logging (stderr, 0, "listen: %s\n", strerror (errno));

    sock_close (server_fd);

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  brain_server_dbs_t *brain_server_dbs = (brain_server_dbs_t *) hcmalloc (sizeof (brain_server_dbs_t));

  if (brain_server_dbs == NULL)
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  hc_thread_mutex_init (brain_server_dbs->mux_dbs);

  brain_server_dbs->hash_buf = (brain_server_db_hash_t *) hccalloc (BRAIN_SERVER_SESSIONS_MAX, sizeof (brain_server_db_hash_t));
  brain_server_dbs->hash_cnt = 0;

  if (brain_server_dbs->hash_buf == NULL)
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  if (brain_server_read_hash_dumps (brain_server_dbs, dump_dir) == false)
  {
    hcfree (brain_server_dbs->hash_buf);
    hcfree (brain_server_dbs);

    sock_close (server_fd);

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  brain_server_dbs->attack_buf = (brain_server_db_attack_t *) hccalloc (BRAIN_SERVER_ATTACKS_MAX, sizeof (brain_server_db_attack_t));
  brain_server_dbs->attack_cnt = 0;

  if (brain_server_dbs->attack_buf == NULL)
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  if (brain_server_read_attack_dumps (brain_server_dbs, dump_dir) == false)
  {
    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  brain_server_dbs->client_slots = (int *) hccalloc (BRAIN_SERVER_CLIENTS_MAX, sizeof (int));

  if (brain_server_dbs->client_slots == NULL)
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  // session whitelists

  u32 *session_whitelist_buf = (u32 *) hccalloc (BRAIN_SERVER_SESSIONS_MAX, sizeof (u32));
  int  session_whitelist_cnt = 0;

  if (brain_session_whitelist != NULL)
  {
    char *sessions = hcstrdup (brain_session_whitelist);

    if (sessions == NULL)
    {
      brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

      if (brain_password == NULL) hcfree (auth_password);

      return -1;
    }

    char *saveptr = NULL;

    // The loop used to test its condition after the body, so a whitelist of nothing but separators
    // reached hc_strtoul with a null pointer, and the count was not bounded against the array it
    // indexes.

    char *next = strtok_r (sessions, ",", &saveptr);

    while (next != NULL)
    {
      if (session_whitelist_cnt == BRAIN_SERVER_SESSIONS_MAX)
      {
        brain_logging (stderr, 0, "The session whitelist holds more than %d sessions\n", BRAIN_SERVER_SESSIONS_MAX);

        hcfree (sessions);
        hcfree (session_whitelist_buf);

        if (brain_password == NULL) hcfree (auth_password);

        return -1;
      }

      const int session = (const int) hc_strtoul (next, NULL, 16);

      session_whitelist_buf[session_whitelist_cnt] = session;

      session_whitelist_cnt++;

      next = strtok_r ((char *) NULL, ",", &saveptr);
    }

    hcfree (sessions);
  }

  // client options

  brain_server_client_options_t *brain_server_client_options = (brain_server_client_options_t *) hccalloc (BRAIN_SERVER_CLIENTS_MAX, sizeof (brain_server_client_options_t));

  if (brain_server_client_options == NULL)
  {
    brain_logging (stderr, 0, "%s\n", MSG_ENOMEM);

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  for (int client_idx = 0; client_idx < BRAIN_SERVER_CLIENTS_MAX; client_idx++)
  {
    // none of these value change

    brain_server_client_options[client_idx].client_idx            = client_idx;
    brain_server_client_options[client_idx].auth_password         = auth_password;
    brain_server_client_options[client_idx].brain_server_dbs      = brain_server_dbs;
    brain_server_client_options[client_idx].session_whitelist_buf = session_whitelist_buf;
    brain_server_client_options[client_idx].session_whitelist_cnt = session_whitelist_cnt;
  }

  // ready to serve

  brain_logging (stdout, 0, "Brain server started\n");

  if (signal (SIGINT, brain_server_handle_signal) == SIG_ERR)
  {
    brain_logging (stderr, 0, "signal: %s\n", strerror (errno));

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  if (signal (SIGTERM, brain_server_handle_signal) == SIG_ERR)
  {
    brain_logging (stderr, 0, "signal: %s\n", strerror (errno));

    if (brain_password == NULL) hcfree (auth_password);

    return -1;
  }

  brain_server_dumper_options_t brain_server_dumper_options;

  brain_server_dumper_options.brain_server_dbs   = brain_server_dbs;
  brain_server_dumper_options.brain_server_timer = brain_server_timer;
  brain_server_dumper_options.dump_dir           = dump_dir;

  hc_thread_t dump_thr;

  if (hc_thread_create_ok (dump_thr, brain_server_handle_dumps, &brain_server_dumper_options) == false)
  {
    brain_logging (stderr, 0, "Could not start the brain server dump thread: %s\n", strerror (errno));

    return false;
  }

  while (keep_running == true)
  {
    // wait for a client to connect, but not too long

    const int rc_select = select_read_timeout (server_fd, 1);

    if (rc_select == -1)
    {
      keep_running = false;

      break;
    }

    if (rc_select == 0) continue;

    // there's a client!

    struct sockaddr_in ca;

    memset (&ca, 0, sizeof (ca));

    size_t calen = sizeof (ca);

    const int client_fd = accept (server_fd, (struct sockaddr *) &ca, (socklen_t *) &calen);

    char client_addr_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ca.sin_addr, client_addr_str, INET_ADDRSTRLEN);

    brain_logging (stdout, 0, "Connection from %s:%d\n", client_addr_str, ntohs (ca.sin_port));

    const int client_idx = brain_server_get_client_idx (brain_server_dbs);

    if (client_idx == -1)
    {
      brain_logging (stderr, client_idx, "Too many clients\n");

      sock_close (client_fd);

      continue;
    }

    brain_server_client_options[client_idx].client_fd = client_fd;

    hc_thread_t client_thr;

    // comparing the handle against 0 only works where pthread_t is a scalar, so ask the platform

    if (hc_thread_create_ok (client_thr, brain_server_handle_client, &brain_server_client_options[client_idx]) == false)
    {
      brain_logging (stderr, 0, "pthread_create: %s\n", strerror (errno));

      // the client thread frees its slot when it ends, and this one never started

      brain_server_dbs->client_slots[client_idx] = 0;

      sock_close (client_fd);

      continue;
    }

    hc_thread_detach (client_thr);
  }

  brain_logging (stdout, 0, "Brain server stopping\n");

  brain_server_wake_clients (brain_server_dbs, brain_server_client_options);

  hc_thread_wait (1, &dump_thr);

  // A client thread may still be running here, and it uses the tables and the password, so a failed
  // dump leaves them allocated.

  if (brain_server_write_hash_dumps (brain_server_dbs, dump_dir) == false) return -1;

  if (brain_server_write_attack_dumps (brain_server_dbs, dump_dir) == false) return -1;

  // The client threads are detached. Each one uses the tables until it gives its slot back.

  const bool clients_stopped = brain_server_wait_clients (brain_server_dbs);

  if (clients_stopped == false) brain_logging (stderr, 0, "Client threads still running, the server tables stay allocated\n");

  if (clients_stopped == true)
  {
    for (i64 idx = 0; idx < brain_server_dbs->hash_cnt; idx++)
    {
      brain_server_db_hash_t *brain_server_db_hash = &brain_server_dbs->hash_buf[idx];

      brain_server_db_hash_free (brain_server_db_hash);
    }

    for (i64 idx = 0; idx < brain_server_dbs->attack_cnt; idx++)
    {
      brain_server_db_attack_t *brain_server_db_attack = &brain_server_dbs->attack_buf[idx];

      brain_server_db_attack_free (brain_server_db_attack);
    }

    hcfree (brain_server_dbs->hash_buf);
    hcfree (brain_server_dbs->attack_buf);
    hcfree (brain_server_dbs->client_slots);
    hcfree (brain_server_dbs);
    hcfree (brain_server_client_options);
    hcfree (session_whitelist_buf);

    if (brain_password == NULL) hcfree (auth_password);
  }

  sock_close (server_fd);

  #if defined (_WIN)
  WSACleanup ();
  #endif

  return 0;
}

int brain_ctx_init (hashcat_ctx_t *hashcat_ctx)
{
  brain_ctx_t    *brain_ctx    = hashcat_ctx->brain_ctx;
  user_options_t *user_options = hashcat_ctx->user_options;

  #ifdef WITH_BRAIN
  brain_ctx->support = true;
  #else
  brain_ctx->support = false;
  #endif

  if (brain_ctx->support == false) return 0;

  if (user_options->brain_client == true)
  {
    brain_ctx->enabled = true;
  }

  if (user_options->brain_server == true)
  {
    brain_ctx->enabled = true;
  }

  return 0;
}

void brain_ctx_destroy (hashcat_ctx_t *hashcat_ctx)
{
  brain_ctx_t *brain_ctx = hashcat_ctx->brain_ctx;

  if (brain_ctx->support == false) return;

  memset (brain_ctx, 0, sizeof (brain_ctx_t));
}
