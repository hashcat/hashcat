/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "memory.h"
#include "filehandling.h"
#include "path.h"
#include "shared.h"
#include "convert.h"
#include "system.h"
#include "feed.h"
#include "event.h"
#include "folder.h"
#include "paw64.h"
#include "hlfmt.h"

#include <math.h>
#include <limits.h>
#include <inttypes.h>

#if defined (_WIN)
#include <locale.h>
#endif

#include "thread.h"
#include "timer.h"

#include "mask.c"

const int GENERIC_PLUGIN_VERSION = FEEDS_INTERFACE_VERSION_CURRENT;
const int GENERIC_PLUGIN_OPTIONS = GENERIC_PLUGIN_OPTIONS_RULES | GENERIC_PLUGIN_OPTIONS_DEVICE | GENERIC_PLUGIN_OPTIONS_DEVICE_RULES | GENERIC_PLUGIN_OPTIONS_EXPLAIN | GENERIC_PLUGIN_OPTIONS_MASK;

// strtod () resolves to mingw's own implementation here, and that one does not scale across the
// preload workers that parse the terminal lists. _strtod_l () reaches msvcrt's parser instead, which
// does. The locale is not what costs: passing a handle is only how the header reaches that parser.
//
// The handle is made once in global_init (), before any worker exists, and is read only after that.
// It is never released, because this file can be instantiated twice in one run, once as the base
// and once as the amplifier, and the two share this static. NULL when it could not be made, and the
// call falls back to strtod ().

#if defined (_WIN)
static _locale_t pcfg_loc_c = NULL;

#define PCFG_STRTOD(s,e) ((pcfg_loc_c != NULL) ? _strtod_l ((s), (e), pcfg_loc_c) : strtod ((s), (e)))
#else
#define PCFG_STRTOD(s,e) strtod ((s), (e))
#endif

#define PCFG_MAXTOK   24
#define PCFG_MAXSLOT  (PCFG_MAXTOK * 2)

// How many distinct terminal lists one ruleset may bring. The cache that maps a (type, length) key
// to a loaded list is indexed by the list number, so the two have to agree.

#define PCFG_LIST_CACHE 4096

// How many words hintwords= may name or one account may contribute, and how long one hint word may be.
// A command line is for a handful of facts about one person, and hintfile= is the way to give more than
// that, so the cap here is on the settings rather than on the attack.

#define PCFG_HINT_MAX     32
#define PCFG_HINT_LEN_MAX 64

#define PCFG_COSTCAP  64

// One hint word. It points at bytes somebody else owns: the buffer hint_expand () built for a run that
// named its words, or the hash list for one that takes them from an account name. Nothing here copies
// a word.

typedef struct
{
  const u8 *buf;
  u32       len;

} pcfg_hint_t;

// The highest cost a run can carry, which is the costmax parameter times scale. Both cap at
// PCFG_COSTCAP, so anything sized for one cost level per unit of costmax alone is short at any scale
// above one, and a span reaches this.

#define PCFG_SPANCAP  ((PCFG_COSTCAP * PCFG_COSTCAP) + 1)

#define PCFG_MAXROOT  16

#define PCFG_FRONT_UNITS    100000000

#define PCFG_PROBE_UNITS    4000000

#define PCFG_STEP_UNITS     100000

// An OMEN level may contribute at most this much to the order. The escape numbers the guesses of a
// level in a u64, so a level past that cannot be walked, and this is far inside it.

#define PCFG_OMEN_LVL_MAX   ((u64) 1 << 45)

// The most candidates the order may number. A position past a saturated total cannot be addressed, so
// the ladder ends at the first cost that would pass this. The core multiplies the count by the rules
// and has to stay inside 128 bits doing it, so 2^96 leaves it 32 bits, and no run enumerates anywhere
// near that many. On a 32-bit host, where a u128 is a u64, it is 2^62, which leaves a u64 two bits.

#ifdef U128_WIDE
#define PCFG_ORDER_MAX      ((u128) 1 << 96)
#else
#define PCFG_ORDER_MAX      ((u128) 1 << 62)
#endif

#define PCFG_DEV_KBITS_DEF  0
#define PCFG_DEV_KBITS_MIN  18

#define PCFG_DEV_KBITS_PROBE 22
#define PCFG_DEV_KBITS_MAX  27

#define PCFG_DEV_RECT_WANT  (PCFG_DEV_LANES * 16)

typedef struct
{
  u32  cnt;
  u32 *off;
  u8  *buf;

  u8  *ubuf;

  u32  nb;
  u32 *b_cost;
  u32 *b_start;
  u32 *b_cnt;
  u32 *b_len;

  u32  fixed_len;
  u32  min_len;
  u32  max_len;

  // Which entry of the list it was built from, for a list a mask filtered down. A hint slot names one of
  // the words the run was given, and those live beside the list rather than in it, so the entry index is
  // the only way back to the word. Filtering renumbers the entries, and this is what undoes that. NULL on
  // the lists the grammar built, where an entry is its own answer.

  u32 *src;

  // Whether b_cost never decreases. It comes from the order of lines in the terminal file, which
  // nothing here controls, and the unit table build can only stop early on a list where it holds.

  bool cost_asc;

  // What the grammar called this list, kept only so that a structure can be written back out the way
  // its line in grammar.txt read it. Nothing in the enumeration reads them.

  u8   ty;
  u32  ln;

} pcfg_tlist_t;

// One list's widths and bucket counts as they stood before the device's cost cut, which shortens the
// lists in place. Only what the cut writes over is kept: the entries themselves stay where they are,
// and the last bucket it shortens is the only one whose count it can touch.

typedef struct
{
  u32 cnt;
  u32 nb;
  u32 fixed_len;
  u32 min_len;
  u32 max_len;

  u32 b_at;  // the bucket whose count was shortened, or 0xffffffff for none
  u32 b_cnt;

} pcfg_tsave_t;

typedef enum
{
  PCFG_SLOT_TERM = 0,
  PCFG_SLOT_MASK = 1,

} pcfg_slot_kind_t;

typedef struct
{
  u32 nslot;

  // Whether suf and usuf hold u128 entries rather than u64 ones. They sit here because this is padding
  // on a 64-bit host, so the two cost the record nothing.

  bool suf_wide;
  bool usuf_wide;

  // Sized to the slots the structure has rather than to PCFG_MAXSLOT, out of one arena.

  u8  *kind;
  u16 *list;

  // Characters this slot contributes, which is the number the structure's token carried. The list
  // handle alone cannot say it: a flat X or Y token of any length shares one list, and a candidate
  // cannot be cut back into segments without knowing where the cuts go.

  u16 *tlen;

  // The most and the fewest bytes a bucket of this slot may hold, or zero where nothing bounds it.
  // The ceiling is pw_max less what the other slots spend at their shortest. The floor is pw_min
  // less what they can spend at their longest. A bucket outside them cannot appear in a candidate
  // the hash mode accepts, whatever the others choose. Sized per slot, out of the same arena.

  u16 *cap;
  u16 *flr;

  // Hint slots this structure has. Nearly every structure of a hint ruleset has one and cannot spell a
  // word twice whatever the words are, so this is what keeps the repeat test off the common path.

  u32 hslot;

  u32 cost;
  u32 cmin;
  u32 cmax;

  // The counts by cost, read through suf_at () and usuf_at (). A row keeps only the costs from its
  // first nonzero count to its last, cmin to cmax for suf and ucmin to ucmax for usuf, and is as wide
  // as its largest count, see row_trim ().

  void *suf;

  void *usuf;

  u32 ucmin;
  u32 ucmax;

  u32 cut;

  u32 total_len;

} pcfg_struct_t;

// The probe works on this many structures when the ruleset holds more. It ranks configurations and
// produces nothing, and grammar.txt is most probable first, so the head ranks them as the whole
// would.

#define PCFG_PROBE_STRUCTS  250000

// The three the kernel also reads are not written again here. The feed writes the tables the kernel
// walks, so a level, a length in bytes and a count of transitions have to be one constant and not
// two: they are in OpenCL/inc_types.h, which include/types.h already brings in.

#define PCFG_OMEN_MAXNGRAM 8

// Widening a cell of the escape stops buying anything past this point, and measured flat beyond it.

#define PCFG_OMEN_WIDE_MAX 32768

typedef struct
{
  u32 dst;
  u32 coff;
  u8  clen;
  u8  lvl;

} pcfg_omen_tr_t;

typedef struct
{
  u32  clen;
  bool utf8;
  u32  kmax;
  u32  bmax;

  u32  nctx;
  u32 *ctx_off;
  pcfg_omen_tr_t *tr;
  u32  tr_cnt;

  u8  *cbuf;
  u32  cbuf_len;

  u32 *ip_ctx;
  u32 *ip_off;
  u8  *ip_len;
  u32  ip_lvl_off[PCFG_OMEN_MAXLVL + 2];
  u32  nip;

  u8  *ln_lvl;
  u8  *ln_k;
  u32  ln_cnt;

  // Lengths this model holds that the hash mode cannot accept, and so are not enumerated.

  u32  ln_drop;

  u64 *w;

  // One bit per weight: whether anything finishes from there at all. The kernel reads it instead of
  // the weight itself where all it has to know is live or dead, which is once per transition of every
  // step.

  u32 *wbit;

  u64 *ipsum;

  double *tprob;
  u64    *tcnt;

  u64 bytes;

  // The longest guess the model can write, in bytes, and what a bounded run left out of it.

  u32 maxbytes;
  u32 drop_tr;
  u32 drop_ip;

  // Which ruleset it was read from, and whether only its summary is here. A stub has every count and
  // none of the tables, see omen_sum_load ().

  u32  root;
  bool stub;

  // Whether a file it came from stopped on a read error. Such a model is never kept as a summary.

  bool broken;

} pcfg_omen_t;

typedef struct
{
  u32 mi;
  u32 lvl;
  u32 cost;
  u64 cnt;

} pcfg_omen_lvl_t;

// Slot storage comes in blocks. A block is never grown, only followed by another, so a pointer
// handed out of one stays valid for the life of the ruleset.

typedef struct pcfg_slotarena
{
  struct pcfg_slotarena *next;

  size_t used;
  size_t size;

  u8 base[];

} pcfg_slotarena_t;

typedef struct
{
  pcfg_tlist_t *lists;
  u32           lists_cnt;

  pcfg_struct_t *structs;
  u32            structs_cnt;

  pcfg_slotarena_t *slots;

  // The cost the ladder stopped at, and zero when it ran to the end.

  u32 lvl_stop;

  // The budget ceiling the device tables were trimmed to, and zero where they were not trimmed.

  u32 omen_dev_bmax;

  // The cost ceiling the terminals were cut at, which is costmax until the pool does not fit and the
  // search lowers it. Separate from costmax, which governs the structures and is the user's.

  u64 term_costmax;

  // Structures the probe works on. Zero means all, which is what the final build uses. probing says
  // a round is the probe's rather than the build's, which probe_n cannot: a grammar small enough not
  // to be sampled leaves it zero throughout.

  u32  probe_n;
  bool probing;

  // Whether the tables in hand came out of the cache, so the run knows there is nothing to write
  // back.

  bool cache_hit;

  // Whether the tables in hand cover every structure, so a cache miss can keep them.

  bool tables_final;

  pcfg_omen_t     *omen;
  u32              omen_cnt;

  pcfg_omen_lvl_t *omen_lvl;
  u32              omen_lvl_cnt;

  u64              omen_keyspace;
  u64              omen_bytes;

  // Set while a model is a stub. The rulesets are kept for as long as it may still have to be read.

  bool                omen_stub;
  struct pcfg_root   *omen_roots;
  u32                 omen_nroots;

  // The first position the threads generate. It is zero unless the escape was left out.

  u128 start;

  u32              m_lines;
  bool             omen_want;

  // The candidate lookup= was asked about, pointing into the argument it came from, so it is not
  // freed. NULL when the run was asked to crack rather than to describe.

  const char      *lookup;

  u32  *lvl_cost;
  u128 *lvl_pref;
  u32   lvl_cnt;

  u32  **ls_struct;
  u128 **ls_pref;
  u32   *ls_cnt;

  u128 keyspace;

  u64 scale;
  u64 costmax;

  // The lengths the hash mode accepts, read once from the hashconfig. A candidate outside them is
  // thrown away in fill_generic () after it has been built, so a structure that cannot land inside
  // them is work with no possible outcome and is not admitted at all. pwmax 0 means the run never
  // said, and then nothing is filtered.

  u32 pwmin;
  u32 pwmax;

  // The mask the run was given, and what it allows at each position. NULL where the run named none,
  // which is what every walk tells the two apart by. The mask fixes the length, so pwmin and pwmax are
  // both its position count, and the grammar is rewritten to hold only what it admits: see the comment
  // on mask_filter ().

  const char *mask;

  // Whether the run named a length of its own, as pwmin or pwmax. The escape counts by level rather than
  // by length, so it can only be exact about a bound it was told about: see omen_load_one ().

  bool pw_named;

  mask_css_t *mcss;

  // Whether that mask admits any byte above 0x7e, asked once. A character stored in more than one byte
  // always carries a lead byte there, so where this is false no such character can stand anywhere in the
  // mask and the per character treatment of a run holding one buys nothing.

  bool mcss_high;

  // What a contains= run names: pieces in mask syntax, comma separated, every one of which a candidate
  // has to hold somewhere, each on bytes of its own. NULL where the run named none. Each piece is kept as
  // what it allows at each of its own positions, beside its own text for the messages that name one,
  // which points into contains_buf. mask_filter () slides one piece at a time over every offset a
  // structure can reach, so in such a run mcss is a working copy that holds ccss, the piece being placed,
  // at one offset at a time and admits every byte everywhere else.

  const char *contains;

  char *contains_buf;

  mask_css_t **cpiece;
  char       **cpiece_text;
  u32          cpiece_cnt;

  const mask_css_t *ccss;

  // While mask_filter () runs, claim holds PCFG_CONTAINS_MAX bytes for every structure: the offset each
  // piece placed so far stands at in it. cpass is the piece being placed now, which takes no byte of
  // those.

  u8 *claim;

  u32 cpass;

  // The hint list, which is what a hint ruleset puts where a trained ruleset has its letters.
  //
  // hint_cnt is how wide that list is: the number of words a named set holds, counting every case form
  // separately, or the number every account contributes. It is the same number for every account,
  // because a list whose bucket shape does not change is what lets one grammar and one cost index
  // serve a whole hash file. An account with fewer words wraps onto the ones it has.
  //
  // hint_min and hint_max bound the word lengths, and they are what the structure filter adds into a
  // candidate's byte bounds. Zero for hint_cnt means the ruleset has no hint token and this is an
  // ordinary pcfg run.

  u32 hint_cnt;
  u32 hint_min;
  u32 hint_max;

  // A fixed set of hint words, for a run that names them rather than taking them from a hash file:
  // hintwords= on the command line, or hintfile= naming a file. hw_store owns the bytes either way and
  // the entries cut it into words, so a word costs one pointer and a length whichever way it arrived.
  //
  // hw_cost is what each word is worth, and it is what the list's buckets are cut on. A word list with
  // no probabilities in it is uniform, so the whole file is one bucket and the grammar reaches every
  // word before it decorates any of them.

  char        *hw_store;
  pcfg_hint_t *hw;
  u32         *hw_cost;
  u32          hw_cnt;

  // Which word of the named set each entry of the list came from, and how many words there were before
  // the case forms were folded in. One word becomes up to three entries, and telling a candidate that
  // spells one fact twice from one that spells two different facts is a question about the word rather
  // than about the bytes, so "tomTom" reads as tom twice. See hint_repeated ().
  //
  // NULL wherever nothing folded the words: an account's set keeps its mask slot and one entry is one
  // word there, so the entry index is the answer.

  u32 *hw_src;
  u32  hw_srcs;

  // Whether a candidate may spell each hint word at most once. On by default, because a hint is a fact
  // about one person and a password built on a fact holds it once. A run that wants "tomtom" back names
  // tom twice, which makes it two words of the list, and one slot's source is only ever one of them.
  // hintrepeat=1 turns the rule off and gives back the run this attack shipped with.

  bool hint_once;

  // Which curve a word with no probability of its own is given. See hint_rank_cost ().

  u32 hint_rank;

  // Whether the hint words carry their own case, which they do whenever the run named them rather than
  // promising to supply them per candidate. Then, whether the masks have been folded into them yet and
  // the buffer holding the forms that came out. See hint_expand ().

  bool  hint_cased;
  bool  hint_done;
  char *hw_cased;

  // Whether a structure asked for the hint list. It separates a ruleset that needs supplied words from
  // one that does not, which is the difference between a run that named none and a run that needed none.

  bool hint_wanted;

  // Where the hint words come from when every hash gets a different set: the account names in front of
  // the hashes. Borrowed from the hash list, which outlives the feed, so no bytes here are copied or
  // freed.
  //
  // The stream is round major. Round r is grammar rank r for every account, so the grammar is walked
  // once per round rather than once per candidate, and what is left per candidate is cutting one name
  // up and copying a word. acct_rounds is how many rounds there are, which is as many as the grammar
  // has ranks.

  hashinfo_t **acct_info;
  u64          acct_cnt;
  u128         acct_rounds;

  // Structures those bounds took out of the grammar, and whether any bucket is bounded at all. The
  // first names the reason where a run ends up with nothing to enumerate. The second keeps a run the
  // hash mode does not bound on exactly the path it was on before.

  u32  out_of_range;
  bool bounded;

  u32 kbits;
  u32 threads;
  bool walk;

  char named[192];

  // The same rulesets as they were written on the command line rather than as they resolved on disk.
  // What names the attack is the resolved form, because two spellings of one ruleset are one attack;
  // what a person reads on the status screen is what they typed.

  char named_given[192];

  u32 maxword;
  u32 maxbyte;

  u64 front_rect;

  // Which pair the per structure suffix arrays currently hold, so a caller that wants the same pair
  // again reuses them instead of building them a second time.

  bool built;
  u32  built_maxword;
  u32  built_kbits;

  double maxgain;

  u32 *pool;
  u64  pool_size;
  u32 *pool_base;

  u32 *ent_base;
  bool varlen;

  hashcat_ctx_t *hcctx;

  u32 *pool_ubase;

  u32  il_cnt;

  u32  *ulvl_cost;
  u128 *ulvl_pref;
  u32   ulvl_cnt;

  u32  **uls_struct;
  u128 **uls_pref;
  u32   *uls_cnt;

  // The same two prefixes counted in candidates. A cell holds a varying number of them, so what
  // lies before a base word cannot be had by multiplying, and the host index counts a different
  // set.


  // When list_get () last reported. Here rather than in a static, so it restarts for the next
  // ruleset.

  hc_timer_t say_lists;
  bool       say_lists_on;

  // What the ruleset is, for the cache below. Zero when it could not be worked out, which turns the
  // cache off rather than risking the wrong answer. cache_ok is what cache= asked for.

  u64  ident;
  bool cache_ok;

  u128 units;

  // Where the escape's two regions sit in the pool, in words. The head holds everything read off the
  // first part and is packed at the front. The tail holds the weights and the start sums and stays
  // where the whole region used to be, past the terminals. Whether the escape goes to the device at
  // all, which is what the pool has to have room for, and how many candidates one cell of it carries.

  u32  omen_pool_base;
  u32  omen_tail_base;

  // The levels the escape had before it was taken out of the index for the device. The index is one
  // ladder for both engines, so taking the escape out of it takes it off the host engine too, and a
  // run that falls back after that would lose it. Zero where nothing was taken out.

  u32  omen_lvl_kept;

  // The ladder as it was before the device's ceiling was applied. The drop branch can put the
  // levels back from the count alone, because it leaves the array whole, but the trim branch
  // compacts it in place and the levels it passed over are overwritten. So it keeps a copy, and
  // the fallback restores from that rather than from a count that would read what was written
  // over. NULL where nothing was trimmed.

  pcfg_omen_lvl_t *omen_lvl_save;

  // The terminal lists as they were before the device's cost cut shortened them, one entry per list.
  // The cut is in place and destructive: the entries above the ceiling are still in the buffers but
  // nothing counts them any more, so a run that cuts for the device and then falls back to the host
  // engine would enumerate a smaller grammar than costmax asked for, for a pool it no longer uses.
  // NULL where nothing was cut.

  pcfg_tsave_t *term_save;
  u64  omen_head_words;
  bool omen_head_front;
  bool omen_dev;
  u64  omen_width;

} pcfg_global_t;

typedef struct
{
  u32 oi;
  u32 lni;
  u32 ipi;
  u32 k;

  u32 ipl;

  // What was left of the rank at the head of the opening. The walk itself does not need it, the
  // device does: it is where a lane resumes from instead of spending its own rank from the top.

  u64 ipn;

  u32 ctx  [PCFG_OMEN_MAXK + 1];
  u32 ti   [PCFG_OMEN_MAXK];
  u32 bud  [PCFG_OMEN_MAXK + 1];
  u32 boff [PCFG_OMEN_MAXK + 1];

  u8  buf[PCFG_OMEN_MAXBYTE];
  u32 len;

} pcfg_omen_walk_t;

typedef struct
{
  u128 pos;
  bool valid;

  bool omen;

  pcfg_omen_walk_t om;

  u32 si;
  u32 cost;
  u32 idx[PCFG_MAXSLOT];

  // The hint words this candidate is built from, and how many there really are. They point at the
  // global list or at the hash list rather than being copied. hint_seed () sets them once when the
  // thread is made for a run that named its words, and the account attack resets them per candidate.
  //
  // A hint slot's digit may name a word this account does not have, because the list's shape is the
  // same for every account and accounts are not. The digit wraps in that case: -a 9 pairs word N with
  // salt N, so refusing to produce a candidate would move every later word onto the previous hash and
  // hashcat stops the run rather than allow it. A repeat costs the card one hash it has already done,
  // which is the cheapest thing there is to put here.

  const pcfg_hint_t *hint;
  u32                hint_cnt;

  // Where a per account hint set is cut. A run naming its words points hint at the loaded list instead
  // and leaves this alone.

  pcfg_hint_t hint_own[PCFG_HINT_MAX];

  // Which round the unranked template in idx[] belongs to. Everything in one round shares it, so this
  // is what turns one grammar walk into a whole pass over the hash list.

  u128 round;
  bool round_valid;

  // Where the one hint that is not a substring of an account name is built.

  char hint_scratch[ASSOCIATION_HINT_SCRATCH];

  u32 inner;
  u32 inner_end;

  u32 buck[PCFG_MAXSLOT];

  u32 devstart;

  // These are indexed by the token number, and a structure's token count is bounded by its slot
  // count rather than by PCFG_MAXTOK: a token of one slot gives one token per slot, so a structure
  // at the PCFG_MAXSLOT limit has that many tokens. Sizing them for slots costs a few hundred bytes
  // per thread and removes the mismatch.

  u32  tcnt;
  u32  tslot[PCFG_MAXSLOT];
  u32  tba[PCFG_MAXSLOT];
  u32  tbm[PCFG_MAXSLOT];
  u32  trem[PCFG_MAXSLOT];
  u32  tcap[PCFG_MAXSLOT];
  u32  tfcap[PCFG_MAXSLOT];
  bool tdev[PCFG_MAXSLOT];
  u64  te[PCFG_MAXSLOT];

  // Where the host half of a folded token's bucket begins. A bucket that folds holds the device
  // partitions first and the host entries behind them, and this is the boundary between the two.

  u128 tdblk[PCFG_MAXSLOT];

  struct pcfg_pf *pf;

  // Only row zero of a structure's suffix table is kept. The rows below it are rebuilt here for the
  // one structure this thread is taking apart.

  u128 *sufrows;
  u32   sufrows_si;
  u32   sufrows_cap;

  // The unit tables, the same way.

  u128 *urows_u;
  u128 *urows_d;
  u32   urows_si;
  u32   urows_cap;
  u32   urows_capnb;

  // What an escape cell hands the kernel: the base index inside its level, how many candidates the
  // cell carries, which model and which of its levels the cell came from, and that level's OMEN cost,
  // which is what the kernel unranks against.

  u64  omen_n;
  u64  omen_rect;
  u32  omen_mi;
  u32  omen_oi;
  u32  omen_t;

} pcfg_thread_t;

// Every thread that builds candidates needs the hint words, and there are four places that make one:
// thread_init () for a device thread, the prefetch worker, and the two probes. A thread that missed
// them produces no candidate at all, which surfaces as the feed failing rather than as bad output, so
// they are seeded from one function rather than four times over.
//
// This carries the words a run named on its command line. A run reading them out of a hash file sets
// them per candidate instead, because they are a different set for every account.

static void hint_seed (const pcfg_global_t *pg, pcfg_thread_t *th)
{
  if (pg == NULL) return;

  th->hint     = pg->hw;
  th->hint_cnt = pg->hw_cnt;
}

// The rows above are rebuilt onto whichever thread did the walking, so every place that lets one of
// these go has to give them back first. Freeing the thread alone leaves the largest thing it held.

static void thread_scratch_free (pcfg_thread_t *th)
{
  hcfree (th->sufrows);
  hcfree (th->urows_u);
  hcfree (th->urows_d);

  th->sufrows = NULL;
  th->urows_u = NULL;
  th->urows_d = NULL;
}

// Under a minute the milliseconds are kept, so a quick step does not read as zero.

static const char *pcfg_duration (const double sec, char *out, const size_t n)
{
  const double s = (sec < 0.0) ? 0.0 : sec;

  const long t = (long) s;

  if (s >= 3600.0) snprintf (out, n, "%ldh %02ldm", t / 3600, (t % 3600) / 60);
  else if (s >= 60.0) snprintf (out, n, "%ldm %02lds", t / 60, t % 60);
  else snprintf (out, n, "%lds %03ldms", t, (long) ((s - (double) t) * 1000.0));

  return out;
}

static void pmsg (const pcfg_global_t *pg, const char *fmt, ...)
{
  char buf[HCBUFSIZ_TINY];

  va_list ap;

  va_start (ap, fmt);

  vsnprintf (buf, sizeof (buf), fmt, ap);

  va_end (ap);

  if (pg->hcctx != NULL)
  {
    event_log_info (pg->hcctx, "%s", buf);

    return;
  }

  printf ("%s\n", buf);
}

static void gerr (generic_global_ctx_t *g, const char *fmt, ...)
{
  va_list ap;

  va_start (ap, fmt);
  vsnprintf (g->error_msg, sizeof (g->error_msg), fmt, ap);
  va_end (ap);

  g->error = true;
}

// A ruleset can count more candidates than a u64 holds: a hints run over a long ranked hint file
// passes 2^64 well before costmax. So the suffix rows, the two ladders and every rank in them are
// u128, and every add and every multiply on them saturates. What stays a u64 is what cannot pass one:
// a product of two bucket counts, a cell, and the escape, which numbers a level in a u64.
//
// The overflow tests are the ones libhashcat exports, written out here instead of called. These sit in
// the innermost loop of the suffix build, and a call into another shared object there cannot be
// inlined, so it costs a spill of the loop registers on every single addition.

static u64 sat_mul (const u64 a, const u64 b)
{
  if (a == 0) return 0;
  if (b == 0) return 0;

  if (a > (UINT64_MAX / b)) return UINT64_MAX - 1;

  const u64 r = a * b;

  return r;
}

static u64 sat_add (const u64 a, const u64 b)
{
  // The carry test without a branch. A branch in an inner loop is what stops the compiler doing
  // several lanes at once, and sat_add_u128 () below is written the same way.

  const u64 r = a + b;

  const u64 v = (r < a) ? (UINT64_MAX - 1) : r;

  return v;
}

static u128 sat_mul_u128 (const u128 a, const u128 b)
{
  u128 r = 0;

  if (__builtin_mul_overflow (a, b, &r) == true) return U128_MAX - 1;

  return r;
}

static u128 sat_add_u128 (const u128 a, const u128 b)
{
  const u128 r = a + b;

  const u128 v = (r < a) ? (U128_MAX - 1) : r;

  return v;
}

static bool pcfg_fopen (HCFILE *fp, const char *path)
{
  if (hc_fopen (fp, path, "rb") == true) return true;

  char xz[PATH_MAX + 1];

  const int len = snprintf (xz, sizeof (xz), "%s.xz", path);

  if (len < 0) return false;
  if (len >= (int) sizeof (xz)) return false;

  const bool rc = hc_fopen (fp, xz, "rb");

  return rc;
}

#define PCFG_TAR_BLOCK 512
#define PCFG_ARC_NAME  257

typedef struct
{
  char   name[PCFG_ARC_NAME];

  size_t off;
  size_t len;

} pcfg_arc_ent_t;

typedef struct
{
  u8 *buf;

  size_t len;

  pcfg_arc_ent_t *ent;

  u32 ent_cnt;

} pcfg_arc_t;

static u64 tar_octal (const char *s, const u32 n)
{
  u64 v = 0;

  for (u32 i = 0; i < n; i++)
  {
    const char c = s[i];

    if (c < '0') continue;
    if (c > '7') continue;

    v = (v * 8) + (u64) (c - '0');
  }

  return v;
}

static void *slots_alloc (pcfg_global_t *pg, const size_t want)
{
  const size_t need = (want + 7) & ~(size_t) 7;

  if ((pg->slots == NULL) || ((pg->slots->used + need) > pg->slots->size))
  {
    const size_t blk = (need > (1u << 20)) ? need : (1u << 20);

    pcfg_slotarena_t *a = (pcfg_slotarena_t *) hcmalloc (sizeof (pcfg_slotarena_t) + blk);

    if (a == NULL) return NULL;

    a->next = pg->slots;
    a->used = 0;
    a->size = blk;

    pg->slots = a;
  }

  void *p = pg->slots->base + pg->slots->used;

  pg->slots->used += need;

  return p;
}

static void slots_free (pcfg_global_t *pg)
{
  pcfg_slotarena_t *a = pg->slots;

  while (a != NULL)
  {
    pcfg_slotarena_t *n = a->next;

    hcfree (a);

    a = n;
  }

  pg->slots = NULL;
}

static const char *PCFG_RULESET_DIRS[] = { "Grammar", "Alpha", "Capitalization", "Digits", "Other", "Keyboard", "Context", "Years", "Omen" };

#define PCFG_RULESET_DIRS_CNT (sizeof (PCFG_RULESET_DIRS) / sizeof (PCFG_RULESET_DIRS[0]))

static bool arc_is_ruleset_dir (const char *s, const size_t n)
{
  for (u32 i = 0; i < PCFG_RULESET_DIRS_CNT; i++)
  {
    if (strlen (PCFG_RULESET_DIRS[i]) != n) continue;

    if (strncmp (s, PCFG_RULESET_DIRS[i], n) == 0) return true;
  }

  return false;
}

static void arc_free (pcfg_arc_t *a)
{
  if (a == NULL) return;

  hcfree (a->buf);
  hcfree (a->ent);

  hcfree (a);
}

static pcfg_arc_t *arc_load (const char *path)
{
  HCFILE fp;

  if (hc_fopen (&fp, path, "rb") == false) return NULL;

  size_t cap = 1024 * 1024;
  size_t len = 0;

  u8 *buf = (u8 *) hcmalloc (cap);

  if (buf == NULL)
  {
    hc_fclose (&fp);

    return NULL;
  }

  while (true)
  {
    if (len == cap)
    {
      // Doubling cap past half of size_t would wrap it to 0, which a 32-bit build reaches at 2 GiB. A
      // realloc to 0 bytes frees the buffer, and the failure below would then free it a second time.

      if (cap > (SIZE_MAX / 2))
      {
        hcfree (buf);
        hc_fclose (&fp);

        return NULL;
      }

      cap *= 2;

      u8 *nb = (u8 *) hcrealloc (buf, len, cap - len);

      if (nb == NULL)
      {
        hcfree (buf);
        hc_fclose (&fp);

        return NULL;
      }

      buf = nb;
    }

    const size_t got = hc_fread (buf + len, 1, cap - len, &fp);

    if (got == 0) break;
    if (got == (size_t) -1) break;

    len += got;
  }

  hc_fclose (&fp);

  pcfg_arc_t *a = (pcfg_arc_t *) hccalloc (1, sizeof (pcfg_arc_t));

  if (a == NULL)
  {
    hcfree (buf);

    return NULL;
  }

  a->buf = buf;
  a->len = len;

  u32 room = 64;

  a->ent = (pcfg_arc_ent_t *) hcmalloc (room * sizeof (pcfg_arc_ent_t));

  if (a->ent == NULL)
  {
    arc_free (a);

    return NULL;
  }

  size_t at = 0;

  while ((at + PCFG_TAR_BLOCK) <= len)
  {
    const char *h = (const char *) (buf + at);

    if (h[0] == 0) break;

    const u64 size = tar_octal (h + 124, 12);

    const char type = h[156];

    at += PCFG_TAR_BLOCK;

    // An entry whose size runs past the end of the archive ends the walk here. The size field holds up
    // to 36 bits. A 32-bit size_t truncates that, and stepping over it could then put the offset anywhere
    // in the buffer or in front of it.

    if (size > (u64) (len - at)) break;

    if ((type == '0') || (type == 0))
    {
      if ((at + size) <= len)
      {
        char name[PCFG_ARC_NAME];

        const char *pre = h + 345;

        if (pre[0] != 0)
        {
          snprintf (name, sizeof (name), "%.155s/%.100s", pre, h);
        }
        else
        {
          snprintf (name, sizeof (name), "%.100s", h);
        }

        const char *rel = name;

        if ((rel[0] == '.') && (rel[1] == '/')) rel += 2;

        if (a->ent_cnt == room)
        {
          const u32 was = room;

          room *= 2;

          pcfg_arc_ent_t *ne = (pcfg_arc_ent_t *) hcrealloc (a->ent, was * sizeof (pcfg_arc_ent_t), (room - was) * sizeof (pcfg_arc_ent_t));

          if (ne == NULL)
          {
            arc_free (a);

            return NULL;
          }

          a->ent = ne;
        }

        pcfg_arc_ent_t *e = &a->ent[a->ent_cnt];

        snprintf (e->name, sizeof (e->name), "%s", rel);

        e->off = at;
        e->len = (size_t) size;

        a->ent_cnt++;
      }
    }

    at += ((size_t) size + PCFG_TAR_BLOCK - 1) & ~((size_t) PCFG_TAR_BLOCK - 1);
  }

  if (a->ent_cnt > 0)
  {
    const char *slash = strchr (a->ent[0].name, '/');

    if (slash != NULL)
    {
      const size_t n = (size_t) (slash - a->ent[0].name);

      bool strip = true;

      if (arc_is_ruleset_dir (a->ent[0].name, n) == true) strip = false;

      for (u32 i = 1; i < a->ent_cnt; i++)
      {
        if (strncmp (a->ent[i].name, a->ent[0].name, n + 1) != 0) strip = false;
      }

      if (strip == true)
      {
        for (u32 i = 0; i < a->ent_cnt; i++)
        {
          memmove (a->ent[i].name, a->ent[i].name + n + 1, strlen (a->ent[i].name + n + 1) + 1);
        }
      }
    }
  }

  return a;
}

static const char *PCFG_DEFAULT_ROOT[] = { "default-passwords" };

#define PCFG_DEFAULT_ROOTS 1

static bool pcfg_has_sep (const char *s)
{
  if (strchr (s, '/')  != NULL) return true;

  #if defined (_WIN) || defined (__CYGWIN__)
  if (strchr (s, '\\') != NULL) return true;
  #endif

  return false;
}

static char *pcfg_resolve_root (const generic_global_ctx_t *global_ctx, const char *name, bool *by_name)
{
  if (by_name) *by_name = false;

  if (pcfg_has_sep (name) == true) return hcstrdup (name);

  const char *roots[] = { global_ctx->profile_dir, global_ctx->shared_dir };

  for (u32 i = 0; i < 2; i++)
  {
    if (roots[i] == NULL) continue;

    const char *forms[] = { "%s/pcfg/%s", "%s/pcfg/%s.tar.xz" };

    for (u32 k = 0; k < 2; k++)
    {
      char *path = (char *) hcmalloc (HCBUFSIZ_TINY);

      snprintf (path, HCBUFSIZ_TINY, forms[k], roots[i], name);

      if (hc_path_exist (path) == true)
      {
        if (by_name) *by_name = true;

        return path;
      }

      hcfree (path);
    }
  }

  return hcstrdup (name);
}

static bool arc_open (const pcfg_arc_t *a, const char *rel, HCFILE *fp)
{
  for (u32 i = 0; i < a->ent_cnt; i++)
  {
    const pcfg_arc_ent_t *e = &a->ent[i];

    if (strcmp (e->name, rel) != 0) continue;

    const bool rc = hc_fopen_mem (fp, a->buf + e->off, e->len);

    return rc;
  }

  return false;
}

typedef struct
{
  u32 lo;
  u32 hi;
  u32 step;
  int delta;

} pcfg_uc_range_t;

static const pcfg_uc_range_t PCFG_UC[] =
{
  { 0x00061, 0x0007a, 1,    -32 },
  { 0x000b5, 0x000b5, 1,    743 },
  { 0x000e0, 0x000f6, 1,    -32 },
  { 0x000f8, 0x000fe, 1,    -32 },
  { 0x000ff, 0x000ff, 1,    121 },
  { 0x00101, 0x0012f, 2,     -1 },
  { 0x00133, 0x00137, 2,     -1 },
  { 0x0013a, 0x00148, 2,     -1 },
  { 0x0014b, 0x00177, 2,     -1 },
  { 0x0017a, 0x0017e, 2,     -1 },
  { 0x00180, 0x00180, 1,    195 },
  { 0x00183, 0x00185, 2,     -1 },
  { 0x00188, 0x00188, 1,     -1 },
  { 0x0018c, 0x0018c, 1,     -1 },
  { 0x00192, 0x00192, 1,     -1 },
  { 0x00195, 0x00195, 1,     97 },
  { 0x00199, 0x00199, 1,     -1 },
  { 0x0019a, 0x0019a, 1,    163 },
  { 0x0019e, 0x0019e, 1,    130 },
  { 0x001a1, 0x001a5, 2,     -1 },
  { 0x001a8, 0x001a8, 1,     -1 },
  { 0x001ad, 0x001ad, 1,     -1 },
  { 0x001b0, 0x001b0, 1,     -1 },
  { 0x001b4, 0x001b6, 2,     -1 },
  { 0x001b9, 0x001b9, 1,     -1 },
  { 0x001bd, 0x001bd, 1,     -1 },
  { 0x001bf, 0x001bf, 1,     56 },
  { 0x001c5, 0x001c5, 1,     -1 },
  { 0x001c6, 0x001c6, 1,     -2 },
  { 0x001c8, 0x001c8, 1,     -1 },
  { 0x001c9, 0x001c9, 1,     -2 },
  { 0x001cb, 0x001cb, 1,     -1 },
  { 0x001cc, 0x001cc, 1,     -2 },
  { 0x001ce, 0x001dc, 2,     -1 },
  { 0x001dd, 0x001dd, 1,    -79 },
  { 0x001df, 0x001ef, 2,     -1 },
  { 0x001f2, 0x001f2, 1,     -1 },
  { 0x001f3, 0x001f3, 1,     -2 },
  { 0x001f5, 0x001f5, 1,     -1 },
  { 0x001f9, 0x0021f, 2,     -1 },
  { 0x00223, 0x00233, 2,     -1 },
  { 0x0023c, 0x0023c, 1,     -1 },
  { 0x00242, 0x00242, 1,     -1 },
  { 0x00247, 0x0024f, 2,     -1 },
  { 0x00253, 0x00253, 1,   -210 },
  { 0x00254, 0x00254, 1,   -206 },
  { 0x00256, 0x00257, 1,   -205 },
  { 0x00259, 0x00259, 1,   -202 },
  { 0x0025b, 0x0025b, 1,   -203 },
  { 0x00260, 0x00260, 1,   -205 },
  { 0x00263, 0x00263, 1,   -207 },
  { 0x00268, 0x00268, 1,   -209 },
  { 0x00269, 0x00269, 1,   -211 },
  { 0x0026f, 0x0026f, 1,   -211 },
  { 0x00272, 0x00272, 1,   -213 },
  { 0x00275, 0x00275, 1,   -214 },
  { 0x00280, 0x00280, 1,   -218 },
  { 0x00283, 0x00283, 1,   -218 },
  { 0x00288, 0x00288, 1,   -218 },
  { 0x00289, 0x00289, 1,    -69 },
  { 0x0028a, 0x0028b, 1,   -217 },
  { 0x0028c, 0x0028c, 1,    -71 },
  { 0x00292, 0x00292, 1,   -219 },
  { 0x00345, 0x00345, 1,     84 },
  { 0x00371, 0x00373, 2,     -1 },
  { 0x00377, 0x00377, 1,     -1 },
  { 0x0037b, 0x0037d, 1,    130 },
  { 0x003ac, 0x003ac, 1,    -38 },
  { 0x003ad, 0x003af, 1,    -37 },
  { 0x003b1, 0x003c1, 1,    -32 },
  { 0x003c2, 0x003c2, 1,    -31 },
  { 0x003c3, 0x003cb, 1,    -32 },
  { 0x003cc, 0x003cc, 1,    -64 },
  { 0x003cd, 0x003ce, 1,    -63 },
  { 0x003d0, 0x003d0, 1,    -62 },
  { 0x003d1, 0x003d1, 1,    -57 },
  { 0x003d5, 0x003d5, 1,    -47 },
  { 0x003d6, 0x003d6, 1,    -54 },
  { 0x003d7, 0x003d7, 1,     -8 },
  { 0x003d9, 0x003ef, 2,     -1 },
  { 0x003f0, 0x003f0, 1,    -86 },
  { 0x003f1, 0x003f1, 1,    -80 },
  { 0x003f2, 0x003f2, 1,      7 },
  { 0x003f3, 0x003f3, 1,   -116 },
  { 0x003f5, 0x003f5, 1,    -96 },
  { 0x003f8, 0x003f8, 1,     -1 },
  { 0x003fb, 0x003fb, 1,     -1 },
  { 0x00430, 0x0044f, 1,    -32 },
  { 0x00450, 0x0045f, 1,    -80 },
  { 0x00461, 0x00481, 2,     -1 },
  { 0x0048b, 0x004bf, 2,     -1 },
  { 0x004c2, 0x004ce, 2,     -1 },
  { 0x004cf, 0x004cf, 1,    -15 },
  { 0x004d1, 0x0052f, 2,     -1 },
  { 0x00561, 0x00586, 1,    -48 },
  { 0x010d0, 0x010fa, 1,   3008 },
  { 0x010fd, 0x010ff, 1,   3008 },
  { 0x013f8, 0x013fd, 1,     -8 },
  { 0x01c88, 0x01c88, 1,  35266 },
  { 0x01d79, 0x01d79, 1,  35332 },
  { 0x01d7d, 0x01d7d, 1,   3814 },
  { 0x01d8e, 0x01d8e, 1,  35384 },
  { 0x01e01, 0x01e95, 2,     -1 },
  { 0x01e9b, 0x01e9b, 1,    -59 },
  { 0x01ea1, 0x01eff, 2,     -1 },
  { 0x01f00, 0x01f07, 1,      8 },
  { 0x01f10, 0x01f15, 1,      8 },
  { 0x01f20, 0x01f27, 1,      8 },
  { 0x01f30, 0x01f37, 1,      8 },
  { 0x01f40, 0x01f45, 1,      8 },
  { 0x01f51, 0x01f57, 2,      8 },
  { 0x01f60, 0x01f67, 1,      8 },
  { 0x01f70, 0x01f71, 1,     74 },
  { 0x01f72, 0x01f75, 1,     86 },
  { 0x01f76, 0x01f77, 1,    100 },
  { 0x01f78, 0x01f79, 1,    128 },
  { 0x01f7a, 0x01f7b, 1,    112 },
  { 0x01f7c, 0x01f7d, 1,    126 },
  { 0x01fb0, 0x01fb1, 1,      8 },
  { 0x01fd0, 0x01fd1, 1,      8 },
  { 0x01fe0, 0x01fe1, 1,      8 },
  { 0x01fe5, 0x01fe5, 1,      7 },
  { 0x0214e, 0x0214e, 1,    -28 },
  { 0x02170, 0x0217f, 1,    -16 },
  { 0x02184, 0x02184, 1,     -1 },
  { 0x024d0, 0x024e9, 1,    -26 },
  { 0x02c30, 0x02c5f, 1,    -48 },
  { 0x02c61, 0x02c61, 1,     -1 },
  { 0x02c68, 0x02c6c, 2,     -1 },
  { 0x02c73, 0x02c73, 1,     -1 },
  { 0x02c76, 0x02c76, 1,     -1 },
  { 0x02c81, 0x02ce3, 2,     -1 },
  { 0x02cec, 0x02cee, 2,     -1 },
  { 0x02cf3, 0x02cf3, 1,     -1 },
  { 0x02d00, 0x02d25, 1,  -7264 },
  { 0x02d27, 0x02d27, 1,  -7264 },
  { 0x02d2d, 0x02d2d, 1,  -7264 },
  { 0x0a641, 0x0a66d, 2,     -1 },
  { 0x0a681, 0x0a69b, 2,     -1 },
  { 0x0a723, 0x0a72f, 2,     -1 },
  { 0x0a733, 0x0a76f, 2,     -1 },
  { 0x0a77a, 0x0a77c, 2,     -1 },
  { 0x0a77f, 0x0a787, 2,     -1 },
  { 0x0a78c, 0x0a78c, 1,     -1 },
  { 0x0a791, 0x0a793, 2,     -1 },
  { 0x0a794, 0x0a794, 1,     48 },
  { 0x0a797, 0x0a7a9, 2,     -1 },
  { 0x0a7b5, 0x0a7c3, 2,     -1 },
  { 0x0a7c8, 0x0a7ca, 2,     -1 },
  { 0x0a7d1, 0x0a7d1, 1,     -1 },
  { 0x0a7d7, 0x0a7d9, 2,     -1 },
  { 0x0a7f6, 0x0a7f6, 1,     -1 },
  { 0x0ab53, 0x0ab53, 1,   -928 },
  { 0x0ab70, 0x0abbf, 1, -38864 },
  { 0x0ff41, 0x0ff5a, 1,    -32 },
  { 0x10428, 0x1044f, 1,    -40 },
  { 0x104d8, 0x104fb, 1,    -40 },
  { 0x10597, 0x105a1, 1,    -39 },
  { 0x105a3, 0x105b1, 1,    -39 },
  { 0x105b3, 0x105b9, 1,    -39 },
  { 0x105bb, 0x105bc, 1,    -39 },
  { 0x10cc0, 0x10cf2, 1,    -64 },
  { 0x118c0, 0x118df, 1,    -32 },
  { 0x16e60, 0x16e7f, 1,    -32 },
  { 0x1e922, 0x1e943, 1,    -34 },
};

static u32 pcfg_cp_upper (const u32 cp)
{
  u32 lo = 0;
  u32 hi = (sizeof (PCFG_UC) / sizeof (PCFG_UC[0]));

  while (lo < hi)
  {
    const u32 mid = lo + ((hi - lo) / 2);

    if (cp > PCFG_UC[mid].hi) { lo = mid + 1; continue; }
    if (cp < PCFG_UC[mid].lo) { hi = mid; continue; }

    if (((cp - PCFG_UC[mid].lo) % PCFG_UC[mid].step) != 0) return cp;

    return (u32) ((int) cp + PCFG_UC[mid].delta);
  }

  return cp;
}

// Whether a run of bytes is strictly UTF-8. A word with no list behind it has no character count to
// compare its byte count against, so this is what says whether it is one byte per character: a hint
// word that does not decode is a single byte encoding, and cp1252 keeps letters where UTF-8 keeps
// continuation bytes.

// The shape of a sequence is not enough to call a word UTF-8 here, because this test is what
// separates UTF-8 from a single byte encoding whose letters live in the same bytes. 0xC0 and 0xC1
// can never open a UTF-8 sequence, and they are A-grave and A-acute in cp1252 and latin-1, so a
// word carrying one of them in front of a byte in 0x80-0xBF would take the codepoint path and keep
// its capital. The same goes for an overlong form of any width, for the surrogate range, and for
// the 0xF5-0xF7 leads, which decode past U+10FFFF. Each width therefore carries the lowest
// codepoint it is allowed to encode, and the value is checked rather than the lead byte alone.

static bool pcfg_is_utf8 (const u8 *s, const u32 len)
{
  u32 at = 0;

  while (at < len)
  {
    const u8 c = s[at];

    u32 need;
    u32 cp;
    u32 min;

    if (c < 0x80)            { at++; continue; }
    else if ((c & 0xe0) == 0xc0) { need = 1; cp = c & 0x1f; min = 0x80;    }
    else if ((c & 0xf0) == 0xe0) { need = 2; cp = c & 0x0f; min = 0x800;   }
    else if ((c & 0xf8) == 0xf0) { need = 3; cp = c & 0x07; min = 0x10000; }
    else return false;

    if ((at + need) >= len) return false;

    for (u32 j = 1; j <= need; j++)
    {
      if ((s[at + j] & 0xc0) != 0x80) return false;

      cp = (cp << 6) | (s[at + j] & 0x3f);
    }

    if (cp < min) return false;

    if ((cp >= 0xd800) && (cp <= 0xdfff)) return false;

    if (cp > 0x10ffff) return false;

    at += need + 1;
  }

  return true;
}

// The inverse of pcfg_cp_upper (). PCFG_UC is keyed on the lower case codepoint, so it cannot be
// searched from the upper side in the same way: the upper ranges it implies are not in order. It is
// walked instead, which costs nothing where it is used - ASCII takes the branch above, and the rest
// is a hint word's letters, counted in dozens and lowered once.

static u32 pcfg_cp_lower (const u32 cp)
{
  if (cp < 0x80) return ((cp >= 'A') && (cp <= 'Z')) ? cp + 32 : cp;

  for (u32 i = 0; i < (sizeof (PCFG_UC) / sizeof (PCFG_UC[0])); i++)
  {
    const int ulo = (int) PCFG_UC[i].lo + PCFG_UC[i].delta;
    const int uhi = (int) PCFG_UC[i].hi + PCFG_UC[i].delta;

    if (((int) cp < ulo) || ((int) cp > uhi)) continue;

    if ((((int) cp - ulo) % (int) PCFG_UC[i].step) != 0) continue;

    return (u32) ((int) cp - PCFG_UC[i].delta);
  }

  return cp;
}

// The lower case of one byte, for a word that is not UTF-8. The mirror of pcfg_byte_upper ().

static u8 pcfg_byte_lower (const u8 c)
{
  if ((c >= 'A') && (c <= 'Z')) return c + 0x20;
  if ((c >= 0xc0) && (c <= 0xde) && (c != 0xd7)) return c + 0x20;

  switch (c)
  {
    case 0x8a: return 0x9a;
    case 0x8c: return 0x9c;
    case 0x8e: return 0x9e;
    case 0x9f: return 0xff;
  }

  return c;
}

static u32 pcfg_utf8_get (const u8 *s, const u32 len, u32 *cp)
{
  const u8 b0 = s[0];

  if (b0 < 0x80) { cp[0] = b0; return 1; }

  u32 need = 0;
  u32 acc  = 0;

  if      ((b0 & 0xe0) == 0xc0) { need = 1; acc = b0 & 0x1f; }
  else if ((b0 & 0xf0) == 0xe0) { need = 2; acc = b0 & 0x0f; }
  else if ((b0 & 0xf8) == 0xf0) { need = 3; acc = b0 & 0x07; }
  else                          { cp[0] = b0; return 1; }

  if ((1 + need) > len) { cp[0] = b0; return 1; }

  for (u32 i = 1; i <= need; i++)
  {
    if ((s[i] & 0xc0) != 0x80) { cp[0] = b0; return 1; }

    acc = (acc << 6) | (u32) (s[i] & 0x3f);
  }

  cp[0] = acc;

  return 1 + need;
}

static u32 pcfg_utf8_put (u8 *d, const u32 cp)
{
  if (cp < 0x80)    { d[0] = (u8) cp; return 1; }

  if (cp < 0x800)   { d[0] = (u8) (0xc0 | (cp >> 6)); d[1] = (u8) (0x80 | (cp & 0x3f)); return 2; }

  if (cp < 0x10000) { d[0] = (u8) (0xe0 | (cp >> 12)); d[1] = (u8) (0x80 | ((cp >> 6) & 0x3f)); d[2] = (u8) (0x80 | (cp & 0x3f)); return 3; }

  d[0] = (u8) (0xf0 | (cp >> 18));
  d[1] = (u8) (0x80 | ((cp >> 12) & 0x3f));
  d[2] = (u8) (0x80 | ((cp >> 6) & 0x3f));
  d[3] = (u8) (0x80 | (cp & 0x3f));

  return 4;
}

// A hint arrives in whatever case it was written in, and the model needs a terminal in one case with a
// mask putting the other one back. So it is lowered on the way in.
//
// Only ASCII is lowered. The table above maps lowercase to uppercase and inverting it per byte would
// be a linear scan of two hundred ranges for every character of every candidate. What a non-ASCII word
// loses is the all lowercase form of a word that was not written that way, and it keeps every other
// form, because the uppercase image is built from whatever is here.

// A hint word lowered the way the model means it: the mask slot behind the token is what puts the
// case back, so a capital the lowering did not reach is a capital every form of that word carries.
// Lowering only A-Z left one in any word that is not ASCII - a name typed as "NASTAK" with a caron
// came out as "naStak" in every lower case form of it, which is 95 per cent of the candidates that
// word appears in.
//
// The word's own bytes say which lowering applies, the same question its uppercase image asks.

static void pcfg_lower_word (u8 *dst, const u8 *src, const u32 len)
{
  if (pcfg_is_utf8 (src, len) == false)
  {
    for (u32 i = 0; i < len; i++) dst[i] = pcfg_byte_lower (src[i]);

    return;
  }

  u32 at = 0;

  while (at < len)
  {
    u32 cp = 0;

    const u32 n = pcfg_utf8_get (src + at, len - at, &cp);

    const u32 lo = pcfg_cp_lower (cp);

    u8 tmp[4];

    const u32 m = (lo == cp) ? 0 : pcfg_utf8_put (tmp, lo);

    // A lowering that changes the width would move every byte behind it, and the mask that follows
    // counts characters from here. Left as it stands rather than half applied.

    if (m == n)
    {
      for (u32 i = 0; i < n; i++) dst[at + i] = tmp[i];
    }
    else
    {
      for (u32 i = 0; i < n; i++) dst[at + i] = src[at + i];
    }

    at += n;
  }
}

// The uppercase of one byte, for a list that keeps one byte per character. Latin-1 pairs off by
// 0x20 like ASCII, and windows-1252 puts four more letters in the C1 block that Unicode has no
// uppercase for at all - s-caron, oe, z-caron and y-diaeresis - which is why the codepoint path
// below leaves them alone and this one does not.

static u8 pcfg_byte_upper (const u8 c)
{
  if ((c >= 'a') && (c <= 'z')) return c - 0x20;
  if ((c >= 0xe0) && (c <= 0xfe) && (c != 0xf7)) return c - 0x20;

  switch (c)
  {
    case 0x9a: return 0x8a;
    case 0x9c: return 0x8c;
    case 0x9e: return 0x8e;
    case 0xff: return 0x9f;
  }

  return c;
}

static void pcfg_upper_image (u8 *dst, const u8 *src, const u32 len, const bool wide)
{
  // A terminal whose byte count equals its list's character count is one byte per character, and
  // decoding it as UTF-8 is wrong twice over: the bytes are not UTF-8, and the case pairs are not
  // the Unicode ones.

  if (wide == false)
  {
    for (u32 i = 0; i < len; i++) dst[i] = pcfg_byte_upper (src[i]);

    return;
  }

  u32 at = 0;

  while (at < len)
  {
    u32 cp = 0;

    const u32 n = pcfg_utf8_get (src + at, len - at, &cp);

    const u32 up = pcfg_cp_upper (cp);

    u8 tmp[4];

    const u32 m = (up == cp) ? 0 : pcfg_utf8_put (tmp, up);

    if (m == n)
    {
      for (u32 i = 0; i < n; i++) dst[at + i] = tmp[i];
    }
    else
    {
      for (u32 i = 0; i < n; i++) dst[at + i] = src[at + i];
    }

    at += n;
  }
}

typedef struct
{
  u32 off;
  u32 len;
  u32 seq;

  u64 h;

  double p;

} pcfg_ment_t;

typedef struct
{
  u8 *buf;
  u64 buf_len;
  u64 buf_cap;

  pcfg_ment_t *ent;
  u32          cnt;
  u32          cap;

  u32 *seat;
  u32  mask;

  bool dedup;

  // Set when buf or ent could not grow. The values from then on are dropped, and whoever reads the
  // merge refuses it.

  bool failed;

} pcfg_merge_t;

typedef struct pcfg_root
{

  char *dir;

  const char *given;

  bool own;

  pcfg_arc_t *arc;

  double w;

} pcfg_root_t;

static void roots_free (pcfg_root_t *roots, const u32 nroots)
{
  for (u32 i = 0; i < nroots; i++)
  {
    arc_free (roots[i].arc);

    roots[i].arc = NULL;

    if (roots[i].own == true) hcfree (roots[i].dir);

    roots[i].dir = NULL;
    roots[i].own = false;
  }
}

// What a ruleset is, for naming a cache after it: each file's size and both of its ends, the way
// seekdb.c does it. The modification time is left out on purpose, because no ordinary transport
// preserves it and every machine would rebuild what a copy already holds. The per file answers are
// added rather than chained, so the order a directory hands its entries over cannot reach them.

// The files directly inside one directory. scan_directory () keeps only the entries it cannot open
// as a directory, so this never sees a subdirectory and cannot walk into one. The caller names them.

// A ruleset is its top level files and the directories it is made of, which are the ones named in
// PCFG_RULESET_DIRS: everything the feed reads lives in one of them. Grammar has to be there, or
// this is not a ruleset and there is nothing to name a cache after.
//
// A directory left out of the sum in silence would be a cache that stays valid while what it
// describes has changed, which is the one failure a cache must not have.

// What the unit tables are a function of, hashed as it was parsed rather than as it sits on disk.
//
// The tables count candidates, and a count is decided by the buckets a terminal list was cut into and
// by the structures that draw on them. Hashing that answers the only question a cache key has to
// answer: an edit that moves an entry to another cost bucket changes it, and an edit that leaves the
// buckets alone does not, because the tables it would rebuild are the ones already on disk. The
// terminal text is left out for that reason: the pool is read fresh every run and the counts do not
// depend on it.
//
// The order the rulesets were named in reaches this through the structure order, which is the order
// they were read in.

static u64 pcfg_ident_tables (const pcfg_global_t *pg)
{
  paw64_ctx_t st;

  paw64_init (&st, 0);

  paw64_update (&st, &pg->costmax,     sizeof (pg->costmax));
  paw64_update (&st, &pg->scale,       sizeof (pg->scale));
  paw64_update (&st, &pg->lists_cnt,   sizeof (pg->lists_cnt));
  paw64_update (&st, &pg->structs_cnt, sizeof (pg->structs_cnt));

  for (u32 i = 0; i < pg->lists_cnt; i++)
  {
    const pcfg_tlist_t *t = &pg->lists[i];

    paw64_update (&st, &t->ty,        sizeof (t->ty));
    paw64_update (&st, &t->ln,        sizeof (t->ln));
    paw64_update (&st, &t->cnt,       sizeof (t->cnt));
    paw64_update (&st, &t->nb,        sizeof (t->nb));
    paw64_update (&st, &t->fixed_len, sizeof (t->fixed_len));
    paw64_update (&st, &t->max_len,   sizeof (t->max_len));
    paw64_update (&st, &t->cost_asc,  sizeof (t->cost_asc));

    if (t->b_cost  != NULL) paw64_update (&st, t->b_cost,  (size_t) t->nb * sizeof (u32));
    if (t->b_start != NULL) paw64_update (&st, t->b_start, (size_t) t->nb * sizeof (u32));
    if (t->b_cnt   != NULL) paw64_update (&st, t->b_cnt,   (size_t) t->nb * sizeof (u32));
    if (t->b_len   != NULL) paw64_update (&st, t->b_len,   (size_t) t->nb * sizeof (u32));

    // The lengths of the entries, which is what a bucket's width and a candidate's shape rest on.

    if (t->off != NULL) paw64_update (&st, t->off, ((size_t) t->cnt + 1) * sizeof (u32));
  }

  for (u32 i = 0; i < pg->structs_cnt; i++)
  {
    const pcfg_struct_t *s = &pg->structs[i];

    paw64_update (&st, &s->cost,      sizeof (s->cost));
    paw64_update (&st, &s->cmin,      sizeof (s->cmin));
    paw64_update (&st, &s->cmax,      sizeof (s->cmax));
    paw64_update (&st, &s->nslot,     sizeof (s->nslot));
    paw64_update (&st, &s->total_len, sizeof (s->total_len));

    if (s->kind != NULL) paw64_update (&st, s->kind, (size_t) s->nslot * sizeof (u8));
    if (s->list != NULL) paw64_update (&st, s->list, (size_t) s->nslot * sizeof (u16));
    if (s->tlen != NULL) paw64_update (&st, s->tlen, (size_t) s->nslot * sizeof (u16));

    // Left out where they are not there, which is every structure whose bounds exclude nothing: such
    // a run keys exactly as it did before, and the tables already on disk stay valid.

    if (s->cap  != NULL) paw64_update (&st, s->cap,  (size_t) s->nslot * sizeof (u16));
    if (s->flr  != NULL) paw64_update (&st, s->flr,  (size_t) s->nslot * sizeof (u16));
  }

  const u64 h = paw64_final (&st);

  return (h != 0) ? h : 1;
}

// What the grammar spells, as against what its tables count.
//
// pcfg_ident_tables () leaves the terminal text out on purpose: it keys the unit table cache, and
// those tables count candidates rather than spell them, so an edit that leaves the buckets alone
// leaves the cached tables valid. Two masks that cut a list to the same shape therefore key alike, which
// is correct for what that key guards: mask=?u?l?l?l?l456 and mask=?u?l?l?l?l654 both leave one entry in
// one bucket, and one entry counts as one entry either way. A brain identity is the opposite question. Two grammars whose
// buckets and entry lengths agree still send different candidates when the words differ, and a brain
// that cannot tell them apart rejects the second run's work as already done.
//
// So the text goes in here, seeded with the table identity, and the cache key is left as it was. The
// lists already hold the bytes, so this is one pass over memory that is resident either way.

static u64 pcfg_ident_content (const pcfg_global_t *pg)
{
  paw64_ctx_t st;

  paw64_init (&st, pg->ident);

  for (u32 i = 0; i < pg->lists_cnt; i++)
  {
    const pcfg_tlist_t *t = &pg->lists[i];

    if (t->buf == NULL) continue;
    if (t->off == NULL) continue;

    paw64_update (&st, t->buf, (size_t) t->off[t->cnt]);
  }

  // A hint list holds one placeholder byte per entry, because the words it stands for live beside it
  // rather than in it. The loop above therefore hashes a row of question marks, and two runs given
  // different words of the same lengths at the same costs come out identical. The words are what the
  // run actually sends, so they go in here.

  if (pg->hw != NULL)
  {
    for (u32 i = 0; i < pg->hw_cnt; i++)
    {
      paw64_update (&st, pg->hw[i].buf, pg->hw[i].len);
    }
  }

  const u64 h = paw64_final (&st);

  return (h != 0) ? h : 1;
}

// The keyspace goes into the attack's identity as a u64 wherever it fits one, so a restore point or a
// brain session taken by a build that counted in a u64 names the same attack.

static u64 pcfg_ident_keyspace (const pcfg_global_t *pg, const u64 seed)
{
  const u64 ks64 = u128_lo (pg->keyspace);

  const u64 h = (u128_fits_u64 (pg->keyspace) == true) ? paw64 (&ks64, sizeof (ks64), seed) : paw64 (&pg->keyspace, sizeof (pg->keyspace), seed);

  return h;
}

static bool root_open (const pcfg_root_t *r, const char *rel, HCFILE *fp)
{
  if (r->arc != NULL)
  {
    const bool rc = arc_open (r->arc, rel, fp);

    return rc;
  }

  char path[HCBUFSIZ_TINY];

  snprintf (path, sizeof (path), "%s/%s", r->dir, rel);

  const bool rc = pcfg_fopen (fp, path);

  return rc;
}

static u64 merge_hash (const u8 *v, const u32 len)
{
  u64 h = 14695981039346656037ULL;

  for (u32 i = 0; i < len; i++)
  {
    h ^= (u64) v[i];
    h *= 1099511628211ULL;
  }

  return h;
}

static void merge_rehash (pcfg_merge_t *m, const u32 want)
{
  u32 cap = 64;

  while (cap < (want * 2)) cap *= 2;

  hcfree (m->seat);

  m->seat = (u32 *) hccalloc (cap, sizeof (u32));
  m->mask = cap - 1;

  for (u32 i = 0; i < m->cnt; i++)
  {
    u32 at = (u32) m->ent[i].h & m->mask;

    while (m->seat[at] != 0) at = (at + 1) & m->mask;

    m->seat[at] = i + 1;
  }
}

static void merge_init (pcfg_merge_t *m, const bool dedup)
{
  memset (m, 0, sizeof (pcfg_merge_t));

  m->dedup = dedup;

  if (dedup == true) merge_rehash (m, 1);
}

static void merge_free (pcfg_merge_t *m)
{
  hcfree (m->buf);
  hcfree (m->ent);
  hcfree (m->seat);

  memset (m, 0, sizeof (pcfg_merge_t));
}

static bool merge_push (pcfg_merge_t *m, const u8 *v, const u32 len, const double p, const u64 h)
{
  if (m->cnt == m->cap)
  {
    const u32 old = m->cap;
    const u32 cap = (old == 0) ? 1024 : (old * 2);

    pcfg_ment_t *ent = (pcfg_ment_t *) hcrealloc (m->ent, (size_t) old * sizeof (pcfg_ment_t), (size_t) (cap - old) * sizeof (pcfg_ment_t));

    if (ent == NULL)
    {
      m->failed = true;

      return false;
    }

    m->ent = ent;
    m->cap = cap;
  }

  while ((m->buf_len + len) > m->buf_cap)
  {
    const u64 old = m->buf_cap;
    const u64 cap = (old == 0) ? 65536 : (old * 2);

    u8 *buf = (u8 *) hcrealloc (m->buf, old, cap - old);

    if (buf == NULL)
    {
      m->failed = true;

      return false;
    }

    m->buf     = buf;
    m->buf_cap = cap;
  }

  memcpy (m->buf + m->buf_len, v, len);

  pcfg_ment_t *e = &m->ent[m->cnt];

  e->off = (u32) m->buf_len;
  e->len = len;
  e->seq = m->cnt;
  e->h   = h;
  e->p   = p;

  m->buf_len += len;

  m->cnt++;

  return true;
}

static void merge_add (pcfg_merge_t *m, const u8 *v, const u32 len, const double p)
{
  if (m->failed == true) return;

  if (m->dedup == false)
  {
    merge_push (m, v, len, p, 0);

    return;
  }

  if ((m->cnt + 1) > ((m->mask + 1) / 2)) merge_rehash (m, m->cnt + 1);

  const u64 h = merge_hash (v, len);

  u32 at = (u32) h & m->mask;

  while (m->seat[at] != 0)
  {
    pcfg_ment_t *e = &m->ent[m->seat[at] - 1];

    if ((e->h == h) && (e->len == len) && (memcmp (m->buf + e->off, v, len) == 0))
    {
      e->p += p;

      return;
    }

    at = (at + 1) & m->mask;
  }

  const u32 seat = m->cnt + 1;

  if (merge_push (m, v, len, p, h) == false) return;

  m->seat[at] = seat;
}

static int merge_cmp (const void *p1, const void *p2)
{
  const pcfg_ment_t *a = (const pcfg_ment_t *) p1;
  const pcfg_ment_t *b = (const pcfg_ment_t *) p2;

  if (a->p < b->p) return  1;
  if (a->p > b->p) return -1;

  if (a->seq > b->seq) return  1;
  if (a->seq < b->seq) return -1;

  return 0;
}

static void merge_sort (pcfg_merge_t *m)
{
  qsort (m->ent, m->cnt, sizeof (pcfg_ment_t), merge_cmp);

  hcfree (m->seat);

  m->seat  = NULL;
  m->mask  = 0;
  m->dedup = false;
}

static bool merge_read (pcfg_merge_t *m, const pcfg_root_t *r, const char *rel)
{
  const double w = r->w;

  HCFILE fp;

  if (root_open (r, rel, &fp) == false) return false;

  // A ruleset worth giving to the device engine runs to tens of millions of lines, and the library
  // call that fetches one line at a time costs more than parsing the line does. The whole file is
  // read in one piece and the lines are cut out of memory instead.
  //
  // The cut is the one fgets () was making, buffer size included: a line longer than the buffer was
  // handed over in pieces and each piece went through the parse on its own, so that still happens
  // here and the same terminals come out of the same file.

  size_t cap = 1 << 20;
  size_t len = 0;

  char *img = (char *) hcmalloc (cap + 1);

  while (true)
  {
    if (len == cap)
    {
      const size_t old = cap;

      char *img_new = (char *) hcrealloc (img, old + 1, old);

      if (img_new == NULL)
      {
        hc_fclose (&fp);

        hcfree (img);

        m->failed = true;

        return false;
      }

      img = img_new;
      cap = old * 2;
    }

    const size_t got = hc_fread (img + len, 1, cap - len, &fp);

    if (got == 0) break;
    if (got == (size_t) -1) break;

    len += got;
  }

  hc_fclose (&fp);

  img[len] = 0;

  size_t at = 0;

  while (at < len)
  {
    const size_t stop = ((len - at) < (HCBUFSIZ_TINY - 1)) ? len : (at + HCBUFSIZ_TINY - 1);

    size_t end = at;

    while ((end < stop) && (img[end] != '\n')) end++;

    if (end < stop) end++;

    // The line is terminated where it ends rather than copied out, so that the search below stops in
    // the same place it used to and an embedded zero byte still hides the rest of the line.

    const char keep = img[end];

    img[end] = 0;

    char *line = img + at;

    char *tab = strchr (line, '\t');

    if (tab != NULL)
    {
      *tab = 0;

      const size_t vlen = strlen (line);
      const double p    = PCFG_STRTOD (tab + 1, NULL);

      if ((vlen > 0) && (p > 0.0)) merge_add (m, (const u8 *) line, (u32) vlen, p * w);

      *tab = '\t';
    }

    img[end] = keep;

    at = end;
  }

  hcfree (img);

  return true;
}

// Every ruleset this run was given, in one string. Either as they were resolved on disk, which is what
// names the attack, or as they were written on the command line, which is what a person reads.

static void roots_join_as (char *out, const size_t out_size, const pcfg_root_t *roots, const u32 nroots, const bool as_given)
{
  size_t at = 0;

  out[0] = 0;

  for (u32 i = 0; i < nroots; i++)
  {
    const char *name = (as_given == true) ? roots[i].given : roots[i].dir;

    const int rc = snprintf (out + at, out_size - at, "%s%s", (i == 0) ? "" : "+", name);

    if (rc < 0) break;

    if ((size_t) rc >= (out_size - at)) { at = out_size - 1; break; }

    at += (size_t) rc;
  }
}

static void roots_join (char *out, const size_t out_size, const pcfg_root_t *roots, const u32 nroots)
{
  roots_join_as (out, out_size, roots, nroots, false);
}

static bool root_weights (generic_global_ctx_t *global_ctx, pcfg_root_t *roots, const u32 nroots, const char *spec)
{
  if (spec != NULL)
  {
    const char *at = spec;

    u32 n = 0;

    for (;;)
    {
      char *end = NULL;

      const double w = strtod (at, &end);

      if (end == at)
      {
        gerr (global_ctx, "weights: '%s' is not a colon separated list of numbers", spec);

        return false;
      }

      if (w <= 0.0)
      {
        gerr (global_ctx, "weights: every share has to be greater than zero");

        return false;
      }

      if (n < nroots) roots[n].w = w;

      n++;

      if (*end == 0) break;

      if (*end != ':')
      {
        gerr (global_ctx, "weights: '%s' is not a colon separated list of numbers", spec);

        return false;
      }

      at = end + 1;
    }

    if (n != nroots)
    {
      gerr (global_ctx, "weights: %u given for %u ruleset%s", n, nroots, (nroots == 1) ? "" : "s");

      return false;
    }
  }

  double sum = 0.0;

  for (u32 i = 0; i < nroots; i++) sum += roots[i].w;

  for (u32 i = 0; i < nroots; i++) roots[i].w /= sum;

  return true;
}

static int pcfg_lensplit_state = -1;

static bool pcfg_lensplit (void)
{
  if (pcfg_lensplit_state < 0)
  {
    const char *env = getenv ("PCFG_LENSPLIT");

    pcfg_lensplit_state = (env != NULL) ? atoi (env) : 0;
  }

  return (pcfg_lensplit_state != 0);
}

// The bucket cap, worked out on the first call and kept. It re-cuts every terminal list, so the unit
// tables are a function of it and the cache key has to carry it. Settled on one thread before the
// preload workers exist, for the reason pcfg_lensplit () is.

static int pcfg_bucketcap_state = -1;

static u32 pcfg_bucketcap (void)
{
  if (pcfg_bucketcap_state < 0)
  {
    const char *env = getenv ("PCFG_BUCKETCAP");

    pcfg_bucketcap_state = (env != NULL) ? (int) strtoul (env, NULL, 10) : 0;
  }

  return (u32) pcfg_bucketcap_state;
}

static void tlist_mark_order (pcfg_tlist_t *t)
{
  t->cost_asc = true;

  for (u32 b = 1; b < t->nb; b++)
  {
    if (t->b_cost[b] < t->b_cost[b - 1]) { t->cost_asc = false; return; }
  }
}

static int tlist_build (pcfg_tlist_t *t, const pcfg_merge_t *m, const u64 scale, const u64 costmax, const bool want_upper)
{
  if (m->cnt == 0) return -1;

  t->off = (u32 *) hcmalloc (((size_t) m->cnt + 1) * sizeof (u32));
  t->buf = (u8 *)  hcmalloc (m->buf_len + 1);

  u32 *cost = (u32 *) hcmalloc ((size_t) m->cnt * sizeof (u32));

  t->cnt    = 0;
  t->off[0] = 0;

  for (u32 i = 0; i < m->cnt; i++)
  {
    const double q = -log2 (m->ent[i].p) * (double) scale;

    if (q < 0.0) continue;

    const u64 c = (u64) (q + 0.5);

    if (c > costmax) continue;

    const u32 vlen = m->ent[i].len;

    // Every offset into a terminal list is a u32, here and in the reordered copy further down and in
    // the bucket tables built from it, while the backing buffer is sized from a u64. A ruleset whose
    // kept terminals sum past 4 GiB wrapped the running offset, so the reordered buffer was sized
    // from the remainder and the copy into it walked far past the allocation.

    if (vlen > (0xffffffff - t->off[t->cnt]))
    {
      hcfree (cost);
      hcfree (t->off);
      hcfree (t->buf);

      t->off = NULL;
      t->buf = NULL;

      return -1;
    }

    memcpy (t->buf + t->off[t->cnt], m->buf + m->ent[i].off, vlen);

    cost[t->cnt] = (u32) c;

    t->off[t->cnt + 1] = t->off[t->cnt] + vlen;

    t->cnt++;
  }

  if (t->cnt == 0)
  {
    hcfree (cost);
    hcfree (t->off);
    hcfree (t->buf);

    t->off = NULL;
    t->buf = NULL;

    return -1;
  }

  {
    u32 *ord = (u32 *) hcmalloc (t->cnt * sizeof (u32));

    for (u32 i = 0; i < t->cnt; i++) ord[i] = i;

    u32 widest = 0;

    for (u32 i = 0; i < t->cnt; i++)
    {
      const u32 len = t->off[i + 1] - t->off[i];

      if (len > widest) widest = len;
    }

    u32 *seat = (u32 *) hcmalloc ((widest + 1) * sizeof (u32));

    // The order inside a run of equal cost: entries grouped by length, the groups in the order
    // their first entry appears, and the entries inside a group in the order they came in. Two
    // linear passes give it, where a comparison sort over the whole run gave the same thing far
    // more slowly.

    u32 *gcnt = (u32 *) hcmalloc ((widest + 1) * sizeof (u32));
    u32 *gat  = (u32 *) hcmalloc ((widest + 1) * sizeof (u32));

    for (u32 k = 0; k <= widest; k++) seat[k] = 0xffffffff;

    u32 i = 0;

    while (i < t->cnt)
    {
      u32 j = i;

      while ((j < t->cnt) && (cost[j] == cost[i])) j++;

      if ((j - i) > 1)
      {
        u32 ngrp = 0;

        for (u32 k = i; k < j; k++)
        {
          const u32 len = t->off[k + 1] - t->off[k];

          if (seat[len] == 0xffffffff)
          {
            seat[len]  = ngrp;
            gcnt[ngrp] = 0;

            ngrp++;
          }

          gcnt[seat[len]]++;
        }

        u32 at = i;

        for (u32 g = 0; g < ngrp; g++)
        {
          gat[g] = at;

          at += gcnt[g];
        }

        for (u32 k = i; k < j; k++)
        {
          const u32 len = t->off[k + 1] - t->off[k];

          ord[gat[seat[len]]++] = k;
        }

        // Only the lengths this run used go back to unseen, so the reset costs the run and not the
        // widest entry the list holds.

        for (u32 k = i; k < j; k++) seat[t->off[k + 1] - t->off[k]] = 0xffffffff;
      }

      i = j;
    }

    hcfree (gat);
    hcfree (gcnt);
    hcfree (seat);

    const u32 total = t->off[t->cnt];

    u8  *nbuf  = (u8 *)  hcmalloc (total);
    u32 *noff  = (u32 *) hcmalloc ((t->cnt + 1) * sizeof (u32));
    u32 *ncost = (u32 *) hcmalloc (t->cnt * sizeof (u32));

    noff[0] = 0;

    for (u32 k = 0; k < t->cnt; k++)
    {
      const u32 v = ord[k];
      const u32 l = t->off[v + 1] - t->off[v];

      memcpy (nbuf + noff[k], t->buf + t->off[v], l);

      noff[k + 1] = noff[k] + l;
      ncost[k]    = cost[v];
    }

    hcfree (t->buf);
    hcfree (t->off);
    hcfree (cost);

    t->buf = nbuf;
    t->off = noff;
    cost   = ncost;

    hcfree (ord);
  }

  t->b_cost  = (u32 *) hcmalloc (t->cnt * sizeof (u32));
  t->b_start = (u32 *) hcmalloc (t->cnt * sizeof (u32));
  t->b_cnt   = (u32 *) hcmalloc (t->cnt * sizeof (u32));
  t->b_len   = (u32 *) hcmalloc (t->cnt * sizeof (u32));
  t->nb      = 0;

  const bool lensplit = pcfg_lensplit ();

  const u32 bcap = pcfg_bucketcap ();

  for (u32 i = 0; i < t->cnt; i++)
  {
    const u32 len = t->off[i + 1] - t->off[i];

    const bool room = (t->nb > 0) && ((bcap == 0) || (t->b_cnt[t->nb - 1] < bcap)) && (t->b_cnt[t->nb - 1] < PCFG_ODO_MAXDIGIT);

    if ((room == true) && (t->b_cost[t->nb - 1] == cost[i]) && ((lensplit == false) || (t->b_len[t->nb - 1] == len)))
    {

      if (t->b_len[t->nb - 1] != len) t->b_len[t->nb - 1] = 0;

      t->b_cnt[t->nb - 1]++;
    }
    else
    {
      t->b_cost[t->nb]  = cost[i];
      t->b_start[t->nb] = i;
      t->b_cnt[t->nb]   = 1;
      t->b_len[t->nb]   = len;
      t->nb++;
    }
  }

  tlist_mark_order (t);

  t->fixed_len = t->off[1] - t->off[0];
  t->min_len   = t->off[1] - t->off[0];
  t->max_len   = t->off[1] - t->off[0];

  for (u32 i = 1; i < t->cnt; i++)
  {
    const u32 len = t->off[i + 1] - t->off[i];

    if (len != t->fixed_len) t->fixed_len = 0;

    if (len < t->min_len) t->min_len = len;
    if (len > t->max_len) t->max_len = len;
  }

  hcfree (cost);

  if (want_upper == true)
  {
    const u32 total = t->off[t->cnt];

    t->ubuf = (u8 *) hcmalloc (total + 1);

    for (u32 i = 0; i < t->cnt; i++)
    {
      const u32 at  = t->off[i];
      const u32 len = t->off[i + 1] - at;

      pcfg_upper_image (t->ubuf + at, t->buf + at, len, (len != t->ln));
    }
  }

  return 0;
}

static u32 tlist_split_count (const pcfg_tlist_t *t)
{
  u32 n = 0;

  for (u32 b = 0; b < t->nb; b++)
  {
    const u32 start = t->b_start[b];
    const u32 end   = start + t->b_cnt[b];

    u32 run = 0;

    for (u32 i = start; i < end; i++)
    {
      const u32 len = t->off[i + 1] - t->off[i];

      if ((i > start) && (len == run)) continue;

      run = len;

      n++;
    }
  }

  return n;
}

static void tlist_split_bylen (pcfg_tlist_t *t)
{
  // A hint list holds placeholders, one byte an entry, and the word a placeholder stands for is as
  // long as it is. Cutting the buckets by the length of the list's own bytes would mark every one of
  // them as holding a one byte word, and a hash mode with a password floor above one would then rule
  // all of them out: -m 22000 has a floor of eight, and a hint run against a WPA capture found
  // nothing at all.

  if (t->ty == 'H') return;

  const u32 nb = t->nb;

  u32 *o_cost  = (u32 *) hcmalloc (nb * sizeof (u32));
  u32 *o_start = (u32 *) hcmalloc (nb * sizeof (u32));
  u32 *o_cnt   = (u32 *) hcmalloc (nb * sizeof (u32));

  memcpy (o_cost,  t->b_cost,  nb * sizeof (u32));
  memcpy (o_start, t->b_start, nb * sizeof (u32));
  memcpy (o_cnt,   t->b_cnt,   nb * sizeof (u32));

  t->nb = 0;

  for (u32 b = 0; b < nb; b++)
  {
    const u32 start = o_start[b];
    const u32 end   = start + o_cnt[b];

    for (u32 i = start; i < end; i++)
    {
      const u32 len = t->off[i + 1] - t->off[i];

      if ((i > start) && (t->b_len[t->nb - 1] == len))
      {
        t->b_cnt[t->nb - 1]++;

        continue;
      }

      t->b_cost[t->nb]  = o_cost[b];
      t->b_start[t->nb] = i;
      t->b_cnt[t->nb]   = 1;
      t->b_len[t->nb]   = len;
      t->nb++;
    }
  }

  tlist_mark_order (t);

  hcfree (o_cost);
  hcfree (o_start);
  hcfree (o_cnt);
}

// How many entries of this list survive a cost ceiling. The entries are ordered by cost and the
// buckets carry it, so it is a binary search over the buckets rather than a walk over the entries.
//
// The first bucket is kept whatever the ceiling says. A list with nothing in it is a slot with
// nothing to choose, which is a structure that cannot produce a candidate at all, and cutting a
// grammar is meant to make it smaller and not to empty it.

static u32 tlist_keep_at (const pcfg_tlist_t *t, const u64 ceiling)
{
  if (t->nb == 0) return t->cnt;

  if (t->cost_asc == false) return t->cnt;

  if (t->b_cost[t->nb - 1] <= ceiling) return t->cnt;

  u32 lo = 0;
  u32 hi = t->nb - 1;

  while (lo < hi)
  {
    const u32 mid = (lo + hi) / 2;

    if (t->b_cost[mid] > ceiling) hi = mid; else lo = mid + 1;
  }

  // lo is the first bucket over the ceiling. Keeping none of them is keeping the first bucket
  // anyway, for the reason in the comment above.

  const u32 keep = (lo == 0) ? t->b_cnt[0] : t->b_start[lo];

  const u32 kept = (keep > t->cnt) ? t->cnt : keep;

  return kept;
}

// What tlist_load () and list_get () return when a list did not fit in memory, as against -1 for a
// list that cannot be used. The first stops the load. The second only drops the structures naming
// that list.

#define LIST_OOM (-2)

static int tlist_load (pcfg_tlist_t *t, const pcfg_root_t *roots, const u32 nroots, const char *rel, const u64 scale, const u64 costmax, const bool want_upper)
{
  pcfg_merge_t m;

  merge_init (&m, (nroots > 1));

  u32 got = 0;

  for (u32 i = 0; i < nroots; i++)
  {
    if (merge_read (&m, &roots[i], rel) == true) got++;
  }

  int rc = -1;

  if (m.failed == true)
  {
    rc = LIST_OOM;
  }
  else if (got > 0)
  {
    if (nroots > 1) merge_sort (&m);

    rc = tlist_build (t, &m, scale, costmax, want_upper);
  }

  merge_free (&m);

  return rc;
}

static const char *type_dir (const char t)
{
  switch (t)
  {
    case 'A': return "Alpha";
    case 'C': return "Capitalization";
    case 'D': return "Digits";
    case 'O': return "Other";
    case 'K': return "Keyboard";
    case 'X': return "Context";
    case 'Y': return "Years";
  }

  return NULL;
}

// A flat token's number is not a character count, so no caller may read it as one.
//
// X and Y are flat because their lists mix lengths. H is flat because a hint's length is a property of
// the word behind it rather than of the grammar, which is the whole point of collapsing a trained
// ruleset's letter runs into it.

static bool type_is_flat (const char t)
{
  return (t == 'X' || t == 'Y' || t == 'H');
}

// The hint list, built rather than read.
//
// There is no file behind this one. The entries are the words the run named, or the words of whichever
// account the candidate turns out to be for, which is not known until the candidate is assembled. What
// the grammar needs before then is the shape: cnt entries, cut into buckets by the cost the caller gave
// each word, and the same shape for every account. Everything downstream treats it as a loaded list.
//
// buf and off are placeholders. assemble () takes the bytes from the hint array, but the loader frees
// these and the identity hashes walk them, so they have to exist and agree with cnt.

static int hint_list_build (pcfg_tlist_t *t, const u32 cnt, const u32 *cost, const u32 min_len, const u32 max_len)
{
  if (cnt == 0) return -1;

  memset (t, 0, sizeof (pcfg_tlist_t));

  t->cnt = cnt;

  t->off = (u32 *) hcmalloc ((cnt + 1) * sizeof (u32));
  t->buf = (u8 *)  hcmalloc (cnt);

  for (u32 i = 0; i < cnt; i++)
  {
    t->off[i] = i;
    t->buf[i] = '?';
  }

  t->off[cnt] = cnt;

  t->b_cost  = (u32 *) hcmalloc (cnt * sizeof (u32));
  t->b_start = (u32 *) hcmalloc (cnt * sizeof (u32));
  t->b_cnt   = (u32 *) hcmalloc (cnt * sizeof (u32));
  t->b_len   = (u32 *) hcmalloc (cnt * sizeof (u32));

  t->nb = 0;

  // One bucket per run of equal cost, which is what every other list is cut on. Words the caller left
  // at one cost land in one bucket however many there are, and words it ranked land in one each.

  for (u32 i = 0; i < cnt; i++)
  {
    const u32 c = (cost != NULL) ? cost[i] : 0;

    if ((t->nb > 0) && (t->b_cost[t->nb - 1] == c) && (t->b_cnt[t->nb - 1] < PCFG_ODO_MAXDIGIT))
    {
      t->b_cnt[t->nb - 1]++;

      continue;
    }

    t->b_cost[t->nb]  = c;
    t->b_start[t->nb] = i;
    t->b_cnt[t->nb]   = 1;

    // Zero marks the bucket as mixing byte lengths, which a hint bucket does: a hint's length is a property
    // of the word rather than of the grammar.

    t->b_len[t->nb] = 0;

    t->nb++;
  }

  tlist_mark_order (t);

  t->fixed_len = 0;
  t->min_len   = min_len;
  t->max_len   = max_len;

  return 0;
}

// How the words rank when the caller supplies no probability.
//
// A hint set arrives in an order, and the order is information: a person listing what they know puts
// the surest thing first, an account's own name comes before the fragments of it, and a
// word list off the internet is nearly always sorted by frequency. What it is not is a probability, so
// one has to be assumed, and which one changes the attack a great deal.
//
// ZIPF is the default and it is what word frequencies actually look like: the n'th word costs
// log2 (n) bits, so word 1 is free, words 2 and 3 cost a bit, words 4 to 7 cost two, and so on. Ten
// words span three bits and ten thousand span thirteen, which leaves the grammar room to decorate the
// late ones rather than clipping them.
//
// LINEAR prices each word at half the likelihood of the one before it. That is right for a handful of words
// ranked carefully and wrong for anything longer: word n costs n bits, so a file's words past costmax
// cost more than the run enumerates and are left out of the list entirely. With the default costmax
// that is everything past word 64, and the ones in front of it reach less of the grammar the later
// they are. hintwords cannot reach that, because it holds at most 32 words.
//
// FLAT prices them equally, so the hint axis contributes no cost and the grammar walks every word
// before it decorates any of them. That suits an unordered list of facts about one target, and a list
// of unknown provenance.

#define PCFG_HINT_RANK_ZIPF   0
#define PCFG_HINT_RANK_LINEAR 1
#define PCFG_HINT_RANK_FLAT   2

static u32 hint_rank_cost (const u32 rank, const u32 mode, const u64 scale)
{
  if (mode == PCFG_HINT_RANK_FLAT) return 0;

  if (mode == PCFG_HINT_RANK_LINEAR) return (u32) (rank * scale);

  u32 bits = 0;
  u32 n    = rank + 1;

  while (n > 1)
  {
    n = n >> 1;

    bits++;
  }

  return (u32) (bits * scale);
}

static bool hint_add (pcfg_global_t *pg, const char *w, const u32 len, const u32 cost, const u32 cap)
{
  if (len == 0) return true;

  if (pg->hw_cnt == cap) return false;

  pg->hw[pg->hw_cnt].buf = (const u8 *) w;
  pg->hw[pg->hw_cnt].len = (len < PCFG_HINT_LEN_MAX) ? len : PCFG_HINT_LEN_MAX;

  pg->hw_cost[pg->hw_cnt] = cost;

  pg->hw_cnt++;

  return true;
}

// hintwords=a,b,c. The order is the ranking: the first word is free and each one behind it costs
// a bit more, so the cheap head of the stream is built on the word the user put first.

static bool hint_words_load (generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const char *arg)
{
  pg->hw_store = hcstrdup (arg);

  if (pg->hw_store == NULL)
  {
    gerr (global_ctx, "out of memory reading hintwords");

    return false;
  }

  pg->hw      = (pcfg_hint_t *) hcmalloc (PCFG_HINT_MAX * sizeof (pcfg_hint_t));
  pg->hw_cost = (u32 *)         hcmalloc (PCFG_HINT_MAX * sizeof (u32));

  char *save = NULL;

  for (char *w = strtok_r (pg->hw_store, ",", &save); w != NULL; w = strtok_r (NULL, ",", &save))
  {
    const u32 cost = hint_rank_cost (pg->hw_cnt, pg->hint_rank, pg->scale);

    if (hint_add (pg, w, (u32) strlen (w), cost, PCFG_HINT_MAX) == true) continue;

    gerr (global_ctx, "hintwords: more than %d words, which is what hintfile is for", PCFG_HINT_MAX);

    return false;
  }

  if (pg->hw_cnt == 0)
  {
    gerr (global_ctx, "hintwords holds no words");

    return false;
  }

  return true;
}

// hintfile=path. One word per line, and a line may carry a tab and a probability behind it, which is
// the format every terminal file of a ruleset is written in. So a trained list drops straight in.
//
// A line carrying a tab and a number is worth that number, and a line without one is worth what
// hintrank assigns to its position. A file that mixes the two is read line by line, each the way
// it is written.

static bool hint_file_load (generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const char *path)
{
  HCFILE fp;

  if (hc_fopen (&fp, path, "rb") == false)
  {
    gerr (global_ctx, "%s: %s", path, strerror (errno));

    return false;
  }

  size_t cap = 1024 * 1024;
  size_t len = 0;

  char *buf = (char *) hcmalloc (cap);

  while (true)
  {
    if (len == cap)
    {
      const size_t grow = cap;

      char *nb = (char *) hcrealloc (buf, cap, grow);

      if (nb == NULL) break;

      buf = nb;
      cap = cap + grow;
    }

    const size_t got = hc_fread (buf + len, 1, cap - len, &fp);

    if (got == 0) break;
    if (got == (size_t) -1) break;

    len += got;
  }

  hc_fclose (&fp);

  if (len == 0)
  {
    hcfree (buf);

    gerr (global_ctx, "%s: holds no words", path);

    return false;
  }

  // A line is terminated in place, and the last one may run to the final byte of the file, so there has
  // to be one byte behind it to write the terminator into.

  if (len == cap)
  {
    char *nb = (char *) hcrealloc (buf, cap, 1);

    if (nb == NULL)
    {
      hcfree (buf);

      gerr (global_ctx, "%s: out of memory", path);

      return false;
    }

    buf = nb;
    cap = cap + 1;
  }

  pg->hw_store = buf;

  // One entry per line at most, so counting the line ends is enough to size the arrays once.

  u32 lines = 1;

  for (size_t i = 0; i < len; i++) if (buf[i] == '\n') lines++;

  pg->hw      = (pcfg_hint_t *) hcmalloc (lines * sizeof (pcfg_hint_t));
  pg->hw_cost = (u32 *)         hcmalloc (lines * sizeof (u32));

  size_t at = 0;

  while (at < len)
  {
    size_t end = at;

    while ((end < len) && (buf[end] != '\n')) end++;

    size_t stop = end;

    if ((stop > at) && (buf[stop - 1] == '\r')) stop--;

    // The value is what sits in front of the first tab, and the probability is what sits behind it.

    size_t tab = at;

    while ((tab < stop) && (buf[tab] != '\t')) tab++;

    u32 cost = hint_rank_cost (pg->hw_cnt, pg->hint_rank, pg->scale);

    // Terminated before the value behind the tab is read. strtod () skips leading whitespace, a line
    // end included, so a tab at the end of a line ran the parse on into the line below it and gave
    // this word the next one's probability, while that line was still added as a word of its own.

    buf[stop] = 0;

    if (tab < stop)
    {
      buf[tab] = 0;

      const char *pr_buf = buf + tab + 1;

      // A tab with an empty field behind it carries no probability, which is what a hand edited file
      // and a spreadsheet export both leave behind. The word is then worth its position, the same
      // as a line that carries no tab at all.

      if (pr_buf[0] != 0)
      {
        const double pr = strtod (pr_buf, NULL);

        if (pr > 0.0)
        {
          const double q = -log2 (pr) * (double) pg->scale;

          cost = (q < 0.0) ? 0 : (u32) (q + 0.5);
        }
        else
        {
          cost = (u32) pg->costmax + 1;
        }
      }
    }

    if (cost <= (u32) pg->costmax)
    {
      if (hint_add (pg, buf + at, (u32) (tab - at), cost, lines) == false) break;
    }

    at = end + 1;
  }

  if (pg->hw_cnt == 0)
  {
    gerr (global_ctx, "%s: holds no words", path);

    return false;
  }

  return true;
}

// Cost first, then the position the entry was built at, both in one integer so the sort needs no
// comparator beyond less than. Ordering by the position is what keeps entries of equal cost in the
// order the words were given.

static int hint_order_cmp (const void *a, const void *b)
{
  const u64 x = *(const u64 *) a;
  const u64 y = *(const u64 *) b;

  if (x < y) return -1;
  if (x > y) return  1;

  return 0;
}

// Write src through a capitalization mask, the way assemble () does it: mask character ci decides
// character ci of the token, a mask shorter than the token leaves the tail alone, and a character is
// as many bytes as UTF-8 requires rather than one.

static u32 hint_mask_apply (u8 *dst, const u8 *lo, const u8 *up, const u32 len, const u8 *mask, const u32 mask_len, const bool wide)
{
  memcpy (dst, lo, len);

  // The word's own bytes say what a character is. The mask cannot: a hint mask list is one entry
  // long by construction and holds masks of every width, so comparing the two lengths the way
  // assemble () does would say nothing here.
  //
  // Those bytes are the ones the word arrived with, which is why the answer is handed in rather
  // than asked of lo. pcfg_byte_lower () moves 0xC0-0xDE to 0xE0-0xFE, so lowering turns a two byte
  // lead into a three byte one and a word can change side between the two questions.

  u32 ci = 0;
  u32 at = 0;

  while ((at < len) && (ci < mask_len))
  {
    const bool hit = (mask[ci] == 'U');

    if (hit == true) dst[at] = up[at];

    at++;

    while ((wide == true) && (at < len))
    {
      if ((lo[at] & 0xc0) != 0x80) break;

      if (hit == true) dst[at] = up[at];

      at++;
    }

    ci++;
  }

  return len;
}

// Fold the capitalization masks into the hint words themselves.
//
// The obvious shape for a hint token is the one a letter run has: the token, then a mask slot behind
// it holding leave it, upper the first character, and upper all of them. For a word with letters in it
// those are three different candidates. For 1992 they are the same candidate three times, and the run
// would emit it three times, because the shape gives the mask three entries and the cost index was
// counted from that.
//
// Measured on the shipped ruleset, that is 55 per cent of everything emitted when every hint is a
// number. It climbs with depth as well, because the two expensive masks only take their share deep in
// the run.
//
// A run that names its words has them at load time, so it does the masking here instead. Each word
// becomes its distinct cased forms and no others, each at what it would have cost as a word plus a
// mask, and the shape drops the mask slot. The candidates and their costs are exactly what they would
// have been, minus the repeats, and the run is cheaper as well: one slot rather than two, and no
// uppercase image built per candidate.
//
// The account attack cannot do this. Its words are a different set for every account and the list's
// shape has to be the same for all of them, which is what lets one grammar and one cost index serve a
// whole hash file. It keeps the mask slot, and account names are letters, which is the case that
// barely repeats at all.

static bool hint_expand (generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const pcfg_tlist_t *cm)
{
  const u32 raw_cnt = pg->hw_cnt;

  // Every word under every mask: that is what the store has to hold and what the two arrays have to
  // index. hintfile names a file with no size limit, and everything below walks all three with a u32,
  // so the sizes are worked out wide and the file is refused rather than wrapped into an allocation
  // that is short and then written past. It takes tens of millions of words to reach.

  u64 store_size = 0;

  for (u32 i = 0; i < raw_cnt; i++) store_size += (u64) pg->hw[i].len + 1;

  store_size = store_size * (u64) cm->cnt;

  const u64 forms = (u64) raw_cnt * (u64) cm->cnt;

  if ((store_size > UINT32_MAX) || (forms > UINT32_MAX))
  {
    gerr (global_ctx, "the hint words are too many to expand: %u words under %u capitalization masks", raw_cnt, cm->cnt);

    return false;
  }

  const u32 cap = (u32) store_size;

  char *store = (char *) hcmalloc (cap);

  pcfg_hint_t *out  = (pcfg_hint_t *) hcmalloc ((size_t) forms * sizeof (pcfg_hint_t));
  u32         *cost = (u32 *)         hcmalloc ((size_t) forms * sizeof (u32));
  u32         *src  = (u32 *)         hcmalloc ((size_t) forms * sizeof (u32));

  u32 out_cnt = 0;
  u32 at      = 0;

  u8 lo[PCFG_HINT_LEN_MAX];
  u8 up[PCFG_HINT_LEN_MAX];

  // Cheapest first, so the walk below meets a word's cheapest form before its dearer ones and the
  // duplicate that is dropped is always the dearer one.

  for (u32 b = 0; b < cm->nb; b++)
  {
    for (u32 k = 0; k < cm->b_cnt[b]; k++)
    {
      const u32 e = cm->b_start[b] + k;

      const u8 *mask = cm->buf + cm->off[e];

      const u32 mask_len = cm->off[e + 1] - cm->off[e];

      for (u32 i = 0; i < raw_cnt; i++)
      {
        const u32 len = pg->hw[i].len;

        // A hint word has no list behind it to say what a character is, so its own bytes say: one
        // that does not decode as UTF-8 is a single byte encoding, and its uppercase pairs are the
        // single byte ones. Without this the all-capitals form of a cp1252 word comes out with every
        // letter raised but the high byte left alone.
        //
        // The question is asked once, of the word as it arrived, and the answer carried to everything
        // downstream. Asking it again of lo would not be the same question: pcfg_byte_lower () moves
        // 0xC0-0xDE to 0xE0-0xFE, so a two byte lead becomes a three byte one and the lowered word can
        // answer the other way.

        const bool wide = pcfg_is_utf8 (pg->hw[i].buf, len);

        pcfg_lower_word (lo, pg->hw[i].buf, len);

        pcfg_upper_image (up, lo, len, wide);

        u8 *dst = (u8 *) store + at;

        hint_mask_apply (dst, lo, up, len, mask, mask_len, wide);

        // A duplicate can only be this word under a cheaper mask, because a mask rewrites the word it
        // sits behind and no other. So the test is against this word's own earlier forms rather
        // than against everything emitted so far, which is what keeps a long hint file linear.

        bool seen = false;

        for (u32 pb = 0; (pb <= b) && (seen == false); pb++)
        {
          const u32 upto = (pb == b) ? k : cm->b_cnt[pb];

          for (u32 pk = 0; pk < upto; pk++)
          {
            const u32 pe = cm->b_start[pb] + pk;

            u8 prev[PCFG_HINT_LEN_MAX];

            hint_mask_apply (prev, lo, up, len, cm->buf + cm->off[pe], cm->off[pe + 1] - cm->off[pe], wide);

            if (memcmp (prev, dst, len) != 0) continue;

            seen = true;

            break;
          }
        }

        if (seen == true) continue;

        out[out_cnt].buf = (const u8 *) dst;
        out[out_cnt].len = len;

        cost[out_cnt] = pg->hw_cost[i] + cm->b_cost[b];
        src[out_cnt]  = i;

        out_cnt++;

        at += len + 1;
      }
    }
  }

  // One word and one mask is one form, so this cannot be empty. It is checked because everything below
  // indexes into it.

  if (out_cnt == 0)
  {
    hcfree (store);
    hcfree (out);
    hcfree (cost);
    hcfree (src);

    return false;
  }

  // The buckets a list is cut into are runs of equal cost, so the entries have to arrive in cost
  // order, and the order inside one cost has to stay as it is: the word the user put first keeps
  // coming first. Sorting a key of the cost with the position behind it gives both at once.
  //
  // This was an insertion sort, on the grounds that a hint set is a few dozen words. hintfile has no
  // such limit and a large one is not nearly sorted, because the masks are walked outside the words
  // and each mask re-runs the whole cost range. 200000 words spent 3 seconds here, 400000 spent 10
  // and 800000 spent 40.

  u64 *order = (u64 *) hcmalloc (out_cnt * sizeof (u64));

  for (u32 i = 0; i < out_cnt; i++) order[i] = ((u64) cost[i] << 32) | (u64) i;

  qsort (order, out_cnt, sizeof (u64), hint_order_cmp);

  pcfg_hint_t *sorted_out  = (pcfg_hint_t *) hcmalloc (out_cnt * sizeof (pcfg_hint_t));
  u32         *sorted_cost = (u32 *)         hcmalloc (out_cnt * sizeof (u32));
  u32         *sorted_src  = (u32 *)         hcmalloc (out_cnt * sizeof (u32));

  for (u32 i = 0; i < out_cnt; i++)
  {
    const u32 from = (u32) (order[i] & 0xffffffff);

    sorted_out[i]  = out[from];
    sorted_cost[i] = cost[from];
    sorted_src[i]  = src[from];
  }

  hcfree (order);
  hcfree (out);
  hcfree (cost);
  hcfree (src);

  out  = sorted_out;
  cost = sorted_cost;

  hcfree (pg->hw);
  hcfree (pg->hw_cost);

  pg->hw_cased = store;
  pg->hw       = out;
  pg->hw_cost  = cost;
  pg->hw_cnt   = out_cnt;
  pg->hw_src   = sorted_src;

  pg->hint_cnt = out_cnt;

  return true;
}

// Resolving a token to a list handle ran once per token over every list already loaded, which on a
// large grammar is quadratic in all but name. This map makes it a lookup.
//
// Lengths above 255 keep the old search: the key packs the type in the high byte and the length in
// the low one, so it cannot tell those apart.

#define LIST_LUT_LEN 256

// A list that was built but has no place in pg->lists to go.

static void tlist_release (pcfg_tlist_t *t)
{
  hcfree (t->off);
  hcfree (t->buf);
  hcfree (t->ubuf);
  hcfree (t->b_cost);
  hcfree (t->b_start);
  hcfree (t->b_cnt);
  hcfree (t->b_len);
  hcfree (t->src);
}

static int list_get (generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const pcfg_root_t *roots, const u32 nroots, const char t, const u32 len, int *cache, int *lut)
{
  const int key = ((int) (u8) t << 8) | (int) len;

  const bool mapped = (lut != NULL) && ((u8) t < 128) && (len < LIST_LUT_LEN);

  if (mapped == true)
  {
    const int hit = lut[((u32) (u8) t * LIST_LUT_LEN) + len];

    if (hit >= 0) return hit;
  }
  else
  {
    for (u32 i = 0; i < pg->lists_cnt; i++) if (cache[i] == key) return (int) i;
  }

  const char *dir = type_dir (t);

  // A hint token names no file. Everything below this point is the same for it as for a loaded list,
  // which is the point: the grammar, the cost index and the unranking cannot tell them apart.

  if (t == 'H')
  {
    pg->hint_wanted = true;

    if (pg->hint_cnt == 0) return -1;

    // A run that named its words folds the masks into them, once, the first time a shape asks for the
    // hint list. It happens here rather than where the words were read because the masks come out of
    // the ruleset and the ruleset is not open yet at that point.

    if ((pg->hint_cased == true) && (pg->hint_done == false))
    {
      const int ci = list_get (global_ctx, pg, roots, nroots, 'C', 1, cache, lut);

      if (ci < 0) return ci;

      pg->hint_done = true;

      if (hint_expand (global_ctx, pg, &pg->lists[ci]) == false) return -1;
    }

    if (pg->lists_cnt >= PCFG_LIST_CACHE) return -1;

    pcfg_tlist_t hint;

    if (hint_list_build (&hint, pg->hint_cnt, pg->hw_cost, pg->hint_min, pg->hint_max) == -1) return -1;

    hint.ty = (u8) t;
    hint.ln = len;

    pcfg_tlist_t *lists = (pcfg_tlist_t *) hcrealloc (pg->lists, pg->lists_cnt * sizeof (pcfg_tlist_t), (pg->lists_cnt + 1) * sizeof (pcfg_tlist_t));

    if (lists == NULL)
    {
      tlist_release (&hint);

      gerr (global_ctx, "pcfg: out of memory adding the hint list");

      return LIST_OOM;
    }

    pg->lists = lists;

    pg->lists[pg->lists_cnt] = hint;

    cache[pg->lists_cnt] = key;

    if (mapped == true) lut[((u32) (u8) t * LIST_LUT_LEN) + len] = (int) pg->lists_cnt;

    return (int) pg->lists_cnt++;
  }

  if (dir == NULL) return -1;

  char rel[64];

  snprintf (rel, sizeof (rel), "%s/%u.txt", dir, type_is_flat (t) ? 1 : len);

  // cache holds PCFG_LIST_CACHE entries and is indexed by lists_cnt, which grows with the ruleset

  if (pg->lists_cnt >= PCFG_LIST_CACHE) return -1;

  pcfg_tlist_t tmp;

  memset (&tmp, 0, sizeof (tmp));

  // Set before the load, not after: tlist_build () needs the character count to know whether a
  // terminal is one byte per character, and it builds the uppercase image while it is in there.

  tmp.ty = (u8) t;
  tmp.ln = len;

  const int rc = tlist_load (&tmp, roots, nroots, rel, pg->scale, pg->costmax, (t == 'A'));

  if (rc == LIST_OOM)
  {
    gerr (global_ctx, "pcfg: out of memory loading %s", rel);

    return LIST_OOM;
  }

  if (rc == -1) return -1;

  // Reading a list happens inside the grammar loop, so without this the loop looks stopped while
  // gigabytes of terminals are read.

  if ((global_ctx->quiet == false) && ((pg->say_lists_on == false) || (hc_timer_get (pg->say_lists) >= 2000.0)))
  {
    hc_timer_set (&pg->say_lists);

    pg->say_lists_on = true;

    pmsg (pg, "pcfg: loading terminal lists, %u so far, %s/%u.txt", pg->lists_cnt + 1, dir, type_is_flat (t) ? 1 : len);
  }

  pcfg_tlist_t *lists = (pcfg_tlist_t *) hcrealloc (pg->lists, pg->lists_cnt * sizeof (pcfg_tlist_t), (pg->lists_cnt + 1) * sizeof (pcfg_tlist_t));

  if (lists == NULL)
  {
    tlist_release (&tmp);

    gerr (global_ctx, "pcfg: out of memory adding %s", rel);

    return LIST_OOM;
  }

  pg->lists = lists;

  pg->lists[pg->lists_cnt] = tmp;

  cache[pg->lists_cnt] = key;

  if (mapped == true) lut[((u32) (u8) t * LIST_LUT_LEN) + len] = (int) pg->lists_cnt;

  return (int) pg->lists_cnt++;
}

// One set of working buffers per worker, allocated with it. Per structure instead, the sweep spends
// its time contending on the allocator.

typedef struct
{
  // For build_suffix ().

  u128 *suf;
  u32   suf_cap;

  // For build_unit_suffix (), through unit_scratch ().

  u128 *unit_up;
  u128 *unit_dn;
  u32   unit_cap;
  u32   unit_nb;

} pcfg_scratch_t;

// Which word a hint slot's entry names. See the comment on pcfg_tlist_t::src.

static u32 hint_word_of (const pcfg_tlist_t *t, const u32 i)
{
  if (t->src == NULL) return i;

  return t->src[i];
}

static void scratch_free (pcfg_scratch_t *sc)
{
  hcfree (sc->suf);
  hcfree (sc->unit_up);
  hcfree (sc->unit_dn);

  memset (sc, 0, sizeof (pcfg_scratch_t));
}

// A bucket whose entries this slot cannot spend is skipped here, and by every other walk over the
// same buckets. That is the whole of the rule: the counting and the unranking read one predicate, so
// they cannot disagree about which candidates exist.
//
// Too long, because the other slots cost at least their own minimum and the sum would pass pw_max.
// Too short, because they contribute at most their own maximum and the sum would fall under pw_min.
// Either way no choice the other slots can make rescues it.
//
// A bound of zero is no bound. A b_len of zero is a bucket holding entries of more than one length,
// which only the varlen regime produces and which cannot be judged by length at all.

static inline bool bucket_out (const pcfg_struct_t *s, const u32 j, const pcfg_tlist_t *t, const u32 b)
{
  if (t->b_len[b] == 0) return false;

  if ((s->cap != NULL) && (s->cap[j] != 0) && (t->b_len[b] > s->cap[j])) return true;
  if ((s->flr != NULL) && (s->flr[j] != 0) && (t->b_len[b] < s->flr[j])) return true;

  return false;
}

static inline u128 row_at (const void *row, const bool wide, const u32 r)
{
  if (wide == true)
  {
    const u128 *w = (const u128 *) row;

    const u128 v = w[r];

    return v;
  }

  const u64 *n = (const u64 *) row;

  const u128 v = n[r];

  return v;
}

// The count at cost s->cost + r, which is 0 outside the range the row keeps.

static inline u128 suf_at (const pcfg_struct_t *s, const u32 r)
{
  const u32 c = s->cost + r;

  if (c < s->cmin) return 0;
  if (c > s->cmax) return 0;

  const u128 v = row_at (s->suf, s->suf_wide, c - s->cmin);

  return v;
}

static inline u128 usuf_at (const pcfg_struct_t *s, const u32 r)
{
  const u32 c = s->cost + r;

  if (c < s->ucmin) return 0;
  if (c > s->ucmax) return 0;

  const u128 v = row_at (s->usuf, s->usuf_wide, c - s->ucmin);

  return v;
}

// A copy of the cnt entries of full, in u64 unless one of them needs more than 64 bits. The counts of
// a trained grammar stay far below 2^64, so its rows take half the memory u128 rows would. NULL when
// the host has none to give.

static void *row_keep (const u128 *full, const u32 cnt, bool *wide)
{
  bool w = false;

  for (u32 r = 0; r < cnt; r++)
  {
    if (u128_fits_u64 (full[r]) == true) continue;

    w = true;

    break;
  }

  wide[0] = w;

  if (w == true)
  {
    u128 *row = (u128 *) hcmalloc ((size_t) cnt * sizeof (u128));

    if (row == NULL) return NULL;

    memcpy (row, full, (size_t) cnt * sizeof (u128));

    return row;
  }

  u64 *row = (u64 *) hcmalloc ((size_t) cnt * sizeof (u64));

  if (row == NULL) return NULL;

  for (u32 r = 0; r < cnt; r++) row[r] = u128_lo (full[r]);

  return row;
}

// Keeps row zero of a table, the span entries of full, as suf or as usuf. Only the costs from the
// first nonzero count to the last are kept, and those two costs become cmin and cmax, or ucmin and
// ucmax. A row that reaches no cost keeps a single zero, with both costs at 0.

static void row_trim (pcfg_struct_t *s, const bool unit, const u128 *full, const u32 span)
{
  u32 first = 0;
  u32 last  = 0;

  bool seen = false;

  for (u32 r = 0; r < span; r++)
  {
    if (full[r] == 0) continue;

    if (seen == false) { first = r; seen = true; }

    last = r;
  }

  const u32 lo = (seen == true) ? s->cost + first : 0;
  const u32 hi = (seen == true) ? s->cost + last  : 0;

  const u32 cnt = (last - first) + 1;

  if (unit == true)
  {
    s->ucmin = lo;
    s->ucmax = hi;
    s->usuf  = row_keep (&full[first], cnt, &s->usuf_wide);
  }
  else
  {
    s->cmin = lo;
    s->cmax = hi;
    s->suf  = row_keep (&full[first], cnt, &s->suf_wide);
  }
}

static void build_suffix (pcfg_global_t *pg, pcfg_struct_t *s, pcfg_scratch_t *sc)
{
  const u32 span = pg->costmax - s->cost + 1;

  // The whole table is needed to compute row zero, and only row zero is kept.

  const u32 need = (s->nslot + 1) * span;

  if (sc->suf_cap < need)
  {
    hcfree (sc->suf);

    sc->suf = (u128 *) hcmalloc ((size_t) need * sizeof (u128));

    if (sc->suf == NULL) { sc->suf_cap = 0; return; }

    sc->suf_cap = need;
  }

  u128 *full = sc->suf;

  memset (full, 0, (size_t) need * sizeof (u128));

  full[(size_t) s->nslot * span + 0] = 1;

  for (int j = (int) s->nslot - 1; j >= 0; j--)
  {
    const pcfg_tlist_t *t = &pg->lists[s->list[j]];

    u128 *dst = full + (size_t) j * span;
    u128 *src = full + (size_t) (j + 1) * span;

    for (u32 b = 0; b < t->nb; b++)
    {
      if (bucket_out (s, (u32) j, t, b) == true) continue;

      const u32 cb = t->b_cost[b];

      if (cb >= span) continue;

      for (u32 r = 0; r + cb < span; r++)
      {
        if (src[r] == 0) continue;

        dst[r + cb] = sat_add_u128 (dst[r + cb], sat_mul_u128 (t->b_cnt[b], src[r]));
      }
    }
  }

  row_trim (s, false, full, span);
}

// A row the sweep could not allocate is left NULL. A reader of the suffix rows takes every row to be
// there, and a reader of the unit rows takes a missing one for a structure outside the probe's
// sample, which would drop it from the device index without a word. hccalloc () has already said
// why, so a sweep that left one ends the run with this. unit is which of the two rows to check, and
// is only asked after the final unit build, where every structure has one.

static bool rows_complete (generic_global_ctx_t *global_ctx, const pcfg_global_t *pg, const bool unit)
{
  for (u32 i = 0; i < pg->structs_cnt; i++)
  {
    const void *row = (unit == true) ? pg->structs[i].usuf : pg->structs[i].suf;

    if (row != NULL) continue;

    gerr (global_ctx, "pcfg: the %s tables of %u structures need more memory than the host has to give", (unit == true) ? "unit" : "suffix", pg->structs_cnt);

    return false;
  }

  return true;
}

// Both suffix builds are the same shape: one call per structure, and no structure reads or writes
// another. The grammar itself is only read. So both are swept across cores from here.
//
// The split is by chunk and taken as a thread becomes free. The cost of one structure varies by more
// than an order of magnitude with its cost span and how many buckets its lists hold, and a fixed
// slice each would leave most of the cores waiting on one unlucky slice.

#define PCFG_BUILD_MAXW  32
#define PCFG_BUILD_CHUNK 128

typedef void (*pcfg_struct_fn) (pcfg_global_t *pg, pcfg_struct_t *s, pcfg_scratch_t *sc);

typedef struct
{
  pcfg_global_t *pg;

  pcfg_struct_fn fn;

  hc_thread_mutex_t mux;

  u32 next;

} pcfg_sweep_t;

typedef struct
{
  pcfg_sweep_t *sw;

  pcfg_scratch_t sc;

} pcfg_sweep_arg_t;

// The tokens already say which lists a grammar wants, so one cheap pass collects them and they are
// read together, rather than one at a time on one core from inside the parse.

typedef struct
{
  char t;
  u32  len;

} pcfg_need_t;

typedef struct
{
  pcfg_global_t      *pg;
  const pcfg_root_t  *roots;
  u32                 nroots;
  const pcfg_need_t  *need;
  bool               *ok;
  u32                 cnt;
  u32                 next;
  bool                oom;
  hc_thread_mutex_t   mux;

} pcfg_preload_t;

#if defined (_WIN)
static HC_API_CALL DWORD preload_worker (void *arg)
#else
static HC_API_CALL void *preload_worker (void *arg)
#endif
{
  pcfg_preload_t *pl = (pcfg_preload_t *) arg;

  while (true)
  {
    hc_thread_mutex_lock (pl->mux);

    const u32 i = pl->next++;

    hc_thread_mutex_unlock (pl->mux);

    if (i >= pl->cnt) break;

    const char t   = pl->need[i].t;
    const u32  len = pl->need[i].len;

    const char *dir = type_dir (t);

    if (dir == NULL) continue;

    char rel[64];

    snprintf (rel, sizeof (rel), "%s/%u.txt", dir, type_is_flat (t) ? 1 : len);

    pcfg_tlist_t tmp;

    memset (&tmp, 0, sizeof (tmp));

    // Each worker owns its own slot, so nothing here is shared but the file system.

    tmp.ty = (u8) t;
    tmp.ln = len;

    const int rc = tlist_load (&tmp, pl->roots, pl->nroots, rel, pl->pg->scale, pl->pg->costmax, (t == 'A'));

    if (rc == LIST_OOM)
    {
      hc_thread_mutex_lock (pl->mux);

      pl->oom = true;

      hc_thread_mutex_unlock (pl->mux);

      continue;
    }

    if (rc == -1) continue;

    pl->pg->lists[i] = tmp;
    pl->ok[i]        = true;
  }

  return 0;
}

#if defined (_WIN)
static HC_API_CALL DWORD sweep_worker (void *arg)
#else
static HC_API_CALL void *sweep_worker (void *arg)
#endif
{
  pcfg_sweep_arg_t *a = (pcfg_sweep_arg_t *) arg;

  pcfg_sweep_t *sw = a->sw;

  pcfg_global_t *pg = sw->pg;

  while (true)
  {
    hc_thread_mutex_lock (sw->mux);

    const u32 from = sw->next;

    sw->next = from + PCFG_BUILD_CHUNK;

    hc_thread_mutex_unlock (sw->mux);

    const u32 upto_all = (pg->probe_n != 0) ? pg->probe_n : pg->structs_cnt;

    if (from >= upto_all) break;

    u32 upto = from + PCFG_BUILD_CHUNK;

    if (upto > upto_all) upto = upto_all;

    for (u32 i = from; i < upto; i++) sw->fn (pg, &pg->structs[i], &a->sc);
  }

  return 0;
}

// How many workers a parallel step starts. That is one less than the threads it runs on, because
// every step also runs the work on the calling thread, and PCFG_BUILD_THREADS names threads: one
// means the calling thread alone. The count is floored first, because hc_get_processor_count () can
// fail and sysconf returns -1 when it does.

static u32 pcfg_workers (void)
{
  const int cpus = hc_get_processor_count ();

  u64 threads = (cpus > 1) ? (u64) cpus : 1;

  const char *env = getenv ("PCFG_BUILD_THREADS");

  if (env != NULL) threads = strtoull (env, NULL, 10);

  u32 n = (threads > 1) ? (u32) (threads - 1) : 0;

  if (n > PCFG_BUILD_MAXW) n = PCFG_BUILD_MAXW;

  return n;
}

// One level of the OMEN weight table, over the workers every other parallel step here uses.
//
// Level m is read from level m - 1 and from nothing else, so the levels are a chain while everything
// inside one level is independent: a context is written once, and what the pass reads is the level
// below, which is already whole. The wave is the barrier, and a level needs no other.

#define PCFG_OMEN_DP_CHUNK 2048

typedef struct
{
  pcfg_omen_t *om;
  const u64   *prv;
  u64          plane;
  u32          m;
  u64          next;
  u64          total;

  hc_thread_mutex_t mux;

} pcfg_omen_dp_t;

typedef struct
{
  pcfg_omen_dp_t *dp;

} pcfg_omen_dp_arg_t;

#if defined (_WIN)
static HC_API_CALL DWORD omen_dp_worker (void *arg)
#else
static HC_API_CALL void *omen_dp_worker (void *arg)
#endif
{
  pcfg_omen_dp_arg_t *a = (pcfg_omen_dp_arg_t *) arg;

  pcfg_omen_dp_t *dp = a->dp;

  pcfg_omen_t *om = dp->om;

  const u64 plane = dp->plane;

  const u64 *prv = dp->prv;

  while (true)
  {
    hc_thread_mutex_lock (dp->mux);

    u64 from = dp->next;

    dp->next = from + PCFG_OMEN_DP_CHUNK;

    hc_thread_mutex_unlock (dp->mux);

    if (from >= dp->total) break;

    u64 upto = from + PCFG_OMEN_DP_CHUNK;

    if (upto > dp->total) upto = dp->total;

    // The claim is over budget and context together, with the budget the major index, so a chunk is a
    // run of consecutive contexts inside one budget and the sweep reaches them in the order a single
    // thread would. Claiming contexts instead and running the budgets inside would walk the planes of
    // the weight table out of order, which costs more on one thread than the threads win back.

    while (from < upto)
    {
      const u32 b  = (u32) (from / om->nctx);
      const u32 c0 = (u32) (from % om->nctx);

      const u64 base = (u64) b * om->nctx;

      u32 c1 = om->nctx;

      if (base + c1 > upto) c1 = (u32) (upto - base);

      u64 *dst = om->w + ((size_t) (dp->m * (om->bmax + 1) + b)) * plane;

      for (u32 c = c0; c < c1; c++)
      {
        const u32 e0 = om->ctx_off[c];
        const u32 e1 = om->ctx_off[c + 1];

        u64 acc = 0;

        for (u32 e = e0; e < e1; e++)
        {
          const u32 l = om->tr[e].lvl;

          if (l > b) break;

          acc = sat_add (acc, prv[((size_t) (b - l) * plane) + om->tr[e].dst]);
        }

        dst[c] = acc;
      }

      from = base + c1;
    }
  }

  return 0;
}

static void omen_dp_wave (pcfg_omen_t *om, const u64 plane, const u32 m)
{
  const u32 nworker = pcfg_workers ();

  pcfg_omen_dp_t dp;

  dp.om    = om;
  dp.prv   = om->w + ((size_t) ((m - 1) * (om->bmax + 1))) * plane;
  dp.plane = plane;
  dp.m     = m;
  dp.next  = 0;
  dp.total = (u64) (om->bmax + 1) * om->nctx;

  hc_thread_mutex_init (dp.mux);

  hc_thread_t worker[PCFG_BUILD_MAXW];

  pcfg_omen_dp_arg_t *args = (pcfg_omen_dp_arg_t *) hccalloc (nworker + 1, sizeof (pcfg_omen_dp_arg_t));

  for (u32 i = 0; i <= nworker; i++) args[i].dp = &dp;

  u32 live = 0;

  for (u32 i = 0; i < nworker; i++)
  {
    if (hc_thread_create_ok (worker[live], omen_dp_worker, &args[i]) == true) live++;
  }

  omen_dp_worker (&args[nworker]);

  for (u32 i = 0; i < live; i++) hc_thread_join (worker[i]);

  hcfree (args);

  hc_thread_mutex_delete (dp.mux);
}

static void structs_sweep (pcfg_global_t *pg, pcfg_struct_fn fn)
{
  const u32 nworker = pcfg_workers ();

  pcfg_sweep_t sw;

  sw.pg   = pg;
  sw.fn   = fn;
  sw.next = 0;

  hc_thread_mutex_init (sw.mux);

  hc_thread_t worker[PCFG_BUILD_MAXW];

  // Each worker gets an argument, and the calling thread gets one more because it takes chunks too.

  pcfg_sweep_arg_t *args = (pcfg_sweep_arg_t *) hccalloc (nworker + 1, sizeof (pcfg_sweep_arg_t));

  for (u32 i = 0; i <= nworker; i++) args[i].sw = &sw;

  // A thread that did not start must not be joined: its handle is never set, and the join would
  // be against a zeroed pthread_t. Keep the ones that did start packed at the front.

  u32 live = 0;

  for (u32 i = 0; i < nworker; i++)
  {
    if (hc_thread_create_ok (worker[live], sweep_worker, &args[i]) == true) live++;
  }

  // The calling thread takes chunks as well. That is one more core on the work, and it is also what
  // makes a machine that would not give out a single thread still finish the sweep.

  sweep_worker (&args[nworker]);

  for (u32 i = 0; i < live; i++) hc_thread_join (worker[i]);

  for (u32 i = 0; i <= nworker; i++) scratch_free (&args[i].sc);

  hcfree (args);

  hc_thread_mutex_delete (sw.mux);
}

static void pcfg_pick_varlen (pcfg_global_t *pg)
{
  u64 merged = 0;
  u64 split  = 0;

  for (u32 i = 0; i < pg->lists_cnt; i++)
  {
    merged += pg->lists[i].nb;
    split  += tlist_split_count (&pg->lists[i]);
  }

  double want = 0.0;

  const char *gainenv = getenv ("PCFG_VARLEN_GAIN");

  if (gainenv != NULL) want = strtod (gainenv, NULL);

  bool varlen = (split > 0) && (want > 0.0) && ((double) merged <= (double) split * want);

  const char *env = getenv ("PCFG_VARLEN");

  if (env != NULL) varlen = (atoi (env) != 0);

  if (pcfg_lensplit () == true) varlen = false;

  // A mask needs every bucket to hold one byte length, because that is what puts the slots behind it
  // at a known offset.

  if (pg->mcss != NULL) varlen = false;

  if (getenv ("PCFG_BUCKET_STATS") != NULL)
  {
    fprintf (stderr, "varlen: merged_buckets=%" PRIu64 " split_buckets=%" PRIu64 " ratio=%.3f varlen=%d\n",
      merged, split, (split > 0) ? (double) merged / (double) split : 1.0, (int) varlen);
  }

  pg->varlen = varlen;

  if (varlen == true) return;

  pcfg_lensplit_state = 1;

  for (u32 i = 0; i < pg->lists_cnt; i++) tlist_split_bylen (&pg->lists[i]);
}

// FILTERING A GRAMMAR BY A MASK
//
// The mask setting says what is already known about the shape of one password: how long it is, and
// which bytes may sit at each position. A grammar filtered by one produces the candidates it would
// have produced anyway, minus the ones the mask rules out, at the same costs and in the same order.
// Nothing is renormalised, so a masked run walks exactly a subsequence of the run without the mask.
//
// It filters the grammar rather than the candidates. Every slot of every structure is pointed at a
// list holding only the terminals the mask admits where that slot sits, so the suffix counts, the
// unranking, the device pool and the kernel all read a grammar that already has the answer in it. The
// keyspace, -s, --restore and lookup= then mean exactly what they meant before.
//
// Two slots cannot be filtered on their own. A letter run is stored in one case with a capitalisation
// beside it, and which letters a position admits depends on what the capitalisation puts there. So the
// capitalisations are grouped by the letters they induce and a structure with more than one group
// becomes one structure per group. The groups are disjoint, because two of them differ in the
// capitalisation itself, so no candidate is counted twice. A token whose terminals vary in byte length
// splits the same way, one structure per length, which is what fixes the offset of every slot behind
// it.

#define PCFG_MASK_MAXVAR   512
#define PCFG_MASK_MAXGROUP 32

// Pieces one contains= run takes. Each multiplies the grammar by about the number of places it can stand,
// so a handful is already a large grammar.

#define PCFG_CONTAINS_MAX 8

// Structures a contains= run may split the grammar into, about 2 GB of tables. Four digit pieces on a
// ruleset of digit passwords stay far below it: three of them at 16 to 20 digits make 102150. Pieces of
// one or two characters on a large ruleset do not, and would otherwise grind for minutes before running
// out of memory.

#define PCFG_CONTAINS_MAXSTRUCT (1u << 21)

#define PCFG_VIEW_EMPTY (-2)
#define PCFG_VIEW_FULL  (-3)

typedef enum
{
  PCFG_VIEW_PLAIN = 0,
  PCFG_VIEW_WORD  = 1,
  PCFG_VIEW_CASE  = 2,

  // A letter run judged against one capitalisation rather than against a group of them, character by
  // character, and the one entry of the capitalisation list that goes with it. This is the pair a run
  // whose terminals hold a character of more than one byte needs: which positions a character covers is
  // then a property of the terminal, so no key over mask positions can stand for a group of them.

  PCFG_VIEW_WIDE  = 3,
  PCFG_VIEW_ONE   = 4,

  // The words of a hint list that are one length long, asked without a mask. This is how bound_pin ()
  // holds a hint slot to a length, because a hint list's buckets carry none for a ceiling to judge.

  PCFG_VIEW_LEN   = 5,

  // The words of a hint list from want_len to key bytes long. This is the per slot bound of a hint slot
  // in a structure bound_pin () has too many combinations to pin.

  PCFG_VIEW_SPAN  = 6,

} pcfg_view_kind_t;

// One question about one list: which of its entries may stand at this offset. PLAIN is any terminal
// judged on its own bytes. WORD is a letter run, whose bytes are judged in the case the group's
// capitalisations put them in. CASE is the capitalisation list of such a group.

typedef struct
{
  pcfg_view_kind_t kind;

  u32 parent;
  u32 off;
  u32 want_len;

  u64 key;
  u64 amb;

  // The capitalisation list a WIDE question reads, whose entry the key names.

  u32 aux;

  // Where a contains= fragment stood when the question was asked, which view_get () fills in. Zero in
  // a mask= run.

  u32 base;

} pcfg_vreq_t;

// The key of a WIDE question that names no capitalisation, see view_keep ().

#define PCFG_WIDE_ANY UINT64_MAX

typedef struct
{
  pcfg_vreq_t req;

  int made;

} pcfg_vcache_t;

typedef struct
{
  pcfg_vcache_t *ent;
  u32            cnt;
  u32            cap;

  // An index over ent by question, twice its size, holding an entry's position plus one. A contains= run
  // can ask tens of thousands of distinct questions, and reading every entry for each of them was most
  // of its time. NULL where the index could not be allocated, and then every entry is read.

  u32 *hix;
  u32  hcap;

  // Whether a letter run needed more capitalisation groups than the split carries.

  bool groups;

  // Whether the grammar ran out of list handles. A filtered list needs one of its own, and a mask that
  // asks for more than the ruleset can hold leaves structures unfiltered, which is a loss of reach and
  // so ends the run instead.

  bool full;

  // The offset a contains= fragment stands at in the mask the walk is reading, and the offset just past
  // it. Both zero in a mask= run, and a nonzero end is what tells a walk it is placing a fragment.

  u32 base;
  u32 fend;

  // Walk states, a slot and the offset it starts at, that spelled no variant of the structure being
  // walked. dead holds a stamp per state and gen is the stamp of the current walk, so a new walk forgets
  // the old states without clearing them.

  u32 *dead;
  u32  gen;

} pcfg_mctx_t;

#define PCFG_WALK_STATES ((PCFG_MAXSLOT + 1) * (MASK_CSS_MAXPOS + 1))

// Whether a contains= walk may give slot j of s that many bytes. Such a walk leaves the length of the
// candidate open, so the ceiling and the floor the structure already carries still hold, and they are
// what keeps one of the structures bound_pin () split from turning back into all of them. A mask= walk
// fixes the length of the whole candidate and needs no such test.

static bool walk_len_ok (const pcfg_mctx_t *mc, const pcfg_struct_t *s, const u32 j, const u32 len)
{
  if (mc->fend == 0) return true;

  if ((s->cap != NULL) && (s->cap[j] != 0) && (len > s->cap[j])) return false;
  if ((s->flr != NULL) && (s->flr[j] != 0) && (len < s->flr[j])) return false;

  return true;
}

// Positions of a letter run where the case decides which letters the mask admits. Everywhere else the
// two sets are equal, so the capitalisation is free to put either letter there and the group key does
// not have to carry the position.

static u64 mask_amb (const mask_css_t *m, const u32 off, const u32 n)
{
  u64 amb = 0;

  for (u32 i = 0; (i < n) && (i < 64); i++)
  {
    if (mask_css_ambiguous (m, off + i) == false) continue;

    amb |= (u64) 1 << i;
  }

  return amb;
}

// What a capitalisation is worth to the filter: whether the mask admits a letter in the case it names at
// every position it covers, and if so which group it belongs to. The group is the case it puts at the
// positions where the case decides which letters are left, and nothing else, so two capitalisations that
// leave the same letters share a group however else they differ.
//
// One copy of this, read by the split that discovers the groups and by the predicate that fills them. Two
// copies would file a capitalisation under a group whose word list was built for a different one.

static bool case_key (const mask_css_t *m, const u32 off, const u8 *e, const u32 n, const u64 amb, u64 *out_key)
{
  u64 k = 0;

  for (u32 p = 0; p < n; p++)
  {
    const bool up = (e[p] == 'U');

    if (up == true)
    {
      if (mask_css_any_upper (m, off + p) == false) return false;
    }
    else
    {
      if (mask_css_any_lower (m, off + p) == false) return false;
    }

    if (((amb >> p) & 1) == 0) continue;

    if (up == true) k |= (u64) 1 << p;
  }

  *out_key = k;

  return true;
}

static bool view_keep (const pcfg_global_t *pg, const pcfg_vreq_t *r, const pcfg_tlist_t *t, const u32 idx, const u8 *e, const u32 len)
{
  const mask_css_t *mm = pg->mcss;

  // One entry of a capitalisation list, which is what a letter run judged against that one capitalisation
  // is paired with.

  if (r->kind == PCFG_VIEW_ONE)
  {
    const bool ok = ((u64) idx == r->key);

    return ok;
  }

  // A letter run written out one character at a time. Which of the two images a character comes from is
  // what the capitalisation says, and how many bytes it takes is what the terminal says, so the two are
  // walked together rather than read off the mask.
  //
  // PCFG_WIDE_ANY asks for the words some capitalisation admits, taking each character from whichever
  // image the mask admits. Every word a single capitalisation admits is among them.

  if (r->kind == PCFG_VIEW_WIDE)
  {
    if (len != r->want_len) return false;

    const bool any = (r->key == PCFG_WIDE_ANY);

    const pcfg_tlist_t *c = &pg->lists[r->aux];

    const u32 cat  = (any == true) ? 0     : c->off[r->key + 0];
    const u32 clen = (any == true) ? t->ln : (c->off[r->key + 1] - cat);

    if (clen != t->ln) return false;

    const u8 *up = (t->ubuf != NULL) ? (t->ubuf + t->off[idx]) : NULL;

    u32 at = 0;

    for (u32 ci = 0; ci < clen; ci++)
    {
      if (at >= len) return false;

      u32 w = 1;

      if (len != t->ln)
      {
        u32 cp = 0;

        w = pcfg_utf8_get (e + at, len - at, &cp);

        if (w == 0) return false;
      }

      if (any == true)
      {
        bool lo_ok = true;
        bool up_ok = (up != NULL);

        for (u32 q = 0; q < w; q++)
        {
          if (mask_css_allows (mm, r->off + at + q, e[at + q]) == false) lo_ok = false;

          if (up_ok == false) continue;

          if (mask_css_allows (mm, r->off + at + q, up[at + q]) == false) up_ok = false;
        }

        if ((lo_ok == false) && (up_ok == false)) return false;

        at += w;

        continue;
      }

      const bool upper = (c->buf[cat + ci] == 'U');

      if ((upper == true) && (up == NULL)) return false;

      const u8 *src = (upper == true) ? up : e;

      for (u32 q = 0; q < w; q++)
      {
        if (mask_css_allows (mm, r->off + at + q, src[at + q]) == false) return false;
      }

      at += w;
    }

    if (at != len) return false;

    return true;
  }

  if (r->kind == PCFG_VIEW_SPAN)
  {
    const bool inside = ((len >= r->want_len) && ((u64) len <= r->key));

    return inside;
  }

  // Every other question names the length it wants, so a view holds entries of one length and the slot
  // that reads it contributes exactly that many bytes.

  if (len != r->want_len) return false;

  if (r->kind == PCFG_VIEW_LEN) return true;

  const mask_css_t *m = pg->mcss;

  if (r->kind == PCFG_VIEW_PLAIN)
  {
    for (u32 i = 0; i < len; i++)
    {
      if (mask_css_allows (m, r->off + i, e[i]) == false) return false;
    }

    return true;
  }

  if (r->kind == PCFG_VIEW_WORD)
  {
    for (u32 i = 0; i < len; i++)
    {
      const bool up = (((r->key >> i) & 1) != 0);

      if (up == true)
      {
        if (mask_css_takes_upper (m, r->off + i, e[i]) == false) return false;
      }
      else
      {
        if (mask_css_takes_lower (m, r->off + i, e[i]) == false) return false;
      }
    }

    return true;
  }

  u64 k = 0;

  if (case_key (m, r->off, e, len, r->amb, &k) == false) return false;

  if (k != r->key) return false;

  return true;
}

// The list holding what the question leaves. The entries keep their buckets and their buckets keep
// their costs, so a terminal is priced exactly as the ruleset priced it, and a bucket the filter
// empties is dropped rather than left at zero.
//
// A question that drops nothing is answered with the list itself. That is what keeps a permissive mask
// from copying the whole grammar: ?a at every position filters nothing, so nothing is built.

static int tlist_view (pcfg_global_t *pg, const pcfg_vreq_t *r)
{
  const pcfg_tlist_t *t = &pg->lists[r->parent];

  // A hint list holds one placeholder byte an entry, and the word the entry names lives beside it. The
  // filter judges the word, and what it keeps is still a list of placeholders.

  const bool hint = (t->ty == 'H') && (pg->hint_cased == true) && (pg->hw != NULL);

  u32 keep  = 0;
  u32 bytes = 0;

  for (u32 i = 0; i < t->cnt; i++)
  {
    const u32 at  = t->off[i];
    const u32 len = t->off[i + 1] - at;

    const u8 *e  = (hint == true) ? pg->hw[hint_word_of (t, i)].buf : (t->buf + at);
    const u32 el = (hint == true) ? pg->hw[hint_word_of (t, i)].len : len;

    if (view_keep (pg, r, t, i, e, el) == false) continue;

    keep  += 1;
    bytes += len;
  }

  if (keep == 0) return PCFG_VIEW_EMPTY;

  if (keep == t->cnt) return (int) r->parent;

  // Out of list handles is not the same answer as nothing survives, and reading it as that would drop
  // the structure without a word about it.

  if (pg->lists_cnt >= PCFG_LIST_CACHE) return PCFG_VIEW_FULL;

  pcfg_tlist_t v;

  memset (&v, 0, sizeof (pcfg_tlist_t));

  v.ty  = t->ty;
  v.ln  = t->ln;
  v.cnt = keep;

  v.off = (u32 *) hcmalloc ((keep + 1) * sizeof (u32));
  v.buf = (u8 *)  hcmalloc (bytes + 1);

  if (t->ubuf != NULL) v.ubuf = (u8 *) hcmalloc (bytes + 1);

  if (hint == true) v.src = (u32 *) hcmalloc (keep * sizeof (u32));

  v.b_cost  = (u32 *) hcmalloc (t->nb * sizeof (u32));
  v.b_start = (u32 *) hcmalloc (t->nb * sizeof (u32));
  v.b_cnt   = (u32 *) hcmalloc (t->nb * sizeof (u32));
  v.b_len   = (u32 *) hcmalloc (t->nb * sizeof (u32));

  u32 w  = 0;
  u32 wb = 0;

  u32 kept_lo = UINT32_MAX;
  u32 kept_hi = 0;

  for (u32 b = 0; b < t->nb; b++)
  {
    const u32 start = t->b_start[b];
    const u32 end   = start + t->b_cnt[b];

    u32 n = 0;

    for (u32 i = start; i < end; i++)
    {
      const u32 at  = t->off[i];
      const u32 len = t->off[i + 1] - at;

      const u8 *e  = (hint == true) ? pg->hw[hint_word_of (t, i)].buf : (t->buf + at);
      const u32 el = (hint == true) ? pg->hw[hint_word_of (t, i)].len : len;

      if (view_keep (pg, r, t, i, e, el) == false) continue;

      kept_lo = MIN (kept_lo, el);
      kept_hi = MAX (kept_hi, el);

      v.off[w] = wb;

      memcpy (v.buf + wb, t->buf + at, len);

      if (v.ubuf != NULL) memcpy (v.ubuf + wb, t->ubuf + at, len);

      if (v.src != NULL) v.src[w] = hint_word_of (t, i);

      wb += len;
      w  += 1;
      n  += 1;
    }

    if (n == 0) continue;

    v.b_cost[v.nb]  = t->b_cost[b];
    v.b_start[v.nb] = w - n;
    v.b_cnt[v.nb]   = n;
    v.b_len[v.nb]   = (hint == true) ? 0 : r->want_len;

    v.nb++;
  }

  v.off[keep] = wb;

  v.fixed_len = (hint == true) ? 0 : r->want_len;
  v.min_len   = r->want_len;
  v.max_len   = r->want_len;

  // A span keeps words of several lengths, so it is as long as what it kept.

  if (r->kind == PCFG_VIEW_SPAN)
  {
    v.min_len = kept_lo;
    v.max_len = kept_hi;
  }

  tlist_mark_order (&v);

  // Assigning the result straight back would lose the only pointer to the old array, which realloc keeps
  // when it fails, and leave lists_cnt describing memory nothing points at.

  pcfg_tlist_t *grown = (pcfg_tlist_t *) hcrealloc (pg->lists, (size_t) pg->lists_cnt * sizeof (pcfg_tlist_t), sizeof (pcfg_tlist_t));

  if (grown == NULL) return PCFG_VIEW_FULL;

  pg->lists = grown;

  pg->lists[pg->lists_cnt] = v;

  const int made = (int) pg->lists_cnt;

  pg->lists_cnt++;

  return made;
}

// Whether a question names one capitalisation, which it reads from the list aux. No other question
// depends on aux, and a PLAIN, WORD or CASE question leaves it unset.

static bool view_reads_aux (const pcfg_vreq_t *q)
{
  if (q->kind != PCFG_VIEW_WIDE) return false;
  if (q->key  == PCFG_WIDE_ANY)  return false;

  return true;
}

// Whether two questions are the same. Offsets are compared relative to where the fragment stood, see
// view_get (). amb is not compared, because mask_amb () derives it from off and want_len alone, both of
// which are.
//
// aux is compared where the question reads it. A later contains= pass meets one letter list paired with
// several capitalisation lists of one entry each, and each of them names its capitalisation as entry 0.

static bool view_same (const pcfg_vreq_t *q, const pcfg_vreq_t *k)
{
  if (q->kind     != k->kind)     return false;
  if (q->parent   != k->parent)   return false;
  if (q->want_len != k->want_len) return false;
  if (q->key      != k->key)      return false;

  if ((q->off + k->base) != (k->off + q->base)) return false;

  if ((view_reads_aux (q) == true) && (q->aux != k->aux)) return false;

  return true;
}

// Hashes what view_same () compares. off - base wraps the same way for two questions that view_same ()
// calls equal, so it stands for the offset relative to the fragment.

static u32 view_hash (const pcfg_vreq_t *q)
{
  const u32 rel = q->off - q->base;

  const u64 aux = (view_reads_aux (q) == true) ? q->aux : 0;

  u64 h = ((u64) q->kind << 56) ^ ((u64) q->parent << 32) ^ ((u64) q->want_len << 16) ^ (u64) rel;

  h ^= q->key * 0x9e3779b97f4a7c15ULL;
  h ^= aux    * 0xc2b2ae3d27d4eb4fULL;
  h ^= h >> 31;
  h *= 0xbf58476d1ce4e5b9ULL;
  h ^= h >> 29;

  const u32 out = (u32) h;

  return out;
}

static void view_insert (pcfg_mctx_t *mc, const u32 i)
{
  const u32 mask = mc->hcap - 1;

  u32 at = view_hash (&mc->ent[i].req) & mask;

  while (mc->hix[at] != 0) at = (at + 1) & mask;

  mc->hix[at] = i + 1;
}

// Builds the index again for a cache that has just grown. The index is twice the cache's capacity, so it
// is never more than half full and a probe always ends at an empty slot.

static void view_index (pcfg_mctx_t *mc)
{
  hcfree (mc->hix);

  mc->hcap = mc->cap * 2;
  mc->hix  = (u32 *) hccalloc (mc->hcap, sizeof (u32));

  if (mc->hix == NULL) return;

  for (u32 i = 0; i < mc->cnt; i++) view_insert (mc, i);
}

// The same question asked twice gets the same answer, and a grammar asks a few thousand times what is
// a few dozen distinct questions: one list at one offset serves every structure that puts it there.

static int view_get (pcfg_global_t *pg, pcfg_mctx_t *mc, const pcfg_vreq_t *r)
{
  // A contains= run asks the same question with the fragment at every offset, and what a slot keeps
  // depends only on where it sits against the fragment. So offsets are compared relative to it, which
  // lets one list serve every offset. In a mask= run base is zero and this is the offset itself.

  pcfg_vreq_t k = *r;

  k.base = mc->base;

  if (mc->hix != NULL)
  {
    const u32 mask = mc->hcap - 1;

    for (u32 at = view_hash (&k) & mask; mc->hix[at] != 0; at = (at + 1) & mask)
    {
      const pcfg_vcache_t *c = &mc->ent[mc->hix[at] - 1];

      if (view_same (&c->req, &k) == true) return c->made;
    }
  }
  else
  {
    for (u32 i = 0; i < mc->cnt; i++)
    {
      if (view_same (&mc->ent[i].req, &k) == true) return mc->ent[i].made;
    }
  }

  const int made = tlist_view (pg, &k);

  if (made == PCFG_VIEW_FULL) mc->full = true;

  if (mc->cnt == mc->cap)
  {
    const u32 want = (mc->cap == 0) ? 256 : (mc->cap * 2);

    pcfg_vcache_t *grown = (pcfg_vcache_t *) hcrealloc (mc->ent, (size_t) mc->cap * sizeof (pcfg_vcache_t), (size_t) (want - mc->cap) * sizeof (pcfg_vcache_t));

    // Nothing is cached from here on, which costs time. Throwing away what is cached would cost list
    // handles instead, and running out of those ends the run.

    if (grown == NULL) return made;

    mc->ent = grown;
    mc->cap = want;

    view_index (mc);
  }

  mc->ent[mc->cnt].req  = k;
  mc->ent[mc->cnt].made = made;

  if (mc->hix != NULL) view_insert (mc, mc->cnt);

  mc->cnt++;

  return made;
}

static void mctx_free (pcfg_mctx_t *mc)
{
  hcfree (mc->ent);
  hcfree (mc->hix);
  hcfree (mc->dead);
}

// The byte lengths a slot may contribute, one bit per length. One length for nearly every list, and one
// per length its buckets hold for a flat token, whose terminals are as long as they happen to be.
//
// A bitmap rather than a list, because a list needs a bound and a bound that is reached has to either
// end the run or lose the lengths past it. A length cannot exceed PW_MAX, so the bitmap has room for
// every answer there is.

#define PCFG_MASK_LENWORDS ((PW_MAX / 32) + 1)

static bool slot_lengths (const pcfg_global_t *pg, const pcfg_tlist_t *t, u32 *out)
{
  memset (out, 0, PCFG_MASK_LENWORDS * sizeof (u32));

  // A hint list holds one placeholder byte an entry and its buckets carry no length, because how long a
  // hint is belongs to the word rather than to the grammar. So the words answer for it, and where they
  // are not known here at all, which is a set taken from the hashes, nobody can.

  if (t->ty == 'H')
  {
    if (pg->hint_cased == false) return false;
    if (pg->hw == NULL) return false;

    for (u32 i = 0; i < t->cnt; i++)
    {
      const u32 len = pg->hw[hint_word_of (t, i)].len;

      if (len == 0) continue;
      if (len > PW_MAX) continue;

      out[len / 32] |= 1u << (len % 32);
    }

    return true;
  }

  if (t->fixed_len != 0)
  {
    if (t->fixed_len <= PW_MAX) out[t->fixed_len / 32] |= 1u << (t->fixed_len % 32);

    return true;
  }

  for (u32 b = 0; b < t->nb; b++)
  {
    const u32 len = t->b_len[b];

    if (len == 0) continue;
    if (len > PW_MAX) continue;

    out[len / 32] |= 1u << (len % 32);
  }

  return true;
}

// One variant of a structure: which list each slot reads, and the byte length each slot is held to where
// the mask leaves its bytes alone.
//
// A slot the mask does constrain is held by its list, which holds entries of one length and nothing else.
// A slot it says nothing about needs no list of its own, so it keeps the one the grammar gave it and is
// held by the ceiling and the floor instead, which bucket_out () already reads. That is what keeps a mask
// from copying a list for no reason other than to pick a length out of it.

typedef struct
{
  u16 list[PCFG_MAXSLOT];
  u16 pin[PCFG_MAXSLOT];

} pcfg_var_t;

// Walking one structure over the mask. Each slot in turn is asked which of its terminals may stand
// where the slots in front of it leave off, and a slot with more than one answer branches. A walk that
// reaches the end of the structure exactly at the end of the mask is one variant of it.
//
// A walk placing a contains= fragment is done as soon as the fragment is behind it. What follows may
// spell anything, so the rest of the structure keeps the lists and the bounds it came with.

static bool mask_walk (pcfg_global_t *pg, pcfg_mctx_t *mc, const pcfg_struct_t *s, const u32 j, const u32 off, pcfg_var_t *cur, pcfg_var_t *out, u32 *out_cnt);

static bool mask_step (pcfg_global_t *pg, pcfg_mctx_t *mc, const pcfg_struct_t *s, const u32 j, const u32 off, pcfg_var_t *cur, pcfg_var_t *out, u32 *out_cnt)
{
  if (*out_cnt >= PCFG_MASK_MAXVAR) return false;

  if ((mc->fend != 0) && (off >= mc->fend))
  {
    for (u32 k = j; k < s->nslot; k++)
    {
      cur->list[k] = s->list[k];
      cur->pin[k]  = 0;
    }

    out[*out_cnt] = *cur;

    *out_cnt += 1;

    return true;
  }

  if (j == s->nslot)
  {
    if (off != pg->mcss->cnt) return true;

    out[*out_cnt] = *cur;

    *out_cnt += 1;

    return true;
  }

  const u32 li = s->list[j];

  // pg->lists grows by hcrealloc inside view_get (), which frees the array this would point into, and
  // the recursion below reaches that call too. So the slot is indexed where it is read rather than held.

  const bool paired = ((j + 1) < s->nslot) && (s->kind[j + 1] == PCFG_SLOT_MASK);

  if (paired == true)
  {
    // A letter run is as many bytes as it has characters, because a capitalisation names a case per
    // character and the filter answers per byte. Terminals of any other byte length hold a character
    // that is more than one byte, and view_keep () leaves those out rather than the grammar with them.

    const u32 n = pg->lists[li].ln;

    // A letter run the mask says nothing about needs no filtering, and then its terminals may take as many
    // bytes per character as they like: whatever the capitalisation writes there is admitted. That is what
    // lets a byte mask reach a ruleset trained outside ASCII, where one character covers several positions
    // and which of them the case decides cannot be read off the mask.

    u32 lens[PCFG_MASK_LENWORDS];

    if (slot_lengths (pg, &pg->lists[li], lens) == false) return true;

    for (u32 len = 1; len <= PW_MAX; len++)
    {
      if (((lens[len / 32] >> (len % 32)) & 1) == 0) continue;
      if (walk_len_ok (mc, s, j, len) == false) continue;

      if (mask_css_open (pg->mcss, off, len) == false) continue;

      cur->list[j]     = (u16) li;
      cur->pin[j]      = (u16) len;
      cur->list[j + 1] = s->list[j + 1];
      cur->pin[j + 1]  = 0;

      if (mask_walk (pg, mc, s, j + 2, off + len, cur, out, out_cnt) == false) return false;
    }

    // Where the mask does constrain the run, the case it asks for has to be judged per character.
    //
    // A run whose terminals hold one byte per character is judged by the group its capitalisations fall
    // into, which is nearly always one group and costs one list. Where they do not, the byte a character
    // covers moves from terminal to terminal, so no key over mask positions can stand for a group and the
    // run is judged against one capitalisation at a time instead. That costs a list per capitalisation the
    // mask leaves standing, and it is the only way a mask reaches a ruleset trained outside ASCII.

    // Only a mask that admits a byte above 0x7e needs this. Where it does not, every character of more
    // than one byte is refused on its lead byte alone, so the grouped path below reaches the same answer
    // and costs one list per group instead of one per capitalisation per length.
    //
    // The terminals that are as many bytes long as the run has characters hold no such character, so the
    // grouped path below takes those even here. A contains= run admits every byte around its piece, so a
    // ruleset with a few such words in a list meets this path at every letter run of that list. Judging
    // the ASCII words there one capitalisation at a time cost a list and a pass over the whole list for
    // each capitalisation.
    //
    // A letter run of more than 64 characters cannot be keyed, because the group is a bit per character,
    // so all of it is judged one capitalisation at a time. The stock pcfg_cracker ruleset trains runs of
    // up to 228 characters, and their capitalisation lists hold one entry each.

    const bool keyed = (n <= 64);

    if (((pg->lists[li].fixed_len != pg->lists[li].ln) && (pg->mcss_high == true)) || (keyed == false))
    {
      const u32 ci = s->list[j + 1];

      for (u32 len = 1; len <= PW_MAX; len++)
      {
        if ((len == n) && (keyed == true)) continue;

        if (((lens[len / 32] >> (len % 32)) & 1) == 0) continue;
        if (walk_len_ok (mc, s, j, len) == false) continue;

        if ((off + len) > pg->mcss->cnt) continue;

        if (mask_css_open (pg->mcss, off, len) == true) continue;

        // Nearly every capitalisation leaves nothing here, and asking each one reads the whole list. So
        // the words some capitalisation admits are asked for once, and each capitalisation then reads
        // only those.

        pcfg_vreq_t ra;

        ra.kind     = PCFG_VIEW_WIDE;
        ra.parent   = li;
        ra.off      = off;
        ra.want_len = len;
        ra.key      = PCFG_WIDE_ANY;
        ra.amb      = 0;
        ra.aux      = ci;

        const int av = view_get (pg, mc, &ra);

        if (av < 0) continue;

        for (u32 e = 0; e < pg->lists[ci].cnt; e++)
        {
          pcfg_vreq_t rw;

          rw.kind     = PCFG_VIEW_WIDE;
          rw.parent   = (u32) av;
          rw.off      = off;
          rw.want_len = len;
          rw.key      = e;
          rw.amb      = 0;
          rw.aux      = ci;

          const int wv = view_get (pg, mc, &rw);

          if (wv < 0) continue;

          pcfg_vreq_t rc;

          rc.kind     = PCFG_VIEW_ONE;
          rc.parent   = ci;
          rc.off      = off;
          rc.want_len = pg->lists[ci].fixed_len;
          rc.key      = e;
          rc.amb      = 0;
          rc.aux      = 0;

          const int cv = view_get (pg, mc, &rc);

          if (cv < 0) continue;

          cur->list[j]     = (u16) wv;
          cur->pin[j]      = 0;
          cur->list[j + 1] = (u16) cv;
          cur->pin[j + 1]  = 0;

          if (mask_walk (pg, mc, s, j + 2, off + len, cur, out, out_cnt) == false) return false;
        }
      }

      if (keyed == false) return true;
    }

    if ((off + n) > pg->mcss->cnt) return true;
    if (walk_len_ok (mc, s, j, n) == false) return true;

    if (mask_css_open (pg->mcss, off, n) == true) return true;

    const u32 cj = s->list[j + 1];

    const u64 amb = mask_amb (pg->mcss, off, n);

    u64 keys[PCFG_MASK_MAXGROUP];

    u32 nkey = 0;

    for (u32 i = 0; i < pg->lists[cj].cnt; i++)
    {
      const u32 at   = pg->lists[cj].off[i];
      const u32 clen = pg->lists[cj].off[i + 1] - at;

      if (clen != n) continue;

      u64 k = 0;

      if (case_key (pg->mcss, off, pg->lists[cj].buf + at, n, amb, &k) == false) continue;

      bool seen = false;

      for (u32 g = 0; g < nkey; g++)
      {
        if (keys[g] == k) { seen = true; break; }
      }

      if (seen == true) continue;

      // A group whose letter run has no word left is not a group. The mask alone cannot say which those
      // are: a position taking only capitals accepts a capitalisation that puts an L there, because a word
      // stored in capitals would spell it, and whether the list holds one is a question about the list. So
      // the word is looked for before the group is counted, and a mask of six capitals splits once rather
      // than sixty-four times. The view is kept either way, so asking twice costs one cache hit.

      pcfg_vreq_t probe;

      probe.kind     = PCFG_VIEW_WORD;
      probe.parent   = li;
      probe.off      = off;
      probe.want_len = n;
      probe.key      = k;
      probe.amb      = amb;

      if (view_get (pg, mc, &probe) < 0) continue;

      if (nkey == PCFG_MASK_MAXGROUP)
      {
        mc->groups = true;

        return false;
      }

      keys[nkey] = k;

      nkey++;
    }

    for (u32 g = 0; g < nkey; g++)
    {
      pcfg_vreq_t rw;

      rw.kind     = PCFG_VIEW_WORD;
      rw.parent   = li;
      rw.off      = off;
      rw.want_len = n;
      rw.key      = keys[g];
      rw.amb      = amb;

      const int wv = view_get (pg, mc, &rw);

      if (wv < 0) continue;

      pcfg_vreq_t rc;

      rc.kind     = PCFG_VIEW_CASE;
      rc.parent   = s->list[j + 1];
      rc.off      = off;
      rc.want_len = n;
      rc.key      = keys[g];
      rc.amb      = amb;

      const int cv = view_get (pg, mc, &rc);

      if (cv < 0) continue;

      cur->list[j]     = (u16) wv;
      cur->pin[j]      = 0;
      cur->list[j + 1] = (u16) cv;
      cur->pin[j + 1]  = 0;

      if (mask_walk (pg, mc, s, j + 2, off + n, cur, out, out_cnt) == false) return false;
    }

    return true;
  }

  // A capitalisation with no letter run in front of it writes over nothing, so it is left as it is.

  if (s->kind[j] == PCFG_SLOT_MASK)
  {
    cur->list[j] = (u16) li;
    cur->pin[j]  = 0;

    const bool ok = mask_walk (pg, mc, s, j + 1, off, cur, out, out_cnt);

    return ok;
  }

  u32 lens[PCFG_MASK_LENWORDS];

  if (slot_lengths (pg, &pg->lists[li], lens) == false) return true;

  for (u32 len = 1; len <= PW_MAX; len++)
  {
    if (((lens[len / 32] >> (len % 32)) & 1) == 0) continue;
    if (walk_len_ok (mc, s, j, len) == false) continue;

    if ((off + len) > pg->mcss->cnt) continue;

    // The same trick as the letter run above: where the mask admits every byte the slot writes, the list
    // it came with already holds only candidates the mask takes, and all that is left to say is how many
    // bytes it spends here.

    // A hint slot is never held this way. The ceiling and the floor judge a bucket's own length, and a
    // hint list's buckets carry none, so the pin would say nothing and the slots behind it would sit at
    // an offset the walk only assumed.

    if ((mask_css_open (pg->mcss, off, len) == true) && (pg->lists[li].ty != 'H'))
    {
      cur->list[j] = (u16) li;
      cur->pin[j]  = (u16) len;

      if (mask_walk (pg, mc, s, j + 1, off + len, cur, out, out_cnt) == false) return false;

      continue;
    }

    pcfg_vreq_t r;

    r.kind     = PCFG_VIEW_PLAIN;
    r.parent   = li;
    r.off      = off;
    r.want_len = len;
    r.key      = 0;
    r.amb      = 0;

    const int v = view_get (pg, mc, &r);

    if (v < 0) continue;

    cur->list[j] = (u16) v;
    cur->pin[j]  = 0;

    if (mask_walk (pg, mc, s, j + 1, off + len, cur, out, out_cnt) == false) return false;
  }

  return true;
}

// What the walk finds from a slot on depends only on the slot and the offset it starts at, and not on
// the lengths chosen in front of it. A flat token's slot branches on every length its words have, so a
// structure holding several of them reaches one state along a great many paths. Placed deep in such a
// structure, a contains= piece is reached by few of those paths, and the others run out of slots in
// front of it. So a state that spelled no variant once is not walked again.

static bool mask_walk (pcfg_global_t *pg, pcfg_mctx_t *mc, const pcfg_struct_t *s, const u32 j, const u32 off, pcfg_var_t *cur, pcfg_var_t *out, u32 *out_cnt)
{
  const u32 at = (j * (MASK_CSS_MAXPOS + 1)) + off;

  if (mc->dead[at] == mc->gen) return true;

  const u32 was = *out_cnt;

  const bool ok = mask_step (pg, mc, s, j, off, cur, out, out_cnt);

  if ((ok == true) && (*out_cnt == was)) mc->dead[at] = mc->gen;

  return ok;
}

// HOLDING A BOUNDED RUN INSIDE ITS BOUND
//
// pw_min and pw_max are held per slot: the ceiling and the floor grammar_load () gives each one say what
// it may spend while every other slot spends its least, or its most. That is exact for a structure with
// at most one slot whose terminals vary in byte length, because the others then spend a fixed number of
// bytes and the bound pins the one that does not.
//
// It is not exact for two of them. Each passes its own ceiling and floor while the sum of what they
// choose falls outside the bound, and nothing in the bucket walk adds the choices up. X1O1X1O1 of the
// shipped ruleset spells #1!#1! that way, six bytes under a seven byte bound, and the keyspace counts it.
//
// So a structure with two or more of them becomes one structure per combination of their lengths that
// lands in range, each of those slots pinned to one length by setting its ceiling and its floor to it.
// The bucket walk already reads both, and the counting and the unranking read the same predicate, so
// neither can leave the bound afterwards.
//
// A hint slot is pinned as well, and it is pinned even where it is the only slot that varies. Its buckets
// carry no length, so neither the ceiling grammar_load () gives it nor a pinned one can judge them, and
// such a slot was never held at all. It is held by its list instead: the variant reads a list of only the
// words that are that long, as a mask= walk would give it. Where that makes more combinations than the
// pass carries, the last hint slot is left open and reads the words of the lengths the others leave it.
//
// The varlen regime is left alone. There a bucket may hold entries of several byte lengths and carries a
// length of zero to say so, which is the one thing a pinned ceiling cannot judge.

#define PCFG_PIN_MAXVAR 4096

typedef struct
{
  u32 slot[PCFG_MAXSLOT];
  u32 cnt;

  u32 len[PCFG_MAXSLOT][PCFG_MASK_LENWORDS];

  bool hint[PCFG_MAXSLOT];
  u32  hints;

  // A hint slot left out of the pinning, which then reads exactly what the pinned slots leave it, and
  // the bytes its words span. open is PCFG_MAXSLOT where every slot that varies is pinned.

  u32 open;
  u32 open_lo;
  u32 open_hi;

} pcfg_pin_t;

typedef struct
{
  pcfg_global_t *pg;

  pcfg_struct_t *out;
  u32            cnt;
  u32            cap;
  u32            base;

  bool over;

  // The lists hint slots are pinned with, one per list and length, shared by every structure.

  pcfg_mctx_t mc;

} pcfg_pinctx_t;

static bool pin_room (pcfg_pinctx_t *pc)
{
  if (pc->cnt < pc->cap) return true;

  const u32 want = (pc->cap == 0) ? 1024 : (pc->cap * 2);

  pcfg_struct_t *grown = (pcfg_struct_t *) hcrealloc (pc->out, (size_t) pc->cap * sizeof (pcfg_struct_t), (size_t) (want - pc->cap) * sizeof (pcfg_struct_t));

  if (grown == NULL) return false;

  pc->out = grown;
  pc->cap = want;

  return true;
}

// One structure of the run, as it stands. A slot the pinning does not name keeps no bound of its own:
// its list holds one byte length, so no ceiling and no floor can exclude a bucket of it.

static bool pin_emit (pcfg_pinctx_t *pc, const pcfg_struct_t *s, const pcfg_pin_t *pin, const u16 *chosen, const u32 open_lo, const u32 open_hi)
{
  if ((pc->cnt - pc->base) >= PCFG_PIN_MAXVAR)
  {
    pc->over = true;

    return false;
  }

  if (pin_room (pc) == false) return false;

  pcfg_struct_t n = *s;

  if ((pin != NULL) && ((pin->hints > 0) || (pin->open < PCFG_MAXSLOT)))
  {
    u16 *sl = (u16 *) slots_alloc (pc->pg, (size_t) s->nslot * sizeof (u16));

    if (sl == NULL) return false;

    memcpy (sl, s->list, (size_t) s->nslot * sizeof (u16));

    for (u32 i = 0; i < pin->cnt; i++)
    {
      if (pin->hint[i] == false) continue;

      const u32 k = pin->slot[i];

      pcfg_vreq_t r;

      memset (&r, 0, sizeof (pcfg_vreq_t));

      r.kind     = PCFG_VIEW_LEN;
      r.parent   = s->list[k];
      r.want_len = chosen[i];

      const int v = view_get (pc->pg, &pc->mc, &r);

      // No word of the list is that long, so this combination spells nothing.

      if (v == PCFG_VIEW_EMPTY) return true;

      if (v < 0) return false;

      sl[k] = (u16) v;
    }

    // The open slot reads the words of the lengths the pinned slots leave room for. Where that is all of
    // them, it keeps the list it came with.

    if ((pin->open < PCFG_MAXSLOT) && ((open_lo > pin->open_lo) || (open_hi < pin->open_hi)))
    {
      const u32 k = pin->open;

      pcfg_vreq_t r;

      memset (&r, 0, sizeof (pcfg_vreq_t));

      r.kind     = PCFG_VIEW_SPAN;
      r.parent   = s->list[k];
      r.want_len = open_lo;
      r.key      = open_hi;

      const int v = view_get (pc->pg, &pc->mc, &r);

      if (v == PCFG_VIEW_EMPTY) return true;

      if (v < 0) return false;

      sl[k] = (u16) v;
    }

    // A structure whose pinned slots are all hint slots reads a list of one length wherever it varies, and
    // needs no ceiling or floor at all. Where other slots are pinned too, theirs are written below.

    n.list = sl;
    n.cap  = NULL;
    n.flr  = NULL;
  }

  if ((pin != NULL) && (pin->hints < pin->cnt))
  {
    u16 *sc = (u16 *) slots_alloc (pc->pg, (size_t) s->nslot * sizeof (u16));
    u16 *sf = (u16 *) slots_alloc (pc->pg, (size_t) s->nslot * sizeof (u16));

    if ((sc == NULL) || (sf == NULL)) return false;

    memset (sc, 0, (size_t) s->nslot * sizeof (u16));
    memset (sf, 0, (size_t) s->nslot * sizeof (u16));

    for (u32 i = 0; i < pin->cnt; i++)
    {
      if (pin->hint[i] == true) continue;

      sc[pin->slot[i]] = chosen[i];
      sf[pin->slot[i]] = chosen[i];
    }

    n.cap = sc;
    n.flr = sf;

    pc->pg->bounded = true;
  }

  pc->out[pc->cnt] = n;

  pc->cnt++;

  return true;
}

// A structure with more combinations than the pass carries keeps the per slot bound it came with. A hint
// slot never had one, so it is given the words that bound would admit: no longer than what is left of
// pw_max while every other slot spends its least, and no shorter than what pw_min still needs while they
// spend their most. fixed and span are what the whole structure spends at its least and at its most.

static bool span_emit (pcfg_pinctx_t *pc, const pcfg_struct_t *s, const u32 fixed, const u32 span)
{
  if (pin_room (pc) == false) return false;

  const pcfg_global_t *pg = pc->pg;

  // At its least it is never longer than pw_max, or the grammar would not have kept it.

  if (fixed > pg->pwmax) return true;

  pcfg_struct_t n = *s;

  u16 *sl = NULL;

  for (u32 k = 0; k < s->nslot; k++)
  {
    if (s->kind[k] == PCFG_SLOT_MASK) continue;

    // Read where it is used: view_get () below may move pg->lists.

    const u32 li = s->list[k];

    if (pg->lists[li].ty != 'H') continue;

    const u32 lo = pg->lists[li].min_len;
    const u32 hi = pg->lists[li].max_len;

    if (lo == hi) continue;

    const u32 cap  = pg->pwmax - (fixed - lo);
    const u32 rest = span - hi;
    const u32 flr  = (pg->pwmin > rest) ? (pg->pwmin - rest) : 0;

    const u32 want_lo = MAX (flr, lo);
    const u32 want_hi = MIN (cap, hi);

    if ((want_lo == lo) && (want_hi == hi)) continue;

    // No word of an admissible length, so this structure spells nothing inside the bound.

    if (want_lo > want_hi) return true;

    if (sl == NULL)
    {
      sl = (u16 *) slots_alloc (pc->pg, (size_t) s->nslot * sizeof (u16));

      if (sl == NULL) return false;

      memcpy (sl, s->list, (size_t) s->nslot * sizeof (u16));
    }

    pcfg_vreq_t r;

    memset (&r, 0, sizeof (pcfg_vreq_t));

    r.kind     = PCFG_VIEW_SPAN;
    r.parent   = li;
    r.want_len = want_lo;
    r.key      = want_hi;

    const int v = view_get (pc->pg, &pc->mc, &r);

    if (v == PCFG_VIEW_EMPTY) return true;

    if (v < 0) return false;

    sl[k] = (u16) v;
  }

  if (sl != NULL) n.list = sl;

  pc->out[pc->cnt] = n;

  pc->cnt++;

  return true;
}

static bool pin_walk (pcfg_pinctx_t *pc, const pcfg_struct_t *s, const pcfg_pin_t *pin, const u32 *rest_lo, const u32 vi, const u32 spent, u16 *chosen)
{
  const pcfg_global_t *pg = pc->pg;

  if ((vi == pin->cnt) && (pin->open == PCFG_MAXSLOT))
  {
    if (spent < pg->pwmin) return true;
    if (spent > pg->pwmax) return true;

    const bool ok = pin_emit (pc, s, pin, chosen, 0, 0);

    return ok;
  }

  // With every other slot pinned, what the open slot may spend is exactly what is left of the bound.

  if (vi == pin->cnt)
  {
    if (spent > pg->pwmax) return true;

    const u32 left_lo = (pg->pwmin > spent) ? (pg->pwmin - spent) : 0;
    const u32 left_hi = pg->pwmax - spent;

    const u32 want_lo = MAX (left_lo, pin->open_lo);
    const u32 want_hi = MIN (left_hi, pin->open_hi);

    if (want_lo > want_hi) return true;

    const bool ok = pin_emit (pc, s, pin, chosen, want_lo, want_hi);

    return ok;
  }

  for (u32 len = 1; len <= PW_MAX; len++)
  {
    if (((pin->len[vi][len / 32] >> (len % 32)) & 1) == 0) continue;

    // The lengths come in ascending order, so once one of them puts the total past the ceiling the
    // longer ones do as well. An open slot spends at least its shortest word on top, and so does every
    // pinned slot behind this one.

    if ((spent + len + rest_lo[vi + 1] + pin->open_lo) > pg->pwmax) break;

    chosen[vi] = (u16) len;

    if (pin_walk (pc, s, pin, rest_lo, vi + 1, spent + len, chosen) == false) return false;
  }

  return true;
}

// The shortest length a pinned slot's words come in, or one past the longest there is where it has none.

static u32 pin_shortest (const pcfg_pin_t *pin, const u32 vi)
{
  for (u32 len = 1; len <= PW_MAX; len++)
  {
    if (((pin->len[vi][len / 32] >> (len % 32)) & 1) == 1) return len;
  }

  const u32 none = PW_MAX + 1;

  return none;
}

// Every combination of the pinned slots' lengths that lands inside the bound, each a structure of its
// own. false is a failed pass. A structure with more combinations than the pass carries comes back with
// nothing of it kept and pc->over set.

static bool pin_try (pcfg_pinctx_t *pc, const pcfg_struct_t *s, const pcfg_pin_t *pin, const u32 fixed)
{
  // What the slots that are not being pinned spend, which is the same at every combination. An open slot
  // is not one of them: it spends whatever the combination leaves it.

  u32 rest = fixed;

  for (u32 i = 0; i < pin->cnt; i++) rest -= pc->pg->lists[s->list[pin->slot[i]]].min_len;

  if (pin->open < PCFG_MAXSLOT) rest -= pin->open_lo;

  // The fewest bytes the pinned slots from each one on can still spend. Without it the walk stops only
  // where the slot it is choosing overflows the ceiling, and a prefix the slots behind it cannot fit is
  // walked down to every one of its leaves. On a structure of many pinned slots that is most of a very
  // large tree, and none of it is emitted, so the cap on combinations never ends the walk either.

  u32 rest_lo[PCFG_MAXSLOT + 1];

  rest_lo[pin->cnt] = 0;

  for (u32 i = pin->cnt; i-- > 0; ) rest_lo[i] = rest_lo[i + 1] + pin_shortest (pin, i);

  u16 chosen[PCFG_MAXSLOT];

  if (pin_walk (pc, s, pin, rest_lo, 0, rest, chosen) == true) return true;

  if (pc->over == false) return false;

  pc->cnt = pc->base;

  return true;
}

// The same pinning with its last hint slot left open. That divides the combinations by the number of
// lengths the slot's words come in, and the slot is still held exactly, by what the others leave it.

static void pin_open_last_hint (const pcfg_global_t *pg, const pcfg_struct_t *s, const pcfg_pin_t *pin, pcfg_pin_t *out)
{
  *out = *pin;

  u32 h = 0;

  for (u32 i = 0; i < pin->cnt; i++)
  {
    if (pin->hint[i] == true) h = i;
  }

  const u32 k = pin->slot[h];

  out->open    = k;
  out->open_lo = pg->lists[s->list[k]].min_len;
  out->open_hi = pg->lists[s->list[k]].max_len;

  for (u32 i = h; (i + 1) < pin->cnt; i++)
  {
    out->slot[i] = pin->slot[i + 1];
    out->hint[i] = pin->hint[i + 1];

    memcpy (out->len[i], pin->len[i + 1], sizeof (out->len[i]));
  }

  out->cnt   = pin->cnt   - 1;
  out->hints = pin->hints - 1;
}

static bool bound_pin (generic_global_ctx_t *global_ctx, pcfg_global_t *pg)
{
  if (pg->pwmax == 0) return true;

  // A mask pins every slot of every structure it keeps, so there is nothing left here to pin. contains=
  // leaves the slots behind its fragment as they are, so those are pinned here as in any other run.

  if (pg->mask != NULL) return true;

  if (pg->varlen == true) return true;

  pcfg_pinctx_t pc;

  memset (&pc, 0, sizeof (pcfg_pinctx_t));

  pc.pg = pg;

  u32 pinned  = 0;
  u32 made    = 0;
  u32 dropped = 0;
  u32 loose   = 0;
  u32 unheld  = 0;

  for (u32 si = 0; si < pg->structs_cnt; si++)
  {
    const pcfg_struct_t *s = &pg->structs[si];

    pcfg_pin_t pin;

    pin.cnt     = 0;
    pin.hints   = 0;
    pin.open    = PCFG_MAXSLOT;
    pin.open_lo = 0;
    pin.open_hi = 0;

    u32 fixed = 0;
    u32 span  = 0;

    bool unknown = false;

    for (u32 k = 0; k < s->nslot; k++)
    {
      // A capitalisation writes over the letter run in front of it and adds no bytes of its own.

      if (s->kind[k] == PCFG_SLOT_MASK) continue;

      const pcfg_tlist_t *t = &pg->lists[s->list[k]];

      fixed += t->min_len;
      span  += t->max_len;

      if (t->min_len == t->max_len) continue;

      // How long a hint is belongs to the word, and slot_lengths () reads the words. Words a run takes
      // from the hashes are not known here, so a structure holding one cannot be held at all.

      if (slot_lengths (pg, t, pin.len[pin.cnt]) == false)
      {
        pin.cnt = 0;

        unknown = true;

        break;
      }

      pin.slot[pin.cnt] = k;
      pin.hint[pin.cnt] = (t->ty == 'H');

      if (t->ty == 'H') pin.hints++;

      pin.cnt++;
    }

    pc.base = pc.cnt;

    // A structure whose every candidate already lands inside the bound has nothing to pin, and pinning it
    // would name every combination of its lengths for no reason. That is most of them: a run that names no
    // length of its own is still bounded, by whatever the hash mode takes.

    const bool inside = ((fixed >= pg->pwmin) && (span <= pg->pwmax));

    if (unknown == true) unheld++;

    const bool alone = ((pin.cnt < 2) && (pin.hints == 0));

    if ((alone == true) || (inside == true) || (unknown == true))
    {
      if (pin_emit (&pc, s, NULL, NULL, 0, 0) == false) { hcfree (pc.out); mctx_free (&pc.mc); return false; }

      continue;
    }

    bool ok = pin_try (&pc, s, &pin, fixed);

    if ((ok == true) && (pc.over == true) && (pin.hints > 0))
    {
      pc.over = false;

      pcfg_pin_t part;

      pin_open_last_hint (pg, s, &pin, &part);

      ok = pin_try (&pc, s, &part, fixed);
    }

    if (ok == false)
    {
      hcfree (pc.out);
      mctx_free (&pc.mc);

      if (pc.mc.full == true) gerr (global_ctx, "pwmin %u and pwmax %u: holding the hint words to them needs more than the %d terminal lists a ruleset can hold", pg->pwmin, pg->pwmax, PCFG_LIST_CACHE);

      return false;
    }

    if (pc.over == true)
    {
      // More combinations than the pass carries. The structure keeps the per slot bound it came with,
      // which is the bound that cannot judge a sum, and its hint slots are given theirs as lists. So
      // this is reported rather than passed over.

      pc.over = false;

      loose++;

      if (span_emit (&pc, s, fixed, span) == false) { hcfree (pc.out); mctx_free (&pc.mc); return false; }

      continue;
    }

    pinned++;

    made += pc.cnt - pc.base;

    if (pc.cnt == pc.base) dropped++;
  }

  mctx_free (&pc.mc);

  hcfree (pg->structs);

  pg->structs     = pc.out;
  pg->structs_cnt = pc.cnt;

  if ((pinned > 0) && (global_ctx->quiet == false))
  {
    pmsg (pg, "pcfg: %u structures spend their bytes in more than one way, and become %u that each stay inside %u to %u bytes, %u dropped", pinned, made, pg->pwmin, pg->pwmax, dropped);
  }

  if ((loose > 0) && (global_ctx->quiet == false))
  {
    pmsg (pg, "pcfg: %u structures spend them in more than %d ways and keep a per slot bound, so those can still reach outside %u to %u bytes", loose, PCFG_PIN_MAXVAR, pg->pwmin, pg->pwmax);
  }

  if ((unheld > 0) && (global_ctx->quiet == false))
  {
    pmsg (pg, "pcfg: %u structures hold a word whose length is not the grammar's to say, so those can still reach outside %u to %u bytes", unheld, pg->pwmin, pg->pwmax);
  }

  // A grammar left with nothing is not the end of the run. The escape enumerates its own lengths and is
  // not held by this pass, so a ruleset that is all M line, or one whose structures the bound takes, still
  // has something to do. Where it has not either, the level index says so with the bound named.

  if ((pg->structs_cnt == 0) && (global_ctx->quiet == false))
  {
    pmsg (pg, "pcfg: no structure spends its bytes inside %u to %u, so the escape is all that is left", pg->pwmin, pg->pwmax);
  }

  return true;
}

// The setting that filters the grammar, for a message that names it. A run names mask= or contains=,
// never both.

static const char *filter_name (const pcfg_global_t *pg)
{
  const char *name = (pg->contains != NULL) ? "contains" : "mask";

  return name;
}

static const char *filter_arg (const pcfg_global_t *pg)
{
  const char *arg = (pg->contains != NULL) ? pg->contains : pg->mask;

  return arg;
}

// One position of the working mask of a contains= run as it stands wherever the fragment is not: every
// byte admitted, in either case, which is what a slot the fragment does not reach is held to.

static void contains_open (mask_css_t *m, const u32 pos)
{
  memset (m->any[pos], 0xff, sizeof (m->any[pos]));
  memset (m->up[pos],  0xff, sizeof (m->up[pos]));

  m->has_any[pos] = true;
  m->has_up[pos]  = true;
  m->amb[pos]     = false;
}

// Writes the fragment into the working mask at off, or with put false opens those positions again.

static void contains_place (pcfg_global_t *pg, const u32 off, const bool put)
{
  mask_css_t *m = pg->mcss;

  const mask_css_t *f = pg->ccss;

  for (u32 i = 0; i < f->cnt; i++)
  {
    const u32 pos = off + i;

    if (put == false)
    {
      contains_open (m, pos);

      continue;
    }

    memcpy (m->any[pos], f->any[i], sizeof (m->any[pos]));
    memcpy (m->up[pos],  f->up[i],  sizeof (m->up[pos]));

    m->has_any[pos] = f->has_any[i];
    m->has_up[pos]  = f->has_up[i];
    m->amb[pos]     = f->amb[i];
  }
}

// Walks one structure over the mask as it now stands and appends every variant it finds to out, which
// grows as it has to. False only where memory runs out. A structure that splits into more variants than
// one walk carries is counted in over and appends nothing.

static bool mask_variants (pcfg_global_t *pg, pcfg_mctx_t *mc, const pcfg_struct_t *s, pcfg_struct_t **out, u32 *out_cnt, u32 *out_cap, u32 *over)
{
  pcfg_var_t cur;
  pcfg_var_t var[PCFG_MASK_MAXVAR];

  u32 nvar = 0;

  memset (&cur, 0, sizeof (pcfg_var_t));

  if (mc->dead == NULL)
  {
    mc->dead = (u32 *) hccalloc (PCFG_WALK_STATES, sizeof (u32));

    if (mc->dead == NULL) return false;
  }

  mc->gen++;

  // A walk cut short at the variant bound has found part of the structure, and part of it is worse than
  // none of it: the caller either ends the run or names what it left out.

  if (mask_walk (pg, mc, s, 0, 0, &cur, var, &nvar) == false)
  {
    *over += 1;

    return true;
  }

  for (u32 v = 0; v < nvar; v++)
  {
    if (*out_cnt == *out_cap)
    {
      const u32 old  = *out_cap;
      const u32 want = (old == 0) ? PCFG_MASK_MAXVAR : (old * 2);

      pcfg_struct_t *grown = (pcfg_struct_t *) hcrealloc (*out, (size_t) old * sizeof (pcfg_struct_t), (size_t) (want - old) * sizeof (pcfg_struct_t));

      if (grown == NULL) return false;

      *out     = grown;
      *out_cap = want;
    }

    pcfg_struct_t n = *s;

    u16 *sl = (u16 *) slots_alloc (pg, (size_t) s->nslot * sizeof (u16));

    if (sl == NULL) return false;

    memcpy (sl, var[v].list, (size_t) s->nslot * sizeof (u16));

    n.list = sl;

    // A slot the mask left alone is held to its length here rather than by a list of its own. Where any
    // slot is, the ceiling and the floor are written from scratch: every other slot of the variant reads
    // a list of one byte length, so no bound of the structure's own can exclude a bucket of it, and the
    // bounds it came with were worked out over the wider lists it no longer reads.
    //
    // Behind a contains= fragment that is not so. Those slots still read the lists they came with, so
    // they keep the bounds they came with too.

    bool pinned = false;

    for (u32 k = 0; k < s->nslot; k++)
    {
      if (var[v].pin[k] != 0) pinned = true;
    }

    if (pinned == true)
    {
      u16 *sc = (u16 *) slots_alloc (pg, (size_t) s->nslot * sizeof (u16));
      u16 *sf = (u16 *) slots_alloc (pg, (size_t) s->nslot * sizeof (u16));

      if ((sc == NULL) || (sf == NULL)) return false;

      memcpy (sc, var[v].pin, (size_t) s->nslot * sizeof (u16));
      memcpy (sf, var[v].pin, (size_t) s->nslot * sizeof (u16));

      if (mc->fend != 0)
      {
        for (u32 k = 0; k < s->nslot; k++)
        {
          if (var[v].pin[k] != 0) continue;

          if (s->cap != NULL) sc[k] = s->cap[k];
          if (s->flr != NULL) sf[k] = s->flr[k];
        }
      }

      n.cap = sc;
      n.flr = sf;

      pg->bounded = true;
    }

    (*out)[*out_cnt] = n;

    *out_cnt += 1;
  }

  return true;
}

// What a pass of the filter did, added up over the passes a run makes.

typedef struct
{
  u32 built;

  // Placements a contains= pass left out because they passed the variant bound, the structures they
  // belong to, and the share of the grammar those structures carry, summed over the passes, which is
  // an upper bound of what was lost.

  u32    over;
  u32    skipped;
  double share;

} pcfg_fstat_t;

// Whether the piece of this pass can stand at off without taking a byte of a piece placed before it. had
// is where those pieces stand in the structure being walked.

static bool contains_apart (const pcfg_global_t *pg, const u8 *had, const u32 off, const u32 flen)
{
  for (u32 j = 0; j < pg->cpass; j++)
  {
    const u32 lo = had[j];
    const u32 hi = lo + pg->cpiece[j]->cnt;

    if ((off + flen) <= lo) continue;
    if (off >= hi) continue;

    return false;
  }

  return true;
}

static bool claim_grow (u8 **claim, u32 *cap, const u32 need)
{
  if (*cap >= need) return true;

  u32 want = (*cap == 0) ? PCFG_MASK_MAXVAR : *cap;

  while (want < need) want *= 2;

  u8 *grown = (u8 *) hcrealloc (*claim, (size_t) *cap * PCFG_CONTAINS_MAX, (size_t) (want - *cap) * PCFG_CONTAINS_MAX);

  if (grown == NULL) return false;

  *claim = grown;
  *cap   = want;

  return true;
}

// One pass of the filter over the grammar as it stands. A mask= run makes one, walking the mask once per
// structure. A contains= run makes one per piece, placing the piece at every offset a structure can
// reach, each placement a mask of its own that says nothing about the bytes around it. A candidate that
// holds the piece is in exactly the variants of its structure that put the piece where the candidate has
// it, so the pass keeps every such candidate at the cost it had, and one that holds it twice is made
// twice. The next piece then filters what this one left, at the offsets the pieces before it left free.
// Each variant records where its piece stands, so no two pieces of a candidate share a byte, and 931
// holds 93 or 31 but not both.

static bool filter_pass (generic_global_ctx_t *global_ctx, pcfg_global_t *pg, pcfg_fstat_t *st)
{
  pcfg_mctx_t mc;

  memset (&mc, 0, sizeof (pcfg_mctx_t));

  pcfg_struct_t *out = (pcfg_struct_t *) hcmalloc ((size_t) pg->structs_cnt * sizeof (pcfg_struct_t));

  if (out == NULL) return false;

  u32 out_cnt = 0;
  u32 out_cap = pg->structs_cnt;

  u32 over = 0;

  const u32 flen = (pg->contains != NULL) ? pg->ccss->cnt : 0;

  u8 *claim = NULL;

  u32 claim_cap = 0;

  u32 skipped = 0;

  double skip_mass = 0.0;
  double all_mass  = 0.0;

  for (u32 si = 0; si < pg->structs_cnt; si++)
  {
    const pcfg_struct_t *s = &pg->structs[si];

    if (pg->contains == NULL)
    {
      if (mask_variants (pg, &mc, s, &out, &out_cnt, &out_cap, &over) == false) { hcfree (out); mctx_free (&mc); return false; }

      continue;
    }

    const u8 *had = (pg->claim != NULL) ? &pg->claim[(size_t) si * PCFG_CONTAINS_MAX] : NULL;

    // The variants of one structure stay together, so the grammar keeps its order. The piece can stand at
    // every offset that leaves it inside the longest candidate the structure spells.

    u32 hi = 0;

    for (u32 j = 0; j < s->nslot; j++)
    {
      if (s->kind[j] != PCFG_SLOT_TERM) continue;

      hi += pg->lists[s->list[j]].max_len;
    }

    if (hi > MASK_CSS_MAXPOS) hi = MASK_CSS_MAXPOS;

    if ((pg->pwmax != 0) && (hi > pg->pwmax)) hi = pg->pwmax;

    const u32 over_was = over;

    for (u32 off = 0; (off + flen) <= hi; off++)
    {
      if (contains_apart (pg, had, off, flen) == false) continue;

      const u32 was = out_cnt;

      contains_place (pg, off, true);

      mc.base = off;
      mc.fend = off + flen;

      const bool ok = mask_variants (pg, &mc, s, &out, &out_cnt, &out_cap, &over);

      contains_place (pg, off, false);

      if (ok == false) { hcfree (out); hcfree (claim); mctx_free (&mc); return false; }

      if (claim_grow (&claim, &claim_cap, out_cnt) == false) { hcfree (out); hcfree (claim); mctx_free (&mc); return false; }

      // off is below MASK_CSS_MAXPOS, so it fits the byte it is kept in.

      for (u32 v = was; v < out_cnt; v++)
      {
        u8 *c = &claim[(size_t) v * PCFG_CONTAINS_MAX];

        if (pg->cpass > 0) memcpy (c, had, pg->cpass);

        c[pg->cpass] = (u8) off;
      }
    }

    const double mass = exp2 (-(double) s->cost / (double) pg->scale);

    all_mass += mass;

    if (out_cnt > PCFG_CONTAINS_MAXSTRUCT) break;

    if (over == over_was) continue;

    skipped   += 1;
    skip_mass += mass;
  }

  if (out_cnt > PCFG_CONTAINS_MAXSTRUCT)
  {
    hcfree (out);
    hcfree (claim);
    mctx_free (&mc);

    gerr (global_ctx, "contains %s: its pieces split this grammar into more than %u structures, which is more than the filter carries. Longer pieces, fewer of them, or pwmin and pwmax keep it smaller", pg->contains, PCFG_CONTAINS_MAXSTRUCT);

    return false;
  }

  for (u32 i = 0; i < mc.cnt; i++)
  {
    if (mc.ent[i].made == PCFG_VIEW_EMPTY) continue;
    if (mc.ent[i].made == (int) mc.ent[i].req.parent) continue;

    st->built++;
  }

  const bool full   = mc.full;
  const bool groups = mc.groups;

  mctx_free (&mc);

  if (full == true)
  {
    hcfree (out);
    hcfree (claim);

    gerr (global_ctx, "%s %s: filtering this grammar needs more than the %d terminal lists a ruleset can hold", filter_name (pg), filter_arg (pg), PCFG_LIST_CACHE);

    return false;
  }

  if (groups == true)
  {
    hcfree (out);
    hcfree (claim);

    gerr (global_ctx, "%s %s: a letter run of it needs more than %d capitalisation groups, which is more than the filter carries. A charset holding letters of one case, or a different set of letters per case, is what multiplies them", filter_name (pg), filter_arg (pg), PCFG_MASK_MAXGROUP);

    return false;
  }

  // Splitting a structure past the variant bound would mean enumerating part of it, which is a quiet
  // loss of reach. A contains= run reaches that bound only where the slots in front of a deep placement
  // spell its offset in hundreds of ways, which is a long run of characters of varying byte length. It
  // leaves those placements out and says how much of the grammar they belong to instead.

  if ((over > 0) && (pg->contains == NULL))
  {
    hcfree (out);
    hcfree (claim);

    gerr (global_ctx, "%s %s: %u structures split into more than %d variants under it, which is more than the filter carries", filter_name (pg), filter_arg (pg), over, PCFG_MASK_MAXVAR);

    return false;
  }

  st->over    += over;
  st->skipped += skipped;

  if (all_mass > 0.0) st->share += skip_mass / all_mass;

  hcfree (pg->structs);

  pg->structs     = out;
  pg->structs_cnt = out_cnt;

  hcfree (pg->claim);

  pg->claim = claim;

  return true;
}

// The grammar the mask leaves. Runs after the lists are cut and the structures resolved, and before
// the tables are keyed, so a masked run keys as the grammar it actually enumerates and reads none of
// the cached tables of the run without the mask.

static bool mask_filter (generic_global_ctx_t *global_ctx, pcfg_global_t *pg)
{
  if (pg->mcss == NULL) return true;

  hc_timer_t t_f;

  hc_timer_set (&t_f);

  const u32 was = pg->structs_cnt;

  pcfg_fstat_t st;

  memset (&st, 0, sizeof (pcfg_fstat_t));

  if (pg->contains == NULL)
  {
    if (filter_pass (global_ctx, pg, &st) == false) return false;
  }

  for (u32 k = 0; k < pg->cpiece_cnt; k++)
  {
    pg->ccss  = pg->cpiece[k];
    pg->cpass = k;

    if (filter_pass (global_ctx, pg, &st) == false) return false;
  }

  hcfree (pg->claim);

  pg->claim = NULL;

  const u32 out_cnt = pg->structs_cnt;

  // Terminal lists the filtered grammar cannot reach are dropped rather than left for the device pool to
  // carry. The pool is sized from pg->lists whether a structure points at a list or not, and so is the
  // cost ceiling the pool search picks, so a narrow mask would otherwise pay for the whole unfiltered
  // grammar in device memory and could have its own lists cut to make room for lists it can never read.

  bool *live = (bool *) hccalloc (pg->lists_cnt, sizeof (bool));

  u32 *remap = (u32 *) hcmalloc (pg->lists_cnt * sizeof (u32));

  if ((live != NULL) && (remap != NULL))
  {
    for (u32 si = 0; si < pg->structs_cnt; si++)
    {
      const pcfg_struct_t *sv = &pg->structs[si];

      for (u32 j = 0; j < sv->nslot; j++) live[sv->list[j]] = true;
    }

    u32 keep = 0;

    for (u32 i = 0; i < pg->lists_cnt; i++)
    {
      if (live[i] == false)
      {
        hcfree (pg->lists[i].off);
        hcfree (pg->lists[i].buf);
        hcfree (pg->lists[i].ubuf);
        hcfree (pg->lists[i].b_cost);
        hcfree (pg->lists[i].b_start);
        hcfree (pg->lists[i].b_cnt);
        hcfree (pg->lists[i].b_len);
        hcfree (pg->lists[i].src);

        continue;
      }

      remap[i] = keep;

      if (keep != i) pg->lists[keep] = pg->lists[i];

      keep++;
    }

    for (u32 si = 0; si < pg->structs_cnt; si++)
    {
      pcfg_struct_t *sv = &pg->structs[si];

      for (u32 j = 0; j < sv->nslot; j++) sv->list[j] = (u16) remap[sv->list[j]];
    }

    pg->lists_cnt = keep;
  }

  hcfree (live);
  hcfree (remap);

  // A masked run has no escape to fall back on, so a grammar the mask empties is the end of it.

  if (out_cnt == 0)
  {
    gerr (global_ctx, "%s %s: no structure of this grammar spells a candidate it admits", filter_name (pg), filter_arg (pg));

    return false;
  }

  if (global_ctx->quiet == true) return true;

  char display[32];

  pcfg_duration ((hc_timer_get (t_f) / 1000.0), display, sizeof (display));

  if (pg->contains != NULL)
  {
    const char *how = (pg->cpiece_cnt == 1) ? "one for each place it can stand" : "one for each way its pieces can stand apart";

    pmsg (pg, "pcfg: contains %s turns %u structures into %u, %s, and filtered %u terminal lists, in %s", pg->contains, was, out_cnt, how, st.built, display);

    if (st.over > 0) pmsg (pg, "pcfg: contains %s leaves out %u places in %u structures, whose slots in front of it reach the place in more than %d ways. Those structures carry at most %.4f%% of the grammar", pg->contains, st.over, st.skipped, PCFG_MASK_MAXVAR, 100.0 * st.share);
  }
  else
  {
    pmsg (pg, "pcfg: mask %s keeps %u of %u structures and filtered %u terminal lists, in %s", pg->mask, out_cnt, was, st.built, display);
  }

  return true;
}

// The cache is defined further down, beside the unit tables it was written for. The suffix counts
// are built up here, where the grammar has just been read and the lists cut, so it is reached by
// name rather than moved: moving it would be four hundred lines of churn for two declarations.

static bool pcfg_cache_load (const generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const bool unit);
static void pcfg_cache_save (const generic_global_ctx_t *global_ctx, const pcfg_global_t *pg, const bool unit);

static int grammar_load (generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const pcfg_root_t *roots, const u32 nroots)
{

  pcfg_merge_t gm;

  merge_init (&gm, (nroots > 1));

  for (u32 i = 0; i < nroots; i++)
  {
    if (merge_read (&gm, &roots[i], "Grammar/grammar.txt") == true) continue;

    if (gm.failed == true) break;

    gerr (global_ctx, "%s: cannot read Grammar/grammar.txt. expected a pcfg_cracker ruleset directory, or one archived into a single file", roots[i].dir);

    merge_free (&gm);

    return -1;
  }

  if (gm.failed == true)
  {
    gerr (global_ctx, "pcfg: out of memory reading Grammar/grammar.txt");

    merge_free (&gm);

    return -1;
  }

  if (nroots > 1) merge_sort (&gm);

  // grammar.txt is most probable first, so stopping after N keeps the head of the distribution and
  // drops its tail.

  u32 max_structs = 0;

  const char *env = getenv ("PCFG_MAX_STRUCTS");

  if (env != NULL) max_structs = (u32) strtoul (env, NULL, 10);

  hc_timer_t t_parse;

  hc_timer_set (&t_parse);

  double last_say = 0.0;

  int *cache = (int *) hcmalloc (PCFG_LIST_CACHE * sizeof (int));

  int *lut = (int *) hcmalloc (128 * LIST_LUT_LEN * sizeof (int));

  if (lut != NULL) memset (lut, 0xff, 128 * LIST_LUT_LEN * sizeof (int));

  // A key no token can produce, so a slot whose list failed to load never matches by accident.

  for (int i = 0; i < PCFG_LIST_CACHE; i++) cache[i] = -1;

  size_t cap = 1024;

  pg->structs = (pcfg_struct_t *) hccalloc (cap, sizeof (pcfg_struct_t));

  char line[HCBUFSIZ_TINY];

  bool oom = false;

  u32 dropped_m = 0;
  u32 dropped_t = 0;
  u32 dropped_c = 0;
  u32 dropped_p = 0;
  u32 dropped_h = 0;

  // pcfg_lensplit () keeps its answer in a file scope int and works it out on the first call. The
  // preload workers below all reach it through tlist_build (), so it is settled here, on one thread,
  // before any of them exists.

  (void) pcfg_lensplit ();
  (void) pcfg_bucketcap ();

  int *seen = (int *) hcmalloc (128 * LIST_LUT_LEN * sizeof (int));

  pcfg_need_t *need = (pcfg_need_t *) hcmalloc ((size_t) PCFG_LIST_CACHE * sizeof (pcfg_need_t));

  if ((seen != NULL) && (need != NULL))
  {
    memset (seen, 0, 128 * LIST_LUT_LEN * sizeof (int));

    u32 ncnt = 0;

    for (u32 e = 0; e < gm.cnt; e++)
    {
      const u32 vl = gm.ent[e].len;

      if ((vl == 0) || (vl >= (u32) HCBUFSIZ_LARGE)) continue;

      const u8 *line = gm.buf + gm.ent[e].off;

      u32 at = 0;

      while (at < vl)
      {
        const char ty = (char) line[at];

        at++;

        u32 ln = 0;

        while ((at < vl) && (line[at] >= '0') && (line[at] <= '9'))
        {
          ln = (ln * 10) + (u32) (line[at] - '0');

          at++;
        }

        if ((ln == 0) || (ln >= LIST_LUT_LEN)) continue;
        if ((u8) ty >= 128) continue;
        if (type_dir (ty) == NULL) continue;

        // This path fills the same cache list_get () fills, so it checks the same bound.

        if (ncnt >= PCFG_LIST_CACHE) break;

        if (seen[((u32) (u8) ty * LIST_LUT_LEN) + ln] == 0)
        {
          seen[((u32) (u8) ty * LIST_LUT_LEN) + ln] = 1;

          need[ncnt].t = ty; need[ncnt].len = ln; ncnt++;
        }

        // An alpha slot always brings its case mask along with it.

        if ((ty == 'A') && (ncnt < PCFG_LIST_CACHE) && (seen[((u32) 'C' * LIST_LUT_LEN) + ln] == 0))
        {
          seen[((u32) 'C' * LIST_LUT_LEN) + ln] = 1;

          need[ncnt].t = 'C'; need[ncnt].len = ln; ncnt++;
        }
      }
    }

    if (ncnt > 0)
    {
      if (global_ctx->quiet == false) pmsg (pg, "pcfg: loading %u terminal lists", ncnt);

      hc_timer_t t_pre;

      hc_timer_set (&t_pre);

      bool *okv = (bool *) hcmalloc ((size_t) ncnt * sizeof (bool));

      pg->lists = (pcfg_tlist_t *) hcrealloc (pg->lists, 0, (size_t) ncnt * sizeof (pcfg_tlist_t));

      if ((okv != NULL) && (pg->lists != NULL))
      {
        memset (okv, 0, (size_t) ncnt * sizeof (bool));
        memset (pg->lists, 0, (size_t) ncnt * sizeof (pcfg_tlist_t));

        pcfg_preload_t pl;

        pl.pg = pg; pl.roots = roots; pl.nroots = nroots;
        pl.need = need; pl.ok = okv; pl.cnt = ncnt; pl.next = 0;

        pl.oom = false;

        hc_thread_mutex_init (pl.mux);

        const u32 nworker = pcfg_workers ();

        hc_thread_t worker[PCFG_BUILD_MAXW];

        // A thread that did not start must not be joined: its handle is never set, and the join
        // would be against a zeroed pthread_t. Keep the ones that did start packed at the front.

        u32 live = 0;

        for (u32 i = 0; i < nworker; i++)
        {
          if (hc_thread_create_ok (worker[live], preload_worker, &pl) == true) live++;
        }

        preload_worker (&pl);

        for (u32 i = 0; i < live; i++) hc_thread_join (worker[i]);

        hc_thread_mutex_delete (pl.mux);

        if (pl.oom == true)
        {
          gerr (global_ctx, "pcfg: out of memory loading the terminal lists");

          oom = true;
        }

        // Only a list that loaded gets a name, so the structures naming a failed one are dropped.

        pg->lists_cnt = ncnt;

        for (u32 i = 0; i < ncnt; i++)
        {
          if (okv[i] == false) continue;

          const u32 slot = ((u32) (u8) need[i].t * LIST_LUT_LEN) + need[i].len;

          if (lut != NULL) lut[slot] = (int) i;

          cache[i] = ((int) (u8) need[i].t << 8) | (int) need[i].len;
        }

        // A slot whose list did not load stays unnamed, but it is still one of lists_cnt, and the
        // pool layout walks every list there is rather than every list with a name. Left zeroed it
        // hands that walk a null offset table, so it gets an empty list instead: off holds the
        // single zero off[cnt] asks for, and it contributes nothing to the pool.

        for (u32 i = 0; i < ncnt; i++)
        {
          if (okv[i] == true) continue;

          pcfg_tlist_t *t = &pg->lists[i];

          if (t->off != NULL) continue;

          t->off = (u32 *) hccalloc (1, sizeof (u32));
          t->buf = (u8 *)  hccalloc (1, sizeof (u8));
        }

        char display[32];

        if (global_ctx->quiet == false) pmsg (pg, "pcfg: terminal lists loaded in %s", pcfg_duration ((hc_timer_get (t_pre) / 1000.0), display, sizeof (display)));
      }

      hcfree (okv);
    }
  }

  hcfree (seen);
  hcfree (need);

  hc_timer_t t_gr;

  hc_timer_set (&t_gr);

  for (u32 e = 0; (e < gm.cnt) && (oom == false); e++)
  {
    const u32 vlen = gm.ent[e].len;

    if (vlen == 0) continue;
    if (vlen >= sizeof (line)) continue;

    memcpy (line, gm.buf + gm.ent[e].off, vlen);

    line[vlen] = 0;

    const double p = gm.ent[e].p;

    if (line[0] == 'M') { dropped_m++; continue; }

    pcfg_struct_t s;

    memset (&s, 0, sizeof (s));

    u8  kbuf[PCFG_MAXSLOT];
    u16 lbuf[PCFG_MAXSLOT];
    u16 tbuf[PCFG_MAXSLOT];

    // The shortest and the longest this slot's list can be, per slot rather than summed, because the
    // bounds below each take one slot out of the sum. Zero for a case mask, which adds no bytes of
    // its own and is left unbounded.

    u16 mbuf[PCFG_MAXSLOT];
    u16 xbuf[PCFG_MAXSLOT];

    s.kind = kbuf;
    s.list = lbuf;
    s.tlen = tbuf;

    const double q = -log2 (p) * (double) pg->scale;

    if (q < 0.0) continue;

    s.cost = (u32) (q + 0.5);

    if (s.cost > pg->costmax) { dropped_c++; continue; }

    bool ok = true;

    // What this structure can weigh, in bytes, asked of the lists rather than read off the grammar.
    // Two reasons it cannot be s.total_len. The grammar spells a token's length in characters while
    // pw_min and pw_max count bytes, and a UTF-8 entry of n characters is never fewer than n bytes
    // and can be more. And X and Y hold entries of differing lengths, so a structure holding one of
    // them has a range rather than a single length.

    u32 byte_lo = 0;
    u32 byte_hi = 0;

    for (const char *c = line; *c && ok; )
    {
      const char ty = *c++;

      u32 len = 0;

      while (*c >= '0' && *c <= '9') len = len * 10 + (u32) (*c++ - '0');

      if (len == 0 || len > 0xffff || s.nslot + 2 > PCFG_MAXSLOT) { ok = false; break; }

      const int li = list_get (global_ctx, pg, roots, nroots, ty, len, cache, lut);

      if (li == LIST_OOM)
      {
        oom = true;

        break;
      }

      if (li == -1) { ok = false; break; }

      s.kind[s.nslot] = PCFG_SLOT_TERM;
      s.list[s.nslot] = (u16) li;

      // Zero for a flat token, whose entries vary in length so the structure cannot say how many
      // characters this slot contributes. Everything that reads tlen tells the two apart by it.

      s.tlen[s.nslot] = type_is_flat (ty) ? 0 : (u16) len;

      s.nslot++;

      s.total_len += type_is_flat (ty) ? 0 : len;

      if (ty == 'H') s.hslot++;

      // Read now rather than kept: list_get () may grow pg->lists on the next token and move it. The
      // case mask pushed below adds nothing, because it rewrites the alpha token in place and
      // pcfg_upper_image () keeps the byte length when it does.

      byte_lo += pg->lists[li].min_len;
      byte_hi += pg->lists[li].max_len;

      mbuf[s.nslot - 1] = (u16) pg->lists[li].min_len;
      xbuf[s.nslot - 1] = (u16) pg->lists[li].max_len;

      // An account's hint carries a mask exactly as a letter run does, and for the same reason: the
      // terminal is stored in one case and the mask is what puts the other one back. Its mask list is
      // C1, which in a hint ruleset holds masks that work at any length rather than masks cut for one.
      // A named set had its masks folded into the words instead and needs no slot.

      const bool wants_mask = (ty == 'A') || ((ty == 'H') && (pg->hint_cased == false));

      if (wants_mask == true)
      {
        const u32 clen = (ty == 'H') ? 1 : len;

        const int ci = list_get (global_ctx, pg, roots, nroots, 'C', clen, cache, lut);

        if (ci == LIST_OOM)
        {
          oom = true;

          break;
        }

        if (ci == -1) { ok = false; break; }

        s.kind[s.nslot] = PCFG_SLOT_MASK;
        s.list[s.nslot] = (u16) ci;
        s.tlen[s.nslot] = (ty == 'H') ? 0 : (u16) len;
        mbuf[s.nslot]   = 0;
        xbuf[s.nslot]   = 0;
        s.nslot++;
      }
    }

    if (oom == true) break;

    if (ok == false) { dropped_t++; continue; }

    // Structures the hash mode can never accept. A candidate too long or too short is built in full
    // and thrown away in fill_generic (), so this is the same decision taken once per structure
    // instead of once per candidate, and it takes the keyspace with it.
    //
    // The test is on the range the structure can produce, not on one length: a structure holding a
    // flat token is dropped only when even its shortest entry is too long, or its longest still too
    // short. What survives inside the range is still judged per candidate, as before.

    if (pg->pwmax != 0)
    {
      if ((byte_lo > pg->pwmax) || (byte_hi < pg->pwmin)) { dropped_p++; continue; }
    }

    // A structure with more hint slots than the run has words cannot be filled without spelling one of
    // them twice, so with repeats refused it holds nothing at all. Dropping it keeps its positions out
    // of the keyspace rather than walking them and skipping every one, which for a run naming a single
    // word is every structure that has two.

    if ((pg->hint_once == true) && (s.hslot > pg->hw_srcs)) { dropped_h++; continue; }

    // A long read that says nothing cannot be told from a hang.

    if ((global_ctx->quiet == false) && ((pg->structs_cnt & 0xffff) == 0))
    {
      const double elapsed = hc_timer_get (t_parse) / 1000.0;

      if ((elapsed - last_say) >= 2.0)
      {
        last_say = elapsed;

        const double frac = (gm.cnt > 0) ? ((double) e / (double) gm.cnt) : 0.0;

        // A short elapsed time divided by a fraction close to zero is worse than no estimate at
        // all.

        if (frac >= 0.01)
        {
          char display_eta[32];

          pcfg_duration ((elapsed / frac) - elapsed, display_eta, sizeof (display_eta));

          pmsg (pg, "pcfg: reading grammar, %.0f%% of %u lines, %u structures, ETA %s",
            frac * 100.0, gm.cnt, pg->structs_cnt, display_eta);
        }
        else
        {
          pmsg (pg, "pcfg: reading grammar, %u of %u lines, %u structures", e, gm.cnt, pg->structs_cnt);
        }
      }
    }

    if (pg->structs_cnt == cap)
    {
      const size_t old = cap;

      pcfg_struct_t *structs = (pcfg_struct_t *) hcrealloc (pg->structs, old * sizeof (pcfg_struct_t), (old * 2) * sizeof (pcfg_struct_t));

      if (structs == NULL)
      {
        gerr (global_ctx, "pcfg: out of memory reading the grammar, after %u structures", pg->structs_cnt);

        oom = true;

        break;
      }

      pg->structs = structs;

      cap = old * 2;

      memset (pg->structs + old, 0, (cap - old) * sizeof (pcfg_struct_t));
    }

    // Into the arena, at the size this structure turned out to need.

    u8 *sk = (u8 *) slots_alloc (pg, (size_t) s.nslot * sizeof (u8));
    u16 *sl = (u16 *) slots_alloc (pg, (size_t) s.nslot * sizeof (u16));
    u16 *st = (u16 *) slots_alloc (pg, (size_t) s.nslot * sizeof (u16));

    if ((sk == NULL) || (sl == NULL) || (st == NULL)) { dropped_t++; continue; }

    memcpy (sk, kbuf, (size_t) s.nslot * sizeof (u8));
    memcpy (sl, lbuf, (size_t) s.nslot * sizeof (u16));
    memcpy (st, tbuf, (size_t) s.nslot * sizeof (u16));

    s.kind = sk;
    s.list = sl;
    s.tlen = st;

    // What each slot may spend, once the structure is known to fit. The other slots cost at least
    // their own minimum, so this one has pw_max less that sum to spend, and they reach at most their
    // own maximum, so it has to carry whatever pw_min is short of that. A bucket outside the two is
    // one no acceptable candidate can use.

    if (pg->pwmax != 0)
    {
      u16 cbuf[PCFG_MAXSLOT];
      u16 fbuf[PCFG_MAXSLOT];

      // Whether either bound excludes anything. A hash mode that takes 256 bytes leaves every ceiling
      // above the longest entry its list holds, and one with no minimum leaves every floor at zero.
      // Then the arrays would cost memory, cost a test inside every bucket walk, and give the run a
      // cache key of its own for no reason at all, because pcfg_ident_tables () reads them. Nothing
      // binds, nothing is kept, and such a run stays exactly the run it was before.

      bool cbind = false;
      bool fbind = false;

      for (u32 k = 0; k < s.nslot; k++)
      {
        cbuf[k] = 0;
        fbuf[k] = 0;

        if (mbuf[k] == 0) continue;

        cbuf[k] = (u16) (pg->pwmax - (byte_lo - mbuf[k]));

        const u32 rest = byte_hi - xbuf[k];

        if (pg->pwmin > rest) fbuf[k] = (u16) (pg->pwmin - rest);

        if (cbuf[k] < pg->lists[s.list[k]].max_len) cbind = true;
        if (fbuf[k] > pg->lists[s.list[k]].min_len) fbind = true;
      }

      if (cbind == true)
      {
        u16 *sc = (u16 *) slots_alloc (pg, (size_t) s.nslot * sizeof (u16));

        if (sc == NULL) { dropped_t++; continue; }

        memcpy (sc, cbuf, (size_t) s.nslot * sizeof (u16));

        s.cap = sc;

        pg->bounded = true;
      }

      if (fbind == true)
      {
        u16 *sf = (u16 *) slots_alloc (pg, (size_t) s.nslot * sizeof (u16));

        if (sf == NULL) { dropped_t++; continue; }

        memcpy (sf, fbuf, (size_t) s.nslot * sizeof (u16));

        s.flr = sf;

        pg->bounded = true;
      }
    }

    pg->structs[pg->structs_cnt++] = s;

    if ((max_structs != 0) && (pg->structs_cnt >= max_structs)) break;
  }

  merge_free (&gm);

  hcfree (cache);

  hcfree (lut);

  // The error was set where the allocation failed.

  if (oom == true) return -1;

  char display[32];

  if (global_ctx->quiet == false) pmsg (pg, "pcfg: grammar read in %s, %u structures", pcfg_duration ((hc_timer_get (t_gr) / 1000.0), display, sizeof (display)), pg->structs_cnt);

  // Structures and M lines are two ways for a grammar to carry mass, so it is empty only when it
  // has neither, and a ruleset trained without coverage is all M line. A grammar whose structures
  // were all dropped is a different thing: a ruleset that could not be read, which has to say so
  // rather than quietly run on the escape alone.

  if (pg->structs_cnt == 0)
  {
    char named[256];

    roots_join (named, sizeof (named), roots, nroots);

    // The hash mode's own bounds took every structure. That is not a ruleset that cannot be read and
    // not a grammar priced past costmax: the escape enumerates its own lengths, it may still hold
    // some this mode accepts, and omen_load () has not run yet. So the run goes on. Where the escape
    // has nothing in range either, the keyspace comes out zero and the attack is refused there, with
    // the bounds named as the reason. It comes first because a ruleset carrying a few unusable
    // structures is normal, and the shipped one does, so testing that first would answer every
    // bounded run with a terminal list that could not be read.

    if (dropped_p > 0)
    {
      if (global_ctx->quiet == false)
      {
        pmsg (pg, "pcfg: every structure lies outside the %u to %u bytes this attack is held to, so the escape is all that is left", pg->pwmin, pg->pwmax);
      }
    }
    else if (dropped_t > 0)
    {
      // A hint ruleset has a hint token in every structure it has, so a run that named no words drops
      // every one of them. The general answer below would send that person looking for a broken file.

      if ((pg->hint_wanted == true) && (pg->hint_cnt == 0))
      {
        gerr (global_ctx, "%s: this ruleset takes its words from somewhere, so name them with hintwords, hintfile or hintaccount", named);

        return -1;
      }

      gerr (global_ctx, "%s: all %u structures were dropped, most likely a terminal list that could not be read", named, dropped_t);

      return -1;
    }

    // Every structure priced above the cap is a grammar the run cannot use, whatever the escape
    // holds, and master refuses it. The M line exemption below is for a grammar that never had
    // structures, not for one whose structures were all put out of reach.

    else if (dropped_c > 0)
    {
      gerr (global_ctx, "%s: all %u structures cost more than costmax %" PRIu64 ", nothing is reachable", named, dropped_c, pg->costmax / pg->scale);

      return -1;
    }

    else if (dropped_m == 0)
    {
      gerr (global_ctx, "%s: nothing to enumerate, no structures and no M lines", named);

      return -1;
    }
  }

  pcfg_pick_varlen (pg);

  if (bound_pin (global_ctx, pg) == false) return -1;

  // Before the suffix sweep below, and that matters: the sweep is what fills a structure's suf and
  // usuf, and the filter copies a structure into one variant per case group. Run the other way round,
  // every variant of a structure would carry the same two pointers and global_term () would free each
  // of them once per variant.

  if (mask_filter (global_ctx, pg) == false) return -1;

  // Here, and not before the files are read: the key describes the tables, and the tables are not
  // decided until the lists have been cut into buckets and the structures resolved against them.

  pg->ident = pcfg_ident_tables (pg);

  hc_timer_t t_sweep;

  hc_timer_set (&t_sweep);

  // Read rather than built where a run has left them. They are a function of the grammar and of how
  // the lists were cut, both settled above, and on a large ruleset building them costs ten seconds
  // against a file the same order as the unit tables already kept beside it.

  if (pcfg_cache_load (global_ctx, pg, false) == true)
  {
    if (global_ctx->quiet == false) pmsg (pg, "pcfg: suffix tables read from cache in %s", pcfg_duration ((hc_timer_get (t_sweep) / 1000.0), display, sizeof (display)));
  }
  else
  {
    if (global_ctx->quiet == false) pmsg (pg, "pcfg: building suffix tables for %u structures", pg->structs_cnt);

    structs_sweep (pg, build_suffix);

    if (rows_complete (global_ctx, pg, false) == false) return -1;

    if (global_ctx->quiet == false) pmsg (pg, "pcfg: suffix tables built in %s", pcfg_duration ((hc_timer_get (t_sweep) / 1000.0), display, sizeof (display)));

    pcfg_cache_save (global_ctx, pg, false);
  }

  pg->m_lines      = dropped_m;
  pg->out_of_range = dropped_p;

  if (global_ctx->quiet == false)
  {
    char extra[128];

    extra[0] = 0;

    if (dropped_t) snprintf (extra + strlen (extra), sizeof (extra) - strlen (extra), ", %u unusable dropped", dropped_t);

    if (dropped_p) snprintf (extra + strlen (extra), sizeof (extra) - strlen (extra), ", %u outside %u-%u bytes", dropped_p, pg->pwmin, pg->pwmax);

    if (dropped_h) snprintf (extra + strlen (extra), sizeof (extra) - strlen (extra), ", %u want more than %u hint words", dropped_h, pg->hw_srcs);

    if ((max_structs != 0) && (pg->structs_cnt >= max_structs)) snprintf (extra + strlen (extra), sizeof (extra) - strlen (extra), ", stopped at PCFG_MAX_STRUCTS");

    pmsg (pg, "pcfg: %u structures, %u terminal lists%s", pg->structs_cnt, pg->lists_cnt, extra);
  }

  return 0;
}

typedef struct
{
  u8  *buf;
  u64  buf_len;
  u64  buf_cap;

  u32 *off;
  u32  cnt;
  u32  cap;

  u32 *slot;
  u32  mask;

  // Set when buf or off could not grow. Every id handed out from then on is 0, so the caller has to
  // look here before it uses one.

  bool failed;

} pcfg_intern_t;

static u64 intern_hash (const u8 *v, const u32 len)
{
  u64 h = 14695981039346656037ULL;

  for (u32 i = 0; i < len; i++)
  {
    h ^= v[i];
    h *= 1099511628211ULL;
  }

  return h;
}

static void intern_init (pcfg_intern_t *in)
{
  in->buf_cap = 1 << 16;
  in->buf     = (u8 *) hcmalloc (in->buf_cap);
  in->buf_len = 0;

  in->cap = 1 << 12;
  in->off = (u32 *) hcmalloc ((in->cap + 1) * sizeof (u32));
  in->cnt = 0;

  in->off[0] = 0;

  in->mask = (1 << 13) - 1;
  in->slot = (u32 *) hccalloc (in->mask + 1, sizeof (u32));

  in->failed = false;
}

static void intern_free (pcfg_intern_t *in)
{
  hcfree (in->buf);
  hcfree (in->off);
  hcfree (in->slot);

  in->buf  = NULL;
  in->off  = NULL;
  in->slot = NULL;
}

static void intern_rehash (pcfg_intern_t *in)
{
  const u32 old = in->mask + 1;

  hcfree (in->slot);

  in->mask = (old * 2) - 1;
  in->slot = (u32 *) hccalloc (in->mask + 1, sizeof (u32));

  for (u32 i = 0; i < in->cnt; i++)
  {
    const u8 *v = in->buf + in->off[i];

    const u64 h = intern_hash (v, in->off[i + 1] - in->off[i]);

    u32 at = (u32) (h & in->mask);

    while (in->slot[at] != 0) at = (at + 1) & in->mask;

    in->slot[at] = i + 1;
  }
}

static u32 intern_get (pcfg_intern_t *in, const u8 *v, const u32 len)
{
  if (in->failed == true) return 0;

  const u64 h = intern_hash (v, len);

  u32 at = (u32) (h & in->mask);

  while (in->slot[at] != 0)
  {
    const u32 id = in->slot[at] - 1;

    const u32 l = in->off[id + 1] - in->off[id];

    if ((l == len) && (memcmp (in->buf + in->off[id], v, len) == 0)) return id;

    at = (at + 1) & in->mask;
  }

  if (in->buf_len + len > in->buf_cap)
  {
    const u64 old = in->buf_cap;

    u64 cap = old;

    while (in->buf_len + len > cap) cap *= 2;

    u8 *buf = (u8 *) hcrealloc (in->buf, old, cap);

    if (buf == NULL)
    {
      in->failed = true;

      return 0;
    }

    in->buf     = buf;
    in->buf_cap = cap;
  }

  if (in->cnt == in->cap)
  {
    const u32 old = in->cap;
    const u32 cap = old * 2;

    u32 *off = (u32 *) hcrealloc (in->off, (old + 1) * sizeof (u32), (cap + 1) * sizeof (u32));

    if (off == NULL)
    {
      in->failed = true;

      return 0;
    }

    in->off = off;
    in->cap = cap;
  }

  memcpy (in->buf + in->buf_len, v, len);

  const u32 id = in->cnt++;

  in->buf_len += len;

  in->off[id + 1] = (u32) in->buf_len;

  in->slot[at] = id + 1;

  if ((in->cnt * 4) > (in->mask * 3)) intern_rehash (in);

  return id;
}

static u32 omen_clen1 (const bool utf8, const u8 *s, const u32 len)
{
  if (utf8 == false) return 1;

  u32 cp = 0;

  const u32 n = pcfg_utf8_get (s, len, &cp);

  return n;
}

static u32 omen_split (const bool utf8, const u8 *s, const u32 len, u32 *off, const u32 maxn)
{
  u32 n  = 0;
  u32 at = 0;

  while (at < len)
  {
    if (n >= maxn) return 0;

    off[n++] = at;

    at += omen_clen1 (utf8, s + at, len - at);
  }

  off[n] = at;

  return n;
}

static const u8 *omen_line (char *line, u32 *lvl, u32 *glen)
{
  char *tab = strchr (line, '\t');

  if (tab == NULL) return NULL;

  tab[0] = 0;

  char *end = NULL;

  const long v = strtol (line, &end, 10);

  if ((end == line) || (v < 0)) return NULL;

  char *gram = tab + 1;

  size_t n = strlen (gram);

  while ((n > 0) && ((gram[n - 1] == '\n') || (gram[n - 1] == '\r'))) n--;

  if (n == 0) return NULL;

  lvl[0]  = (u32) v;
  glen[0] = (u32) n;

  return (const u8 *) gram;
}

typedef struct
{
  u32 src;
  u32 dst;
  u32 chr;
  u32 lvl;

} pcfg_omen_raw_t;

static int omen_load_one (generic_global_ctx_t *global_ctx, const pcfg_global_t *pg, pcfg_omen_t *om, const pcfg_root_t *r)
{
  char path[HCBUFSIZ_TINY];
  char line[HCBUFSIZ_TINY];

  HCFILE fp;

  const char *rel = "Omen/config.txt";

  snprintf (path, sizeof (path), "%s/%s", r->dir, rel);

  if (root_open (r, rel, &fp) == false) return 1;

  u32 ngram = 0;

  om->utf8 = false;

  while (hc_fgets (line, sizeof (line), &fp) != NULL)
  {
    char *eq = strchr (line, '=');

    if (eq == NULL) continue;

    eq[0] = 0;

    char *key = line;
    char *val = eq + 1;

    while ((key[0] == ' ') || (key[0] == '\t')) key++;

    size_t kn = strlen (key);

    while ((kn > 0) && ((key[kn - 1] == ' ') || (key[kn - 1] == '\t'))) key[--kn] = 0;

    while ((val[0] == ' ') || (val[0] == '\t')) val++;

    size_t vn = strlen (val);

    while ((vn > 0) && ((val[vn - 1] == '\n') || (val[vn - 1] == '\r') || (val[vn - 1] == ' '))) val[--vn] = 0;

    if (strcmp (key, "ngram") == 0) ngram = (u32) strtoul (val, NULL, 10);

    if (strcmp (key, "encoding") == 0) om->utf8 = ((strcmp (val, "utf8") == 0) || (strcmp (val, "utf-8") == 0));
  }

  if (hc_ferror (&fp) != 0) om->broken = true;

  hc_fclose (&fp);

  if ((ngram < 2) || (ngram > PCFG_OMEN_MAXNGRAM))
  {
    gerr (global_ctx, "%s: ngram is %u, which this feed does not carry (2 to %u)", path, ngram, PCFG_OMEN_MAXNGRAM);

    return -1;
  }

  om->clen = ngram - 1;

  pcfg_intern_t ctxi;
  pcfg_intern_t chri;

  intern_init (&ctxi);
  intern_init (&chri);

  size_t rcap = 1 << 16;
  size_t rcnt = 0;

  bool omen_oom = false;

  pcfg_omen_raw_t *raw = (pcfg_omen_raw_t *) hcmalloc (rcap * sizeof (pcfg_omen_raw_t));

  hc_timer_t t_cp;

  hc_timer_set (&t_cp);

  rel = "Omen/CP.level";

  snprintf (path, sizeof (path), "%s/%s", r->dir, rel);

  if (root_open (r, rel, &fp) == false)
  {
    gerr (global_ctx, "%s: cannot read, but %s/Omen/config.txt is there", path, r->dir);

    hcfree (raw);

    intern_free (&ctxi);
    intern_free (&chri);

    return -1;
  }

  u32 coff[PCFG_OMEN_MAXNGRAM + 1];

  while (hc_fgets (line, sizeof (line), &fp) != NULL)
  {
    u32 lvl  = 0;
    u32 glen = 0;

    const u8 *gram = omen_line (line, &lvl, &glen);

    if (gram == NULL) continue;

    if (lvl > PCFG_OMEN_MAXLVL) continue;

    if (omen_split (om->utf8, gram, glen, coff, PCFG_OMEN_MAXNGRAM) != ngram) continue;

    if (rcnt == rcap)
    {
      const size_t old = rcap;

      pcfg_omen_raw_t *raw_new = (pcfg_omen_raw_t *) hcrealloc (raw, old * sizeof (pcfg_omen_raw_t), (old * 2) * sizeof (pcfg_omen_raw_t));

      if (raw_new == NULL)
      {
        omen_oom = true;

        break;
      }

      raw  = raw_new;
      rcap = old * 2;
    }

    raw[rcnt].src = intern_get (&ctxi, gram,               coff[om->clen]);
    raw[rcnt].dst = intern_get (&ctxi, gram + coff[1],     coff[ngram] - coff[1]);
    raw[rcnt].chr = intern_get (&chri, gram + coff[ngram - 1], coff[ngram] - coff[ngram - 1]);
    raw[rcnt].lvl = lvl;

    rcnt++;
  }

  if (hc_ferror (&fp) != 0) om->broken = true;

  hc_fclose (&fp);

  if ((omen_oom == true) || (ctxi.failed == true) || (chri.failed == true))
  {
    gerr (global_ctx, "%s: out of memory", path);

    hcfree (raw);

    intern_free (&ctxi);
    intern_free (&chri);

    return -1;
  }

  char display[32];

  if (global_ctx->quiet == false) pmsg (pg, "pcfg: CP.level read in %s, %" PRIu64 " n-grams", pcfg_duration ((hc_timer_get (t_cp) / 1000.0), display, sizeof (display)), (u64) rcnt);

  hc_timer_t t_ip;

  hc_timer_set (&t_ip);

  rel = "Omen/IP.level";

  snprintf (path, sizeof (path), "%s/%s", r->dir, rel);

  if (root_open (r, rel, &fp) == false)
  {
    gerr (global_ctx, "%s: cannot read, but %s/Omen/config.txt is there", path, r->dir);

    hcfree (raw);

    intern_free (&ctxi);
    intern_free (&chri);

    return -1;
  }

  size_t icap = 1 << 12;

  u32 *ip_ctx = (u32 *) hcmalloc (icap * sizeof (u32));
  u32 *ip_chr = (u32 *) hcmalloc (icap * sizeof (u32));
  u8  *ip_lvl = (u8  *) hcmalloc (icap * sizeof (u8));

  u32 nip = 0;

  while (hc_fgets (line, sizeof (line), &fp) != NULL)
  {
    u32 lvl  = 0;
    u32 glen = 0;

    const u8 *gram = omen_line (line, &lvl, &glen);

    if (gram == NULL) continue;

    if (lvl > PCFG_OMEN_MAXLVL) continue;

    if (omen_split (om->utf8, gram, glen, coff, PCFG_OMEN_MAXNGRAM) != om->clen) continue;

    if (nip == icap)
    {
      const size_t old = icap;

      // Each array keeps its own pointer until the next one has grown too, so a failure part way
      // leaves all three to be freed.

      u32 *ip_ctx_new = (u32 *) hcrealloc (ip_ctx, old * sizeof (u32), (old * 2) * sizeof (u32));

      if (ip_ctx_new == NULL) { omen_oom = true; break; }

      ip_ctx = ip_ctx_new;

      u32 *ip_chr_new = (u32 *) hcrealloc (ip_chr, old * sizeof (u32), (old * 2) * sizeof (u32));

      if (ip_chr_new == NULL) { omen_oom = true; break; }

      ip_chr = ip_chr_new;

      u8 *ip_lvl_new = (u8 *) hcrealloc (ip_lvl, old * sizeof (u8), (old * 2) * sizeof (u8));

      if (ip_lvl_new == NULL) { omen_oom = true; break; }

      ip_lvl = ip_lvl_new;

      icap = old * 2;
    }

    ip_ctx[nip] = intern_get (&ctxi, gram, glen);
    ip_chr[nip] = intern_get (&chri, gram, glen);
    ip_lvl[nip] = (u8) lvl;

    nip++;
  }

  if (hc_ferror (&fp) != 0) om->broken = true;

  hc_fclose (&fp);

  if ((omen_oom == true) || (ctxi.failed == true) || (chri.failed == true))
  {
    gerr (global_ctx, "%s: out of memory", path);

    hcfree (raw);
    hcfree (ip_ctx);
    hcfree (ip_chr);
    hcfree (ip_lvl);

    intern_free (&ctxi);
    intern_free (&chri);

    return -1;
  }

  rel = "Omen/LN.level";

  snprintf (path, sizeof (path), "%s/%s", r->dir, rel);

  if (root_open (r, rel, &fp) == false)
  {
    gerr (global_ctx, "%s: cannot read, but %s/Omen/config.txt is there", path, r->dir);

    hcfree (raw);
    hcfree (ip_ctx);
    hcfree (ip_chr);
    hcfree (ip_lvl);

    intern_free (&ctxi);
    intern_free (&chri);

    return -1;
  }

  u8 ln_lvl_of[PCFG_OMEN_MAXK + 1];

  for (u32 k = 0; k <= PCFG_OMEN_MAXK; k++) ln_lvl_of[k] = 0xff;

  u32 ln_seen = 0;

  {
    u32 length = 0;

    while (hc_fgets (line, sizeof (line), &fp) != NULL)
    {
      length++;

      char *end = NULL;

      const long v = strtol (line, &end, 10);

      if (end == line) continue;

      if (length < ngram) continue;

      const u32 k = length - om->clen;

      // PCFG_OMEN_MAXK sizes the walk's own state on both sides, so a longer length has nowhere to
      // be walked and both engines lose the same ones. What is lost is coverage, and nothing says
      // so.

      if (k > PCFG_OMEN_MAXK) continue;

      if ((v < 0) || (v > PCFG_OMEN_MAXLVL)) continue;

      ln_lvl_of[k] = (u8) v;

      if (k > ln_seen) ln_seen = k;
    }
  }

  if (hc_ferror (&fp) != 0) om->broken = true;

  hc_fclose (&fp);

  om->kmax = ln_seen;

  rel = "Omen/pcfg_omen_prob.txt";

  snprintf (path, sizeof (path), "%s/%s", r->dir, rel);

  double prob[PCFG_OMEN_MAXLVL * 8 + 2];

  const u32 lvlcap = (u32) (sizeof (prob) / sizeof (prob[0])) - 1;

  for (u32 i = 0; i <= lvlcap; i++) prob[i] = 0.0;

  u32 bmax = 0;

  // Level 0 is a level like any other, so whether the file named one cannot be read off bmax:
  // a model whose only level is 0 has bmax 0, which is also what an empty file leaves behind.

  bool anylvl = false;

  if (root_open (r, rel, &fp) == true)
  {
    while (hc_fgets (line, sizeof (line), &fp) != NULL)
    {
      char *tab = strchr (line, '\t');

      if (tab == NULL) continue;

      tab[0] = 0;

      const u32    t = (u32) strtoul (line, NULL, 10);
      const double p = strtod (tab + 1, NULL);

      if (t > lvlcap) continue;
      if (p <= 0.0)   continue;

      prob[t] = p;

      anylvl = true;

      if (t > bmax) bmax = t;
    }

    if (hc_ferror (&fp) != 0) om->broken = true;

    hc_fclose (&fp);
  }

  om->bmax = bmax;
  om->nctx = ctxi.cnt;
  om->nip  = nip;

  intern_free (&ctxi);

  if ((anylvl == false) || (om->kmax == 0) || (nip == 0) || (rcnt == 0))
  {
    hcfree (raw);
    hcfree (ip_ctx);
    hcfree (ip_chr);
    hcfree (ip_lvl);

    intern_free (&chri);

    return 1;
  }

  om->cbuf     = chri.buf;
  om->cbuf_len = (u32) chri.buf_len;

  u32 *chr_off = chri.off;

  chri.buf = NULL;
  chri.off = NULL;

  intern_free (&chri);

  // A bounded run has to count only the guesses inside its bound, and the level ladder below can be exact
  // about that only where a guess of k transitions has one length. It has one when every prefix is the
  // same width and every transition writes one byte. Where a run named a length and the model is not that
  // shape, the wider entries come out of it: they are a fraction of a percent of a model trained on a
  // corpus that is mostly ASCII, and what they cost otherwise is a keyspace that counts guesses the run
  // then throws away, which is every progress figure and every -s reading off by that much.

  u32 drop_tr = 0;
  u32 drop_ip = 0;

  if (pg->pw_named == true)
  {
    u32 lo = 0xffffffff;
    u32 hi = 0;

    for (size_t i = 0; i < rcnt; i++)
    {
      const u32 w = chr_off[raw[i].chr + 1] - chr_off[raw[i].chr];

      if (w < lo) lo = w;
      if (w > hi) hi = w;
    }

    if ((rcnt > 0) && (lo != hi))
    {
      size_t keep = 0;

      for (size_t i = 0; i < rcnt; i++)
      {
        const u32 w = chr_off[raw[i].chr + 1] - chr_off[raw[i].chr];

        if (w != lo) { drop_tr++; continue; }

        raw[keep] = raw[i];

        keep++;
      }

      rcnt = keep;
    }

    u32 plo = 0xffffffff;
    u32 phi = 0;

    for (u32 i = 0; i < nip; i++)
    {
      const u32 w = chr_off[ip_chr[i] + 1] - chr_off[ip_chr[i]];

      if (w < plo) plo = w;
      if (w > phi) phi = w;
    }

    if ((nip > 0) && (plo != phi))
    {
      u32 keep = 0;

      for (u32 i = 0; i < nip; i++)
      {
        const u32 w = chr_off[ip_chr[i] + 1] - chr_off[ip_chr[i]];

        if (w != plo) { drop_ip++; continue; }

        ip_ctx[keep] = ip_ctx[i];
        ip_chr[keep] = ip_chr[i];
        ip_lvl[keep] = ip_lvl[i];

        keep++;
      }

      nip = keep;
    }
  }

  // Both counts are settled here rather than where they were first read, because the filter above is what
  // decides them. Left at the earlier value, om->nip would describe more openings than were written and
  // the walk would read past the end of them.

  om->nip = nip;

  om->tr_cnt = (u32) rcnt;
  om->ctx_off = (u32 *) hccalloc (om->nctx + 2, sizeof (u32));
  om->tr      = (pcfg_omen_tr_t *) hcmalloc (rcnt * sizeof (pcfg_omen_tr_t));

  for (size_t i = 0; i < rcnt; i++) om->ctx_off[raw[i].src + 1]++;

  for (u32 c = 0; c < om->nctx; c++) om->ctx_off[c + 1] += om->ctx_off[c];

  {
    u32 *cur = (u32 *) hcmalloc (om->nctx * sizeof (u32));

    for (u32 c = 0; c < om->nctx; c++) cur[c] = om->ctx_off[c];

    u32 head[PCFG_OMEN_MAXLVL + 2];

    for (u32 l = 0; l <= PCFG_OMEN_MAXLVL + 1; l++) head[l] = 0;

    for (size_t i = 0; i < rcnt; i++) head[raw[i].lvl + 1]++;

    for (u32 l = 0; l <= PCFG_OMEN_MAXLVL; l++) head[l + 1] += head[l];

    pcfg_omen_raw_t *bylvl = (pcfg_omen_raw_t *) hcmalloc (rcnt * sizeof (pcfg_omen_raw_t));

    for (size_t i = 0; i < rcnt; i++) bylvl[head[raw[i].lvl]++] = raw[i];

    for (size_t i = 0; i < rcnt; i++)
    {
      const u32 at = cur[bylvl[i].src]++;

      om->tr[at].dst  = bylvl[i].dst;
      om->tr[at].coff = chr_off[bylvl[i].chr];
      om->tr[at].clen = (u8) (chr_off[bylvl[i].chr + 1] - chr_off[bylvl[i].chr]);
      om->tr[at].lvl  = (u8) bylvl[i].lvl;
    }

    hcfree (bylvl);
    hcfree (cur);
  }

  hcfree (raw);

  om->ip_ctx = (u32 *) hcmalloc (nip * sizeof (u32));
  om->ip_off = (u32 *) hcmalloc (nip * sizeof (u32));
  om->ip_len = (u8  *) hcmalloc (nip * sizeof (u8));

  {
    u32 head[PCFG_OMEN_MAXLVL + 2];

    for (u32 l = 0; l <= PCFG_OMEN_MAXLVL + 1; l++) head[l] = 0;

    for (u32 i = 0; i < nip; i++) head[ip_lvl[i] + 1]++;

    for (u32 l = 0; l <= PCFG_OMEN_MAXLVL; l++) head[l + 1] += head[l];

    for (u32 l = 0; l <= PCFG_OMEN_MAXLVL + 1; l++) om->ip_lvl_off[l] = head[l];

    for (u32 i = 0; i < nip; i++)
    {
      const u32 at = head[ip_lvl[i]]++;

      om->ip_ctx[at] = ip_ctx[i];
      om->ip_off[at] = chr_off[ip_chr[i]];
      om->ip_len[at] = (u8) (chr_off[ip_chr[i] + 1] - chr_off[ip_chr[i]]);
    }
  }

  hcfree (ip_ctx);
  hcfree (ip_chr);
  hcfree (ip_lvl);
  hcfree (chr_off);

  om->drop_tr = drop_tr;
  om->drop_ip = drop_ip;

  // How many bytes a guess of k transitions can occupy, read off the model instead of assumed. The
  // walk lays down one initial prefix and then one character per transition, and both carry their
  // own byte length here: ip_len is the prefix's and tr[].clen the character's. So the narrowest and
  // widest guess of a given length are known before a single candidate is built, which is what lets
  // the test below be in bytes, the unit pw_min and pw_max are counted in, rather than in characters.

  u32 ip_lo = 0xffffffff, ip_hi = 0;
  u32 ch_lo = 0xffffffff, ch_hi = 0;

  for (u32 i = 0; i < om->nip; i++)
  {
    if (om->ip_len[i] < ip_lo) ip_lo = om->ip_len[i];
    if (om->ip_len[i] > ip_hi) ip_hi = om->ip_len[i];
  }

  for (u32 i = 0; i < om->tr_cnt; i++)
  {
    if (om->tr[i].clen < ch_lo) ch_lo = om->tr[i].clen;
    if (om->tr[i].clen > ch_hi) ch_hi = om->tr[i].clen;
  }

  // A model with no prefix or no transition produces nothing, and the loop below reads these.

  if ((om->nip == 0) || (om->tr_cnt == 0)) { ip_lo = ip_hi = om->clen; ch_lo = ch_hi = 1; }

  om->ln_lvl = (u8 *) hcmalloc ((om->kmax + 1) * sizeof (u8));
  om->ln_k   = (u8 *) hcmalloc ((om->kmax + 1) * sizeof (u8));
  om->ln_cnt = 0;

  for (u32 l = 0; l <= PCFG_OMEN_MAXLVL; l++)
  {
    for (u32 k = 1; k <= om->kmax; k++)
    {
      if (ln_lvl_of[k] != l) continue;

      // The escape never goes through the grammar, so filtering the structures does not reach it.
      // Length is an explicit dimension here, which makes this the same decision taken once.
      //
      // Two conversions have to happen first. k is not the length: the table above reads it as
      // k = length - clen, where clen is ngram - 1, so a 4-gram model calls a nine character guess
      // k = 6. And a character is not a byte, while pw_min and pw_max count bytes. The widths above
      // are what the model itself spends, so lo and hi are the narrowest and the widest guess of
      // this length, and neither bound can drop a candidate the hash mode would have taken.

      const u32 lo = ip_lo + (k * ch_lo);
      const u32 hi = ip_hi + (k * ch_hi);

      if ((pg->pwmax != 0) && ((lo > pg->pwmax) || (hi < pg->pwmin))) { om->ln_drop++; continue; }

      om->ln_lvl[om->ln_cnt] = (u8) l;
      om->ln_k  [om->ln_cnt] = (u8) k;

      om->ln_cnt++;
    }
  }

  // The widest opening, plus the most steps any of the lengths takes at the widest character.

  {
    u32 kmost = 0;

    for (u32 i = 0; i < om->ln_cnt; i++) if (om->ln_k[i] > kmost) kmost = om->ln_k[i];

    om->maxbytes = ip_hi + (kmost * ch_hi);
  }

  const size_t plane = (size_t) om->nctx;
  const size_t nplan = (size_t) (om->kmax + 1) * (om->bmax + 1);

  om->w = (u64 *) hccalloc (nplan * plane, sizeof (u64));

  om->bytes += nplan * plane * sizeof (u64);

  for (u32 c = 0; c < om->nctx; c++) om->w[c] = 1;

  for (u32 m = 1; m <= om->kmax; m++) omen_dp_wave (om, plane, m);

  // Stepping the walk only asks whether a weight is not zero, so one bit an entry answers it. Asking
  // the count instead costs eight bytes a question over a table no cache holds, which is what the
  // device engine was spending its time on: speed tracked the size of the tables rather than the
  // work, by more than an order of magnitude. The count itself is wanted only where a rank is spent,
  // which is once a cell.

  {
    const size_t bits  = nplan * plane;
    const size_t words = (bits + 31) / 32;

    om->wbit = (u32 *) hccalloc (words, sizeof (u32));

    om->bytes += words * sizeof (u32);

    for (size_t i = 0; i < bits; i++)
    {
      if (om->w[i] != 0) om->wbit[i / 32] |= 1u << (i % 32);
    }
  }

  const size_t isz = (size_t) (PCFG_OMEN_MAXLVL + 1) * (om->kmax + 1) * (om->bmax + 1);

  om->ipsum = (u64 *) hccalloc (isz, sizeof (u64));

  om->bytes += isz * sizeof (u64);

  for (u32 l = 0; l <= PCFG_OMEN_MAXLVL; l++)
  {
    for (u32 i = om->ip_lvl_off[l]; i < om->ip_lvl_off[l + 1]; i++)
    {
      const u32 c = om->ip_ctx[i];

      for (u32 m = 0; m <= om->kmax; m++)
      {
        u64 *dst = om->ipsum + ((size_t) (l * (om->kmax + 1) + m)) * (om->bmax + 1);

        const u64 *src = om->w + ((size_t) (m * (om->bmax + 1))) * plane;

        for (u32 b = 0; b <= om->bmax; b++) dst[b] = sat_add (dst[b], src[((size_t) b * plane) + c]);
      }
    }
  }

  om->tprob = (double *) hccalloc (om->bmax + 1, sizeof (double));
  om->tcnt  = (u64 *)    hccalloc (om->bmax + 1, sizeof (u64));

  // From 0. A model can put the length, the prefix and every transition at zero.

  for (u32 t = 0; t <= om->bmax; t++)
  {
    if (prob[t] <= 0.0) continue;

    u64 cnt = 0;

    for (u32 n = 0; n < om->ln_cnt; n++)
    {
      const u32 lnl = om->ln_lvl[n];
      const u32 k   = om->ln_k[n];

      if (lnl > t) continue;

      for (u32 l = 0; (l + lnl <= t) && (l <= PCFG_OMEN_MAXLVL); l++)
      {
        const u32 b = t - lnl - l;

        cnt = sat_add (cnt, om->ipsum[(((size_t) (l * (om->kmax + 1) + k)) * (om->bmax + 1)) + b]);
      }
    }

    om->tprob[t] = prob[t];
    om->tcnt[t]  = cnt;
  }

  if (global_ctx->quiet == false) pmsg (pg, "pcfg: rest of OMEN in %s", pcfg_duration ((hc_timer_get (t_ip) / 1000.0), display, sizeof (display)));

  return 0;
}

static void omen_free (pcfg_omen_t *om)
{
  hcfree (om->ctx_off);
  hcfree (om->tr);
  hcfree (om->cbuf);
  hcfree (om->ip_ctx);
  hcfree (om->ip_off);
  hcfree (om->ip_len);
  hcfree (om->ln_lvl);
  hcfree (om->ln_k);
  hcfree (om->w);
  hcfree (om->wbit);
  hcfree (om->ipsum);
  hcfree (om->tprob);
  hcfree (om->tcnt);
}

static double omen_mass (const pcfg_root_t *r)
{
  char path[HCBUFSIZ_TINY];
  char line[HCBUFSIZ_TINY];

  const char *rel = "Grammar/grammar.txt";

  snprintf (path, sizeof (path), "%s/%s", r->dir, rel);

  HCFILE fp;

  if (root_open (r, rel, &fp) == false) return 0.0;

  double p = 0.0;

  while (hc_fgets (line, sizeof (line), &fp) != NULL)
  {
    if (line[0] != 'M')  continue;
    if (line[1] != '\t') continue;

    p = strtod (line + 2, NULL);

    break;
  }

  hc_fclose (&fp);

  if (p < 0.0) return 0.0;

  return p;
}

// What the M line is worth across every ruleset in the run, as a percentage. A run that drops the
// escape gives up exactly this much of the probability the grammar was trained to describe. The
// trainer's coverage setting decides it, not hashcat, so a reader who sees the figure knows which
// setting to change.

static double omen_mass_pct (const pcfg_root_t *roots, const u32 nroots)
{
  double mass = 0.0;

  for (u32 i = 0; i < nroots; i++)
  {
    mass += omen_mass (&roots[i]) * roots[i].w;
  }

  if (mass <= 0.0) return 0.0;

  if (mass > 1.0) mass = 1.0;

  const double pct = mass * 100.0;

  return pct;
}

// The escape's tables are the dearest thing a start builds, and a run whose --skip begins past the last
// OMEN level reads none of them. What such a run still needs is their sizes and the count of each level,
// because every position behind the escape rests on those. So they are kept in a file of their own, and
// a run that has it can lay out the same order without building a table.
//
// Everything in it is a function of the five files named here and of the length bounds, which is what
// the key hashes. PCFG_OMEN_SUM_VERSION changes whenever omen_load_one () counts differently.

#define PCFG_OMEN_SUM_MAGIC   0x4e454d4f47464350ULL
#define PCFG_OMEN_SUM_VERSION 1
#define PCFG_OMEN_SUM_LVLS    ((PCFG_OMEN_MAXLVL * 8) + 2)
#define PCFG_OMEN_SUM_BUF     (1 << 20)

static const char *PCFG_OMEN_FILES[] = { "Omen/config.txt", "Omen/CP.level", "Omen/IP.level", "Omen/LN.level", "Omen/pcfg_omen_prob.txt" };

#define PCFG_OMEN_FILES_CNT (sizeof (PCFG_OMEN_FILES) / sizeof (PCFG_OMEN_FILES[0]))

typedef struct
{
  u64 magic;
  u64 version;
  u64 key;
  u64 bytes;

  u32 clen;
  u32 utf8;
  u32 kmax;
  u32 bmax;
  u32 nctx;
  u32 tr_cnt;
  u32 cbuf_len;
  u32 nip;
  u32 ln_cnt;
  u32 ln_drop;
  u32 maxbytes;
  u32 drop_tr;
  u32 drop_ip;
  u32 reserved;

  double tprob[PCFG_OMEN_SUM_LVLS];
  u64    tcnt [PCFG_OMEN_SUM_LVLS];

  // A paw64 over everything above.

  u64 sum;

} pcfg_omen_sum_t;

// Zero where a file cannot be read, which keeps the run off the summary altogether.

static u64 omen_sum_key (const pcfg_global_t *pg, const pcfg_root_t *r)
{
  paw64_ctx_t st;

  paw64_init (&st, 0);

  const u32 named = (pg->pw_named == true) ? 1 : 0;

  paw64_update (&st, &pg->pwmin, sizeof (pg->pwmin));
  paw64_update (&st, &pg->pwmax, sizeof (pg->pwmax));
  paw64_update (&st, &named,     sizeof (named));

  u8 *buf = (u8 *) hcmalloc (PCFG_OMEN_SUM_BUF);

  if (buf == NULL) return 0;

  for (u32 i = 0; i < PCFG_OMEN_FILES_CNT; i++)
  {
    HCFILE fp;

    if (root_open (r, PCFG_OMEN_FILES[i], &fp) == false)
    {
      hcfree (buf);

      return 0;
    }

    u64 total = 0;

    while (true)
    {
      const size_t got = hc_fread (buf, 1, PCFG_OMEN_SUM_BUF, &fp);

      if ((got == 0) || (got == (size_t) -1)) break;

      paw64_update (&st, buf, got);

      total += got;
    }

    const bool bad = (hc_ferror (&fp) != 0);

    hc_fclose (&fp);

    if (bad == true)
    {
      hcfree (buf);

      return 0;
    }

    // The length closes each file, so bytes moved from one to the next do not hash alike.

    paw64_update (&st, &total, sizeof (total));
  }

  hcfree (buf);

  const u64 h = paw64_final (&st);

  return h;
}

static char *omen_sum_path (const generic_global_ctx_t *global_ctx, const pcfg_global_t *pg, const u64 key, const bool make)
{
  if (pg->cache_ok == false) return NULL;
  if (global_ctx->cache_dir == NULL) return NULL;
  if (key == 0) return NULL;

  char *dir = NULL;

  hc_asprintf (&dir, "%s/feeds/pcfg", global_ctx->cache_dir);

  if (dir == NULL) return NULL;

  if (make == true) hc_mkdir_rec (dir, 0700);

  char *path = NULL;

  hc_asprintf (&path, "%s/%016" PRIx64 "-%u.omen", dir, key, PCFG_OMEN_SUM_VERSION);

  hcfree (dir);

  return path;
}

static bool omen_sum_read (const generic_global_ctx_t *global_ctx, const pcfg_global_t *pg, const u64 key, pcfg_omen_sum_t *os)
{
  char *path = omen_sum_path (global_ctx, pg, key, false);

  if (path == NULL) return false;

  HCFILE fp;

  const bool open = hc_fopen_raw (&fp, path, "rb");

  hcfree (path);

  if (open == false) return false;

  const bool full = (hc_fread (os, sizeof (pcfg_omen_sum_t), 1, &fp) == 1);

  hc_fclose (&fp);

  if (full == false) return false;

  if (os->magic   != PCFG_OMEN_SUM_MAGIC)   return false;
  if (os->version != PCFG_OMEN_SUM_VERSION) return false;
  if (os->key     != key)                   return false;
  if (os->bmax    >= PCFG_OMEN_SUM_LVLS)    return false;

  const u64 sum = paw64 (os, offsetof (pcfg_omen_sum_t, sum), 0);

  const bool same = (sum == os->sum);

  return same;
}

static void omen_sum_fill (const pcfg_omen_t *om, const u64 key, pcfg_omen_sum_t *os)
{
  memset (os, 0, sizeof (pcfg_omen_sum_t));

  os->magic    = PCFG_OMEN_SUM_MAGIC;
  os->version  = PCFG_OMEN_SUM_VERSION;
  os->key      = key;
  os->bytes    = om->bytes;
  os->clen     = om->clen;
  os->utf8     = (om->utf8 == true) ? 1 : 0;
  os->kmax     = om->kmax;
  os->bmax     = om->bmax;
  os->nctx     = om->nctx;
  os->tr_cnt   = om->tr_cnt;
  os->cbuf_len = om->cbuf_len;
  os->nip      = om->nip;
  os->ln_cnt   = om->ln_cnt;
  os->ln_drop  = om->ln_drop;
  os->maxbytes = om->maxbytes;
  os->drop_tr  = om->drop_tr;
  os->drop_ip  = om->drop_ip;

  for (u32 t = 0; t <= om->bmax; t++)
  {
    os->tprob[t] = om->tprob[t];
    os->tcnt [t] = om->tcnt[t];
  }

  os->sum = paw64 (os, offsetof (pcfg_omen_sum_t, sum), 0);
}

// Written beside the name and moved onto it, as pcfg_cache_save () does, because several machines may
// share the cache folder.
//
// The key was taken before the model was read, so it is taken again here. A ruleset directory that
// changed in between would leave the counts of one ruleset under the key of another. A summary that is
// there already but says something else is replaced, because this run has just counted the model itself.

static void omen_sum_save (const generic_global_ctx_t *global_ctx, const pcfg_global_t *pg, const pcfg_root_t *r, const pcfg_omen_t *om, const u64 key)
{
  if (key == 0) return;
  if (om->broken == true) return;

  pcfg_omen_sum_t os;
  pcfg_omen_sum_t have;

  omen_sum_fill (om, key, &os);

  if ((omen_sum_read (global_ctx, pg, key, &have) == true) && (have.sum == os.sum)) return;

  if (omen_sum_key (pg, r) != key) return;

  char *path = omen_sum_path (global_ctx, pg, key, true);

  if (path == NULL) return;

  char *tmp = NULL;

  hc_asprintf (&tmp, "%s.%016" PRIx64 ".tmp", path, hc_tmp_tag ());

  if (tmp == NULL) { hcfree (path); return; }

  HCFILE fp;

  if (hc_fopen_raw (&fp, tmp, "wb") == false) { hcfree (tmp); hcfree (path); return; }

  const bool ok = (hc_fwrite (&os, sizeof (os), 1, &fp) == 1);

  hc_fclose (&fp);

  // unlink first: rename refuses an existing target on Windows.

  if (ok == true) unlink (path);

  if ((ok == false) || (rename (tmp, path) != 0)) unlink (tmp);

  hcfree (tmp);
  hcfree (path);
}

// A model with its counts and none of its tables.

static bool omen_sum_load (const generic_global_ctx_t *global_ctx, const pcfg_global_t *pg, pcfg_omen_t *om, const u64 key)
{
  pcfg_omen_sum_t os;

  if (omen_sum_read (global_ctx, pg, key, &os) == false) return false;

  om->tprob = (double *) hccalloc (os.bmax + 1, sizeof (double));
  om->tcnt  = (u64 *)    hccalloc (os.bmax + 1, sizeof (u64));

  if ((om->tprob == NULL) || (om->tcnt == NULL))
  {
    omen_free (om);

    memset (om, 0, sizeof (pcfg_omen_t));

    return false;
  }

  om->bytes    = os.bytes;
  om->clen     = os.clen;
  om->utf8     = (os.utf8 != 0);
  om->kmax     = os.kmax;
  om->bmax     = os.bmax;
  om->nctx     = os.nctx;
  om->tr_cnt   = os.tr_cnt;
  om->cbuf_len = os.cbuf_len;
  om->nip      = os.nip;
  om->ln_cnt   = os.ln_cnt;
  om->ln_drop  = os.ln_drop;
  om->maxbytes = os.maxbytes;
  om->drop_tr  = os.drop_tr;
  om->drop_ip  = os.drop_ip;
  om->stub     = true;

  for (u32 t = 0; t <= om->bmax; t++)
  {
    om->tprob[t] = os.tprob[t];
    om->tcnt [t] = os.tcnt[t];
  }

  return true;
}

// The first position the run asks for. A restore point replaces --skip, and it can lie in front of it
// where the command line changed since it was written.

static u128 omen_from (const pcfg_global_t *pg)
{
  const u128 skip = pg->hcctx->user_options->skip;

  const restore_ctx_t *restore_ctx = pg->hcctx->restore_ctx;

  if (restore_ctx == NULL) return skip;
  if (restore_ctx->restore_execute == false) return skip;
  if (restore_ctx->rd == NULL) return skip;

  const u128 at = u128_join (restore_ctx->words_cur_hi, restore_ctx->rd->words_cur);

  const u128 from = MIN (skip, at);

  return from;
}

// Whether this run may start from the summary. Only a plain pcfg run has positions that are --skip's
// own: one that is a phase of another attack is seeked by that attack. lookup= walks the tables.

static bool omen_may_stub (const generic_global_ctx_t *global_ctx, const pcfg_global_t *pg)
{
  if (pg->cache_ok == false) return false;
  if (pg->lookup != NULL) return false;
  if (pg->acct_cnt > 0) return false;
  if (global_ctx->cache_dir == NULL) return false;
  if (pg->hcctx == NULL) return false;

  const user_options_t *user_options = pg->hcctx->user_options;

  if (user_options == NULL) return false;
  if (user_options->skip == 0) return false;
  if (user_options->attack_mode != ATTACK_MODE_GENERIC) return false;

  const u32 typed = user_options->attack_mode_typed;

  const bool plain = (typed == ATTACK_MODE_PCFG) || (typed == ATTACK_MODE_GENERIC);

  return plain;
}

static void omen_roots_free (pcfg_global_t *pg)
{
  if (pg->omen_roots == NULL) return;

  roots_free (pg->omen_roots, pg->omen_nroots);

  hcfree (pg->omen_roots);

  pg->omen_roots  = NULL;
  pg->omen_nroots = 0;
}

// Reads the tables a stub left out. The order was laid out on the summary, so a model that does not
// come out the same is refused.

static bool omen_complete (generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const pcfg_root_t *roots)
{
  if (pg->omen_stub == false) return true;

  if (roots == NULL)
  {
    gerr (global_ctx, "pcfg: the OMEN tables are wanted and the ruleset is no longer open");

    return false;
  }

  for (u32 m = 0; m < pg->omen_cnt; m++)
  {
    pcfg_omen_t *om = &pg->omen[m];

    if (om->stub == false) continue;

    const pcfg_root_t *r = &roots[om->root];

    pcfg_omen_t full;

    memset (&full, 0, sizeof (full));

    const int rc = omen_load_one (global_ctx, pg, &full, r);

    if (rc == -1) return false;

    bool same = (rc == 0);

    if (same == true)
    {
      pcfg_omen_sum_t a;
      pcfg_omen_sum_t b;

      omen_sum_fill (om,    0, &a);
      omen_sum_fill (&full, 0, &b);

      same = (a.sum == b.sum);
    }

    if (same == false)
    {
      omen_free (&full);

      gerr (global_ctx, "%s: the OMEN summary in the cache does not describe this ruleset. Run it once with cache=0, or remove the .omen files", r->dir);

      return false;
    }

    full.root = om->root;

    omen_free (om);

    om[0] = full;
  }

  pg->omen_stub = false;

  omen_roots_free (pg);

  return true;
}

// Called once the order is laid out, with the levels --skip counts in. A run that starts where the last
// OMEN level ends, or behind it, keeps the stub.

static bool omen_settle (generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const pcfg_root_t *roots, const u32 *cost, const u128 *pref, const u32 cnt)
{
  if (pg->omen_stub == false) return true;

  u32  last = 0;
  bool any  = false;

  for (u32 i = 0; i < pg->omen_lvl_cnt; i++)
  {
    if (pg->omen_lvl[i].cnt == 0) continue;

    if (pg->omen_lvl[i].cost > last) last = pg->omen_lvl[i].cost;

    any = true;
  }

  // The escape comes last inside its level, so it ends where the level does.

  u128 end = 0;

  for (u32 li = 0; (li < cnt) && (any == true); li++)
  {
    if (cost[li] > last) break;

    end = pref[li + 1];
  }

  const u128 from = omen_from (pg);

  if (from < end)
  {
    const bool rc = omen_complete (global_ctx, pg, roots);

    return rc;
  }

  pg->start = from;

  omen_roots_free (pg);

  if ((global_ctx->quiet == false) && (any == true))
  {
    char end_buf[U128_DEC_SIZE];

    pmsg (pg, "pcfg: OMEN tables left out, the escape ends at position %s and this run starts behind it", u128_to_dec (end_buf, end));
  }

  return true;
}

static bool omen_load (generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const pcfg_root_t *roots, const u32 nroots)
{
  if (pg->omen_want == false)
  {
    if ((pg->m_lines > 0) && (global_ctx->quiet == false))
    {
      if (pg->mcss != NULL)
      {
        pmsg (pg, "pcfg: OMEN escape dropped, because %s %s holds the grammar and the escape has no terminals for it to hold. %.0f%% of the mass, set by coverage", filter_name (pg), filter_arg (pg), omen_mass_pct (roots, nroots));
      }
      else
      {
        pmsg (pg, "pcfg: OMEN escape dropped, omen=0. %.0f%% of the mass, set by coverage", omen_mass_pct (roots, nroots));
      }
    }

    return true;
  }

  pg->omen = (pcfg_omen_t *) hccalloc (nroots, sizeof (pcfg_omen_t));

  u32 with_dir = 0;

  const bool may_stub = omen_may_stub (global_ctx, pg);

  for (u32 i = 0; i < nroots; i++)
  {
    pcfg_omen_t *om = &pg->omen[pg->omen_cnt];

    const u64 key = (pg->cache_ok == true) ? omen_sum_key (pg, &roots[i]) : 0;

    if ((may_stub == false) || (omen_sum_load (global_ctx, pg, om, key) == false))
    {
      const int rc = omen_load_one (global_ctx, pg, om, &roots[i]);

      if (rc == -1) return false;

      if (rc == 1) continue;

      omen_sum_save (global_ctx, pg, &roots[i], om, key);
    }

    om->root = i;

    if (((om->drop_tr > 0) || (om->drop_ip > 0)) && (global_ctx->quiet == false))
    {
      pmsg (pg, "pcfg: OMEN escape gave up %u transitions and %u openings that span more than one byte, so that the %u to %u bytes this run was given is what it counts", om->drop_tr, om->drop_ip, pg->pwmin, pg->pwmax);
    }

    with_dir++;

    const double mass = omen_mass (&roots[i]) * roots[i].w;

    if (mass <= 0.0)
    {
      omen_free (om);

      memset (om, 0, sizeof (pcfg_omen_t));

      continue;
    }

    // From 0, for the same reason the count above does: a level the file names is a level to carry.

    for (u32 t = 0; t <= om->bmax; t++)
    {
      if (om->tcnt[t] == 0) continue;

      const double q = -log2 (mass * om->tprob[t]) * (double) pg->scale;

      // A cost below zero means mass * tprob came out above one, which a well formed ruleset cannot
      // produce: root_weights () normalises the weights and both files hold probabilities. Dropped,
      // the same way the two tests on the grammar side drop theirs.

      if (q < 0.0) continue;

      const u32 cost = (u32) (q + 0.5);

      if (cost > pg->costmax) continue;

      pcfg_omen_lvl_t *omen_lvl = (pcfg_omen_lvl_t *) hcrealloc (pg->omen_lvl, pg->omen_lvl_cnt * sizeof (pcfg_omen_lvl_t), (pg->omen_lvl_cnt + 1) * sizeof (pcfg_omen_lvl_t));

      if (omen_lvl == NULL)
      {
        omen_free (om);

        memset (om, 0, sizeof (pcfg_omen_t));

        gerr (global_ctx, "pcfg: out of memory building the OMEN levels");

        return false;
      }

      pg->omen_lvl = omen_lvl;

      pg->omen_lvl[pg->omen_lvl_cnt].mi   = pg->omen_cnt;
      pg->omen_lvl[pg->omen_lvl_cnt].lvl  = t;
      pg->omen_lvl[pg->omen_lvl_cnt].cost = cost;

      // What an OMEN level offers can exceed what the escape can number: one model here reports more
      // than 2^64 guesses at some levels, and the escape numbers the guesses of a level in a u64.
      //
      // You can only enumerate what you can number, so a level is capped here and the ladder goes on.
      // The cap is far beyond what a run exhausts.

      const u64 lvl_cnt = (om->tcnt[t] > PCFG_OMEN_LVL_MAX) ? PCFG_OMEN_LVL_MAX : om->tcnt[t];

      pg->omen_lvl[pg->omen_lvl_cnt].cnt  = lvl_cnt;

      pg->omen_lvl_cnt++;

      // What the order holds rather than what the model offers, which are the same number until a
      // level is capped. The figure this ends up in is reported, and --keyspace, --skip and --restore
      // count against what is enumerated, so reporting the model's own count would name guesses no
      // position reaches.

      pg->omen_keyspace = sat_add (pg->omen_keyspace, lvl_cnt);
    }

    pg->omen_bytes += om->bytes;

    if (om->stub == true) pg->omen_stub = true;

    pg->omen_cnt++;
  }

  if (global_ctx->quiet == true) return true;

  u32 ln_drop = 0;

  for (u32 i = 0; i < pg->omen_cnt; i++) ln_drop += pg->omen[i].ln_drop;

  if (ln_drop > 0)
  {
    pmsg (pg, "pcfg: OMEN escape held to %u-%u bytes, %u length%s left out", pg->pwmin, pg->pwmax, ln_drop, (ln_drop == 1) ? "" : "s");
  }

  if (pg->omen_lvl_cnt > 0)
  {
    // A saturated count is not a count. sat_add () stops at 2^64-2 and printing that reads as a
    // figure somebody could act on, when what it means is that the escape offers more guesses than
    // a u64 can number.

    char gs[64];

    if (pg->omen_keyspace >= (UINT64_MAX - 1)) snprintf (gs, sizeof (gs), "more guesses than 2^64 can number");
    else                                       snprintf (gs, sizeof (gs), "%" PRIu64 " guesses", pg->omen_keyspace);

    pmsg (pg, "pcfg: OMEN escape carried, %u level%s over %u model%s, %s, %" PRIu64 " MiB of tables",
      pg->omen_lvl_cnt, (pg->omen_lvl_cnt == 1) ? "" : "s",
      pg->omen_cnt,     (pg->omen_cnt == 1) ? "" : "s",
      gs, pg->omen_bytes / (1024 * 1024));

    return true;
  }

  if (pg->m_lines > 0)
  {
    if (with_dir == 0)
    {
      pmsg (pg, "pcfg: OMEN escape dropped, the ruleset has an M line but no Omen directory");
    }
    else if (ln_drop > 0)
    {
      pmsg (pg, "pcfg: OMEN escape dropped, no length it holds is one this attack takes");
    }
    else
    {
      pmsg (pg, "pcfg: OMEN escape dropped, no level of it lands at or below costmax");
    }
  }

  return true;
}

static u32 omen_live (const pcfg_omen_t *om, const pcfg_omen_walk_t *ow, const u32 p, const u32 from)
{
  const u32 c = ow->ctx[p];
  const u32 b = ow->bud[p];

  const u32 e1 = om->ctx_off[c + 1];

  const u64 *plane = om->w + ((size_t) ((ow->k - p - 1) * (om->bmax + 1))) * om->nctx;

  for (u32 e = from; e < e1; e++)
  {
    const u32 l = om->tr[e].lvl;

    if (l > b) break;

    if (plane[((size_t) (b - l) * om->nctx) + om->tr[e].dst] == 0) continue;

    return e;
  }

  return e1;
}

static void omen_take (const pcfg_omen_t *om, pcfg_omen_walk_t *ow, const u32 p, const u32 e)
{
  const pcfg_omen_tr_t *t = &om->tr[e];

  ow->ti[p] = e;

  const u32 at = ow->boff[p];

  memcpy (ow->buf + at, om->cbuf + t->coff, t->clen);

  ow->ctx [p + 1] = t->dst;
  ow->bud [p + 1] = ow->bud[p] - t->lvl;
  ow->boff[p + 1] = at + t->clen;
}

static bool omen_fill (const pcfg_omen_t *om, pcfg_omen_walk_t *ow, const u32 p)
{
  for (u32 q = p; q < ow->k; q++)
  {
    const u32 e = omen_live (om, ow, q, om->ctx_off[ow->ctx[q]]);

    // omen_live () answers with e1 where nothing live is left, and e1 is one past the context's own
    // range, which for the last context is one past om->tr itself. Taking it would read a transition
    // that belongs to another context, or none at all. So the caller goes back a position and takes
    // the next transition there, which is what the walk in inc_pcfg_omen.cl does at the same point.

    if (e >= om->ctx_off[ow->ctx[q] + 1]) return false;

    omen_take (om, ow, q, e);
  }

  ow->len = ow->boff[ow->k];

  return true;
}

static bool omen_seed (const pcfg_omen_t *om, pcfg_omen_walk_t *ow, const u32 ipi, const u32 b, u64 n)
{
  ow->ipi = ipi;

  memcpy (ow->buf, om->cbuf + om->ip_off[ipi], om->ip_len[ipi]);

  ow->ctx [0] = om->ip_ctx[ipi];
  ow->bud [0] = b;
  ow->boff[0] = om->ip_len[ipi];

  for (u32 p = 0; p < ow->k; p++)
  {
    const u32 c  = ow->ctx[p];
    const u32 bb = ow->bud[p];

    const u64 *plane = om->w + ((size_t) ((ow->k - p - 1) * (om->bmax + 1))) * om->nctx;

    const u32 e1 = om->ctx_off[c + 1];

    u32 e = om->ctx_off[c];

    for (; e < e1; e++)
    {
      const u32 l = om->tr[e].lvl;

      if (l > bb) break;

      const u64 w = plane[((size_t) (bb - l) * om->nctx) + om->tr[e].dst];

      if (w == 0) continue;
      if (n < w)  break;

      n -= w;
    }

    // As in omen_fill (): e1 is one past this context's range, and one past om->tr for the last of
    // them, so it is not a transition that can be taken.

    if (e >= e1) return false;

    omen_take (om, ow, p, e);
  }

  ow->len = ow->boff[ow->k];

  return true;
}

static bool omen_unrank (pcfg_global_t *pg, pcfg_thread_t *th, const u32 oi, u64 n)
{
  const pcfg_omen_lvl_t *ol = &pg->omen_lvl[oi];
  const pcfg_omen_t     *om = &pg->omen[ol->mi];

  if (om->stub == true) return false;

  const u32 t = ol->lvl;

  pcfg_omen_walk_t *ow = &th->om;

  for (u32 lni = 0; lni < om->ln_cnt; lni++)
  {
    const u32 lnl = om->ln_lvl[lni];
    const u32 k   = om->ln_k[lni];

    for (u32 l = 0; (l <= PCFG_OMEN_MAXLVL) && ((l + lnl) <= t); l++)
    {
      const u32 b = t - lnl - l;

      const u64 w = om->ipsum[(((size_t) (l * (om->kmax + 1) + k)) * (om->bmax + 1)) + b];

      if (w == 0) continue;

      if (n >= w) { n -= w; continue; }

      const u64 *plane = om->w + ((size_t) (k * (om->bmax + 1) + b)) * om->nctx;

      for (u32 i = om->ip_lvl_off[l]; i < om->ip_lvl_off[l + 1]; i++)
      {
        const u64 wi = plane[om->ip_ctx[i]];

        if (wi == 0) continue;

        if (n >= wi) { n -= wi; continue; }

        ow->oi  = oi;
        ow->lni = lni;
        ow->ipl = l;
        ow->k   = k;

        // What is left of the rank at the head of this opening. The walk does not need it, the device
        // does: a lane of an escape cell resumes from here instead of scanning the openings again.

        ow->ipn = n;

        return omen_seed (om, ow, i, b, n);
      }

      return false;
    }
  }

  return false;
}

static bool omen_next (const pcfg_global_t *pg, pcfg_thread_t *th)
{
  const pcfg_omen_lvl_t *ol = &pg->omen_lvl[th->om.oi];
  const pcfg_omen_t     *om = &pg->omen[ol->mi];

  pcfg_omen_walk_t *ow = &th->om;

  for (u32 p = ow->k; p > 0; p--)
  {
    const u32 q = p - 1;

    const u32 e = omen_live (om, ow, q, ow->ti[q] + 1);

    if (e >= om->ctx_off[ow->ctx[q] + 1]) continue;

    omen_take (om, ow, q, e);

    // A dead end behind this position is not the end of the walk: go back one and take the next
    // transition there instead.

    if (omen_fill (om, ow, q + 1) == false) continue;

    return true;
  }

  const u32 t = ol->lvl;

  u32 lni = ow->lni;
  u32 l   = ow->ipl;
  u32 i   = ow->ipi + 1;

  while (lni < om->ln_cnt)
  {
    const u32 lnl = om->ln_lvl[lni];
    const u32 k   = om->ln_k[lni];

    while ((l <= PCFG_OMEN_MAXLVL) && ((l + lnl) <= t))
    {
      const u32 b = t - lnl - l;

      const u64 *plane = om->w + ((size_t) (k * (om->bmax + 1) + b)) * om->nctx;

      while (i < om->ip_lvl_off[l + 1])
      {
        if (plane[om->ip_ctx[i]] > 0)
        {
          ow->lni = lni;
          ow->ipl = l;
          ow->k   = k;

          if (omen_seed (om, ow, i, b, 0) == true) return true;
        }

        i++;
      }

      l++;

      i = om->ip_lvl_off[l];
    }

    lni++;

    l = 0;
    i = om->ip_lvl_off[0];
  }

  return false;
}

// One level of the host index. A level is answered without looking at any other, so they are taken
// in parallel.

typedef struct
{
  pcfg_global_t *pg;

  hc_thread_mutex_t mux;

  u32 next;

} pcfg_idx_t;

static void idx_one (pcfg_global_t *pg, const u32 li)
{
  const u32 c = pg->lvl_cost[li];

  u32 n = 0;

  for (u32 i = 0; i < pg->structs_cnt; i++)
  {
    const pcfg_struct_t *s = &pg->structs[i];

    if ((c < s->cost) || (c > s->cmax)) continue;
    if (suf_at (s, c - s->cost) == 0)   continue;

    n++;
  }

  for (u32 i = 0; i < pg->omen_lvl_cnt; i++)
  {
    if (pg->omen_lvl[i].cost != c) continue;
    if (pg->omen_lvl[i].cnt == 0)  continue;

    n++;
  }

  pg->ls_struct[li] = (u32 *)  hcmalloc (n * sizeof (u32));
  pg->ls_pref[li]   = (u128 *) hcmalloc (n * sizeof (u128));
  pg->ls_cnt[li]    = n;

  u32  k   = 0;
  u128 acc = 0;

  for (u32 i = 0; i < pg->structs_cnt; i++)
  {
    const pcfg_struct_t *s = &pg->structs[i];

    if (c < s->cost || c > s->cmax) continue;

    const u128 w = suf_at (s, c - s->cost);

    if (w == 0) continue;

    pg->ls_struct[li][k] = i;
    pg->ls_pref[li][k]   = acc;

    acc = sat_add_u128 (acc, w);

    k++;
  }

  for (u32 i = 0; i < pg->omen_lvl_cnt; i++)
  {
    if (pg->omen_lvl[i].cost != c) continue;
    if (pg->omen_lvl[i].cnt == 0)  continue;

    pg->ls_struct[li][k] = pg->structs_cnt + i;
    pg->ls_pref[li][k]   = acc;

    acc = sat_add_u128 (acc, pg->omen_lvl[i].cnt);

    k++;
  }
}

#if defined (_WIN)
static HC_API_CALL DWORD idx_worker (void *arg)
#else
static HC_API_CALL void *idx_worker (void *arg)
#endif
{
  pcfg_idx_t *iw = (pcfg_idx_t *) arg;

  pcfg_global_t *pg = iw->pg;

  while (true)
  {
    hc_thread_mutex_lock (iw->mux);

    const u32 li = iw->next++;

    hc_thread_mutex_unlock (iw->mux);

    if (li >= pg->lvl_cnt) break;

    idx_one (pg, li);
  }

  return 0;
}

static void build_index (pcfg_global_t *pg)
{
  u32 cmax = 0;

  for (u32 i = 0; i < pg->structs_cnt; i++) if (pg->structs[i].cmax > cmax) cmax = pg->structs[i].cmax;

  for (u32 i = 0; i < pg->omen_lvl_cnt; i++) if (pg->omen_lvl[i].cost > cmax) cmax = pg->omen_lvl[i].cost;

  u128 *tot = (u128 *) hccalloc (cmax + 1, sizeof (u128));

  for (u32 i = 0; i < pg->structs_cnt; i++)
  {
    const pcfg_struct_t *s = &pg->structs[i];
    const u32 span = pg->costmax - s->cost + 1;

    for (u32 r = 0; r < span; r++)
    {
      const u128 v = suf_at (s, r);

      if (v == 0) continue;

      tot[s->cost + r] = sat_add_u128 (tot[s->cost + r], v);
    }
  }

  for (u32 i = 0; i < pg->omen_lvl_cnt; i++)
  {
    tot[pg->omen_lvl[i].cost] = sat_add_u128 (tot[pg->omen_lvl[i].cost], pg->omen_lvl[i].cnt);
  }

  pg->lvl_cnt = 0;

  {
    const u128 safe = PCFG_ORDER_MAX;

    u128 acc = 0;

    for (u32 c = 0; c <= cmax; c++)
    {
      if (tot[c] == 0) continue;

      // A position past a saturated total cannot be addressed, so nothing after this cost is
      // reachable. That is a bound rather than a fault, and lvl_stop carries the cost so the caller
      // can say so.

      if (tot[c] >= safe || acc > safe - tot[c])
      {
        pg->lvl_stop = c;

        break;
      }

      acc += tot[c];

      pg->lvl_cnt++;
    }
  }

  if (pg->lvl_cnt == 0) return;

  pg->lvl_cost  = (u32 *)   hcmalloc (pg->lvl_cnt * sizeof (u32));
  pg->lvl_pref  = (u128 *)  hcmalloc ((pg->lvl_cnt + 1) * sizeof (u128));
  pg->ls_struct = (u32 **)  hcmalloc (pg->lvl_cnt * sizeof (u32 *));
  pg->ls_pref   = (u128 **) hcmalloc (pg->lvl_cnt * sizeof (u128 *));
  pg->ls_cnt    = (u32 *)   hcmalloc (pg->lvl_cnt * sizeof (u32));

  u32  li  = 0;
  u128 run = 0;

  for (u32 c = 0; (c <= cmax) && (li < pg->lvl_cnt); c++)
  {
    if (tot[c] == 0) continue;

    pg->lvl_cost[li] = c;
    pg->lvl_pref[li] = run;

    run = sat_add_u128 (run, tot[c]);

    li++;
  }

  pg->lvl_pref[pg->lvl_cnt] = run;
  pg->keyspace = run;

  u32 nworker = pcfg_workers ();

  if (nworker > pg->lvl_cnt) nworker = pg->lvl_cnt;

  pcfg_idx_t iw;

  iw.pg   = pg;
  iw.next = 0;

  hc_thread_mutex_init (iw.mux);

  hc_thread_t worker[PCFG_BUILD_MAXW];

  u32 live = 0;

  for (u32 i = 0; i < nworker; i++)
  {
    if (hc_thread_create_ok (worker[live], idx_worker, &iw) == true) live++;
  }

  idx_worker (&iw);

  for (u32 i = 0; i < live; i++) hc_thread_join (worker[i]);

  hc_thread_mutex_delete (iw.mux);

  hcfree (tot);
}

// The rows below row zero, rebuilt only when the caller moves to a different structure. Positions
// within a structure are contiguous, so that is once per structure and not once per candidate.

// The ladder, given back. It is built from what the lists hold, so cutting them means building it
// again, and the second build has to start from nothing rather than on top of the first.

static void index_free (pcfg_global_t *pg)
{
  for (u32 i = 0; i < pg->lvl_cnt; i++)
  {
    if (pg->ls_struct != NULL) hcfree (pg->ls_struct[i]);
    if (pg->ls_pref   != NULL) hcfree (pg->ls_pref[i]);
  }

  hcfree (pg->lvl_cost);
  hcfree (pg->lvl_pref);
  hcfree (pg->ls_struct);
  hcfree (pg->ls_pref);
  hcfree (pg->ls_cnt);

  pg->lvl_cost  = NULL;
  pg->lvl_pref  = NULL;
  pg->ls_struct = NULL;
  pg->ls_pref   = NULL;
  pg->ls_cnt    = NULL;
  pg->lvl_cnt   = 0;
}

static const u128 *suf_rows (const pcfg_global_t *pg, u128 **scratch, u32 *scratch_cap, u32 *cached_si, const u32 si)
{
  const pcfg_struct_t *s = &pg->structs[si];

  const u32 span = pg->costmax - s->cost + 1;
  const u32 need = (s->nslot + 1) * span;

  if ((*cached_si == si) && (*scratch != NULL)) return *scratch;

  if (*scratch_cap < need)
  {
    hcfree (*scratch);

    *scratch = (u128 *) hcmalloc ((size_t) need * sizeof (u128));

    if (*scratch == NULL) { *scratch_cap = 0; *cached_si = 0xffffffff; return NULL; }

    *scratch_cap = need;
  }

  u128 *full = *scratch;

  memset (full, 0, (size_t) need * sizeof (u128));

  full[(size_t) s->nslot * span + 0] = 1;

  for (int j = (int) s->nslot - 1; j >= 0; j--)
  {
    const pcfg_tlist_t *t = &pg->lists[s->list[j]];

    u128 *dst = full + (size_t) j * span;
    u128 *src = full + (size_t) (j + 1) * span;

    for (u32 b = 0; b < t->nb; b++)
    {
      if (bucket_out (s, (u32) j, t, b) == true) continue;

      const u32 cb = t->b_cost[b];

      if (cb >= span) continue;

      for (u32 r = 0; r + cb < span; r++)
      {
        if (src[r] == 0) continue;

        dst[r + cb] = sat_add_u128 (dst[r + cb], sat_mul_u128 (t->b_cnt[b], src[r]));
      }
    }
  }

  *cached_si = si;

  return full;
}

static bool unrank (pcfg_global_t *pg, u128 n, pcfg_thread_t *th)
{
  if (n >= pg->keyspace) return false;

  u32 lo = 0;
  u32 hi = pg->lvl_cnt - 1;

  while (lo < hi)
  {
    const u32 mid = (lo + hi + 1) / 2;

    if (pg->lvl_pref[mid] <= n) lo = mid; else hi = mid - 1;
  }

  const u32 li = lo;
  const u32 c  = pg->lvl_cost[li];

  n -= pg->lvl_pref[li];

  const u32  *ss = pg->ls_struct[li];
  const u128 *sp = pg->ls_pref[li];

  lo = 0;
  hi = pg->ls_cnt[li] - 1;

  while (lo < hi)
  {
    const u32 mid = (lo + hi + 1) / 2;

    if (sp[mid] <= n) lo = mid; else hi = mid - 1;
  }

  const u32 si = ss[lo];

  n -= sp[lo];

  // What is left of n is a guess inside one OMEN level, and a level is capped far below what a u64
  // holds, see PCFG_OMEN_LVL_MAX.

  if (si >= pg->structs_cnt)
  {
    if (omen_unrank (pg, th, si - pg->structs_cnt, u128_lo (n)) == false) return false;

    th->cost  = c;
    th->omen  = true;
    th->valid = true;

    return true;
  }

  th->omen = false;

  pcfg_struct_t *s = &pg->structs[si];

  const u32 span = pg->costmax - s->cost + 1;

  const u128 *rows = suf_rows (pg, &th->sufrows, &th->sufrows_cap, &th->sufrows_si, si);

  if (rows == NULL) return false;

  u32 r = c - s->cost;

  for (u32 j = 0; j < s->nslot; j++)
  {
    const pcfg_tlist_t *t = &pg->lists[s->list[j]];
    const u128 *nxt = rows + (size_t) (j + 1) * span;

    bool placed = false;

    for (u32 b = 0; b < t->nb; b++)
    {
      if (bucket_out (s, j, t, b) == true) continue;

      const u32 cb = t->b_cost[b];

      if (cb > r) continue;

      const u128 w = nxt[r - cb];

      if (w == 0) continue;

      const u128 blk = sat_mul_u128 (t->b_cnt[b], w);

      if (n < blk)
      {
        th->idx[j] = t->b_start[b] + (u32) (n / w);

        n = n % w;
        r = r - cb;

        th->inner     = j;
        th->inner_end = t->b_start[b] + t->b_cnt[b];

        placed = true;

        break;
      }

      n -= blk;
    }

    if (placed == false) return false;
  }

  th->si    = si;
  th->cost  = c;
  th->valid = true;

  return true;
}

// The seat a cost takes in the level index, or -1 when build_index () never made that level: either
// nothing in the grammar lands on it, or it sits past the point the build truncated at. Same search
// as the one unrank () opens with (3288-3296), only asking for an exact cost instead of the level a
// position falls in.

static int level_of (const pcfg_global_t *pg, const u32 c)
{
  if (pg->lvl_cnt == 0) return -1;

  u32 lo = 0;
  u32 hi = pg->lvl_cnt - 1;

  while (lo < hi)
  {
    const u32 mid = (lo + hi + 1) / 2;

    if (pg->lvl_cost[mid] <= c) lo = mid; else hi = mid - 1;
  }

  if (pg->lvl_cost[lo] != c) return -1;

  return (int) lo;
}

// The seat a member takes inside one level, or -1 when it takes none. A structure is named by its
// own index and an OMEN level by structs_cnt + its index, which is how build_index () writes them
// (3247-3272), and ls_struct is ascending in that name, so the search is the same shape as the
// second one in unrank () (3303-3312).

static int level_seat (const pcfg_global_t *pg, const u32 li, const u32 id)
{
  const u32 *ss = pg->ls_struct[li];

  u32 lo = 0;
  u32 hi = pg->ls_cnt[li] - 1;

  while (lo < hi)
  {
    const u32 mid = (lo + hi + 1) / 2;

    if (ss[mid] <= id) lo = mid; else hi = mid - 1;
  }

  if (ss[lo] != id) return -1;

  return (int) lo;
}

// The bucket that holds one entry of a terminal list. tlist_build () cuts the list into buckets that
// tile it end to end (1578-1594), so b_start is ascending and a search over it names the bucket. The
// per entry cost array does not survive the build, it is freed at 1607, so this is also the only way
// back to what an entry costs.

static u32 tlist_bucket_of (const pcfg_tlist_t *t, const u32 i)
{
  u32 lo = 0;
  u32 hi = t->nb - 1;

  while (lo < hi)
  {
    const u32 mid = (lo + hi + 1) / 2;

    if (t->b_start[mid] <= i) lo = mid; else hi = mid - 1;
  }

  return lo;
}

// The exact inverse of unrank (): hand it a structure and the entry each of its slots picked, and it
// hands back the position that unrank () turns back into that same pick. It walks the same tables in
// the same order and simply adds up what unrank () would have stepped over.
//
// The per slot part keeps unrank ()'s bucket loop rather than reducing to a sum over costs. The
// reduction is sound, every entry of a cost run shares its cost and therefore its weight and b_start
// is absolute, so how the run is cut cannot move a rank. But it would need a per cost histogram of
// the list, and that table does not exist here: tlist_build () frees the per entry costs at 1607 and
// leaves only the buckets. Walking the buckets reads what is actually stored, and it stays mirrored
// for free when PCFG_BUCKETCAP, PCFG_LENSPLIT or tlist_split_bylen () re-cut them.
//
// out_cost is written as soon as the cost is known, including on the two failure paths that have one
// to report, so a caller can tell "costs too much" from "not in this grammar at all".

static bool pcfg_rank (const pcfg_global_t *pg, const u32 si, const u32 *idx, u128 *out_pos, u32 *out_cost)
{
  if (si >= pg->structs_cnt) return false;

  const pcfg_struct_t *s = &pg->structs[si];

  u64 c = s->cost;

  for (u32 j = 0; j < s->nslot; j++)
  {
    const pcfg_tlist_t *t = &pg->lists[s->list[j]];

    if (idx[j] >= t->cnt) return false;

    c += t->b_cost[tlist_bucket_of (t, idx[j])];
  }

  if (out_cost != NULL) *out_cost = (u32) c;

  if (c > pg->costmax) return false;

  const int li = level_of (pg, (u32) c);

  if (li == -1) return false;

  const int seat = level_seat (pg, (u32) li, si);

  if (seat == -1) return false;

  u128 n = sat_add_u128 (pg->lvl_pref[li], pg->ls_pref[li][seat]);

  const u32 span = pg->costmax - s->cost + 1;

  u32 r = (u32) c - s->cost;

  // Not the hot path: this runs on resume, not per candidate.

  u128 *scratch = NULL;
  u32   cap     = 0;
  u32   cached  = 0xffffffff;

  const u128 *rows = suf_rows (pg, &scratch, &cap, &cached, si);

  if (rows == NULL) { hcfree (scratch); return false; }

  for (u32 j = 0; j < s->nslot; j++)
  {
    const pcfg_tlist_t *t = &pg->lists[s->list[j]];
    const u128 *nxt = rows + (size_t) (j + 1) * span;

    const u32 hit = tlist_bucket_of (t, idx[j]);
    const u32 cb  = t->b_cost[hit];

    if (cb > r) { hcfree (scratch); return false; }

    // The candidate sits in a bucket this run does not enumerate, so it has no position in it.

    if (bucket_out (s, j, t, hit) == true) { hcfree (scratch); return false; }

    const u128 w = nxt[r - cb];

    if (w == 0) { hcfree (scratch); return false; }

    for (u32 b = 0; b < hit; b++)
    {
      if (bucket_out (s, j, t, b) == true) continue;

      const u32 cbb = t->b_cost[b];

      if (cbb > r) continue;

      const u128 wb = nxt[r - cbb];

      if (wb == 0) continue;

      n = sat_add_u128 (n, sat_mul_u128 (t->b_cnt[b], wb));
    }

    n = sat_add_u128 (n, sat_mul_u128 (idx[j] - t->b_start[hit], w));

    r = r - cb;
  }

  if (r != 0) { hcfree (scratch); return false; }

  if (n >= pg->keyspace) { hcfree (scratch); return false; }

  *out_pos = n;

  hcfree (scratch);

  return true;
}

static int assemble (pcfg_global_t *pg, const pcfg_thread_t *th, u8 *out, const int out_size)
{

  if (th->omen == true)
  {
    const int len  = (int) th->om.len;
    const int room = (len < out_size) ? len : out_size;

    memcpy (out, th->om.buf, (size_t) room);

    return len;
  }

  const pcfg_struct_t *s = &pg->structs[th->si];

  int pos = 0;
  int last_off = 0;
  int last_len = 0;

  // The hint the slot before this one wrote, in both cases. A hint has no stored uppercase image
  // because it is not stored at all, so the mask that follows it reads these instead of the list's
  // ubuf. Only the most recent one is needed: a mask always sits immediately behind its own token.

  u8 hint_lo[PCFG_HINT_LEN_MAX];
  u8 hint_up[PCFG_HINT_LEN_MAX];

  bool last_hint = false;

  // Whether hint_up has been filled for the hint sitting in hint_lo.
  //
  // Building it is the most expensive thing in this function: it decodes UTF-8 and binary searches a
  // table of case ranges for every character of the word. Most candidates never need it, because the
  // cheapest capitalization mask leaves the word alone and that mask carries 88 per cent of its list's
  // probability. So it is built where the first upper case byte is actually wanted rather than ahead of
  // a mask that turns out not to want one. Measured on 20000 accounts with ordinary names, 5.5 MH/s
  // against 15.8.

  bool hint_up_ready = false;

  // Whether the hint sitting in hint_lo arrived as UTF-8. Taken from the word before it was
  // lowered, because pcfg_byte_lower () moves 0xC0-0xDE to 0xE0-0xFE and the lowered form can
  // answer the other way.

  bool hint_wide = false;

  for (u32 j = 0; j < s->nslot; j++)
  {
    const pcfg_tlist_t *t = &pg->lists[s->list[j]];
    const u32 i = th->idx[j];

    if (i >= t->cnt) return GENERIC_RC_ERROR;

    const u8 *v = t->buf + t->off[i];
    int l = (int) (t->off[i + 1] - t->off[i]);

    // A hint list holds one placeholder byte per word and the words themselves live beside it, so the
    // digit the odometer turned is an index into those rather than an offset into the list buffer.

    const bool is_hint = (t->ty == 'H') && (s->kind[j] == PCFG_SLOT_TERM);

    if (is_hint == true)
    {
      if ((th->hint_cnt == 0) || (th->hint == NULL)) return GENERIC_RC_ERROR;

      // The digit wraps, because the list is the same width for every account and an account is not
      // obliged to have that many words. See the comment on the hint field.

      const u32 h = hint_word_of (t, i) % th->hint_cnt;

      const u32 hl = (th->hint[h].len < PCFG_HINT_LEN_MAX) ? th->hint[h].len : PCFG_HINT_LEN_MAX;

      // A word that carries its own case is written as it stands. hint_expand () already applied the
      // masks, and lowering it here would undo that and hand the run the same form three times.
      //
      // A word that does not is lowered, because that is what the model means by a terminal, and the
      // mask slot behind it is what puts the case back.

      if (pg->hint_cased == true)
      {
        v = th->hint[h].buf;
      }
      else
      {
        hint_wide = pcfg_is_utf8 (th->hint[h].buf, hl);

        pcfg_lower_word (hint_lo, th->hint[h].buf, hl);

        hint_up_ready = false;

        v = hint_lo;
      }

      l = (int) hl;
    }

    if (s->kind[j] == PCFG_SLOT_TERM)
    {

      if (pos < out_size)
      {
        const int room = out_size - pos;
        const int cp   = (l < room) ? l : room;

        memcpy (out + pos, v, cp);
      }

      last_off = pos;
      last_len = l;

      last_hint = is_hint;

      pos += l;
    }
    else
    {

      const pcfg_tlist_t *ta = &pg->lists[s->list[j - 1]];

      const u8 *up = (last_hint == true) ? hint_up : ((ta->ubuf != NULL) ? (ta->ubuf + ta->off[th->idx[j - 1]]) : NULL);

      // The mask has one position per character and the terminal is that same word, so the two
      // lengths say what a character is here without anything having to declare it: equal means one
      // byte per character, and the continuation walk below must not run. A latin-1 or cp1252 list
      // carries letters in 0x80-0xBF, which look exactly like UTF-8 continuation bytes, and swallowing
      // one of those slides every remaining mask position one character to the right.

      // A hint token is not a list entry: its mask comes from a one-entry list that holds masks of
      // every width, so the two lengths say nothing about it. Its own bytes do, which is the test
      // hint_mask_apply () and hint_expand () make. I could not build a case where taking the list
      // rule here produces a wrong candidate - the two readings coincide wherever the uppercase
      // image has nothing different to write - but the three copies of this rule should not
      // disagree on what a character is.

      const bool wide = (last_hint == true) ? hint_wide
                                            : (last_len != l);

      int ci = 0;
      int at = 0;

      while ((at < last_len) && (ci < l))
      {
        const bool hit = (v[ci] == 'U') && (up != NULL);

        if ((last_off + at) >= out_size) break;

        if ((hit == true) && (last_hint == true) && (hint_up_ready == false))
        {
          pcfg_upper_image (hint_up, hint_lo, (u32) last_len, wide);

          hint_up_ready = true;
        }

        if (hit == true) out[last_off + at] = up[at];

        at++;

        while ((wide == true) && (at < last_len))
        {
          if ((last_off + at) >= out_size) break;

          if ((out[last_off + at] & 0xc0) != 0x80) break;

          if (hit == true) out[last_off + at] = up[at];

          at++;
        }

        ci++;
      }
    }
  }

  return pos;
}

// ---------------------------------------------------------------------------------------------
// pcfg_parse (): a password back into every derivation that produces it.
//
// The inverse of assemble () at 3387. A structure is a fixed sequence of slots, so the walk is the
// same walk with the candidate chosen by the password instead of by a rank: each slot eats a piece
// of the password, and a slot that cannot eat one backtracks into the slot before it. What comes
// out is a (structure, slot index tuple) for every derivation, which is exactly what rank_of ()
// wants; a password can be reached by several structures ("password" is A8 and also A4A4), and they
// do not rank the same, so the caller takes the lowest.
//
// The OMEN escape is not searched here. It does not go through a structure at all, so it is asked
// separately, the way omen_unrank () at 3027 sits beside unrank ().
// ---------------------------------------------------------------------------------------------

static u32 pcfg_utf8_len (const u8 *s, const u32 len)
{
  u32 at = 0;
  u32 n  = 0;

  while (at < len)
  {
    u32 cp = 0;

    at += pcfg_utf8_get (s + at, len - at, &cp);

    n++;
  }

  return n;
}

// How many bytes the next nchar characters take, or 0xffffffff when the string runs out first. A
// non flat token's length is a count of characters, not of bytes, so every slot that is pinned by
// the structure measures its piece of the password with this.

static u32 pcfg_utf8_span (const u8 *s, const u32 len, const u32 nchar)
{
  u32 at = 0;

  for (u32 i = 0; i < nchar; i++)
  {
    if (at >= len) return 0xffffffff;

    u32 cp = 0;

    at += pcfg_utf8_get (s + at, len - at, &cp);
  }

  return at;
}

// The value -> index direction of a terminal list. A list is ordered by cost and not by value, so a
// lookup needs a table of its own. It is built for a list the first time a slot asks one of it and
// dropped when the lookup is over. Open addressing with a linear probe, the same shape as
// merge_rehash () at 1093, except that every entry takes a seat rather than every distinct value,
// so a key that several entries share is walked by probing on from the first hit.
//
// An alpha list carries the uppercase image of each entry in ubuf (tlist_build (), 1612, fed by the
// want_upper that list_get () at 1765 only passes for 'A'), and the mask slot that follows picks per
// character which of the two is shown. So an alpha list is keyed on its upper image and asked with
// the upper image of the segment: that finds every entry the mask could still reach, and
// mask_match () then decides whether it really does.

typedef struct
{
  u32 *seat;
  u32  mask;
  bool built;

} pcfg_vidx_t;

static const u8 *tlist_key (const pcfg_tlist_t *t, const u32 i)
{
  const u8 *b = (t->ubuf != NULL) ? t->ubuf : t->buf;

  return b + t->off[i];
}

static void vidx_build (pcfg_vidx_t *v, const pcfg_tlist_t *t)
{
  if (v->built == true) return;

  u32 cap = 64;

  while ((u64) cap < ((u64) t->cnt * 2)) cap *= 2;

  v->seat = (u32 *) hccalloc (cap, sizeof (u32));
  v->mask = cap - 1;

  for (u32 i = 0; i < t->cnt; i++)
  {
    const u64 h = merge_hash (tlist_key (t, i), t->off[i + 1] - t->off[i]);

    u32 at = (u32) (h & v->mask);

    while (v->seat[at] != 0) at = (at + 1) & v->mask;

    v->seat[at] = i + 1;
  }

  v->built = true;
}

// The next entry carrying this key, at[0] being the probe the caller stopped at. Entries come out in
// probe order and not in index order, which costs nothing: the caller keeps every hit and ranks them
// all.

static u32 vidx_next (const pcfg_vidx_t *v, const pcfg_tlist_t *t, const u8 *key, const u32 key_len, u32 *at)
{
  while (v->seat[at[0]] != 0)
  {
    const u32 i = v->seat[at[0]] - 1;

    at[0] = (at[0] + 1) & v->mask;

    if ((t->off[i + 1] - t->off[i]) != key_len) continue;

    if (memcmp (tlist_key (t, i), key, key_len) == 0) return i;
  }

  return 0xffffffff;
}

// Does entry mi of the mask list turn entry wi of the alpha list into seg? This is the else branch of
// assemble () at 3434 run forward and compared instead of written, so it inherits all of it: a
// character is a lead byte and the continuation bytes behind it, 'U' takes the byte from the upper
// image and anything else leaves it alone, and a mask that runs out before the word does leaves the
// rest of the word as it is.
//
// Asking the list this way instead of building the masks and looking them up is what keeps a long
// alpha token cheap: a segment whose characters are each uppercase and lowercase at once has 2^n
// masks, and the mask list is the smallest list in the ruleset.

static bool mask_match (const pcfg_tlist_t *ta, const u32 wi, const pcfg_tlist_t *tc, const u32 mi, const u8 *seg)
{
  const u8 *v  = ta->buf + ta->off[wi];
  const u8 *up = (ta->ubuf != NULL) ? (ta->ubuf + ta->off[wi]) : NULL;

  const u32 vlen = ta->off[wi + 1] - ta->off[wi];

  const u8 *m = tc->buf + tc->off[mi];

  const u32 mlen = tc->off[mi + 1] - tc->off[mi];

  // The same test assemble () makes, and it has to be the same: this decides whether a password is
  // derivable, so a walk that disagrees with the one that builds candidates reports a password the
  // run does emit as not derivable at all.

  const bool wide = (vlen != mlen);

  u32 ci = 0;
  u32 at = 0;

  while ((at < vlen) && (ci < mlen))
  {
    const bool hit = (m[ci] == 'U') && (up != NULL);

    const u8 *src = (hit == true) ? up : v;

    if (seg[at] != src[at]) return false;

    at++;

    while ((wide == true) && (at < vlen))
    {
      if ((v[at] & 0xc0) != 0x80) break;

      if (seg[at] != src[at]) return false;

      at++;
    }

    ci++;
  }

  while (at < vlen)
  {
    if (seg[at] != v[at]) return false;

    at++;
  }

  return true;
}

static u32 pcfg_parse (pcfg_global_t *pg, const u8 *pw, const u32 pw_len, u32 *out_si, u32 (*out_idx)[PCFG_MAXSLOT], const u32 max_hits)
{
  if (max_hits == 0) return 0;

  const u32 pw_chars = pcfg_utf8_len (pw, pw_len);

  pcfg_vidx_t *vidx = (pcfg_vidx_t *) hccalloc (pg->lists_cnt, sizeof (pcfg_vidx_t));

  u8 *key = (u8 *) hcmalloc (pw_len + 1);

  u32 spos[PCFG_MAXSLOT + 1];
  u32 cur [PCFG_MAXSLOT + 1];
  u32 idx [PCFG_MAXSLOT];

  u32 hits = 0;

  for (u32 si = 0; si < pg->structs_cnt; si++)
  {
    const pcfg_struct_t *s = &pg->structs[si];

    // A structure with no flat token pins the length of what it produces, so only the ones that come
    // out at exactly this many characters are worth walking. A flat token's own length is not in the
    // structure, so those are walked whenever the pinned part alone is not already too long.

    bool flat = false;

    for (u32 j = 0; j < s->nslot; j++)
    {
      if (s->kind[j] != PCFG_SLOT_TERM) continue;

      if (s->tlen[j] == 0) flat = true;
    }

    if (flat == false)
    {
      if (s->total_len != pw_chars) continue;
    }
    else
    {
      if (s->total_len > pw_chars) continue;
    }

    spos[0] = 0;
    cur[0]  = 0xffffffff;

    u32 j = 0;

    while (true)
    {
      if (j == s->nslot)
      {
        if (spos[j] == pw_len)
        {
          out_si[hits] = si;

          for (u32 k = 0; k < s->nslot; k++) out_idx[hits][k] = idx[k];

          hits++;
        }

        if (hits == max_hits) break;

        if (j == 0) break;

        j--;

        continue;
      }

      const pcfg_tlist_t *t = &pg->lists[s->list[j]];

      bool got = false;

      if (s->kind[j] == PCFG_SLOT_MASK)
      {
        // The mask eats nothing of its own. It decides the case of the word the slot before it put
        // down, so every mask that reproduces that piece of the password is a candidate, and they do
        // not rank the same.

        const pcfg_tlist_t *ta = &pg->lists[s->list[j - 1]];

        u32 i = (cur[j] == 0xffffffff) ? 0 : cur[j];

        while (i < t->cnt)
        {
          if (mask_match (ta, idx[j - 1], t, i, pw + spos[j - 1]) == true) break;

          i++;
        }

        if (i < t->cnt)
        {
          idx[j]      = i;
          cur[j]      = i + 1;
          spos[j + 1] = spos[j];

          got = true;
        }
      }
      else if (s->tlen[j] == 0)
      {
        // A flat token's entries vary in length, so the structure does not say how much of the
        // password this slot takes and every entry that prefixes the rest has to be tried. X and Y
        // are the small lists in a ruleset, so this stays a scan. It also keeps the candidates in
        // list order, which is the order they rank in.

        const u32 room = pw_len - spos[j];

        // A hint list's own buffer is one placeholder byte an entry, because the words are not in the
        // ruleset. A named set sits beside it in the order the entries are in, so entry i is hint i and
        // the scan reads its bytes from there. Everything after this point is the same either way.
        //
        // An account's words are not known here at all, so a hint list they fill cannot be walked and
        // the placeholder is what the scan sees. That is why --lookup answers for a named set only.

        const bool hint = (t->ty == 'H') && (pg->hint_cased == true);

        u32 i = (cur[j] == 0xffffffff) ? 0 : cur[j];

        u32 hit_len = 0;

        while (i < t->cnt)
        {
          const u8 *e = (hint == true) ? pg->hw[hint_word_of (t, i)].buf : (t->buf + t->off[i]);
          const u32 l = (hint == true) ? pg->hw[hint_word_of (t, i)].len : (t->off[i + 1] - t->off[i]);

          if ((l <= room) && (memcmp (e, pw + spos[j], l) == 0)) { hit_len = l; break; }

          i++;
        }

        if (i < t->cnt)
        {
          idx[j]      = i;
          cur[j]      = i + 1;
          spos[j + 1] = spos[j] + hit_len;

          got = true;
        }
      }
      else
      {
        const u32 span = pcfg_utf8_span (pw + spos[j], pw_len - spos[j], s->tlen[j]);

        if (span != 0xffffffff)
        {
          pcfg_vidx_t *v = &vidx[s->list[j]];

          vidx_build (v, t);

          if (t->ubuf != NULL)
          {
            pcfg_upper_image (key, pw + spos[j], span, (span != t->ln));
          }
          else
          {
            memcpy (key, pw + spos[j], span);
          }

          u32 at = cur[j];

          if (at == 0xffffffff) at = (u32) (merge_hash (key, span) & v->mask);

          const u32 i = vidx_next (v, t, key, span, &at);

          if (i != 0xffffffff)
          {
            idx[j]      = i;
            cur[j]      = at;
            spos[j + 1] = spos[j] + span;

            got = true;
          }
        }
      }

      if (got == false)
      {
        if (j == 0) break;

        j--;

        continue;
      }

      j++;

      cur[j] = 0xffffffff;
    }

    if (hits == max_hits) break;
  }

  for (u32 i = 0; i < pg->lists_cnt; i++) hcfree (vidx[i].seat);

  hcfree (vidx);
  hcfree (key);

  return hits;
}

// Where an OMEN level sits in the global candidate order. build_index () already laid the answer
// out: inside a cost level it appends every structure that reaches the cost and then every OMEN
// level with that cost, storing an OMEN level as structs_cnt + oi and its exclusive prefix sum
// alongside. So the base is a lookup, not a second summation. Mirrors build_index () 3234-3271.
// A cost that build_index () truncated away has no level here and the guess is never enumerated.

static bool pcfg_omen_base (const pcfg_global_t *pg, const u32 oi, u128 *out_base)
{
  if (pg->lvl_cnt == 0) return false;

  const u32 cost = pg->omen_lvl[oi].cost;

  for (u32 li = 0; li < pg->lvl_cnt; li++)
  {
    if (pg->lvl_cost[li] < cost) continue;
    if (pg->lvl_cost[li] > cost) break;

    for (u32 k = 0; k < pg->ls_cnt[li]; k++)
    {
      if (pg->ls_struct[li][k] != (pg->structs_cnt + oi)) continue;

      *out_base = sat_add_u128 (pg->lvl_pref[li], pg->ls_pref[li][k]);

      return true;
    }

    return false;
  }

  return false;
}

// The index this guess carries inside its own OMEN level: everything omen_unrank () would have
// skipped on the way to it. The three loops line up one for one with omen_unrank () 3027 - the
// (length entry, ip level) loop over ipsum, the IP loop over the w plane, and then, per position,
// the transition loop that omen_seed () 2986 walks. A cell the enumeration skips because its count
// is zero is skipped here too, before the target test, or the sums would not agree.

static bool pcfg_omen_index (const pcfg_omen_t *om, const u32 t, const pcfg_omen_walk_t *ow, u64 *out_idx)
{
  const u32 k   = ow->k;
  const u32 lnl = om->ln_lvl[ow->lni];
  const u32 l   = ow->ipl;

  u64 idx = 0;

  bool found = false;

  for (u32 lni = 0; (lni < om->ln_cnt) && (found == false); lni++)
  {
    const u32 lnl2 = om->ln_lvl[lni];
    const u32 k2   = om->ln_k[lni];

    for (u32 l2 = 0; (l2 <= PCFG_OMEN_MAXLVL) && ((l2 + lnl2) <= t); l2++)
    {
      const u32 b2 = t - lnl2 - l2;

      const u64 w = om->ipsum[(((size_t) (l2 * (om->kmax + 1) + k2)) * (om->bmax + 1)) + b2];

      if (w == 0) continue;

      if ((lni == ow->lni) && (l2 == l)) { found = true; break; }

      idx = sat_add (idx, w);
    }
  }

  if (found == false) return false;

  const u32 b = t - lnl - l;

  {
    const u64 *plane = om->w + ((size_t) (k * (om->bmax + 1) + b)) * om->nctx;

    bool hit = false;

    for (u32 i = om->ip_lvl_off[l]; i < om->ip_lvl_off[l + 1]; i++)
    {
      const u64 wi = plane[om->ip_ctx[i]];

      if (wi == 0) continue;

      if (i == ow->ipi) { hit = true; break; }

      idx = sat_add (idx, wi);
    }

    if (hit == false) return false;
  }

  for (u32 p = 0; p < k; p++)
  {
    const u32 c  = ow->ctx[p];
    const u32 bb = ow->bud[p];

    const u64 *plane = om->w + ((size_t) ((k - p - 1) * (om->bmax + 1))) * om->nctx;

    const u32 e1 = om->ctx_off[c + 1];

    bool hit = false;

    for (u32 e = om->ctx_off[c]; e < e1; e++)
    {
      const u32 lv = om->tr[e].lvl;

      if (lv > bb) break;

      const u64 w = plane[((size_t) (bb - lv) * om->nctx) + om->tr[e].dst];

      if (w == 0) continue;

      if (e == ow->ti[p]) { hit = true; break; }

      idx = sat_add (idx, w);
    }

    if (hit == false) return false;
  }

  *out_idx = idx;

  return true;
}

// One pass of omen_seed () 2986 read backwards: instead of picking a transition by rank, take the
// one whose characters are the next characters of the password. The first match wins, which is what
// the forward walk would have reached first as well.

static bool pcfg_omen_tail (const pcfg_omen_t *om, const u8 *pw, const u32 *off, const u32 k, pcfg_omen_walk_t *ow, u32 *out_spent)
{
  u32 spent = 0;

  for (u32 p = 0; p < k; p++)
  {
    const u32 c = ow->ctx[p];

    const u8 *ch  = pw + off[om->clen + p];
    const u32 len = off[om->clen + p + 1] - off[om->clen + p];

    const u32 e1 = om->ctx_off[c + 1];

    u32 e = om->ctx_off[c];

    for (; e < e1; e++)
    {
      if (om->tr[e].clen != len) continue;

      if (memcmp (om->cbuf + om->tr[e].coff, ch, len) == 0) break;
    }

    if (e == e1) return false;

    ow->ti [p]     = e;
    ow->ctx[p + 1] = om->tr[e].dst;

    spent += om->tr[e].lvl;

    if (spent > om->bmax) return false;
  }

  *out_spent = spent;

  return true;
}

// Can the Markov escape produce this password, and where. The password is split into characters the
// way omen_split () 2235 splits a gram, the character count fixes k and with it the length entry,
// every IP entry whose bytes are the first clen characters is a possible start, and the rest of the
// password has to be a run of transitions out of it. The total level is the length level plus the
// IP level plus every transition's level, which is the OMEN level that carries the guess.
//
// A model can reach the same password from more than one IP entry, and two models can both reach
// it, so every hit is priced and the earliest one wins. On success out_oi is the omen_lvl entry
// (its lvl and cost describe the hit), out_idx the index inside that level, out_pos the global
// candidate position.
//
// The walk is the same on both engines, because a guess of the escape is the same guess whichever one
// spells it. Only where the answer sits in the order differs, which pcfg_rank_unit_omen () answers for
// the device engine.

static bool pcfg_omen_lookup (const pcfg_global_t *pg, const u8 *pw, const u32 pw_len, u32 *out_oi, u64 *out_idx, u128 *out_pos)
{
  if (pg->omen_lvl_cnt == 0)      return false;
  if (pw_len > PCFG_OMEN_MAXBYTE) return false;

  u32 off[PCFG_OMEN_MAXK + PCFG_OMEN_MAXNGRAM + 1];

  pcfg_omen_walk_t ow;

  bool have = false;

  u32  best_oi  = 0;
  u64  best_idx = 0;
  u128 best_pos = 0;

  for (u32 mi = 0; mi < pg->omen_cnt; mi++)
  {
    const pcfg_omen_t *om = &pg->omen[mi];

    if (om->nctx == 0) continue;

    const u32 nchars = omen_split (om->utf8, pw, pw_len, off, PCFG_OMEN_MAXK + om->clen);

    if (nchars <= om->clen) continue;

    const u32 k = nchars - om->clen;

    if (k > om->kmax) continue;

    u32 lni = om->ln_cnt;

    for (u32 n = 0; n < om->ln_cnt; n++)
    {
      if (om->ln_k[n] != k) continue;

      lni = n;

      break;
    }

    if (lni == om->ln_cnt) continue;

    const u32 lnl  = om->ln_lvl[lni];
    const u32 plen = off[om->clen];

    for (u32 l = 0; l <= PCFG_OMEN_MAXLVL; l++)
    {
      for (u32 i = om->ip_lvl_off[l]; i < om->ip_lvl_off[l + 1]; i++)
      {
        if (om->ip_len[i] != plen) continue;

        if (memcmp (om->cbuf + om->ip_off[i], pw, plen) != 0) continue;

        ow.lni    = lni;
        ow.ipl    = l;
        ow.ipi    = i;
        ow.k      = k;
        ow.ctx[0] = om->ip_ctx[i];

        u32 spent = 0;

        if (pcfg_omen_tail (om, pw, off, k, &ow, &spent) == false) continue;

        const u32 t = lnl + l + spent;

        if (t > om->bmax) continue;

        // The budget the forward walk would have started with is exactly what the transitions
        // spend, so the descent omen_take () 2964 does can be replayed here.

        ow.bud[0] = spent;

        for (u32 p = 0; p < k; p++) ow.bud[p + 1] = ow.bud[p] - om->tr[ow.ti[p]].lvl;

        u32 oj = pg->omen_lvl_cnt;

        for (u32 j = 0; j < pg->omen_lvl_cnt; j++)
        {
          if (pg->omen_lvl[j].mi  != mi) continue;
          if (pg->omen_lvl[j].lvl != t)  continue;
          if (pg->omen_lvl[j].cnt == 0)  continue;

          oj = j;

          break;
        }

        if (oj == pg->omen_lvl_cnt) continue;

        u64 idx = 0;

        if (pcfg_omen_index (om, t, &ow, &idx) == false) continue;

        u128 base = 0;

        if (pcfg_omen_base (pg, oj, &base) == false) continue;

        const u128 at = sat_add_u128 (base, idx);

        if ((have == false) || (at < best_pos))
        {
          have = true;

          best_oi  = oj;
          best_idx = idx;
          best_pos = at;
        }
      }
    }
  }

  if (have == false) return false;

  *out_oi  = best_oi;
  *out_idx = best_idx;
  *out_pos = best_pos;

  return true;
}

static void slot_geometry (const pcfg_global_t *pg, const pcfg_thread_t *th, const pcfg_struct_t *s, u32 *off, u32 *wid)
{
  const u32 *idx = th->idx;

  u32 pos = 0;

  u32 last_off = 0;
  u32 last_len = 0;

  for (u32 j = 0; j < s->nslot; j++)
  {
    const pcfg_tlist_t *t = &pg->lists[s->list[j]];

    const u32 i = idx[j];

    // A hint list's entries are one placeholder byte each, so its own length is no guide to how
    // much room the word takes in the candidate. assemble () writes the word, and every slot behind
    // this one sits where the word ends rather than where the placeholder would.

    const bool hint = (t->ty == 'H') && (s->kind[j] == PCFG_SLOT_TERM) && (th->hint_cnt > 0);

    const u32 l = (hint == true) ? MIN (th->hint[hint_word_of (t, i) % th->hint_cnt].len, PCFG_HINT_LEN_MAX) : (t->off[i + 1] - t->off[i]);

    if (s->kind[j] == PCFG_SLOT_TERM)
    {
      off[j] = pos;
      wid[j] = l;

      last_off = pos;
      last_len = l;

      pos += l;
    }
    else
    {
      off[j] = last_off;
      wid[j] = (l < last_len) ? l : last_len;
    }
  }
}

static u32 token_len (const pcfg_struct_t *s, const u32 j)
{
  if ((j + 1) < s->nslot)
  {
    if (s->kind[j + 1] == PCFG_SLOT_MASK) return 2;
  }

  return 1;
}

// The smallest b with 2^b at or above x, which is the width a bucket of x entries needs on the
// device. It is the innermost thing the walk does. Shifting a one along also runs past 64 for
// anything above 2^63, which sat_mul () can hand it because it saturates.

static u32 bitlen (const u64 x)
{
  if (x <= 1) return 0;

  const u32 b = (u32) (64 - __builtin_clzll (x - 1));

  return b;
}

static bool bucket_uni (const pcfg_global_t *pg, const pcfg_tlist_t *t, const u32 b)
{
  if (pg->varlen == true) return true;

  const bool uni = (t->b_len[b] != 0);

  return uni;
}

static void choose_cut (const pcfg_global_t *pg, pcfg_struct_t *s)
{
  u32 cut = 0;

  if (s->nslot > PCFG_DEV_MAXSLOT) cut = s->nslot - PCFG_DEV_MAXSLOT;

  u32 wide = 0;

  for (u32 j = 0; j < s->nslot; j++)
  {
    if (s->kind[j] == PCFG_SLOT_MASK) continue;

    wide += pg->lists[s->list[j]].max_len;
  }

  if (wide > pg->maxbyte)
  {
    s->cut = s->nslot;

    return;
  }

  // A hint slot cannot go to the card. Its terminal list holds one placeholder byte per word and the
  // words themselves live in host memory, so the pool the card reads carries none of them. The cut moves
  // past the last hint slot, which leaves it in the base word the host assembles and hands the card
  // whatever comes after it.

  for (u32 j = 0; j < s->nslot; j++)
  {
    if (s->kind[j] != PCFG_SLOT_TERM) continue;
    if (pg->lists[s->list[j]].ty != 'H') continue;

    cut = MAX (cut, j + 1);
  }

  while (cut < s->nslot)
  {
    if (s->kind[cut] != PCFG_SLOT_MASK) break;

    cut++;
  }

  s->cut = cut;
}

// Only the first row of the plain table is read from outside the unranking, so only that is kept.
// Keeping both tables whole for every structure is more than a large grammar leaves room for.

static void build_unit_rows (const pcfg_global_t *pg, const pcfg_struct_t *s, u128 *usuf, u128 *udev)
{
  const u32 span = pg->costmax - s->cost + 1;
  const u32 nb   = pg->kbits + 1;

  memset (usuf, 0, (size_t) (s->nslot + 1) * span * sizeof (u128));
  memset (udev, 0, (size_t) (s->nslot + 1) * span * nb * sizeof (u128));

  usuf[(size_t) s->nslot * span + 0] = 1;

  for (u32 b = 0; b < nb; b++) udev[((size_t) s->nslot * span + 0) * nb + b] = 1;

  for (int j = (int) s->nslot - 1; j >= 0; j--)
  {
    if (s->kind[j] == PCFG_SLOT_MASK) continue;

    const u32 len = token_len (s, (u32) j);
    const u32 nxt = (u32) j + len;

    const pcfg_tlist_t *ta = &pg->lists[s->list[j]];
    const pcfg_tlist_t *tm = (len == 2) ? &pg->lists[s->list[j + 1]] : NULL;

    u128 *tdst = usuf + (size_t) j * span;
    u128 *ddst = udev + (size_t) j * span * nb;

    const u128 *tsrc = usuf + (size_t) nxt * span;
    const u128 *dsrc = udev + (size_t) nxt * span * nb;

    const bool may = ((u32) j >= s->cut);

    // The row this reads from is mostly zeros, so the few costs that are reachable are gathered
    // once per slot instead of being searched for again inside every pair of bucket loops.

    u32 nz[PCFG_SPANCAP];
    u32 nzc = 0;

    for (u32 r = 0; r < span; r++) if (tsrc[r] != 0) nz[nzc++] = r;

    // Where the bucket costs never decrease, a pair that costs more than the span means every pair
    // after it does too and the search can stop. That is the order of the terminal file and nothing
    // enforces it, so a list that does not have it is walked to the end as before.

    const bool asc = (ta->cost_asc == true) && ((len != 2) || (tm->cost_asc == true));

    for (u32 ba = 0; ba < ta->nb; ba++)
    {
      if (bucket_out (s, (u32) j, ta, ba) == true) continue;

      const u32 ca = ta->b_cost[ba];

      if (ca >= span) { if (asc == true) break; else continue; }

      const u32 nbm = (len == 2) ? tm->nb : 1;

      for (u32 bm = 0; bm < nbm; bm++)
      {
        const u32 cb = ca + ((len == 2) ? tm->b_cost[bm] : 0);

        if (cb >= span) { if (asc == true) break; else continue; }

        const u64 prod = sat_mul (ta->b_cnt[ba], (len == 2) ? tm->b_cnt[bm] : 1);

        bool uni = bucket_uni (pg, ta, ba);

        if (len == 2) uni = uni && bucket_uni (pg, tm, bm);

        const u32 bl = bitlen (prod);

        const bool dev = (may == true) && (uni == true) && (bl <= pg->kbits);

        for (u32 x = 0; x < nzc; x++)
        {
          const u32 r = nz[x];

          if (r + cb >= span) break;

          const u128 t = tsrc[r];

          if (dev == true)
          {

            const u128 room = dsrc[(size_t) r * nb + (pg->kbits - bl)];

            for (u32 b = bl; b < nb; b++)
            {
              ddst[(size_t) (r + cb) * nb + b] = sat_add_u128 (ddst[(size_t) (r + cb) * nb + b], dsrc[(size_t) r * nb + (b - bl)]);
            }

            tdst[r + cb] = sat_add_u128 (tdst[r + cb], sat_add_u128 (room, sat_mul_u128 (prod, t - room)));
          }
          else
          {
            tdst[r + cb] = sat_add_u128 (tdst[r + cb], sat_mul_u128 (prod, t));
          }
        }
      }
    }
  }
}

// The scratch is sized for any structure's unit tables, one buffer per thread.

static bool unit_scratch (const pcfg_global_t *pg, const pcfg_struct_t *s, u128 **su, u128 **sd, u32 *cap, u32 *capnb)
{
  const u32 span = pg->costmax - s->cost + 1;
  const u32 nb   = pg->kbits + 1;

  const u32 need = (s->nslot + 1) * span;

  // Both dimensions decide, not just the first. The device table is need*nb long, and nb is
  // kbits+1, which the probe raises as it goes, so a buffer sized when kbits was smaller is long
  // enough in one dimension and short in the other.

  if ((*cap < need) || (*capnb < nb))
  {
    hcfree (*su);
    hcfree (*sd);

    *su = (u128 *) hcmalloc ((size_t) need * sizeof (u128));
    *sd = (u128 *) hcmalloc ((size_t) need * nb * sizeof (u128));

    if ((*su == NULL) || (*sd == NULL)) { *cap = 0; *capnb = 0; return false; }

    *cap   = need;
    *capnb = nb;
  }

  return true;
}

// The full unit tables, rebuilt only when the caller moves to a different structure.

static bool unit_rows (const pcfg_global_t *pg, const u32 si, u128 **su, u128 **sd, u32 *cap, u32 *capnb, u32 *cached)
{
  const pcfg_struct_t *s = &pg->structs[si];

  // The cached rows are only good while kbits is what it was when they were built: the probe
  // changes it, and the device half of the table changes shape with it.

  if ((*cached == si) && (*su != NULL) && (*capnb == (pg->kbits + 1))) return true;

  if (unit_scratch (pg, s, su, sd, cap, capnb) == false) { *cached = 0xffffffff; return false; }

  build_unit_rows (pg, s, *su, *sd);

  *cached = si;

  return true;
}

static void build_unit_suffix (pcfg_global_t *pg, pcfg_struct_t *s, pcfg_scratch_t *sc)
{
  const u32 span = pg->costmax - s->cost + 1;

  if (unit_scratch (pg, s, &sc->unit_up, &sc->unit_dn, &sc->unit_cap, &sc->unit_nb) == false) return;

  build_unit_rows (pg, s, sc->unit_up, sc->unit_dn);

  // Row zero is what everything outside the unranking asks for.

  row_trim (s, true, sc->unit_up, span);
}

static u128 count_units (const pcfg_global_t *pg)
{
  u128 run = 0;

  const u32 upto = (pg->probe_n != 0) ? pg->probe_n : pg->structs_cnt;

  for (u32 li = 0; li < pg->lvl_cnt; li++)
  {
    const u32 c = pg->lvl_cost[li];

    for (u32 i = 0; i < upto; i++)
    {
      const pcfg_struct_t *s = &pg->structs[i];

      if (c < s->cost) continue;
      if (c > s->cmax) continue;

      if (s->usuf == NULL) continue;

      run = sat_add_u128 (run, usuf_at (s, c - s->cost));
    }
  }

  return run;
}

static u64 front_rect (const pcfg_global_t *pg, const u64 want)
{
  u128 units = 0;
  u128 cands = 0;

  for (u32 li = 0; li < pg->lvl_cnt; li++)
  {
    const u32 c = pg->lvl_cost[li];

    for (u32 i = 0; i < pg->structs_cnt; i++)
    {
      const pcfg_struct_t *s = &pg->structs[i];

      if (c < s->cost) continue;
      if (c > s->cmax) continue;

      // The probe builds a sample, so a structure outside it has no row to read.

      if (s->usuf == NULL) continue;

      units = sat_add_u128 (units, usuf_at (s, c - s->cost));
      cands = sat_add_u128 (cands, suf_at  (s, c - s->cost));
    }

    if (units >= want) break;
  }

  if (units == 0) return 0;

  // What one base word comes to, which is a cell and fits a u64.

  const u64 rect = u128_lo (cands / units);

  return rect;
}

static void unit_suffix_free (pcfg_global_t *pg)
{
  for (u32 i = 0; i < pg->structs_cnt; i++)
  {
    hcfree (pg->structs[i].usuf);

    pg->structs[i].usuf = NULL;
  }

  // With the tables gone there is nothing for a cache miss to keep. A cache file whose header matches
  // frees the tables the probe left before it reads its rows, and one whose rows then fail to read
  // would otherwise have unit_suffix_build () keep tables that no longer exist, and fail every run.

  pg->built        = false;
  pg->tables_final = false;
}

// Two artefacts of the ruleset are kept between runs, so the second run can read what the first
// worked out: see the comment on pcfg_cache_head () for which, and for what each is a function of.
// A wrong answer here does not fail, it enumerates something else, so the name is a hash of the
// ruleset and the header carries the rest.

// The magic spells PCFGUNIT because the unit tables were the first artefact kept, and it is left
// alone rather than widened: changing it would throw away every file already on disk, and what tells
// the two apart is the name and the header, not this.

#define PCFG_CACHE_MAGIC   0x54494e5547464350ULL

// The buffer the file is written and read through, and the most one row can take: every count of a
// span, each a position and a value written as varints, plus the count of them. A position takes two
// bytes and a value up to 19.

#define PCFG_CACHE_ROW     ((PCFG_SPANCAP * 21) + 3)
#define PCFG_CACHE_BUF     (1 << 20)
#define PCFG_CACHE_VERSION 6

// One varint out of the buffer, and false when the file ended inside it. A value that stops half way
// would otherwise read as a smaller number with nothing to say so.

static bool cache_varint (const u8 *buf, u32 *at, const u32 len, u128 *out)
{
  u128 v  = 0;
  u32  sh = 0;

  while (at[0] < len)
  {
    const u8 c = buf[at[0]++];

    v |= ((u128) (c & 0x7f)) << sh;

    if ((c & 0x80) == 0) { out[0] = v; return true; }

    sh += 7;

    if (sh >= (sizeof (u128) * 8)) return false;
  }

  return false;
}

static u32 cache_putvar (u8 *buf, u128 v)
{
  u32 n = 0;

  while (v >= 0x80) { buf[n++] = (u8) (v | 0x80); v >>= 7; }

  buf[n++] = (u8) v;

  return n;
}

typedef struct
{
  u64 magic;
  u64 version;
  u64 ident;
  u64 scale;
  u64 costmax;
  u64 bytes;

  u32 maxword;
  u32 kbits;
  u32 structs_cnt;
  u32 varlen;

  // Both re-cut the terminal lists, which is what the unit tables are summed over, so tables built
  // under one value do not describe a run under another.

  u32 bucketcap;
  u32 lensplit;

  // Last and on its own, because it can only be checked once the rows have been read. A byte that
  // changes inside a value leaves the shape of the file intact.

  u64 sum;

} pcfg_cache_head_t;

// Two artefacts share this machinery, told apart by "unit".
//
//   unit == true    the unit tables, usuf. They depend on maxword and kbits as well.
//   unit == false   the suffix counts, suf. Built before either is settled, so both are left out of
//                   the key, and a run that changes maxword reads the same file.
//
// Both are worth keeping for the same reason: nearly every row is zero, so what a row costs on disk
// is only the entries that are not. Measured on a grammar of 21.8M structures and 738M rows, 4.7%
// of them non zero, 5630 MiB in memory come to 138 MiB on disk for suf and 108 for usuf. Building
// suf takes 9.1s where reading it back takes 1.0 on one machine, and 9.4 against 2.4 on another,
// and it is the building that every run after the first stops paying.

static void pcfg_cache_head (const pcfg_global_t *pg, pcfg_cache_head_t *h, const u64 bytes, const bool unit)
{
  memset (h, 0, sizeof (pcfg_cache_head_t));

  h->magic       = PCFG_CACHE_MAGIC;
  h->version     = PCFG_CACHE_VERSION;
  h->ident       = pg->ident;
  h->scale       = pg->scale;
  h->costmax     = pg->costmax;
  h->bytes       = bytes;
  h->maxword     = (unit == true) ? pg->maxword : 0;
  h->kbits       = (unit == true) ? pg->kbits   : 0;
  h->structs_cnt = pg->structs_cnt;
  h->varlen      = (pg->varlen == true) ? 1 : 0;
  h->bucketcap   = pcfg_bucketcap ();
  h->lensplit    = (pcfg_lensplit () == true) ? 1 : 0;
}

// Two configurations of one ruleset are two files, not one that keeps being overwritten.

// make says where a name goes: a load only reads, and creating the folder for it leaves an empty one
// behind on every run that never writes anything.

static char *pcfg_cache_path (const generic_global_ctx_t *global_ctx, const pcfg_global_t *pg, const bool make, const bool unit)
{
  if (pg->cache_ok == false) return NULL;
  if (global_ctx->cache_dir == NULL) return NULL;
  if (pg->ident == 0) return NULL;

  char *dir = NULL;

  // Named after the feed, the way the plugin beside it is: feeds/feed_pcfg.so writes this. The level
  // above is what keeps it apart from the shipped pcfg folder, which a build running from its own
  // tree would otherwise collide with.

  hc_asprintf (&dir, "%s/feeds/pcfg", global_ctx->cache_dir);

  if (dir == NULL) return NULL;

  // Recursive because the feeds level above may not be there yet.

  if (make == true) hc_mkdir_rec (dir, 0700);

  char *path = NULL;

  // The width of a count is in the name as well as in the header, so a 32-bit and a 64-bit build that
  // share a cache folder keep a file each rather than writing over each other's.

  const u32 width = (u32) (sizeof (u128) * 8);

  if (unit == true)
  {
    hc_asprintf (&path, "%s/%016" PRIx64 "-%" PRIu64 "-%" PRIu64 "-%" PRIu64 "-%u-%u-%u-%u-%u.unit", dir, pg->ident, pg->scale, pg->costmax, pg->term_costmax, pg->maxword, pg->kbits, pcfg_bucketcap (), (pcfg_lensplit () == true) ? 1 : 0, width);
  }
  else
  {
    hc_asprintf (&path, "%s/%016" PRIx64 "-%" PRIu64 "-%" PRIu64 "-%u-%u-%u.suf", dir, pg->ident, pg->scale, pg->costmax, pcfg_bucketcap (), (pcfg_lensplit () == true) ? 1 : 0, width);
  }

  hcfree (dir);

  return path;
}

static u64 pcfg_cache_bytes (const pcfg_global_t *pg)
{
  u64 bytes = 0;

  for (u32 i = 0; i < pg->structs_cnt; i++)
  {
    const u64 span = pg->costmax - pg->structs[i].cost + 1;

    bytes += span * sizeof (u128);
  }

  return bytes;
}

// What a half read load gives back. The unit tables carry a second array beside them, the suffix
// counts do not.

static void cache_arrays_free (pcfg_global_t *pg, const bool unit)
{
  if (unit == true) { unit_suffix_free (pg); return; }

  for (u32 i = 0; i < pg->structs_cnt; i++)
  {
    hcfree (pg->structs[i].suf);

    pg->structs[i].suf = NULL;
  }
}

static bool pcfg_cache_load (const generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const bool unit)
{
  char *path = pcfg_cache_path (global_ctx, pg, false, unit);

  if (path == NULL) return false;

  HCFILE fp;

  const bool open = hc_fopen_raw (&fp, path, "rb");

  hcfree (path);

  if (open == false) return false;

  pcfg_cache_head_t want;
  pcfg_cache_head_t have;

  pcfg_cache_head (pg, &want, pcfg_cache_bytes (pg), unit);

  if (hc_fread (&have, sizeof (have), 1, &fp) != 1) { hc_fclose (&fp); return false; }

  // A file found under the right name is not yet the right file.

  if (memcmp (&want, &have, offsetof (pcfg_cache_head_t, sum)) != 0) { hc_fclose (&fp); return false; }

  // Only here, where the file is known to describe this run and the rows below will fill them. A
  // header that does not match leaves whatever the caller had, so the caller can keep it.

  cache_arrays_free (pg, unit);

  // A megabyte does not belong on the stack: a worker thread gets far less than that.

  u8 *buf = (u8 *) hcmalloc (PCFG_CACHE_BUF);

  if (buf == NULL) { hc_fclose (&fp); return false; }

  // A row is read whole before it is kept, because the width it is kept at depends on its largest
  // count. A span is at most PCFG_SPANCAP.

  u128 *full = (u128 *) hcmalloc (PCFG_SPANCAP * sizeof (u128));

  if (full == NULL) { hcfree (buf); hc_fclose (&fp); return false; }

  u32 at  = 0;
  u32 len = 0;

  paw64_ctx_t sum;

  paw64_init (&sum, 0);

  for (u32 i = 0; i < pg->structs_cnt; i++)
  {
    pcfg_struct_t *s = &pg->structs[i];

    const u32 span = pg->costmax - s->cost + 1;

    memset (full, 0, (size_t) span * sizeof (u128));

    bool row = true;

    // Topped up whenever less than one row's reserve is left, rather than at every byte.

    if ((len - at) < PCFG_CACHE_ROW)
    {
      memmove (buf, buf + at, len - at);

      len -= at;
      at   = 0;

      const size_t got = hc_fread (buf + len, 1, PCFG_CACHE_BUF - len, &fp);

      if (got != (size_t) -1)
      {
        paw64_update (&sum, buf + len, got);

        len += (u32) got;
      }
    }

    if (at < len)
    {
      // A span reaches PCFG_SPANCAP, so neither the count nor a position fits in a byte. Both are
      // varints, and a truncated one is what cache_varint () refuses.

      u128 cnt = 0;

      // Not a break: this sits in an if, so it would leave the structure loop and skip the row
      // check below. cnt stays zero, so the loop under it runs no times and the check is reached.

      if (cache_varint (buf, &at, len, &cnt) == false) row = false;

      for (u128 k = 0; (k < cnt) && (row == true); k++)
      {
        u128 r = 0;

        if (cache_varint (buf, &at, len, &r) == false) { row = false; break; }

        if (r >= span) { row = false; break; }

        u128 v = 0;

        if (cache_varint (buf, &at, len, &v) == false) { row = false; break; }

        full[u128_lo (r)] = v;
      }
    }
    else
    {
      row = false;
    }

    // The row and the lowest and highest cost anything finishes at are kept by row_trim (), the same
    // call build_suffix () and build_unit_suffix () end with. The two costs are a reading of the row,
    // so they are taken again here rather than written to the file. Without them the level index
    // finds nothing and the run stops with zero levels, which is what a cache that restored only the
    // array did.

    if (row == true)
    {
      row_trim (s, unit, full, span);

      row = (((unit == true) ? s->usuf : s->suf) != NULL);
    }

    // What was read is given back before saying no, or the sweep would allocate over it.

    if (row == false)
    {
      hcfree (full);
      hcfree (buf);

      hc_fclose (&fp);

      cache_arrays_free (pg, unit);

      return false;
    }
  }

  hcfree (full);
  hcfree (buf);

  hc_fclose (&fp);

  // Checked last, so a bad file costs the reading of it and no row is believed on shape alone.

  if (paw64_final (&sum) != have.sum)
  {
    cache_arrays_free (pg, unit);

    return false;
  }

  return true;
}

static void pcfg_cache_save (const generic_global_ctx_t *global_ctx, const pcfg_global_t *pg, const bool unit)
{
  char *path = pcfg_cache_path (global_ctx, pg, true, unit);

  if (path == NULL) return;

  // Written beside the name and moved onto it, so a run that dies leaves no file the next would
  // trust. The temporary carries the process and the host it is on, or two runs on one ruleset write
  // the same one over each other.

  char *tmp = NULL;

  hc_asprintf (&tmp, "%s.%016" PRIx64 ".tmp", path, hc_tmp_tag ());

  if (tmp == NULL) { hcfree (path); return; }

  HCFILE fp;

  if (hc_fopen_raw (&fp, tmp, "wb") == false) { hcfree (tmp); hcfree (path); return; }

  pcfg_cache_head_t h;

  pcfg_cache_head (pg, &h, pcfg_cache_bytes (pg), unit);

  // Written once to hold the place and again at the end, because the sum is only known then.

  bool ok = (hc_fwrite (&h, sizeof (h), 1, &fp) == 1);

  paw64_ctx_t sum;

  paw64_init (&sum, 0);

  // A row is nearly all zeros and the counts are mostly small, so what goes down is how many a row
  // has and then each as a position and a value in the bytes it needs, rather than the row whole.

  u8 *buf = (u8 *) hcmalloc (PCFG_CACHE_BUF);

  if (buf == NULL) { hc_fclose (&fp); unlink (tmp); hcfree (tmp); hcfree (path); return; }

  u32 at = 0;

  for (u32 i = 0; (i < pg->structs_cnt) && (ok == true); i++)
  {
    const pcfg_struct_t *s = &pg->structs[i];

    const u32 span = pg->costmax - s->cost + 1;

    const void *src = (unit == true) ? s->usuf : s->suf;

    if (src == NULL) { ok = false; break; }

    // Positions stay relative to the structure's cost, whatever part of the row is kept, so the file
    // reads the same either way.

    u32 cnt = 0;

    for (u32 r = 0; r < span; r++) if (((unit == true) ? usuf_at (s, r) : suf_at (s, r)) != 0) cnt++;

    // A row cannot reach the reserve kept here: PCFG_CACHE_ROW is a whole span of positions and
    // values at their widest.

    if ((at + PCFG_CACHE_ROW) > PCFG_CACHE_BUF)
    {
      ok = (hc_fwrite (buf, 1, at, &fp) == at);

      paw64_update (&sum, buf, at);

      at = 0;
    }

    at += cache_putvar (buf + at, cnt);

    for (u32 r = 0; r < span; r++)
    {
      const u128 v = (unit == true) ? usuf_at (s, r) : suf_at (s, r);

      if (v == 0) continue;

      at += cache_putvar (buf + at, r);
      at += cache_putvar (buf + at, v);
    }
  }

  if ((ok == true) && (at > 0))
  {
    ok = (hc_fwrite (buf, 1, at, &fp) == at);

    paw64_update (&sum, buf, at);
  }

  hcfree (buf);

  if (ok == true)
  {
    h.sum = paw64_final (&sum);

    ok = (hc_fseek (&fp, 0, SEEK_SET) == 0) && (hc_fwrite (&h, sizeof (h), 1, &fp) == 1);
  }

  hc_fclose (&fp);

  // unlink first: rename refuses an existing target on Windows.

  if (ok == true)
  {
    unlink (path);

    if (rename (tmp, path) != 0) unlink (tmp);
  }
  else
  {
    unlink (tmp);
  }

  hcfree (tmp);
  hcfree (path);
}

// Building the suffix arrays is the most expensive thing the device engine does at startup, so what
// a call leaves behind is kept rather than thrown away. The next call frees it, and a caller that
// wants the pair already in hand skips the work entirely.

static void unit_suffix_build (const generic_global_ctx_t *global_ctx, pcfg_global_t *pg)
{
  if ((pg->built == true) && (pg->built_maxword == pg->maxword) && (pg->built_kbits == pg->kbits)) return;

  for (u32 i = 0; i < pg->structs_cnt; i++) choose_cut (pg, &pg->structs[i]);

  hc_timer_t t_us;

  hc_timer_set (&t_us);

  // Only the final build is cached. probe_n is zero for a grammar too small to be sampled, so it
  // cannot tell a probe round from the build that follows it. probing does.

  const bool cacheable = (pg->probing == false);

  char display[32];

  if ((cacheable == true) && (pcfg_cache_load (global_ctx, pg, true) == true))
  {
    if (global_ctx->quiet == false) pmsg (pg, "pcfg: unit tables read from cache in %s", pcfg_duration ((hc_timer_get (t_us) / 1000.0), display, sizeof (display)));

    pg->built         = true;
    pg->built_maxword = pg->maxword;
    pg->built_kbits   = pg->kbits;
    pg->cache_hit     = true;

    return;
  }

  // The cache had nothing, but a grammar too small to be sampled comes here with the tables the last
  // probe round left, and those already cover every structure at this maxword and kbits. Building
  // them again would produce the same numbers.

  if (pg->tables_final == true)
  {
    pg->built         = true;
    pg->built_maxword = pg->maxword;
    pg->built_kbits   = pg->kbits;
    pg->cache_hit     = false;

    return;
  }

  unit_suffix_free (pg);

  // The count named is what the sweep will walk, not the whole grammar the probe is sampling.

  if (global_ctx->quiet == false) pmsg (pg, "pcfg: building unit tables for %u structures, maxword %u, kbits %u", (pg->probe_n != 0) ? pg->probe_n : pg->structs_cnt, pg->maxword, pg->kbits);

  structs_sweep (pg, build_unit_suffix);

  if (global_ctx->quiet == false) pmsg (pg, "pcfg: unit tables built in %s", pcfg_duration ((hc_timer_get (t_us) / 1000.0), display, sizeof (display)));

  pg->cache_hit = false;

  pg->built         = true;
  pg->built_maxword = pg->maxword;
  pg->built_kbits   = pg->kbits;
}

static u128 cut_and_count (const generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const u32 maxword, const u32 kbits)
{
  pg->maxword = maxword;
  pg->maxbyte = (maxword * 4) - 1;

  pg->kbits  = kbits;
  pg->il_cnt = (u32) 1 << kbits;

  unit_suffix_build (global_ctx, pg);

  const u128 units = count_units (pg);

  pg->front_rect = front_rect (pg, PCFG_FRONT_UNITS);

  return units;
}

// One level of the device index. A level is answered without looking at any other, so the levels
// are taken in parallel and only the running total across them is left to a second pass.

typedef struct
{
  pcfg_global_t *pg;

  hc_thread_mutex_t mux;

  u32 next;

  u128 *acc;

} pcfg_lvl_t;

// How many candidates one cell of the escape carries, and how many cells a level comes to. The
// width is settled once the inner loop is, and until then a cell is one inner loop wide.

static u64 omen_batch (const pcfg_global_t *pg)
{
  if (pg->omen_width > 0) return pg->omen_width;

  const u64 batch = (pg->il_cnt > 0) ? pg->il_cnt : 1;

  return batch;
}

static u64 omen_units (const pcfg_global_t *pg, const u32 oi)
{
  const u64 batch = omen_batch (pg);

  const u64 units = (pg->omen_lvl[oi].cnt + batch - 1) / batch;

  return units;
}

static void lvl_one (pcfg_global_t *pg, const u32 li, u128 *acc_out)
{
  const u32 c = pg->lvl_cost[li];

  pg->ulvl_cost[li] = c;

  u32 n = 0;

  for (u32 i = 0; i < pg->structs_cnt; i++)
  {
    const pcfg_struct_t *s = &pg->structs[i];

    if ((c < s->cost) || (c > s->cmax)) continue;
    if (s->usuf == NULL)                continue;
    if (usuf_at (s, c - s->cost) == 0)  continue;

    n++;
  }

  // The OMEN levels of this cost sit exactly where build_index () puts them for the host engine. The
  // escape is ordered by probability alongside the grammar rather than appended to it, which is the
  // whole point of it: the tail of a grammar is a place no real run reaches.

  if (pg->omen_dev == true)
  {
    for (u32 i = 0; i < pg->omen_lvl_cnt; i++)
    {
      if (pg->omen_lvl[i].cost != c) continue;
      if (pg->omen_lvl[i].cnt == 0)  continue;

      n++;
    }
  }

  pg->uls_struct[li] = (u32 *)  hcmalloc (n * sizeof (u32));
  pg->uls_pref[li]   = (u128 *) hcmalloc (n * sizeof (u128));
  pg->uls_cnt[li]    = n;

  u32  k   = 0;
  u128 acc = 0;

  for (u32 i = 0; i < pg->structs_cnt; i++)
  {
    const pcfg_struct_t *s = &pg->structs[i];

    if (c < s->cost || c > s->cmax) continue;

    if (s->usuf == NULL) continue;

    const u128 w = usuf_at (s, c - s->cost);

    if (w == 0) continue;

    pg->uls_struct[li][k] = i;
    pg->uls_pref[li][k]   = acc;

    acc = sat_add_u128 (acc, w);

    k++;
  }

  if (pg->omen_dev == true)
  {
    for (u32 i = 0; i < pg->omen_lvl_cnt; i++)
    {
      if (pg->omen_lvl[i].cost != c) continue;
      if (pg->omen_lvl[i].cnt == 0)  continue;

      pg->uls_struct[li][k] = pg->structs_cnt + i;
      pg->uls_pref[li][k]   = acc;

      // A cell of the escape holds a batch of guesses and the last one holds what is left over, so
      // the level comes to its own count however the batches happen to divide it.

      acc = sat_add_u128 (acc, omen_units (pg, i));

      k++;
    }
  }

  acc_out[0] = acc;
}

#if defined (_WIN)
static HC_API_CALL DWORD lvl_worker (void *arg)
#else
static HC_API_CALL void *lvl_worker (void *arg)
#endif
{
  pcfg_lvl_t *lw = (pcfg_lvl_t *) arg;

  pcfg_global_t *pg = lw->pg;

  while (true)
  {
    hc_thread_mutex_lock (lw->mux);

    const u32 li = lw->next++;

    hc_thread_mutex_unlock (lw->mux);

    if (li >= pg->ulvl_cnt) break;

    lvl_one (pg, li, &lw->acc[li]);
  }

  return 0;
}

static void build_unit_index (pcfg_global_t *pg)
{
  if (pg->lvl_cnt == 0) return;

  pg->ulvl_cnt   = pg->lvl_cnt;
  pg->ulvl_cost  = (u32 *)   hcmalloc (pg->ulvl_cnt * sizeof (u32));
  pg->ulvl_pref  = (u128 *)  hcmalloc ((pg->ulvl_cnt + 1) * sizeof (u128));
  pg->uls_struct = (u32 **)  hcmalloc (pg->ulvl_cnt * sizeof (u32 *));
  pg->uls_pref   = (u128 **) hcmalloc (pg->ulvl_cnt * sizeof (u128 *));
  pg->uls_cnt    = (u32 *)   hcmalloc (pg->ulvl_cnt * sizeof (u32));

  // Two per level: the base words the level holds, and the candidates they come to.

  u128 *acc = (u128 *) hccalloc ((size_t) pg->ulvl_cnt, sizeof (u128));

  u32 nworker = pcfg_workers ();

  if (nworker > pg->ulvl_cnt) nworker = pg->ulvl_cnt;

  pcfg_lvl_t lw;

  lw.pg   = pg;
  lw.next = 0;
  lw.acc  = acc;

  hc_thread_mutex_init (lw.mux);

  hc_thread_t worker[PCFG_BUILD_MAXW];

  u32 live = 0;

  for (u32 i = 0; i < nworker; i++)
  {
    if (hc_thread_create_ok (worker[live], lvl_worker, &lw) == true) live++;
  }

  lvl_worker (&lw);

  for (u32 i = 0; i < live; i++) hc_thread_join (worker[i]);

  hc_thread_mutex_delete (lw.mux);

  // The running total across the levels, which is the only part a level cannot work out on its own.

  u128 run  = 0;

  for (u32 li = 0; li < pg->ulvl_cnt; li++)
  {
    pg->ulvl_pref[li]  = run;

    run = sat_add_u128 (run, acc[li]);
  }

  hcfree (acc);

  pg->ulvl_pref[pg->ulvl_cnt]  = run;
  pg->units = run;
}

// The device index, given back.
//
// It is read together with the level index: level_of () answers over that one and the answer indexes
// this one, which is allowed only because build_unit_index () copies the levels across one for one. A
// run that has gone to the host engine has no units at all and rebuilds the level index under this,
// so what it leaves behind would be an index that no longer lines up rather than no index.

static void unit_index_free (pcfg_global_t *pg)
{
  for (u32 i = 0; i < pg->ulvl_cnt; i++)
  {
    hcfree (pg->uls_struct[i]);
    hcfree (pg->uls_pref[i]);
  }

  hcfree (pg->uls_struct);
  hcfree (pg->uls_pref);
  hcfree (pg->uls_cnt);
  hcfree (pg->ulvl_cost);
  hcfree (pg->ulvl_pref);

  pg->uls_struct = NULL;
  pg->uls_pref   = NULL;
  pg->uls_cnt    = NULL;
  pg->ulvl_cost  = NULL;
  pg->ulvl_pref  = NULL;
  pg->ulvl_cnt   = 0;
  pg->units      = 0;
}

#define PCFG_NOFCAP 0xffffffff

static u128 taken_in_front (const u128 *dsrc, const u32 nb, const u32 r, const u32 fcap, const u32 bl)
{
  if (fcap == PCFG_NOFCAP) return 0;

  if (bl > fcap) return 0;

  return dsrc[(size_t) r * nb + (fcap - bl)];
}

static u32 fcap_behind (const u32 fcap, const u32 bl)
{
  if (fcap == PCFG_NOFCAP) return PCFG_NOFCAP;

  if (fcap < bl) return PCFG_NOFCAP;

  return fcap - bl;
}

// Placing the tokens of a structure from one slot onward. The chain records what each token took,
// so the walk can be picked up again: unrank_unit () enters at the first slot with the whole rank,
// and the carry in advance_unit () enters part way down with a rank of zero.

static bool place_from (pcfg_global_t *pg, pcfg_thread_t *th, const pcfg_struct_t *s, const u128 *urw_u, const u128 *urw_d, const u32 span, const u32 nb, u32 j, u32 r, u32 bcap, u32 fcap, bool devmode, u128 n, u32 ba0, u32 bm0)
{
  while (j < s->nslot)
  {
    const u32 len = token_len (s, j);
    const u32 nxt = j + len;

    const u32 ti = th->tcnt;

    th->tslot[ti] = j;
    th->trem[ti]  = r;
    th->tcap[ti]  = bcap;
    th->tfcap[ti] = fcap;

    th->tcnt++;

    const pcfg_tlist_t *ta = &pg->lists[s->list[j]];
    const pcfg_tlist_t *tm = (len == 2) ? &pg->lists[s->list[j + 1]] : NULL;

    const u128 *tsrc = urw_u + (size_t) nxt * span;
    const u128 *dsrc = urw_d + (size_t) nxt * span * nb;

    const bool may = (j >= s->cut);

    bool placed = false;

    for (u32 ba = ba0; ba < ta->nb && placed == false; ba++)
    {
      if (bucket_out (s, j, ta, ba) == true) continue;

      const u32 nbm = (len == 2) ? tm->nb : 1;

      for (u32 bm = (ba == ba0) ? bm0 : 0; bm < nbm; bm++)
      {
        const u32 cb = ta->b_cost[ba] + ((len == 2) ? tm->b_cost[bm] : 0);

        if (cb > r) continue;

        const u64 prod = sat_mul (ta->b_cnt[ba], (len == 2) ? tm->b_cnt[bm] : 1);

        bool uni = bucket_uni (pg, ta, ba);

        if (len == 2) uni = uni && bucket_uni (pg, tm, bm);

        const u32 bl = bitlen (prod);

        const bool dev = (may == true) && (uni == true) && (bl <= bcap);

        const u128 t = tsrc[r - cb];

        u128 blk  = 0;
        u128 room = 0;
        u128 dblk = 0;

        if (devmode == true)
        {
          if (dev == false) continue;

          room = dsrc[(size_t) (r - cb) * nb + (bcap - bl)];

          blk = room - taken_in_front (dsrc, nb, r - cb, fcap, bl);
        }
        else
        {
          if (dev == true)
          {
            room = dsrc[(size_t) (r - cb) * nb + (pg->kbits - bl)];

            dblk = room - taken_in_front (dsrc, nb, r - cb, fcap, bl);

            blk = sat_add_u128 (dblk, sat_mul_u128 (prod, t - room));
          }
          else
          {
            blk = sat_mul_u128 (prod, t);
          }
        }

        if (blk == 0) continue;

        if (n >= blk) { n -= blk; continue; }

        th->buck[j] = ba;

        if (len == 2) th->buck[j + 1] = bm;

        th->tba[ti] = ba;
        th->tbm[ti] = bm;
        th->te[ti]  = 0;

        if ((devmode == false) && (dev == true) && (n < dblk))
        {
          devmode = true;

          th->devstart = j;

          th->tdblk[ti] = dblk;
        }

        th->tdev[ti] = devmode;

        if (devmode == true)
        {
          fcap = fcap_behind (fcap, bl);
          bcap = bcap - bl;

          th->idx[j] = ta->b_start[ba];

          if (len == 2) th->idx[j + 1] = tm->b_start[bm];
        }
        else
        {
          if (dev == true) n -= dblk;

          fcap = (dev == true) ? (pg->kbits - bl) : PCFG_NOFCAP;

          const u128 w = (dev == true) ? (t - room) : t;

          // Which pair of entries of the two buckets, so it is below their product and fits a u64.

          const u64 e = u128_lo (n / w);

          n = n % w;

          const u32 mcnt = (len == 2) ? tm->b_cnt[bm] : 1;

          th->te[ti] = e;

          th->idx[j] = ta->b_start[ba] + (u32) (e / mcnt);

          if (len == 2) th->idx[j + 1] = tm->b_start[bm] + (u32) (e % mcnt);
        }

        r = r - cb;

        placed = true;

        break;
      }
    }

    if (placed == false) return false;

    // Only the token the carry re-entered on starts part way along its buckets.

    ba0 = 0;
    bm0 = 0;

    j = nxt;
  }

  return true;
}

static bool unrank_unit (pcfg_global_t *pg, u128 n, pcfg_thread_t *th)
{
  if (n >= pg->units) return false;

  th->omen = false;

  u32 lo = 0;
  u32 hi = pg->ulvl_cnt - 1;

  while (lo < hi)
  {
    const u32 mid = (lo + hi + 1) / 2;

    if (pg->ulvl_pref[mid] <= n) lo = mid; else hi = mid - 1;
  }

  const u32 li = lo;
  const u32 c  = pg->ulvl_cost[li];

  n -= pg->ulvl_pref[li];

  const u32  *ss = pg->uls_struct[li];
  const u128 *sp = pg->uls_pref[li];

  lo = 0;
  hi = pg->uls_cnt[li] - 1;

  while (lo < hi)
  {
    const u32 mid = (lo + hi + 1) / 2;

    if (sp[mid] <= n) lo = mid; else hi = mid - 1;
  }

  const u32 si = ss[lo];

  n -= sp[lo];

  // Past the structures the index holds the OMEN levels of this cost, and what is left of n is which
  // cell of the level. unrank () reads the same sentinel for the host engine. A level holds fewer cells
  // than guesses, and its guesses are capped far below what a u64 holds.

  if (si >= pg->structs_cnt)
  {
    const u32 oi = si - pg->structs_cnt;

    if (pg->omen_stub == true) return false;

    const u64 batch = omen_batch (pg);
    const u64 cnt   = pg->omen_lvl[oi].cnt;
    const u64 start = u128_lo (n) * batch;

    if (start >= cnt) return false;

    th->omen      = true;
    th->cost      = c;
    th->omen_oi   = oi;
    th->omen_t    = pg->omen_lvl[oi].lvl;
    th->omen_mi   = pg->omen_lvl[oi].mi;
    th->omen_n    = start;
    th->omen_rect = ((start + batch) <= cnt) ? batch : (cnt - start);
    th->valid     = true;

    return true;
  }

  pcfg_struct_t *s = &pg->structs[si];

  const u32 span = pg->costmax - s->cost + 1;
  const u32 nb   = pg->kbits + 1;

  const u32 r = c - s->cost;

  const bool devmode = false;

  const u32 bcap = pg->kbits;
  const u32 fcap = PCFG_NOFCAP;

  th->devstart = s->nslot;
  th->tcnt     = 0;

  if (unit_rows (pg, si, &th->urows_u, &th->urows_d, &th->urows_cap, &th->urows_capnb, &th->urows_si) == false) return false;

  const u128 *urw_u = th->urows_u;
  const u128 *urw_d = th->urows_d;

  if (place_from (pg, th, s, urw_u, urw_d, span, nb, 0, r, bcap, fcap, devmode, n, 0, 0) == false) return false;

  th->si    = si;
  th->cost  = c;
  th->valid = true;

  return true;
}

// The inverse of unrank_unit () the way pcfg_rank () is the inverse of unrank (): hand it a structure
// and the entry each of its slots picked, and it hands back the unit that holds that candidate, which
// is the number the device engine counts -s in. It walks the same tokens in the same order as
// unrank_unit () (4724-4855) and simply adds up what unrank_unit () would have stepped over.
//
// The map is many to one, and where it folds is not s->cut. cut is only the first slot a cell is
// allowed to reach (may, 4745). What is actually folded is the tail from devstart on, and
// unrank_unit () opens devmode at the first token whose whole remaining tail is one cell: every token
// from there on has to be allowed (j >= s->cut), has to sit in buckets that are uniform in length
// (bucket_uni (), 4761-4763), and the bit lengths of their bucket products have to sum to no more
// than pg->kbits (dev, 4767, bcap counting down at 4823). At that token unrank_unit () takes the
// n < dblk branch (4811) and keeps only the bucket, writing th->idx[j] = ta->b_start[ba] (4825-4827).
// unit_emit () then hands the kernel exactly those buckets, one cell slot per structure slot from
// devstart on, with radix b_cnt[buck[j]] and pool_off at the bucket start (4992, 5006-5013), so the
// kernel enumerates the full cross product of the tail buckets and nothing else. So the slots below
// devstart select the unit, and the entry offset inside the bucket at and above devstart is absorbed
// by the cell. build_unit_suffix () counts it the same way: a bucket that may fold contributes
// room + prod * (t - room) (4476), room being the tail choices that are one cell and the prod copies
// going only to the (t - room) tail choices that are not.
//
// So devstart is found by walking the tokens backwards before ranking and taking the earliest token
// whose tail still fits, which is what "the first token where n < dblk" comes to once the tail is
// already fixed. Earliest and not any later one: a tail that also fits under the previous token's
// budget was counted in that token's room block instead, and taken_in_front () (4654) subtracts it
// here so it is not counted twice. That same argument says our own tail is never one of the ones
// taken_in_front () removes, at any depth, so mirroring the arithmetic is enough.
//
// Mask slots are not slots of their own on this side. build_unit_suffix () skips them as loop heads
// (4424) and folds them into the alpha slot in front of them through tm (4429-4430), which is what
// token_len () (4350) says, so this walks tokens and never raw slots. Their cost and their bucket
// count still count, through cb and prod. The cost pass below is the only place slots are read one by
// one, and it is the same sum pcfg_rank () makes (3495-3505).
//
// The seat search is written out rather than calling level_seat () (3438): that one reads ls_struct,
// the candidate side table, which carries the OMEN levels and filters on s->suf. The unit side has
// its own uls_struct, structures only, filtered on s->usuf (4623-4643). The level search does carry
// over, because build_unit_index () copies lvl_cost into ulvl_cost one for one (4592, 4604).

static bool rank_unit_walk (const pcfg_global_t *pg, const u32 si, const u32 *idx, u128 *out_unit, const u128 *urw_u, const u128 *urw_d)
{
  if (si >= pg->structs_cnt) return false;

  if (pg->ulvl_cnt == 0) return false;

  if (pg->built == false) return false;

  const pcfg_struct_t *s = &pg->structs[si];

  if (s->usuf == NULL) return false;

  // The bucket every slot picked, the cost that makes, and where the tokens start.

  u32 buck[PCFG_MAXSLOT];
  u32 tok[PCFG_MAXSLOT];

  u64 c = s->cost;

  for (u32 j = 0; j < s->nslot; j++)
  {
    const pcfg_tlist_t *t = &pg->lists[s->list[j]];

    if (idx[j] >= t->cnt) return false;

    buck[j] = tlist_bucket_of (t, idx[j]);

    c += t->b_cost[buck[j]];
  }

  u32 ntok = 0;

  for (u32 j = 0; j < s->nslot; j += token_len (s, j))
  {
    tok[ntok] = j;

    ntok++;
  }

  if (c > pg->costmax) return false;

  const int li = level_of (pg, (u32) c);

  if (li == -1) return false;

  if (pg->uls_cnt[li] == 0) return false;

  const u32 *ss = pg->uls_struct[li];

  u32 lo = 0;
  u32 hi = pg->uls_cnt[li] - 1;

  while (lo < hi)
  {
    const u32 mid = (lo + hi + 1) / 2;

    if (ss[mid] <= si) lo = mid; else hi = mid - 1;
  }

  if (ss[lo] != si) return false;

  u128 n = sat_add_u128 (pg->ulvl_pref[li], pg->uls_pref[li][lo]);

  // Where the cell begins. Walk the tokens back to front while the tail is still one cell, and stop
  // at the first token that breaks it, because no token in front of that one can start a cell either.

  u32 devstart = s->nslot;

  {
    u32 bsum = 0;

    for (int ti = (int) ntok - 1; ti >= 0; ti--)
    {
      const u32 j   = tok[ti];
      const u32 len = token_len (s, j);

      if (j < s->cut) break;

      const pcfg_tlist_t *ta = &pg->lists[s->list[j]];
      const pcfg_tlist_t *tm = (len == 2) ? &pg->lists[s->list[j + 1]] : NULL;

      bool uni = bucket_uni (pg, ta, buck[j]);

      if (len == 2) uni = uni && bucket_uni (pg, tm, buck[j + 1]);

      if (uni == false) break;

      const u64 prod = sat_mul (ta->b_cnt[buck[j]], (len == 2) ? tm->b_cnt[buck[j + 1]] : 1);

      const u32 bl = bitlen (prod);

      if ((bsum + bl) > pg->kbits) break;

      bsum += bl;

      devstart = j;
    }
  }

  const u32 span = pg->costmax - s->cost + 1;
  const u32 nb   = pg->kbits + 1;

  u32 r = (u32) c - s->cost;

  bool devmode = false;

  u32 bcap = pg->kbits;
  u32 fcap = PCFG_NOFCAP;

  u32 j = 0;

  while (j < s->nslot)
  {
    const u32 len = token_len (s, j);
    const u32 nxt = j + len;

    const pcfg_tlist_t *ta = &pg->lists[s->list[j]];
    const pcfg_tlist_t *tm = (len == 2) ? &pg->lists[s->list[j + 1]] : NULL;

    const u128 *tsrc = urw_u + (size_t) nxt * span;
    const u128 *dsrc = urw_d + (size_t) nxt * span * nb;

    const bool may = (j >= s->cut);

    const u32 hita = buck[j];
    const u32 hitm = (len == 2) ? buck[j + 1] : 0;

    bool placed = false;

    for (u32 ba = 0; ba < ta->nb && placed == false; ba++)
    {
      // The enumeration skips this bucket, so there is nothing of it to count past. And a candidate
      // that sits in one has no position in this run at all, which is what the caller is asking for.

      if (bucket_out (s, j, ta, ba) == true)
      {
        if (ba == hita) return false;

        continue;
      }

      const u32 nbm = (len == 2) ? tm->nb : 1;

      for (u32 bm = 0; bm < nbm; bm++)
      {
        const bool self = (ba == hita) && (bm == hitm);

        const u32 cb = ta->b_cost[ba] + ((len == 2) ? tm->b_cost[bm] : 0);

        if (cb > r)
        {
          if (self == true) return false;

          continue;
        }

        const u64 prod = sat_mul (ta->b_cnt[ba], (len == 2) ? tm->b_cnt[bm] : 1);

        bool uni = bucket_uni (pg, ta, ba);

        if (len == 2) uni = uni && bucket_uni (pg, tm, bm);

        const u32 bl = bitlen (prod);

        const bool dev = (may == true) && (uni == true) && (bl <= bcap);

        const u128 t = tsrc[r - cb];

        u128 blk  = 0;
        u128 room = 0;
        u128 dblk = 0;

        if (devmode == true)
        {
          if (dev == false)
          {
            if (self == true) return false;

            continue;
          }

          room = dsrc[(size_t) (r - cb) * nb + (bcap - bl)];

          blk = room - taken_in_front (dsrc, nb, r - cb, fcap, bl);
        }
        else
        {
          if (dev == true)
          {
            room = dsrc[(size_t) (r - cb) * nb + (pg->kbits - bl)];

            dblk = room - taken_in_front (dsrc, nb, r - cb, fcap, bl);

            blk = sat_add_u128 (dblk, sat_mul_u128 (prod, t - room));
          }
          else
          {
            blk = sat_mul_u128 (prod, t);
          }
        }

        if (blk == 0)
        {
          if (self == true) return false;

          continue;
        }

        if (self == false)
        {
          n = sat_add_u128 (n, blk);

          continue;
        }

        if ((devmode == false) && (j == devstart))
        {
          if (dev == false) return false;

          devmode = true;
        }

        if (devmode == true)
        {
          // The cell holds the whole bucket, so the entry this slot picked adds nothing here. What is
          // left of n is the rank of the tail inside the cell, and the tokens behind carry it.

          fcap = fcap_behind (fcap, bl);
          bcap = bcap - bl;
        }
        else
        {
          if (dev == true) n = sat_add_u128 (n, dblk);

          fcap = (dev == true) ? (pg->kbits - bl) : PCFG_NOFCAP;

          const u128 w = (dev == true) ? (t - room) : t;

          if (w == 0) return false;

          const u32 mcnt = (len == 2) ? tm->b_cnt[bm] : 1;

          const u64 e = ((u64) (idx[j] - ta->b_start[ba]) * mcnt) + ((len == 2) ? (u64) (idx[j + 1] - tm->b_start[bm]) : 0);

          n = sat_add_u128 (n, sat_mul_u128 (e, w));
        }

        r = r - cb;

        placed = true;

        break;
      }
    }

    if (placed == false) return false;

    j = nxt;
  }

  if (r != 0) return false;

  if (n >= pg->units) return false;

  *out_unit = n;

  return true;
}

// Built and let go here, so the walk can leave by any of its many exits. Not the hot path.

static bool pcfg_rank_unit (const pcfg_global_t *pg, const u32 si, const u32 *idx, u128 *out_unit)
{
  u128 *urw_u = NULL;
  u128 *urw_d = NULL;
  u32   ucap  = 0;
  u32   ucapn = 0;
  u32   usi   = 0xffffffff;

  // unit_scratch () takes the two in turn, so one can be live when it reports failure.

  if (unit_rows (pg, si, &urw_u, &urw_d, &ucap, &ucapn, &usi) == false)
  {
    hcfree (urw_u);
    hcfree (urw_d);

    return false;
  }

  const bool ok = rank_unit_walk (pg, si, idx, out_unit, urw_u, urw_d);

  hcfree (urw_u);
  hcfree (urw_d);

  return ok;
}

// Moving the walk on by one without unranking it again: the last token that can move is stepped and
// everything behind it is laid out afresh. Without the carry almost every candidate on the device
// engine would be unranked from the start, because its last token seldom has a successor that fits.

static bool advance_unit (pcfg_global_t *pg, pcfg_thread_t *th)
{
  if (th->tcnt == 0) return false;

  const pcfg_struct_t *s = &pg->structs[th->si];

  const u32 span = pg->costmax - s->cost + 1;
  const u32 nb   = pg->kbits + 1;

  if (unit_rows (pg, th->si, &th->urows_u, &th->urows_d, &th->urows_cap, &th->urows_capnb, &th->urows_si) == false) return false;

  const u128 *urw_u = th->urows_u;
  const u128 *urw_d = th->urows_d;

  for (u32 ti = th->tcnt; ti-- > 0; )
  {
    const u32 j   = th->tslot[ti];
    const u32 len = token_len (s, j);
    const u32 nxt = j + len;

    const pcfg_tlist_t *ta = &pg->lists[s->list[j]];
    const pcfg_tlist_t *tm = (len == 2) ? &pg->lists[s->list[j + 1]] : NULL;

    const u32 rem  = th->trem[ti];
    const u32 cap  = th->tcap[ti];
    const u32 fcap = th->tfcap[ti];

    // devmode never closes once open, so this token was placed under what the one before it was
    // left in.

    const bool dm_in = (ti > 0) ? th->tdev[ti - 1] : false;

    // The next terminal inside the bucket the token took is the cheapest move there is.

    if (th->tdev[ti] == false)
    {
      const u32 ba = th->tba[ti];
      const u32 bm = th->tbm[ti];

      const u32 mcnt = (len == 2) ? tm->b_cnt[bm] : 1;

      const u64 prod = sat_mul (ta->b_cnt[ba], mcnt);

      if ((th->te[ti] + 1) < prod)
      {
        th->te[ti]++;

        const u64 e = th->te[ti];

        th->idx[j] = ta->b_start[ba] + (u32) (e / mcnt);

        if (len == 2) th->idx[j + 1] = tm->b_start[bm] + (u32) (e % mcnt);

        if (nxt >= s->nslot) return true;

        // What the tokens behind this one were placed under. The terminal that moved does not
        // change any of it: the bucket is the same, so the budget it takes and the room it leaves
        // are too.

        const u32 cb = ta->b_cost[ba] + ((len == 2) ? tm->b_cost[bm] : 0);

        bool uni = bucket_uni (pg, ta, ba);

        if (len == 2) uni = uni && bucket_uni (pg, tm, bm);

        const u32 bl = bitlen (prod);

        const bool may = (j >= s->cut);

        const bool dev = (may == true) && (uni == true) && (bl <= cap);

        th->tcnt     = ti + 1;
        th->devstart = s->nslot;

        const u32 nfcap = (dev == true) ? (pg->kbits - bl) : PCFG_NOFCAP;

        return place_from (pg, th, s, urw_u, urw_d, span, nb, nxt, rem - cb, cap, nfcap, false, 0, 0, 0);
      }
    }

    // A bucket that folds holds the device partitions first and the host entries behind them, and
    // the token that opened devmode sits in the first of the two. When those are spent the host half
    // of the same bucket comes next, at the rank it begins at and with devmode closed. Only after
    // that does the bucket itself move on. Without this the host half is never enumerated and the
    // cells already emitted are emitted again.

    if ((th->tdev[ti] == true) && (dm_in == false))
    {
      th->tcnt     = ti;
      th->devstart = s->nslot;

      if (place_from (pg, th, s, urw_u, urw_d, span, nb, j, rem, cap, fcap, false, th->tdblk[ti], th->tba[ti], th->tbm[ti]) == true) return true;
    }

    // The terminals are spent, so the token takes its next bucket: the same search place_from ()
    // makes, started one bucket further along.

    u32 ba = th->tba[ti];
    u32 bm = th->tbm[ti];

    if (len == 2)
    {
      bm++;

      if (bm >= tm->nb) { bm = 0; ba++; }
    }
    else
    {
      ba++;
    }

    if (ba < ta->nb)
    {
      th->tcnt = ti;

      if (dm_in == false) th->devstart = s->nslot;

      if (place_from (pg, th, s, urw_u, urw_d, span, nb, j, rem, cap, fcap, dm_in, 0, ba, bm) == true) return true;
    }

    // Nothing left here either, so carry into the token before it.
  }

  return false;
}

// Whether this candidate spells one of the hint words more than once.
//
// A hint is a fact about one person, and a password built on a fact holds it once. The grammar has no
// such opinion: it learned that a password is often two letter runs with something between them, and
// once every letter run is the same token those shapes read "football2football5football" as readily as
// "tom1sarah". Over the first 2 million candidates of a 6 word set, 53 per cent of them spell a word
// against itself, and none of that is worth hashing.
//
// The test is on the word a slot drew from rather than on the bytes it wrote, so "tomTom" goes as well:
// those are two case forms of one fact. A run that wants the doubles back names the word twice, which
// makes it two words of the list, and then no slot shares a source with any other.
//
// A structure with one hint slot cannot fail this, and nearly every structure has one, so the count is
// taken at load time and the walk below is for the few that have more.

static bool hint_repeated (const pcfg_global_t *pg, const u32 si, const u32 *idx)
{
  const pcfg_struct_t *s = &pg->structs[si];

  if (s->hslot < 2) return false;

  u32 src[PCFG_MAXSLOT];

  u32 cnt = 0;

  for (u32 j = 0; j < s->nslot; j++)
  {
    if (s->kind[j] != PCFG_SLOT_TERM) continue;

    const pcfg_tlist_t *t = &pg->lists[s->list[j]];

    if (t->ty != 'H') continue;

    const u32 w = pg->hw_src[hint_word_of (t, idx[j])];

    for (u32 k = 0; k < cnt; k++) if (src[k] == w) return true;

    src[cnt] = w;

    cnt++;
  }

  return false;
}

// How many candidates the card makes out of this base word, which is the product of the bucket widths
// behind the cut, capped at the inner loop the launch has room for.

static u32 unit_rect (const pcfg_global_t *pg, const pcfg_thread_t *th)
{
  const pcfg_struct_t *s = &pg->structs[th->si];

  u64 rect = 1;

  for (u32 j = th->devstart; j < s->nslot; j++)
  {
    const pcfg_tlist_t *t = &pg->lists[s->list[j]];

    rect = sat_mul (rect, t->b_cnt[th->buck[j]]);
  }

  const u32 out = (rect < pg->il_cnt) ? (u32) rect : pg->il_cnt;

  return out;
}

// Onto the next base word, which is the step the walk takes whether or not this one produced a
// candidate.

static void unit_step (pcfg_global_t *pg, pcfg_thread_t *th)
{
  th->pos++;

  th->valid = false;

  if (pg->walk == true)
  {
    if (advance_unit (pg, th) == true) th->valid = true;
  }
}

static int unit_emit (pcfg_global_t *pg, pcfg_thread_t *th, u8 *out_buf, const int out_size, pcfg_cell_t *cell)
{
  if (th->pos >= pg->units) return GENERIC_RC_EOF;

  if (th->valid == false)
  {
    if (unrank_unit (pg, th->pos, th) == false) return GENERIC_RC_ERROR;
  }

  if (th->omen == true)
  {
    // On a cell of the escape the kernel unranks the candidates out of the tables in the pool, so the
    // cell carries no slots: what it carries is which model, which level, and where in the level.

    cell->slot_cnt = 0;
    cell->rect     = (u32) th->omen_rect;
    cell->blk      = 0;
    cell->flags    = PCFG_CELL_OMEN;

    cell->slots[0].pool_off = th->omen_t;
    cell->slots[0].radix    = (u32) (th->omen_n & 0xffffffffULL);
    cell->slots[0].digit    = (u32) ((th->omen_n >> 32) & 0xffffffffULL);
    cell->slots[0].packed   = pg->omen_pool_base;

    // slots[1] carries which model the cell came from, and slots[2] has no landing yet: it is filled
    // in below.

    cell->slots[1].pool_off = th->omen_mi;
    cell->slots[2].digit    = 0;

    // The base word is a candidate of this cell. The kernel never reads it, but hashcat judges it
    // against the mode's length range before the cell reaches a device, and a cell whose base word is
    // refused is dropped whole.
    //
    // A cell of the grammar can hand over its first candidate and be judged fairly, because its
    // candidates share one length. A cell of the escape spans several, and its first is only the one
    // the walk reaches first, so judging the cell on it would throw away the candidates that would
    // have passed. Hence the search, and the first candidate where it finds none.

    int len = 0;

    if (omen_unrank (pg, th, th->omen_oi, th->omen_n) == true)
    {
      // The landing this walk just reached goes to the device with the cell. Every lane of it resumes
      // from it rather than scanning the model's openings again to arrive at the same place, and the
      // openings are the whole cost of the escape on a device. Taken here, before the search below
      // for a length the mode accepts, because that search walks on and moves the landing.

      cell->slots[1].radix    = th->om.lni;
      cell->slots[1].digit    = th->om.ipl;
      cell->slots[1].packed   = th->om.ipi;
      cell->slots[2].pool_off = (u32) (th->om.ipn & 0xffffffffULL);
      cell->slots[2].radix    = (u32) ((th->om.ipn >> 32) & 0xffffffffULL);
      cell->slots[2].digit    = 1;

      u8  first_buf[PCFG_OMEN_MAXBYTE];
      const u32 first_len = th->om.len;

      memcpy (first_buf, th->om.buf, (first_len < sizeof (first_buf)) ? first_len : sizeof (first_buf));

      // pwmax of zero is a run that never said what it accepts, and then the first candidate stands
      // and the cell is not walked at all.

      if (pg->pwmax != 0)
      {
        for (u64 seen = 1; (th->om.len < pg->pwmin) || (th->om.len > pg->pwmax); seen++)
        {
          if (seen >= th->omen_rect)        break;
          if (omen_next (pg, th) == false)  break;
        }
      }

      const u8 *take_buf = th->om.buf;
      u32       take_len = th->om.len;

      if ((pg->pwmax != 0) && ((take_len < pg->pwmin) || (take_len > pg->pwmax)))
      {
        take_buf = first_buf;
        take_len = first_len;
      }

      len = (int) take_len;

      if (len > (int) pg->maxbyte) len = (int) pg->maxbyte;

      const int room = (len < out_size) ? len : out_size;

      memcpy (out_buf, take_buf, (size_t) room);
    }

    th->pos++;
    th->valid = false;

    return len;
  }

  // Nothing is built for a base word that spells a hint word twice, and no cell is laid out for it
  // either. The position is spent the same way, so the walk steps over it and the run books it as
  // rejected.

  if ((pg->hint_once == true) && (hint_repeated (pg, th->si, th->idx) == true))
  {
    // The cell this base word would have carried stood for a rectangle of candidates rather than for
    // one, so the rectangle is worked out even though no cell is laid out. It is what the run books as
    // rejected, and a progress that counts one candidate for a cell of thousands never reaches the end.

    cell->rect = unit_rect (pg, th);

    unit_step (pg, th);

    return GENERIC_RC_SKIP;
  }

  const int len = assemble (pg, th, out_buf, out_size);

  if (len < 0) return len;

  const pcfg_struct_t *s = &pg->structs[th->si];

  u32 off[PCFG_MAXSLOT];
  u32 wid[PCFG_MAXSLOT];

  slot_geometry (pg, th, s, off, wid);

  cell->slot_cnt = s->nslot - th->devstart;

  cell->flags = (pg->varlen == true) ? PCFG_CELL_VARLEN : 0;

  cell->rect = unit_rect (pg, th);

  u32 from = 0;

  for (u32 j = th->devstart; j < s->nslot; j++)
  {
    const pcfg_tlist_t *t = &pg->lists[s->list[j]];

    const u32 b = th->buck[j];
    const u32 k = j - th->devstart;

    if (s->kind[j] != PCFG_SLOT_MASK) from = k;

    cell->slots[k].pool_off = (pg->varlen == true)
                            ? pg->ent_base[s->list[j]] + t->b_start[b]
                            : pg->pool_base[s->list[j]] + t->off[t->b_start[b]];

    cell->slots[k].radix    = t->b_cnt[b];
    cell->slots[k].packed   = (wid[j] & 0xff) | ((off[j] & 0xff) << 8) | (((s->kind[j] == PCFG_SLOT_MASK) ? PCFG_SLOT_KIND_CASE : PCFG_SLOT_KIND_BYTES) << 16) | ((from & 0xff) << 24);

    if (s->kind[j] == PCFG_SLOT_MASK)
    {
      const u32 aj = th->devstart + from;

      const pcfg_tlist_t *ta = &pg->lists[s->list[aj]];

      cell->slots[k].digit = (pg->varlen == true)
                           ? pg->pool_ubase[s->list[aj]] - pg->pool_base[s->list[aj]]
                           : pg->pool_ubase[s->list[aj]] + ta->off[ta->b_start[th->buck[aj]]];
    }
    else
    {
      cell->slots[k].digit = 0;
    }
  }

  unit_step (pg, th);

  return len;
}

// Cut one account name into the hints this candidate may use, and point the thread at them.
//
// Every hint but one is a substring of the name, so this is a walk over a short string. It happens once
// per candidate because the account changes on every candidate: the stream is round major and the
// account is the position modulo the hash count, which is what the attack's pairing of word N with
// salt N requires.
//
// Returns how many words the account actually has, which may be fewer than the list is wide. The digit
// wraps onto them in assemble (). It may also be none, for a line whose account name was empty.

static u32 hint_account (const pcfg_global_t *pg, pcfg_thread_t *th, const u64 a)
{
  th->hint     = th->hint_own;
  th->hint_cnt = 0;

  hlfmt_word_t words[PCFG_HINT_MAX];

  // The whole list rather than hint_cnt of it, for the reason feed_association gives at its own call:
  // a narrower cap returns different words and not merely fewer. The grid is hint_cnt wide and the
  // digit wraps onto whatever the account really has.

  const u32 cnt = hlfmt_hash_hints (pg->hcctx, a, words, PCFG_HINT_MAX, th->hint_scratch, ASSOCIATION_HINT_SCRATCH);

  for (u32 i = 0; i < cnt; i++)
  {
    th->hint_own[i].buf = (const u8 *) words[i].buf;
    th->hint_own[i].len = words[i].len;
  }

  th->hint_cnt = cnt;

  return cnt;
}

// One candidate of the account attack.
//
// The position divides into which round this is and which account inside it. The round is the grammar
// rank and every account in the round shares it, so the unranked template is kept and only rebuilt
// when the round turns over. That is the whole reason the hint index lives inside the grammar rather
// than beside it: with it outside, consecutive candidates would land on different structures and the
// suffix table would be rebuilt for each of them.

static int account_emit (pcfg_global_t *pg, pcfg_thread_t *th, u8 *out_buf, const int out_size)
{
  if (th->pos >= (pg->acct_rounds * pg->acct_cnt)) return GENERIC_RC_EOF;

  const u128 r = th->pos / pg->acct_cnt;
  const u64  a = u128_lo (th->pos % pg->acct_cnt);

  if ((th->round_valid == false) || (th->round != r) || (th->valid == false))
  {
    if (unrank (pg, r, th) == false) return GENERIC_RC_EOF;

    th->round       = r;
    th->round_valid = true;
  }

  th->pos++;

  // An account with no name yields no word, and a candidate of length zero is how it keeps its place. -a 9 pairs word N with salt N, so a word that is not produced at all moves every later word
  // onto the previous hash and hashcat stops the run rather than allow it.

  if (hint_account (pg, th, a) == 0) return 0;

  const int len = assemble (pg, th, out_buf, out_size);

  if (len < 0) return len;

  // A candidate longer than the buffer is one this attack cannot use. Everywhere else hashcat reads it
  // again into a wider buffer or throws it away and takes the next word, and -a 9 can do neither,
  // because a word that is not produced moves every later word onto the previous hash. So it stops the
  // run instead, and one account name long enough to fill four hint slots would stop it.
  //
  // The zero length candidate an account with no name gets is what this one gets too. It keeps its
  // place and guesses nothing.

  if (len > out_size) return 0;

  return len;
}

// Onto the next candidate, which is the step the walk takes whether or not this position produced
// one. The odometer turns its innermost slot where it can and unranks the position behind it where it
// cannot, and the escape has a walk of its own.

static void plain_step (const pcfg_global_t *pg, pcfg_thread_t *th)
{
  th->pos++;

  if (th->omen == true)
  {
    if (omen_next (pg, th) == false) th->valid = false;
  }
  else if (th->idx[th->inner] + 1 < th->inner_end)
  {
    th->idx[th->inner]++;
  }
  else
  {
    th->valid = false;
  }
}

static int plain_emit (pcfg_global_t *pg, pcfg_thread_t *th, u8 *out_buf, const int out_size)
{
  if (th->pos >= pg->keyspace) return GENERIC_RC_EOF;

  if (th->valid == false)
  {
    // Behind a stub the only thing that fails is a position in the escape, and that is not the end of
    // the input.

    if (unrank (pg, th->pos, th) == false)
    {
      if (pg->omen_stub == true) return GENERIC_RC_ERROR;

      return GENERIC_RC_EOF;
    }
  }

  // A candidate that spells one hint word twice is not built at all. The position is spent either
  // way, so the walk steps over it and the run books it as rejected.

  if ((pg->hint_once == true) && (th->omen == false) && (hint_repeated (pg, th->si, th->idx) == true))
  {
    plain_step (pg, th);

    return GENERIC_RC_SKIP;
  }

  const int len = assemble (pg, th, out_buf, out_size);

  if (len < 0) return len;

  // The escape is not held to pw_min and pw_max the way the grammar is. Its ladder drops a level whose
  // lengths lie wholly outside them, but a level that straddles the bound holds guesses on both sides and
  // the walk cannot pin one length, so the guesses outside are stepped over here and booked as rejected
  // rather than handed on. The count still carries them, which is what the rejects on the status line say.

  if ((th->omen == true) && (pg->pwmax != 0) && (((u32) len < pg->pwmin) || ((u32) len > pg->pwmax)))
  {
    plain_step (pg, th);

    return GENERIC_RC_SKIP;
  }

  plain_step (pg, th);

  return len;
}

#define PCFG_PF_CHUNK   4096

#define PCFG_PF_SLOTS_DEF 16
#define PCFG_PF_SLOTS_MAX 256
#define PCFG_PF_MAXW    16

#define PCFG_PF_WORKERS_AUTO 0xffffffff

#define PCFG_PF_WORKERS_PLAIN 8

#define PCFG_PF_WLEN    256

#define PCFG_PF_EMPTY   0
#define PCFG_PF_FILLING 1
#define PCFG_PF_READY   2

typedef struct
{
  u8          *pool;
  u32         *off;
  int         *wlen;
  pcfg_cell_t *cell;

  u32 cnt;
  u64 seq;
  u32 gen;
  int state;

} pcfg_pf_slot_t;

typedef struct pcfg_pf
{
  pcfg_global_t *pg;

  hc_thread_mutex_t mux;
  hc_thread_cond_t  cv;

  u64  assign;
  u64  take;
  u128 base;
  u32  gen;
  bool stop;

  pcfg_pf_slot_t slot[PCFG_PF_SLOTS_MAX];

  u32 slots;

  u32         nworker;
  hc_thread_t worker[PCFG_PF_MAXW];

  bool amp;

  int held;
  u32 held_at;

} pcfg_pf_t;

#if defined (_WIN)
static HC_API_CALL DWORD pf_worker (void *arg)
#else
static HC_API_CALL void *pf_worker (void *arg)
#endif
{
  pcfg_pf_t *pf = (pcfg_pf_t *) arg;

  pcfg_global_t *pg  = pf->pg;
  const bool     amp = pf->amp;

  pcfg_thread_t *th = (pcfg_thread_t *) hccalloc (1, sizeof (pcfg_thread_t));

  hint_seed (pg, th);

  hc_thread_mutex_lock (pf->mux);

  while (pf->stop == false)
  {
    const u32 si = (u32) (pf->assign % pf->slots);

    pcfg_pf_slot_t *sl = &pf->slot[si];

    if (sl->state != PCFG_PF_EMPTY)
    {
      hc_thread_cond_wait (pf->cv, pf->mux);

      continue;
    }

    const u64  seq = pf->assign++;
    const u32  gen = pf->gen;
    const u128 pos = pf->base + ((u128) seq * PCFG_PF_CHUNK);

    sl->state = PCFG_PF_FILLING;
    sl->seq   = seq;
    sl->gen   = gen;

    hc_thread_mutex_unlock (pf->mux);

    th->pos   = pos;
    th->valid = false;

    u32 n    = 0;
    u32 used = 0;

    for (; n < PCFG_PF_CHUNK; n++)
    {

      if ((used + PCFG_PF_WLEN) > (PCFG_PF_CHUNK * PCFG_PF_WLEN)) break;

      u8 *at = sl->pool + used;

      sl->off[n] = used;

      const int len = (amp == true)
                    ? unit_emit  (pg, th, at, PCFG_PF_WLEN, &sl->cell[n])
                    : plain_emit (pg, th, at, PCFG_PF_WLEN);

      // A skipped position is one this chunk holds and has no candidate for, so it is recorded and the
      // chunk carries on. Ending the chunk on it instead would leave the positions behind it to the
      // chunk after this one, which starts where this one was told to end rather than where it stopped.

      if (len == GENERIC_RC_SKIP) { sl->wlen[n] = len; continue; }

      if (len < 0) { sl->wlen[n] = len; n++; break; }

      sl->wlen[n] = len;

      used += (len < PCFG_PF_WLEN) ? (u32) len : PCFG_PF_WLEN;
    }

    hc_thread_mutex_lock (pf->mux);

    sl->cnt = n;

    sl->state = (sl->gen == pf->gen) ? PCFG_PF_READY : PCFG_PF_EMPTY;

    hc_thread_cond_broadcast (pf->cv);
  }

  hc_thread_mutex_unlock (pf->mux);

  thread_scratch_free (th);

  hcfree (th);

  return 0;
}

static void pf_reset (pcfg_pf_t *pf, const u128 pos)
{
  hc_thread_mutex_lock (pf->mux);

  if (pf->held >= 0)
  {
    pf->slot[pf->held].state = PCFG_PF_EMPTY;

    pf->held = -1;
  }

  for (u32 i = 0; i < pf->slots; i++)
  {
    if (pf->slot[i].state == PCFG_PF_READY) pf->slot[i].state = PCFG_PF_EMPTY;
  }

  pf->gen++;
  pf->base   = pos;
  pf->assign = 0;
  pf->take   = 0;

  hc_thread_cond_broadcast (pf->cv);
  hc_thread_mutex_unlock (pf->mux);
}

static bool pcfg_pf_early (void)
{
  static int early = -1;

  if (early < 0)
  {
    const char *env = getenv ("PCFG_PF_EARLY");

    early = (env != NULL) ? atoi (env) : 1;
  }

  return (early != 0);
}

static pcfg_pf_t *pf_start (pcfg_global_t *pg, const u32 nworker, const bool amp, const u128 pos)
{
  pcfg_pf_t *pf = (pcfg_pf_t *) hccalloc (1, sizeof (pcfg_pf_t));

  pf->pg   = pg;
  pf->held = -1;
  pf->amp  = amp;
  pf->base = pos;

  pf->slots = PCFG_PF_SLOTS_DEF;

  const char *slotsenv = getenv ("PCFG_PF_SLOTS");

  if (slotsenv != NULL) pf->slots = (u32) strtoul (slotsenv, NULL, 10);

  if (pf->slots < nworker + 1)     pf->slots = nworker + 1;
  if (pf->slots > PCFG_PF_SLOTS_MAX) pf->slots = PCFG_PF_SLOTS_MAX;

  hc_thread_mutex_init (pf->mux);
  hc_thread_cond_init (pf->cv);

  for (u32 i = 0; i < pf->slots; i++)
  {
    pf->slot[i].pool = (u8 *)  hcmalloc ((size_t) PCFG_PF_CHUNK * PCFG_PF_WLEN);
    pf->slot[i].off  = (u32 *) hcmalloc ((size_t) PCFG_PF_CHUNK * sizeof (u32));
    pf->slot[i].wlen = (int *) hcmalloc ((size_t) PCFG_PF_CHUNK * sizeof (int));

    pf->slot[i].cell = (amp == true) ? (pcfg_cell_t *) hcmalloc ((size_t) PCFG_PF_CHUNK * sizeof (pcfg_cell_t)) : NULL;
  }

  // Only the workers that really started are counted, because pf_stop () joins that many, and a
  // handle that was never handed out is not one to wait on.

  pf->nworker = 0;

  for (u32 i = 0; i < nworker; i++)
  {
    if (hc_thread_create_ok (pf->worker[pf->nworker], pf_worker, pf) == true) pf->nworker++;
  }

  return pf;
}

static void pf_stop (pcfg_pf_t *pf)
{
  hc_thread_mutex_lock (pf->mux);

  pf->stop = true;

  hc_thread_cond_broadcast (pf->cv);
  hc_thread_mutex_unlock (pf->mux);

  for (u32 i = 0; i < pf->nworker; i++) hc_thread_join (pf->worker[i]);

  for (u32 i = 0; i < pf->slots; i++)
  {
    hcfree (pf->slot[i].pool);
    hcfree (pf->slot[i].off);
    hcfree (pf->slot[i].wlen);
    hcfree (pf->slot[i].cell);
  }

  hc_thread_mutex_delete (pf->mux);
  hc_thread_cond_delete (pf->cv);

  hcfree (pf);
}

static int pf_next (pcfg_pf_t *pf, u8 *out_buf, const int out_size, pcfg_cell_t *cell, u128 *pos)
{
  if (pf->held < 0)
  {
    hc_thread_mutex_lock (pf->mux);

    const u32 si = (u32) (pf->take % pf->slots);

    while ((pf->slot[si].state != PCFG_PF_READY) || (pf->slot[si].seq != pf->take))
    {
      hc_thread_cond_wait (pf->cv, pf->mux);
    }

    pf->held    = (int) si;
    pf->held_at = 0;

    hc_thread_mutex_unlock (pf->mux);
  }

  pcfg_pf_slot_t *sl = &pf->slot[pf->held];

  if (pf->held_at >= sl->cnt)
  {
    hc_thread_mutex_lock (pf->mux);

    sl->state = PCFG_PF_EMPTY;

    pf->held = -1;
    pf->take++;

    hc_thread_cond_broadcast (pf->cv);
    hc_thread_mutex_unlock (pf->mux);

    return pf_next (pf, out_buf, out_size, cell, pos);
  }

  const u32 at = pf->held_at++;

  if (pos != NULL) pos[0] = pf->base + ((u128) sl->seq * PCFG_PF_CHUNK) + at;

  const int len = sl->wlen[at];

  if (len < 0)
  {
    // A skipped position wrote no bytes but it did work out the rectangle its cell would have held,
    // and that is the count the run books as rejected.

    if ((len == GENERIC_RC_SKIP) && (cell != NULL)) cell[0] = sl->cell[at];

    return len;
  }

  int cp = (len < out_size) ? len : out_size;

  if (cp > PCFG_PF_WLEN) cp = PCFG_PF_WLEN;

  memcpy (out_buf, sl->pool + sl->off[at], cp);

  if (cell != NULL) cell[0] = sl->cell[at];

  return len;
}

// How many ways one candidate is allowed to be spelled before the search stops looking for more. A
// password with several derivations is ordinary, "password" is both A8 and A4A4, but the ones past a
// handful are all deeper in the run than the ones already found and cannot change the answer.

#define PCFG_LOOKUP_MAXHIT  16
#define PCFG_LOOKUP_MAXWAYS (1u << 16)

typedef struct
{
  bool found;
  bool ranked;
  bool omen;

  // Whether a structure spells this candidate and the run refuses every way of doing it, which is
  // what a candidate holding one hint word twice looks like from here.

  bool once;

  u32 si;
  u32 idx[PCFG_MAXSLOT];

  u32 oi;

  // Which guess of that level, which is what says which of the level's cells holds it.

  u64 oidx;

  u32  cost;
  u128 pos;

  // The structure's own answer, kept even where the escape reaches the candidate first. cost and pos
  // above then describe the escape while si and idx still describe the structure, so without this the
  // report cannot say that both of them reach this candidate.

  bool s_ranked;
  u32  s_cost;

  bool has_unit;
  u128 unit;

} pcfg_hit_t;

// The lowest position this grammar reaches a candidate at, over every structure that spells it and
// over the escape as well.
//
// Lowest and not first: a candidate the grammar spells twice is emitted twice, and the run finds it
// at the earlier of the two. The escape competes on the same terms, so a password a structure spells
// late and the trellis reaches early is reported where the run actually meets it.
//
// found without ranked is a real answer and not a failure: the grammar does spell it, and the cost
// of spelling it lands past the last level build_index () laid down.

// Where a cell of the escape sits in the unit order, which is the same question pcfg_rank_unit ()
// answers for a structure. The level takes the seat the ladder gave it and the cell is which batch
// of that level the guess falls in.

static bool pcfg_rank_unit_omen (const pcfg_global_t *pg, const u32 oi, const u64 oidx, u128 *out_unit)
{
  if (pg->ulvl_cnt == 0)       return false;
  if (oi >= pg->omen_lvl_cnt)  return false;

  const int li = level_of (pg, pg->omen_lvl[oi].cost);

  if (li == -1)             return false;
  if (pg->uls_cnt[li] == 0) return false;

  const u32 want = pg->structs_cnt + oi;

  const u32 *ss = pg->uls_struct[li];

  u32 lo = 0;
  u32 hi = pg->uls_cnt[li] - 1;

  while (lo < hi)
  {
    const u32 mid = (lo + hi + 1) / 2;

    if (ss[mid] <= want) lo = mid; else hi = mid - 1;
  }

  // The level is missing from the unit index when the pool could not hold its tables, which is what
  // omen_dev says. The host still ranks it, so the caller is told the position and not the cell.

  if (ss[lo] != want) return false;

  const u128 seat = sat_add_u128 (pg->ulvl_pref[li], pg->uls_pref[li][lo]);

  out_unit[0] = sat_add_u128 (seat, oidx / omen_batch (pg));

  return true;
}

// Whether a candidate holds one contains= piece at off: each of its bytes there is one the piece admits.

static bool contains_at (const mask_css_t *f, const u8 *pw, const u32 off)
{
  for (u32 i = 0; i < f->cnt; i++)
  {
    if (mask_css_allows (f, i, pw[off + i]) == false) return false;
  }

  return true;
}

// How many places a candidate holds one contains= piece at.

static u32 contains_places (const mask_css_t *f, const u8 *pw, const u32 pwlen)
{
  u32 places = 0;

  for (u32 off = 0; (off + f->cnt) <= pwlen; off++)
  {
    if (contains_at (f, pw, off) == true) places++;
  }

  return places;
}

// How many ways a candidate holds all of the contains= pieces, each on bytes of its own, which is how
// many times the run makes it from one derivation. Counted from the end of the candidate back, over the
// set of pieces already placed: at each byte either no piece starts, or one not yet placed does, so each
// way is counted once. The count stops at PCFG_LOOKUP_MAXWAYS. Without the memory to count, one way is
// assumed, which leaves the lookup cap where a run without the setting has it.

static u64 contains_ways (const pcfg_global_t *pg, const u8 *pw, const u32 pwlen)
{
  const u32 sets = 1u << pg->cpiece_cnt;
  const u32 full = sets - 1;

  u64 *ways = (u64 *) hccalloc ((size_t) (pwlen + 1) * sets, sizeof (u64));

  if (ways == NULL) return 1;

  ways[((size_t) pwlen * sets) + full] = 1;

  for (u32 p = pwlen; p > 0; p--)
  {
    const u32 at = p - 1;

    for (u32 m = 0; m < sets; m++)
    {
      u64 w = ways[((size_t) p * sets) + m];

      for (u32 k = 0; k < pg->cpiece_cnt; k++)
      {
        const mask_css_t *f = pg->cpiece[k];

        if ((m & (1u << k)) != 0) continue;

        if ((at + f->cnt) > pwlen) continue;

        if (contains_at (f, pw, at) == false) continue;

        w = sat_add (w, ways[((size_t) (at + f->cnt) * sets) + (m | (1u << k))]);
      }

      ways[((size_t) at * sets) + m] = MIN (w, (u64) PCFG_LOOKUP_MAXWAYS);
    }
  }

  const u64 total = ways[0];

  hcfree (ways);

  return total;
}

static bool lookup_find (pcfg_global_t *pg, const u8 *pw, const u32 pwlen, pcfg_hit_t *hit)
{
  // A contains= run holds every derivation of a candidate once for each way the candidate holds its
  // pieces apart, and the copies of one structure sit next to each other. With the cap as it is, the
  // copies of the first few structures would crowd out one further down that reaches the candidate
  // sooner. So the cap grows with them, and the search sees as many structures as it does without the
  // setting. It stops growing at PCFG_LOOKUP_MAXWAYS, which only a candidate holding a short piece many
  // times over reaches.

  u64 maxhit = PCFG_LOOKUP_MAXHIT;

  if (pg->cpiece_cnt > 0) maxhit = MIN (maxhit * contains_ways (pg, pw, pwlen), (u64) PCFG_LOOKUP_MAXWAYS);

  u32 *si = (u32 *) hcmalloc (((size_t) maxhit + 1) * sizeof (u32));

  u32 (*idx)[PCFG_MAXSLOT] = (u32 (*)[PCFG_MAXSLOT]) hcmalloc (((size_t) maxhit + 1) * sizeof (*idx));

  if ((si == NULL) || (idx == NULL))
  {
    hcfree (si);
    hcfree (idx);

    return false;
  }

  const u32 cnt = pcfg_parse (pg, pw, pwlen, si, idx, (u32) maxhit);

  for (u32 i = 0; i < cnt; i++)
  {
    // A derivation the run steps over is not a place it reaches the candidate. It is dropped rather
    // than reported, because another structure may spell the same candidate without asking for one
    // hint word twice, and that one is the answer.

    if ((pg->hint_once == true) && (hint_repeated (pg, si[i], idx[i]) == true))
    {
      hit->once = true;

      continue;
    }

    u128 pos  = 0;
    u32  cost = 0;

    const bool ok = pcfg_rank (pg, si[i], idx[i], &pos, &cost);

    if (hit->found == false)
    {
      hit->found = true;
      hit->si    = si[i];
      hit->cost  = cost;

      memcpy (hit->idx, idx[i], sizeof (hit->idx));
    }

    if (ok == false) continue;

    if ((hit->ranked == false) || (pos < hit->pos))
    {
      hit->ranked   = true;
      hit->omen     = false;
      hit->si       = si[i];
      hit->cost     = cost;
      hit->pos      = pos;
      hit->s_ranked = true;
      hit->s_cost   = cost;

      memcpy (hit->idx, idx[i], sizeof (hit->idx));
    }
  }

  if (pg->omen_lvl_cnt > 0)
  {
    u32  oi   = 0;
    u64  oidx = 0;
    u128 opos = 0;

    if (pcfg_omen_lookup (pg, pw, pwlen, &oi, &oidx, &opos) == true)
    {
      hit->found = true;

      if ((hit->ranked == false) || (opos < hit->pos))
      {
        hit->ranked = true;
        hit->omen   = true;
        hit->oi     = oi;
        hit->oidx   = oidx;
        hit->cost   = pg->omen_lvl[oi].cost;
        hit->pos    = opos;
      }
    }
  }

  if ((hit->ranked == true) && (pg->ulvl_cnt > 0))
  {
    u128 unit = 0;

    // Two ways in, because a guess from the escape goes through no structure at all: one walks the
    // slots of a structure, the other finds the level's seat in the index and which of its cells the
    // guess fell in.

    const bool placed = (hit->omen == true)
                      ? pcfg_rank_unit_omen (pg, hit->oi, hit->oidx, &unit)
                      : pcfg_rank_unit (pg, hit->si, hit->idx, &unit);

    if (placed == true)
    {
      hit->has_unit = true;
      hit->unit     = unit;
    }
  }

  hcfree (si);
  hcfree (idx);

  return hit->found;
}

static void lookup_struct_name (const pcfg_global_t *pg, const u32 si, char *out_buf, const size_t out_size)
{
  const pcfg_struct_t *s = &pg->structs[si];

  int at = 0;

  out_buf[0] = 0;

  for (u32 j = 0; j < s->nslot; j++)
  {
    if (s->kind[j] == PCFG_SLOT_MASK) continue;

    const pcfg_tlist_t *t = &pg->lists[s->list[j]];

    const int rc = snprintf (out_buf + at, out_size - (size_t) at, "%c%u", t->ty, t->ln);

    if (rc < 0) break;

    at += rc;

    if ((size_t) at >= out_size) break;
  }
}

// The derivation itself, one slot at a time, "A8=Password C8=ULLLLLLL D3=123". The mask slot is
// shown here and not in the name, because it is half of what the candidate is made of and leaving
// it out would make the parts fail to spell the whole.
//
// A terminal is printed as the bytes it holds. A grammar holds whatever its training data held, so
// a terminal is not always printable, and turning it into something that is would be showing the
// user a candidate the run does not produce.

static void lookup_slots (const pcfg_global_t *pg, const pcfg_hit_t *hit, char *out_buf, const size_t out_size)
{
  const pcfg_struct_t *s = &pg->structs[hit->si];

  int at = 0;

  out_buf[0] = 0;

  for (u32 j = 0; j < s->nslot; j++)
  {
    const pcfg_tlist_t *t = &pg->lists[s->list[j]];

    const u32 e = hit->idx[j];

    // A hint slot names one of the words the run was given, and those live beside the list rather
    // than in it. Everything else reads the list.

    const bool hint = (t->ty == 'H') && (pg->hint_cased == true);

    const u8 *val = (hint == true) ? pg->hw[hint_word_of (t, e)].buf : (t->buf + t->off[e]);
    const u32 len = (hint == true) ? pg->hw[hint_word_of (t, e)].len : (t->off[e + 1] - t->off[e]);

    const int rc = snprintf (out_buf + at, out_size - (size_t) at, "%s%c%u=%.*s", (at == 0) ? "" : " ", t->ty, t->ln, (int) len, (const char *) val);

    if (rc < 0) break;

    at += rc;

    if ((size_t) at >= out_size) break;
  }
}

// The answer to lookup=, and the whole of what this run does.
//
// It is printed whatever --quiet says. The question is the run, and a run that answers nothing has
// done nothing. --stdout sets quiet itself and is the natural way to ask when there is no hash to
// hand, so a quiet gate here would silence the common case.
//
// Every number below is about the run that was typed, which is the point of answering from in here.
// The engine decides whether -s counts candidates or base words, and it decides whether the OMEN
// escape is part of the attack at all, and the feed was told which engine it got before global_init
// () ran (generic_global_ctx_t::dev_enable, settled at src/generic.c:463).

static void lookup_report (generic_global_ctx_t *global_ctx, pcfg_global_t *pg)
{
  global_ctx->described = true;

  const bool dev = global_ctx->dev_enable;

  event_log_info (pg->hcctx, "lookup: '%s'", pg->lookup);

  // A candidate is bytes, and a grammar trained on real passwords derives words no shell can pass.
  // $HEX[...] is how the potfile and --show write such a word, and how -a 0 and -a 3 already take
  // one, so it is taken here as well. The line above echoes what was typed rather than what it
  // decodes to, so a hex string that is not the one meant is visible in the answer.
  //
  // The length is bounded here and not only in user_options.c, because lookup= is a setting a
  // command line can hand to the feed directly, and that route passes no option validation.

  const u8 *arg     = (const u8 *) pg->lookup;
  const u32 arg_len = (u32) strlen (pg->lookup);

  u8 cand[PW_MAX];

  u32 cand_len = 0;

  if (is_hexify (arg, arg_len) == true)
  {
    if (((arg_len - 6) / 2) > PW_MAX)
    {
      event_log_info (pg->hcctx, "lookup: that decodes to more than %d bytes, which is longer than any candidate", PW_MAX);

      return;
    }

    cand_len = (u32) exec_unhexify (arg, arg_len, cand, sizeof (cand));
  }
  else
  {
    if (arg_len > PW_MAX)
    {
      event_log_info (pg->hcctx, "lookup: that is longer than %d bytes, which is longer than any candidate", PW_MAX);

      return;
    }

    memcpy (cand, arg, arg_len);

    cand_len = arg_len;
  }

  pcfg_hit_t hit;

  memset (&hit, 0, sizeof (hit));

  const bool found = lookup_find (pg, cand, cand_len, &hit);

  if (found == false)
  {
    // Spelled, and spelled only by repeating one of the words. The run walks that position and steps
    // over it, so the answer is that this attack does not try this password rather than where it does.

    if (hit.once == true)
    {
      event_log_info (pg->hcctx, "lookup: this grammar spells it, but every way it does uses one of your hint words twice");
      event_log_info (pg->hcctx, "lookup: so this attack never tries this password. name that word twice in hintwords, or give hintrepeat=1, and ask again");

      return;
    }

    // A password without one of the pieces is not in a contains= run, whatever the grammar spells.

    for (u32 k = 0; k < pg->cpiece_cnt; k++)
    {
      if (contains_places (pg->cpiece[k], cand, cand_len) > 0) continue;

      event_log_info (pg->hcctx, "lookup: it does not hold %s anywhere, so this attack never tries this password", pg->cpiece_text[k]);

      return;
    }

    // Nor is one that holds every piece, but only where two of them would share a byte.

    if ((pg->cpiece_cnt > 1) && (contains_ways (pg, cand, cand_len) == 0))
    {
      event_log_info (pg->hcctx, "lookup: it holds the pieces of %s only where two of them share a byte, so this attack never tries this password", pg->contains);

      return;
    }

    // Case 3, and the reason the setting exists. No structure spells this password, so the OMEN
    // escape is the only route left, and this run does not carry it. There is nothing here to
    // search either: a run that dropped the escape never built its tables, so what can be said is
    // that this attack does not contain the password, not where in it the password would be.

    if ((pg->m_lines > 0) && (pg->omen_lvl_cnt == 0))
    {
      event_log_info (pg->hcctx, "lookup: no structure in this grammar derives it, so the OMEN escape is the only route to it");

      if ((pg->omen_want == false) && (pg->mcss != NULL))
      {
        event_log_info (pg->hcctx, "lookup: and a filtered run has no escape, because the filter holds the grammar and the escape has no terminals for it to hold");
        event_log_info (pg->hcctx, "lookup: so this attack never tries this password. ask again without %s= for the offset", filter_name (pg));
      }
      else if (pg->omen_want == false)
      {
        event_log_info (pg->hcctx, "lookup: and this run drops the escape, because omen=0 was given");
        event_log_info (pg->hcctx, "lookup: so this attack never tries this password. ask again without omen=0 for the offset");
      }
      else
      {
        event_log_info (pg->hcctx, "lookup: and this run has no escape to carry, for the reason given above");
        event_log_info (pg->hcctx, "lookup: so this attack never tries this password");
      }

      return;
    }

    // Not derivable at all. Every structure was tried and so was the escape, where one is carried.

    event_log_info (pg->hcctx, "lookup: not derivable. nothing in this grammar produces it, at any cost and at any -s");
    event_log_info (pg->hcctx, "lookup: it needs a ruleset trained on its parts, named alongside this one to merge the two");

    return;
  }

  // Derivable, but the run stops short of it. The structure is in the grammar and the terminals are
  // in their lists, and the costs add up past the last level build_index () laid down.

  if (hit.ranked == false)
  {
    char name[PCFG_MAXTOK * 8];

    lookup_struct_name (pg, hit.si, name, sizeof (name));

    // Ranking fails for two reasons now, and naming the wrong one sends the reader looking in the
    // wrong place. A terminal the length limits of this attack put out of reach is not a cost problem:
    // no costmax raises it, because the run does not enumerate that bucket at any level.

    const pcfg_struct_t *ls = &pg->structs[hit.si];

    bool bounded = false;

    for (u32 j = 0; j < ls->nslot; j++)
    {
      const pcfg_tlist_t *lt = &pg->lists[ls->list[j]];

      if (bucket_out (ls, j, lt, tlist_bucket_of (lt, hit.idx[j])) == true) { bounded = true; break; }
    }

    if (bounded == true)
    {
      event_log_info (pg->hcctx, "lookup: structure %s derives it, but one of its terminals is outside the %u to %u bytes this attack is held to", name, pg->pwmin, pg->pwmax);
      event_log_info (pg->hcctx, "lookup: so this run does not enumerate it at all: no -s reaches it, and no costmax raises it");
      event_log_info (pg->hcctx, "lookup: a wider pwmin or pwmax, or a hash mode whose limits admit that length, reaches it, and so does -a 0 over the same words");

      return;
    }

    const u32 want = (u32) ((hit.cost + pg->scale - 1) / pg->scale);

    event_log_info (pg->hcctx, "lookup: structure %s derives it, at cost %u, and this run stops at costmax %" PRIu64, name, hit.cost, pg->costmax);
    event_log_info (pg->hcctx, "lookup: so it is past the end of the run, whatever -s and whatever the runtime");
    event_log_info (pg->hcctx, "lookup: costmax=%u reaches it, and every level below it as well, which is a much larger keyspace", want);

    return;
  }

  if (hit.omen == false)
  {
    char name[PCFG_MAXTOK * 8];
    char slots[HCBUFSIZ_TINY];

    lookup_struct_name (pg, hit.si, name, sizeof (name));

    lookup_slots (pg, &hit, slots, sizeof (slots));

    event_log_info (pg->hcctx, "lookup: derived by structure %s, at cost %u of costmax %" PRIu64, name, hit.cost, pg->costmax);
    event_log_info (pg->hcctx, "lookup: %s", slots);
  }
  else if (hit.s_ranked == false)
  {
    // Case 2. No structure spells it, the escape does, and this run carries the escape.

    event_log_info (pg->hcctx, "lookup: no structure derives it, the OMEN escape does, at level %u and cost %u of costmax %" PRIu64,
      pg->omen_lvl[hit.oi].lvl, hit.cost, pg->costmax);
  }
  else
  {
    // A structure spells it as well and the escape only gets there first. Saying no structure derives
    // it would deny a derivation this grammar has, so both are named.

    char name[PCFG_MAXTOK * 8];

    lookup_struct_name (pg, hit.si, name, sizeof (name));

    event_log_info (pg->hcctx, "lookup: the OMEN escape reaches it first, at level %u and cost %u of costmax %" PRIu64,
      pg->omen_lvl[hit.oi].lvl, hit.cost, pg->costmax);

    event_log_info (pg->hcctx, "lookup: structure %s derives it as well, at cost %u, which this run reaches later", name, hit.s_cost);
  }

  if (dev == true)
  {
    // The device engine counts -s in base words rather than candidates, so the number it is given
    // here is the unit that holds the candidate, and one cell of it is what -l 1 then runs.

    if (hit.has_unit == false)
    {
      event_log_info (pg->hcctx, "lookup: this run reaches it, but its base word could not be placed in the device index");

      return;
    }

    const double pct = (pg->units > 0) ? ((double) hit.unit * 100.0 / (double) pg->units) : 0.0;

    char unit_buf[U128_DEC_SIZE];
    char units_buf[U128_DEC_SIZE];
    char pos_buf[U128_DEC_SIZE];
    char keyspace_buf[U128_DEC_SIZE];

    u128_to_dec (unit_buf,     hit.unit);
    u128_to_dec (units_buf,    pg->units);
    u128_to_dec (pos_buf,      hit.pos);
    u128_to_dec (keyspace_buf, pg->keyspace);

    event_log_info (pg->hcctx, "lookup: base word %s of %s, %.4f%% into the run, which is candidate %s of %s",
      unit_buf, units_buf, pct, pos_buf, keyspace_buf);

    event_log_info (pg->hcctx, "lookup: this run reaches it at -s %s, because the device engine counts -s in base words", unit_buf);
    event_log_info (pg->hcctx, "lookup: -s %s -l 1 runs the one cell that holds it", unit_buf);

    return;
  }

  else
  {
    const double pct = (pg->keyspace > 0) ? ((double) hit.pos * 100.0 / (double) pg->keyspace) : 0.0;

    char pos_buf[U128_DEC_SIZE];
    char keyspace_buf[U128_DEC_SIZE];

    u128_to_dec (pos_buf,      hit.pos);
    u128_to_dec (keyspace_buf, pg->keyspace);

    event_log_info (pg->hcctx, "lookup: candidate %s of %s, %.4f%% into the run", pos_buf, keyspace_buf, pct);

    event_log_info (pg->hcctx, "lookup: this run reaches it at -s %s, because the host engine counts -s in candidates", pos_buf);
    event_log_info (pg->hcctx, "lookup: -s %s -l 1 runs that one candidate and nothing else", pos_buf);
  }
}

// What the status screen reports this run is guessing from.
//
// A pcfg attack guesses from its ruleset, so the ruleset is what it names. The account attack guesses
// from what each hash carries and uses the ruleset to decorate it, so there the hash file is the base
// and the grammar is the phase. Guess.Queue reports which phase of how many, so this only has
// to say which one this is.
//
// Either way the ruleset is named as it was written rather than as it resolved. A path is what the
// loader needs and it is what names the attack, but on a status screen it is a line of noise wrapped
// around the one word the user typed.

static void pcfg_say_base (generic_global_ctx_t *global_ctx, const pcfg_global_t *pg, const u64 scale, const char *half)
{
  if (pg->acct_cnt > 0)
  {
    const hashes_t *hashes = pg->hcctx->hashes;

    snprintf (global_ctx->guess_base, sizeof (global_ctx->guess_base), "%s, grammar phase: %s", (hashes != NULL) ? hashes->hashfile : "the hashes", pg->named_given);

    return;
  }

  snprintf (global_ctx->guess_base, sizeof (global_ctx->guess_base), "%s (scale %" PRIu64 ", %s)", pg->named_given, scale, half);
}

// How many threads build base words when this run generates them here. The device engine settles
// the count for itself further down, so this is the host engine answer, and the fallback in
// global_dev_init () asks for it again once it knows the run is coming back here.

static void pcfg_pick_workers (pcfg_global_t *pg)
{
  if (pg->threads != PCFG_PF_WORKERS_AUTO) return;

  const int cpus = hc_get_processor_count ();

  u32 want = PCFG_PF_WORKERS_PLAIN;

  if ((cpus > 1) && ((u32) cpus < (want * 2))) want = (u32) (cpus / 2);
  if (want < 1) want = 1;

  pg->threads = want;
}

// A mask as the mask processor reads it, turned into one set of bytes per position. Shared by mask= and
// contains=, so the characters of a fragment mean exactly what they mean in a mask.

static bool filter_css (generic_global_ctx_t *global_ctx, hashcat_ctx_t *hashcat_ctx, const char *name, const char *text, mask_css_t **out)
{
  if (hashcat_ctx == NULL)
  {
    gerr (global_ctx, "%s needs the mask processor, which this run has no context for", name);

    return false;
  }

  cs_t *css = (cs_t *) hcmalloc (256 * sizeof (cs_t));

  if (css == NULL) return false;

  u32 css_cnt = 0;

  if (mask_css_parse (hashcat_ctx, text, css, 256, &css_cnt) == -1)
  {
    hcfree (css);

    gerr (global_ctx, "%s %s: not a mask this attack can use", name, text);

    return false;
  }

  mask_css_t *m = (mask_css_t *) hcmalloc (sizeof (mask_css_t));

  if (m == NULL) { hcfree (css); return false; }

  // A hash mode that hashes uppercase plaintext only, such as LM, has the mask processor capitalise the
  // charset, so the filter has to measure a stored terminal the same way.

  bool pt_upper = false;
  bool pt_lower = false;

  if (hashcat_ctx->hashconfig != NULL)
  {
    pt_upper = ((hashcat_ctx->hashconfig->opts_type & OPTS_TYPE_PT_UPPER) != 0);
    pt_lower = ((hashcat_ctx->hashconfig->opts_type & OPTS_TYPE_PT_LOWER) != 0);
  }

  const bool built = mask_css_build (m, css, css_cnt,
                                     (pt_lower == true) ? pcfg_byte_lower : pcfg_byte_upper,
                                     pt_upper | pt_lower);

  hcfree (css);

  if (built == false)
  {
    hcfree (m);

    gerr (global_ctx, "%s %s: more positions than a mask can hold", name, text);

    return false;
  }

  *out = m;

  return true;
}

bool global_init (generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t **thread_ctx, hashcat_ctx_t *hashcat_ctx)
{
  if (global_ctx->workc < 1)
  {
    gerr (global_ctx, "usage: %s [ruleset ..] [scale=1] [costmax=64] [weights=1:1]", "pcfg");

    return false;
  }

  pcfg_global_t *pg = (pcfg_global_t *) hccalloc (1, sizeof (pcfg_global_t));

  global_ctx->gbldata = pg;

  pg->hcctx = hashcat_ctx;

  // hashconfig_init () runs in outer_loop () before generic_ctx_init () gets here, so the hash mode's
  // module has been loaded and its bounds are settled. Nothing moves them afterwards for this attack
  // mode: the one other place that writes them is the benchmark case in mask_ctx_update_loop (), and
  // that is -a 3 only.

  if (hashcat_ctx != NULL)
  {
    const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

    if (hashconfig != NULL)
    {
      pg->pwmin = hashconfig->pw_min;
      pg->pwmax = hashconfig->pw_max;
    }
  }

  u64 scale   = 1;
  u64 costmax = PCFG_COSTCAP;
  u64 kbits   = PCFG_DEV_KBITS_DEF;
  u64 threads = PCFG_PF_WORKERS_AUTO;
  u64 walk    = 1;

  u64 omen  = 1;
  u64 cache = 1;

  u64    maxword = 0;
  double maxgain = 1.5;

  u64 hintaccount = 0;

  // 2 is not a value hintrepeat takes, so it survives the parse only on a run that never named the
  // setting. That is what lets the refusal below tell "hintrepeat=0" from a run that said nothing.

  u64 hintrepeat = 2;

  const char *hintwords = NULL;
  const char *hintfile  = NULL;
  const char *hintrank  = NULL;

  const char *weights = NULL;
  const char *lookup  = NULL;
  const char *mask     = NULL;
  const char *contains = NULL;

  // 0 is "say nothing", which leaves the bound the hash mode already carries. They only ever narrow
  // that bound, so naming a length the kernel cannot take is not a way to ask for one.

  u64 pwmin = 0;
  u64 pwmax = 0;

  const feed_param_t params[] =
  {
    { "scale",       FEED_PARAM_TYPE_U64, &scale,       1,   64,                  "quantisation steps per bit"                                                                                                                },
    { "costmax",     FEED_PARAM_TYPE_U64, &costmax,     1,   64,                  "highest cost level to enumerate"                                                                                                           },
    { "kbits",       FEED_PARAM_TYPE_U64, &kbits,       0,   PCFG_DEV_KBITS_MAX,  "bits of inner loop one cell may span, 0 to pick from the ruleset"                                                                          },
    { "threads",     FEED_PARAM_TYPE_U64, &threads,     0,   PCFG_PF_MAXW,        "cores that generate base words, 0 to generate inline, unset to pick from the rectangle"                                                    },
    { "walk",        FEED_PARAM_TYPE_U64, &walk,        0,   1,                   "step the last token instead of unranking it where the ordering allows"                                                                     },
    { "omen",        FEED_PARAM_TYPE_U64, &omen,        0,   1,                   "carry the OMEN escape where the attack allows, which is every hash the device engine is off for and every grammar it has no base word for" },
    { "cache",       FEED_PARAM_TYPE_U64, &cache,       0,   1,                   "keep the unit tables under the cache directory, which trades disk for the longest step of the start"                                       },
    { "maxword",     FEED_PARAM_TYPE_U64, &maxword,     0,   PCFG_DEV_MAXWORD_HI, "words the kernel gives a candidate, 0 to pick from the ruleset"                                                                            },
    { "maxgain",     FEED_PARAM_TYPE_DBL, &maxgain,     1.0, 64.0,                "how much wider the rectangle must get before the larger array is taken"                                                                    },
    { "hintaccount", FEED_PARAM_TYPE_U64, &hintaccount, 0,   PCFG_HINT_MAX,       "words to take from each account name, for an attack that pairs one hash with one set of words"                                             },
    { "hintwords",   FEED_PARAM_TYPE_STR, &hintwords,   0,   0,                   "the hint words themselves, comma separated, best first"                                                                                    },
    { "hintfile",    FEED_PARAM_TYPE_STR, &hintfile,    0,   0,                   "a file of hint words, one per line, optionally followed by a tab and a probability"                                                        },
    { "hintrank",    FEED_PARAM_TYPE_STR, &hintrank,    0,   0,                   "what a hint word with no probability of its own is worth: zipf, linear or flat"                                                            },
    { "hintrepeat",  FEED_PARAM_TYPE_U64, &hintrepeat,  0,   1,                   "let one candidate spell the same hint word more than once, which naming that word twice does for one word alone"                           },
    { "weights",     FEED_PARAM_TYPE_STR, &weights,     0,   0,                   "share of the grammar each ruleset carries, colon separated, one per ruleset"                                                               },
    { "lookup",      FEED_PARAM_TYPE_STR, &lookup,      0,   0,                   "ask where this attack reaches a candidate instead of running it"                                                                           },
    { "mask",        FEED_PARAM_TYPE_STR, &mask,        0,   0,                   "the shape a candidate must have, in mask syntax, for an attack against one password whose length and part of whose layout are known"      },
    { "contains",    FEED_PARAM_TYPE_STR, &contains,    0,   0,                   "what a candidate must hold somewhere, in mask syntax, for an attack where part of the password is known but not where it stands"          },
    { "pwmin",       FEED_PARAM_TYPE_U64, &pwmin,       0,   PW_MAX,              "shortest candidate to produce, 0 to take what the hash mode allows"                                                                        },
    { "pwmax",       FEED_PARAM_TYPE_U64, &pwmax,       0,   PW_MAX,              "longest candidate to produce, 0 to take what the hash mode allows. A run against a list of one known length spends nothing on the others"  },
    { NULL, 0, NULL, 0, 0, NULL }
  };

  if (feed_param_parse (global_ctx->workc, global_ctx->workv, params, global_ctx->error_msg, sizeof (global_ctx->error_msg)) == false)
  {
    global_ctx->error = true;

    return false;
  }

  if ((maxword != 0) && ((maxword % 16) != 0))
  {
    gerr (global_ctx, "maxword must be a multiple of 16, which is one hash block");

    return false;
  }

  // The length bound is read where the keyspace is counted and again where a candidate is unranked,
  // so narrowing it here takes the shorter and longer candidates out of the job rather than throwing
  // them away once made. On a list of one known length that is most of the work: of the 23159 shapes
  // in the included ruleset, 1370 can produce 12 characters, and they carry 1.4 percent of it.

  // Naming the bound the hash mode already carries is not a value being dropped, so only a request
  // to go outside it is worth reporting. Dropping that one without a word is what makes an ignored
  // pwmin look like it worked.

  if (pwmin != 0)
  {
    if ((u32) pwmin > pg->pwmin)
    {
      pg->pwmin = (u32) pwmin;
    }
    else if ((u32) pwmin < pg->pwmin)
    {
      if (global_ctx->quiet == false) pmsg (pg, "pcfg: pwmin %u ignored, this hash mode takes nothing shorter than %u bytes", (u32) pwmin, pg->pwmin);
    }
  }

  if (pwmax != 0)
  {
    if ((pg->pwmax == 0) || ((u32) pwmax < pg->pwmax))
    {
      pg->pwmax = (u32) pwmax;
    }
    else if ((u32) pwmax > pg->pwmax)
    {
      if (global_ctx->quiet == false) pmsg (pg, "pcfg: pwmax %u ignored, this hash mode takes nothing longer than %u bytes", (u32) pwmax, pg->pwmax);
    }
  }

  pg->pw_named = ((pwmin != 0) || (pwmax != 0));

  if ((pg->pwmax != 0) && (pg->pwmin > pg->pwmax))
  {
    gerr (global_ctx, "pwmin %u is longer than pwmax %u, which leaves no candidate to produce", pg->pwmin, pg->pwmax);

    return false;
  }

  // The mask, which is a filter over what the grammar spells and not a source of candidates of its
  // own. The mask processor parses it, so everything a mask means in -a 3 it means here.

  if (mask != NULL)
  {
    if (filter_css (global_ctx, hashcat_ctx, "mask", mask, &pg->mcss) == false) return false;

    pg->mcss_high = mask_css_high (pg->mcss);

    pg->mask = mask;

    // A mask is one length, and that is most of what it saves. The bound is applied through pwmin and
    // pwmax so that the structure filter, the escape's length ladder and the per slot byte bounds all
    // read it where they already read a length bound.

    const u32 mlen = pg->mcss->cnt;

    if (mlen > PW_MAX)
    {
      gerr (global_ctx, "mask %s: %u positions is longer than any candidate", mask, mlen);

      return false;
    }

    if ((pg->pwmax != 0) && (mlen > pg->pwmax))
    {
      gerr (global_ctx, "mask %s: %u positions, but nothing longer than %u bytes is being produced", mask, mlen, pg->pwmax);

      return false;
    }

    if (mlen < pg->pwmin)
    {
      gerr (global_ctx, "mask %s: %u positions, but nothing shorter than %u bytes is being produced", mask, mlen, pg->pwmin);

      return false;
    }


    pg->pwmin = mlen;
    pg->pwmax = mlen;
  }

  // The same filter with the length and the place left open: pieces every candidate has to hold
  // somewhere. The filter walks a working mask that admits every byte until mask_filter () writes a piece
  // into it, once for every place it can stand.

  if (contains != NULL)
  {
    if (mask != NULL)
    {
      gerr (global_ctx, "contains %s cannot be combined with mask %s. A mask already fixes every position, so write the characters into it where they stand", contains, mask);

      return false;
    }

    if (strlen (contains) == 0)
    {
      gerr (global_ctx, "contains needs at least one character");

      return false;
    }

    // The pieces are split where hintwords= splits its words. A comma inside a piece is written with a
    // charset, -1 , for one.

    pg->contains_buf = hcstrdup (contains);

    if (pg->contains_buf == NULL) return false;

    const size_t clen = strlen (pg->contains_buf);

    u32 cnt = 1;

    for (size_t i = 0; i < clen; i++)
    {
      if (pg->contains_buf[i] == ',') cnt++;
    }

    if (cnt > PCFG_CONTAINS_MAX)
    {
      gerr (global_ctx, "contains %s: %u pieces, but a run takes at most %d", contains, cnt, PCFG_CONTAINS_MAX);

      return false;
    }

    pg->cpiece      = (mask_css_t **) hccalloc (cnt, sizeof (mask_css_t *));
    pg->cpiece_text = (char **)       hccalloc (cnt, sizeof (char *));

    if ((pg->cpiece == NULL) || (pg->cpiece_text == NULL)) return false;

    u32 at = 0;

    size_t start = 0;

    for (size_t i = 0; i <= clen; i++)
    {
      if ((pg->contains_buf[i] != ',') && (pg->contains_buf[i] != 0)) continue;

      pg->contains_buf[i] = 0;

      pg->cpiece_text[at] = &pg->contains_buf[start];

      at++;

      start = i + 1;
    }

    for (u32 k = 0; k < cnt; k++)
    {
      const char *text = pg->cpiece_text[k];

      if (strlen (text) == 0)
      {
        gerr (global_ctx, "contains %s: piece %u is empty, which is what a comma at either end or two in a row leave", contains, k + 1);

        return false;
      }

      // A piece named twice still only has to be in a candidate once, and filtering for it twice would make
      // every candidate that holds it at n places come out n times n times.

      for (u32 m = 0; m < k; m++)
      {
        if (strcmp (pg->cpiece_text[m], text) != 0) continue;

        gerr (global_ctx, "contains %s: piece %s is named twice, and a candidate only has to hold it once", contains, text);

        return false;
      }

      if (filter_css (global_ctx, hashcat_ctx, "contains", text, &pg->cpiece[k]) == false) return false;

      pg->cpiece_cnt = k + 1;

      const u32 flen = pg->cpiece[k]->cnt;

      if ((pg->pwmax != 0) && (flen > pg->pwmax))
      {
        gerr (global_ctx, "contains %s: %u positions, but nothing longer than %u bytes is being produced", text, flen, pg->pwmax);

        return false;
      }

      // A candidate shorter than a piece cannot hold it, and a raised floor drops the structures that only
      // spell those while the grammar is read.

      if (pg->pwmin < flen) pg->pwmin = flen;
    }

    pg->mcss = (mask_css_t *) hcmalloc (sizeof (mask_css_t));

    if (pg->mcss == NULL) return false;

    for (u32 pos = 0; pos < MASK_CSS_MAXPOS; pos++) contains_open (pg->mcss, pos);

    pg->mcss->cnt = MASK_CSS_MAXPOS;

    pg->mcss_high = mask_css_high (pg->mcss);

    pg->contains = contains;
  }

  // A charset with no mask to sit in is a run that quietly does not do what its command line says.

  if ((mask == NULL) && (contains == NULL))
  {
    const user_options_t *uo = (hashcat_ctx != NULL) ? hashcat_ctx->user_options : NULL;

    if (uo != NULL)
    {
      const bool any = (uo->custom_charset_1 != NULL) || (uo->custom_charset_2 != NULL) || (uo->custom_charset_3 != NULL) || (uo->custom_charset_4 != NULL) || (uo->custom_charset_5 != NULL) || (uo->custom_charset_6 != NULL) || (uo->custom_charset_7 != NULL) || (uo->custom_charset_8 != NULL);

      if (any == true)
      {
        gerr (global_ctx, "a custom charset belongs to a mask, and this run named neither mask= nor contains=. Add one of them to use it");

        return false;
      }
    }
  }

  pg->scale   = scale;
  pg->costmax = costmax * scale;

  // Where the terminals are cut, which opens at the ceiling the run was given and is only lowered in
  // global_dev_init (), where what the pool has to hold is known.

  pg->term_costmax = pg->costmax;

  pg->kbits   = (u32) kbits;
  pg->threads = (u32) threads;
  pg->maxword = (u32) maxword;
  pg->maxgain = maxgain;
  pg->walk    = (walk != 0);

  // The mask filters the grammar and not the escape, so a masked run leaves the escape out unless it was
  // asked for by name. Carrying it would spend nearly the whole run on guesses the mask rules out, crack
  // hashes the mask says are not the target, and load hundreds of megabytes of tables to do it.

  // The escape is written a character at a time out of a Markov model and has no terminals for a mask to
  // filter, so the two do not go together: carried, it would spend most of a masked run outside the mask
  // and crack hashes the mask says are not the target. A masked run therefore drops it, and asking for it
  // by name is refused rather than answered with a run that does not do what the mask says.

  if (pg->mcss != NULL)
  {
    const bool omen_named = (feed_param_lookup (global_ctx->workc, global_ctx->workv, "omen") != NULL);

    if ((omen_named == true) && (omen != 0))
    {
      gerr (global_ctx, "omen=1 cannot be combined with %s %s, which holds the grammar, and the escape has no terminals for it to hold", filter_name (pg), filter_arg (pg));

      return false;
    }

    omen = 0;
  }

  pg->omen_want = (omen != 0);
  pg->cache_ok   = (cache != 0);
  pg->lookup     = lookup;

  #if defined (_WIN)
  if (pcfg_loc_c == NULL) pcfg_loc_c = _create_locale (LC_ALL, "C");
  #endif

  pg->hint_rank = PCFG_HINT_RANK_ZIPF;

  if (hintrank != NULL)
  {
    if      (strcmp (hintrank, "zipf")   == 0) pg->hint_rank = PCFG_HINT_RANK_ZIPF;
    else if (strcmp (hintrank, "linear") == 0) pg->hint_rank = PCFG_HINT_RANK_LINEAR;
    else if (strcmp (hintrank, "flat")   == 0) pg->hint_rank = PCFG_HINT_RANK_FLAT;
    else
    {
      gerr (global_ctx, "hintrank must be zipf, linear or flat, not '%s'", hintrank);

      return false;
    }
  }

  // Three ways to select the hint word source, and only one of them at a time. hintwords and
  // hintfile both name a fixed set, and hintaccount says the set is different for every hash and is cut
  // out of that hash's own account name.

  u32 sources = 0;

  if (hintwords   != NULL) sources++;
  if (hintfile    != NULL) sources++;
  if (hintaccount != 0)    sources++;

  if (sources > 1)
  {
    gerr (global_ctx, "hintwords, hintfile and hintaccount each select the hint word source, so only one of them can be given");

    return false;
  }

  // A named set carries its own case, because it is known here and the masks can be folded into it. An
  // account's words are not known until the candidate is built, so they keep the mask slot.

  pg->hint_cased = ((hintwords != NULL) || (hintfile != NULL));

  if (hintwords != NULL)
  {
    if (hint_words_load (global_ctx, pg, hintwords) == false) return false;
  }

  if (hintfile != NULL)
  {
    if (hint_file_load (global_ctx, pg, hintfile) == false) return false;
  }

  // How many words were named, which is what the repeat rule counts against. It is read here because
  // hint_expand () replaces the count with the number of case forms the words came out as, and three
  // forms of one word are still one fact.

  pg->hw_srcs = pg->hw_cnt;

  // A candidate spells each word once, unless the run asks for the other behaviour. Only a named set
  // can honour it: an account's words are a different set for every hash and -a 9 pairs word N with
  // salt N, so a position with nothing to put in it stops that run rather than costing it a guess.

  pg->hint_once = ((pg->hw_cnt > 0) && (hintrepeat != 1));

  // Naming the words fixes how many there are, so the count is not given twice.

  if (pg->hw_cnt > 0) hintaccount = pg->hw_cnt;

  pg->hint_cnt = (u32) hintaccount;

  // Words the run named are known here, so the filter can read them and keep the ones the mask admits.
  // Words taken from the hashes are not: they are a different set for every hash and the grammar is one,
  // so no filtering done once can hold for all of them.

  if ((pg->mcss != NULL) && (pg->hint_cnt > 0) && (pg->hint_cased == false))
  {
    gerr (global_ctx, "%s %s cannot be combined with hintaccount, because those words are a different set for every hash and the filter is built once", filter_name (pg), filter_arg (pg));

    return false;
  }

  if ((hintaccount != 0) && (pg->hw_cnt == 0))
  {
    const hashes_t *hashes = hashcat_ctx->hashes;

    if ((hashes == NULL) || (hashes->digests_cnt == 0))
    {
      gerr (global_ctx, "hintaccount has no hashes to take words from");

      return false;
    }

    // Two settings only a named word set can honour. An account's words are ranked by whatever the hash
    // mode reports for that hash, the same way for every hash in the file, so hintrank has no list here
    // to rank. And lookup= walks the terminal lists to locate a candidate in the stream,
    // while a hint list holds one placeholder byte per word because the words are a different set for
    // every hash, so the answer it would give describes the placeholders. Both are refused rather than
    // accepted and quietly ignored.

    if (hintrank != NULL)
    {
      gerr (global_ctx, "hintrank ranks a word list given on the command line. These words come from the hashes, and each one is worth what the hash mode reports for it");

      return false;
    }

    if (lookup != NULL)
    {
      gerr (global_ctx, "lookup cannot answer for an attack whose words come from the hashes. They are a different set for every hash, so a candidate has no one place in the stream");

      return false;
    }

    // A third. Refusing a candidate costs a position, and an attack that pairs word N with salt N has
    // nothing to put in a position it leaves empty, so the rule cannot be honoured here either way
    // round.

    if (hintrepeat != 2)
    {
      gerr (global_ctx, "hintrepeat decides whether a candidate may spell one of your words twice. An attack whose words come from the hashes pairs word N with salt N, so it cannot leave a position empty and always spells what the grammar asks for");

      return false;
    }

    // Whether anything is known about these hashes at all, and how much. The module answers that, so
    // this asks rather than testing for an account name: a mode that carries a network name or a
    // principal still carries a field for a hash file that has no account names in it.
    //
    // The list is one width for every hash, because that is what lets one grammar and one cost index
    // serve the whole file, and an account with fewer words than the width repeats one. A width no
    // hash in the file can fill is therefore a digit that only ever repeats: it emits a candidate the
    // run has already tried, at a rank of its own. -m 22000 answers with three words and never more,
    // so five digits in eight were spent that way. The width is cut to the widest answer here.

    u32 words_max = 0;

    for (u64 i = 0; i < hashes->digests_cnt; i++)
    {
      hlfmt_word_t probe[PCFG_HINT_MAX];

      char scratch[ASSOCIATION_HINT_SCRATCH];

      const u32 known = hlfmt_hash_hints (hashcat_ctx, i, probe, pg->hint_cnt, scratch, sizeof (scratch));

      if (known > words_max) words_max = known;

      if (words_max == pg->hint_cnt) break;
    }

    if (words_max == 0)
    {
      gerr (global_ctx, "these hashes carry no fields to guess from, so the grammar has no words to work with");

      return false;
    }

    pg->hint_cnt = words_max;

    pg->acct_info = hashes->hash_info;
    pg->acct_cnt  = hashes->digests_cnt;

    // The prefetch workers walk by position and cannot map a position to an account, so they are turned
    // off rather than taught. What they save is the grammar walk, and this attack already walks it once
    // a round instead of once a candidate.

    pg->threads = 0;
  }

  // What the shortest and longest hint may be. A run that named its words knows both; a run that will
  // read them out of a hash file does not yet, so it takes the widest a hint may be.
  //
  // They only steer the structure filter, which decides whether a structure can ever reach a length
  // the hash mode accepts. Too wide keeps structures whose candidates are rejected one at a time
  // instead, which is slower and never wrong.

  pg->hint_min = 1;
  pg->hint_max = PCFG_HINT_LEN_MAX;

  if (pg->hw_cnt > 0)
  {
    pg->hint_min = pg->hw[0].len;
    pg->hint_max = pg->hw[0].len;

    for (u32 i = 1; i < pg->hw_cnt; i++)
    {
      pg->hint_min = MIN (pg->hint_min, pg->hw[i].len);
      pg->hint_max = MAX (pg->hint_max, pg->hw[i].len);
    }
  }

  pcfg_root_t roots[PCFG_MAXROOT];

  u32 nroots = 0;

  for (int i = 1; i < global_ctx->workc; i++)
  {
    if (feed_param_is_setting (global_ctx->workv[i]) == true) continue;

    if (nroots == PCFG_MAXROOT)
    {
      gerr (global_ctx, "at most %u rulesets", PCFG_MAXROOT);

      return false;
    }

    bool by_name = false;

    roots[nroots].dir   = pcfg_resolve_root (global_ctx, global_ctx->workv[i], &by_name);
    roots[nroots].given = global_ctx->workv[i];
    roots[nroots].own   = true;
    roots[nroots].arc = NULL;
    roots[nroots].w   = 1.0;

    if ((by_name == true) && (global_ctx->quiet == false))
    {
      pmsg (pg, "pcfg: %s is %s", roots[nroots].given, roots[nroots].dir);
    }

    nroots++;
  }

  if (nroots == 0)
  {
    for (u32 i = 0; i < PCFG_DEFAULT_ROOTS; i++)
    {
      bool by_name = false;

      roots[nroots].dir   = pcfg_resolve_root (global_ctx, PCFG_DEFAULT_ROOT[i], &by_name);
      roots[nroots].given = PCFG_DEFAULT_ROOT[i];
      roots[nroots].own   = true;
      roots[nroots].arc   = NULL;
      roots[nroots].w     = 1.0;

      nroots++;

      if (by_name == true) continue;

      gerr (global_ctx, "%s: hashcat's own ruleset is not installed, so there is nothing to run without naming one. it belongs in %s/pcfg", PCFG_DEFAULT_ROOT[i], global_ctx->shared_dir);

      roots_free (roots, nroots);

      return false;
    }

    if (global_ctx->quiet == false)
    {
      pmsg (pg, "pcfg: no ruleset named, running hashcat's own %s", PCFG_DEFAULT_ROOT[0]);
    }
  }

  if (root_weights (global_ctx, roots, nroots, weights) == false)
  {
    roots_free (roots, nroots);

    return false;
  }

  for (u32 i = 0; i < nroots; i++)
  {
    if (hc_path_is_directory (roots[i].dir) == true) continue;

    if (hc_path_exist (roots[i].dir) == false)
    {
      if (pcfg_has_sep (roots[i].given) == true)
      {
        gerr (global_ctx, "%s: no such ruleset", roots[i].given);
      }
      else if (strcmp (global_ctx->profile_dir, global_ctx->shared_dir) == 0)
      {
        gerr (global_ctx, "%s: no such ruleset. a name is looked for in %s/pcfg, and anything holding a slash is taken as a path", roots[i].given, global_ctx->shared_dir);
      }
      else
      {
        gerr (global_ctx, "%s: no such ruleset. a name is looked for in %s/pcfg and then %s/pcfg, and anything holding a slash is taken as a path", roots[i].given, global_ctx->profile_dir, global_ctx->shared_dir);
      }

      roots_free (roots, nroots);

      return false;
    }

    roots[i].arc = arc_load (roots[i].dir);

    if (roots[i].arc == NULL)
    {
      gerr (global_ctx, "%s: not a ruleset directory and not a readable ruleset archive", roots[i].dir);

      roots_free (roots, nroots);

      return false;
    }

    if (global_ctx->quiet == false)
    {
      pmsg (pg, "pcfg: %s, %u files in one archive", roots[i].dir, roots[i].arc->ent_cnt);
    }
  }


  if ((global_ctx->quiet == false) && (nroots > 1))
  {
    char line[HCBUFSIZ_TINY];

    int at = snprintf (line, sizeof (line), "pcfg: merging %u rulesets:", nroots);

    for (u32 i = 0; i < nroots; i++)
    {
      if (at < 0) break;
      if ((size_t) at >= sizeof (line)) break;

      at += snprintf (line + at, sizeof (line) - (size_t) at, " %s (%.3f)", roots[i].dir, roots[i].w);
    }

    pmsg (pg, "%s", line);
  }

  if (grammar_load (global_ctx, pg, roots, nroots) == -1)
  {
    roots_free (roots, nroots);

    return false;
  }

  if (global_ctx->quiet == false)
  {
    if (global_ctx->dev_enable == true)
    {
      pmsg (pg, "pcfg: device engine, one base word becomes many candidates inside the hash kernel");
    }
    else
    {
      pmsg (pg, "pcfg: host engine, every candidate is built here and copied over");
    }
  }

  hc_timer_t t_omen;

  hc_timer_set (&t_omen);

  if (omen_load (global_ctx, pg, roots, nroots) == false)
  {
    roots_free (roots, nroots);

    return false;
  }

  char display[32];

  if (global_ctx->quiet == false) pmsg (pg, "pcfg: OMEN tables loaded in %s", pcfg_duration ((hc_timer_get (t_omen) / 1000.0), display, sizeof (display)));

  hc_timer_t t_ix;

  hc_timer_set (&t_ix);

  if (global_ctx->quiet == false) pmsg (pg, "pcfg: building the level index");

  build_index (pg);

  if (global_ctx->quiet == false)
  {
    if (pg->lvl_stop != 0)
    {
      pmsg (pg, "pcfg: level index built in %s, %u levels, stopped at cost %u where the counts stop fitting the order",
        pcfg_duration ((hc_timer_get (t_ix) / 1000.0), display, sizeof (display)), pg->lvl_cnt, pg->lvl_stop);
    }
    else
    {
      pmsg (pg, "pcfg: level index built in %s, %u levels", pcfg_duration ((hc_timer_get (t_ix) / 1000.0), display, sizeof (display)), pg->lvl_cnt);
    }
  }

  // build_index () counts the structures and the escape into the same ladder, so a keyspace of zero
  // here is both of them empty: a grammar carrying no structures and no escape, or one whose
  // structures are all priced out of reach. Either is a run with nothing to do, and reporting it as
  // a success is worse than refusing, because a keyspace of zero is the number work is divided by
  // and an Exhausted run at Progress 0 reads like one that ran and missed.

  if (pg->keyspace == 0)
  {
    char named[256];

    roots_join (named, sizeof (named), roots, nroots);

    if ((pg->structs_cnt == 0) && (pg->out_of_range > 0))
    {
      gerr (global_ctx, "%s: nothing to enumerate, the %u to %u bytes this attack is held to leave the grammar empty and the escape holds no length in range", named, pg->pwmin, pg->pwmax);
    }
    else if ((pg->omen_cnt == 0) && (pg->structs_cnt == 0))
    {
      gerr (global_ctx, "%s: nothing to enumerate, no structures and no escape to carry", named);
    }
    else
    {
      gerr (global_ctx, "%s: nothing to enumerate, no level of the grammar or of the escape lands at or below costmax %" PRIu64, named, pg->costmax / pg->scale);
    }

    roots_free (roots, nroots);

    return false;
  }

  // How many rounds the account attack has. A round is one pass over the hash list at one grammar rank,
  // so there are as many rounds as the grammar has ranks, and this is the first point at which that
  // number exists.
  //
  // The product has to be exact rather than saturated, because -a 9 pairs word N with salt N and
  // hashcat checks that the keyspace is a whole multiple of the hash count before it will run. A
  // saturated value is a multiple of no number at all and the run would be refused. So the rounds are capped at
  // whatever keeps the product inside the ceiling build_index () already holds the grammar to, which
  // still leaves more rounds than any run will reach.

  if (pg->acct_cnt > 0)
  {
    const u128 ceiling = PCFG_ORDER_MAX / pg->acct_cnt;

    pg->acct_rounds = (pg->keyspace < ceiling) ? pg->keyspace : ceiling;

    if (pg->acct_rounds == 0) pg->acct_rounds = 1;
  }

  // lookup= is answered here and not earlier, because it reads the grammar grammar_load () parsed,
  // the terminal lists list_get () pulled in behind it, the suffix counts build_suffix () left, the
  // OMEN tables omen_load () built and the level index build_index () has just finished. This is the
  // first point at which all five exist.

  if ((pg->lookup != NULL) && (global_ctx->dev_enable == false)) lookup_report (global_ctx, pg);

  if (global_ctx->dev_enable == false)
  {
    if (omen_settle (global_ctx, pg, roots, pg->lvl_cost, pg->lvl_pref, pg->lvl_cnt) == false)
    {
      roots_free (roots, nroots);

      return false;
    }

    pcfg_pick_workers (pg);
  }

  // The escape is part of what the attack enumerates, so it belongs on the status line whichever
  // engine walks it, and it is no longer the host's alone.

  const bool omen_on = (pg->omen_lvl_cnt > 0);

  const char *half = (global_ctx->dev_enable == true)
                   ? ((omen_on == true) ? "device, OMEN" : "device")
                   : ((omen_on == true) ? "host, OMEN"   : "host");

  roots_join (pg->named, sizeof (pg->named), roots, nroots);

  roots_join_as (pg->named_given, sizeof (pg->named_given), roots, nroots, true);

  pcfg_say_base (global_ctx, pg, scale, half);

  // The host engine has settled already. Only the device engine may still have to read the tables.

  if ((pg->omen_stub == true) && (global_ctx->dev_enable == true)) pg->omen_roots = (pcfg_root_t *) hcmalloc (nroots * sizeof (pcfg_root_t));

  if (pg->omen_roots != NULL)
  {
    memcpy (pg->omen_roots, roots, nroots * sizeof (pcfg_root_t));

    pg->omen_nroots = nroots;
  }
  else
  {
    roots_free (roots, nroots);
  }

  // What a brain has to tell apart is one attack's candidates from another's, and the values this was
  // built from are a summary of the grammar's shape rather than of its content. Keyspace, structure
  // count, scale and the inner loop width can all agree between two grammars trained on different
  // material, and then the second attack's candidates are rejected as ones the first already sent.
  //
  // grammar_load () has already reduced the parsed grammar to pg->ident, a paw64 over the terminal
  // buckets and the structures that draw on them, so the content is in hand by the time we get here.
  // The ruleset names go in with it, because two rulesets can parse to the same tables and still be
  // different attacks to the person reading the status line.
  //
  // pcfg_ident_content () adds the terminal text to that, which pg->ident leaves out because it keys
  // a cache rather than an attack. Without it two rulesets holding different words of the same
  // lengths at the same costs would still collide here.

  const u64 ident = pcfg_ident_content (pg);

  global_ctx->source_ident = paw64 (&ident, sizeof (ident), 0);

  global_ctx->source_ident = paw64 (pg->named, strlen (pg->named), global_ctx->source_ident);

  global_ctx->source_ident = pcfg_ident_keyspace (pg, global_ctx->source_ident);

  global_ctx->source_ident = paw64 (&kbits, sizeof (kbits), global_ctx->source_ident);

  global_ctx->source_ident = paw64 (&nroots, sizeof (nroots), global_ctx->source_ident);

  for (u32 i = 0; i < nroots; i++)
  {
    global_ctx->source_ident = paw64 (&roots[i].w, sizeof (roots[i].w), global_ctx->source_ident);
  }

  return true;
}


void global_term (generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t **thread_ctx, MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx)
{
  pcfg_global_t *pg = (pcfg_global_t *) global_ctx->gbldata;

  if (pg == NULL) return;

  for (u32 i = 0; i < pg->lists_cnt; i++)
  {
    hcfree (pg->lists[i].off);
    hcfree (pg->lists[i].buf);
    hcfree (pg->lists[i].ubuf);
    hcfree (pg->lists[i].b_cost);
    hcfree (pg->lists[i].b_start);
    hcfree (pg->lists[i].b_cnt);
    hcfree (pg->lists[i].b_len);
  }

  hcfree (pg->hw_store);
  hcfree (pg->hw_cased);
  hcfree (pg->hw);
  hcfree (pg->hw_cost);
  hcfree (pg->hw_src);

  // pg->mask and pg->contains point into the arguments they were read from, so only the tables built
  // from them are ours.

  hcfree (pg->mcss);

  for (u32 k = 0; k < pg->cpiece_cnt; k++) hcfree (pg->cpiece[k]);

  hcfree (pg->cpiece);
  hcfree (pg->cpiece_text);
  hcfree (pg->contains_buf);
  hcfree (pg->claim);

  hcfree (pg->lists);

  for (u32 i = 0; i < pg->structs_cnt; i++) hcfree (pg->structs[i].suf);
  for (u32 i = 0; i < pg->structs_cnt; i++) hcfree (pg->structs[i].usuf);

  for (u32 i = 0; i < pg->ulvl_cnt; i++)
  {
    hcfree (pg->uls_struct[i]);
    hcfree (pg->uls_pref[i]);
  }

  hcfree (pg->uls_struct);
  hcfree (pg->uls_pref);
  hcfree (pg->uls_cnt);
  hcfree (pg->ulvl_cost);
  hcfree (pg->ulvl_pref);
  hc_free_aligned ((void **) &pg->pool);
  hcfree (pg->pool_base);
  hcfree (pg->pool_ubase);
  hcfree (pg->ent_base);

  for (u32 i = 0; i < pg->omen_cnt; i++) omen_free (&pg->omen[i]);

  omen_roots_free (pg);

  hcfree (pg->omen);
  hcfree (pg->omen_lvl);
  hcfree (pg->omen_lvl_save);
  hcfree (pg->term_save);

  slots_free (pg);

  hcfree (pg->structs);

  for (u32 i = 0; i < pg->lvl_cnt; i++)
  {
    hcfree (pg->ls_struct[i]);
    hcfree (pg->ls_pref[i]);
  }

  hcfree (pg->ls_struct);
  hcfree (pg->ls_pref);
  hcfree (pg->ls_cnt);
  hcfree (pg->lvl_cost);
  hcfree (pg->lvl_pref);

  hcfree (pg);

  global_ctx->gbldata = NULL;
}

u128 global_keyspace_u128 (generic_global_ctx_t *global_ctx, MAYBE_UNUSED generic_thread_ctx_t **thread_ctx, MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx)
{
  const pcfg_global_t *pg = (const pcfg_global_t *) global_ctx->gbldata;

  // The account attack is as long as its rounds times the hash list. The rounds were capped so that
  // this product is exact, because hashcat checks it is a whole multiple of the hash count.

  if (pg->acct_cnt > 0) return pg->acct_rounds * pg->acct_cnt;

  // The ladder ends at PCFG_ORDER_MAX, so neither count reaches the two values that mean unknown and
  // error.

  if (pg->units > 0) return pg->units;

  return pg->keyspace;
}

bool thread_init (MAYBE_UNUSED generic_global_ctx_t *global_ctx, generic_thread_ctx_t *thread_ctx)
{
  pcfg_thread_t *th = (pcfg_thread_t *) hccalloc (1, sizeof (pcfg_thread_t));

  th->pos   = 0;
  th->valid = false;

  thread_ctx->thrdata = th;

  pcfg_global_t *pg = (pcfg_global_t *) global_ctx->gbldata;

  if (pg == NULL) return true;

  th->pos = pg->start;

  hint_seed (pg, th);

  const bool amp = global_ctx->dev_enable;

  if (pg->threads == 0) return true;
  if (pg->threads == PCFG_PF_WORKERS_AUTO) return true;

  if ((amp == true) && (pcfg_pf_early () == false)) return true;

  th->pf = pf_start (pg, pg->threads, amp, th->pos);

  return true;
}

void thread_term (MAYBE_UNUSED generic_global_ctx_t *global_ctx, generic_thread_ctx_t *thread_ctx)
{
  pcfg_thread_t *th = (pcfg_thread_t *) thread_ctx->thrdata;

  if (th != NULL)
  {
    if (th->pf != NULL) pf_stop (th->pf);

    thread_scratch_free (th);
  }

  hcfree (thread_ctx->thrdata);

  thread_ctx->thrdata = NULL;
}

int thread_next (generic_global_ctx_t *global_ctx, generic_thread_ctx_t *thread_ctx, u8 *out_buf, const int out_size)
{
  pcfg_global_t *pg = (pcfg_global_t *) global_ctx->gbldata;
  pcfg_thread_t *th = (pcfg_thread_t *) thread_ctx->thrdata;

  if (pg->acct_cnt > 0) return account_emit (pg, th, out_buf, out_size);

  if ((th->pf == NULL) || (th->pf->amp == true)) return plain_emit (pg, th, out_buf, out_size);

  u128 pos = 0;

  const int len = pf_next (th->pf, out_buf, out_size, NULL, &pos);

  if (len <= PCFG_PF_WLEN)   return len;
  if (out_size <= PCFG_PF_WLEN) return len;

  if (unrank (pg, pos, th) == false) return GENERIC_RC_EOF;

  const int full = assemble (pg, th, out_buf, out_size);

  th->valid = false;

  return full;
}

// What the escape's tables come to in the pool, in words, at a budget ceiling of bmax, or at the one
// each model was trained with where bmax is zero. In three parts because the two regions are placed
// separately: the head is everything a walk reads per step and goes to the front where it has to,
// the tail is the weights and the start sums and is the great majority of the bytes.

static u64 omen_head_words_at (const pcfg_global_t *pg, const u32 bmax)
{
  // Levels rather than models. omen_load () keeps a model it could read whether or not any level of
  // it survived the hash mode's lengths and costmax, and an escape with no level emits no cell: the
  // pool would carry its tables, the terminals would be cut to make room for them, a device could be
  // refused over the room they take, and the walk would be compiled into every kernel, all for an
  // order that never reaches it.

  if ((pg->omen_want == false) || (pg->omen_lvl_cnt == 0)) return 0;

  u64 words = pg->omen_cnt;                            // the directory, one word per model

  for (u32 m = 0; m < pg->omen_cnt; m++)
  {
    const pcfg_omen_t *om = &pg->omen[m];

    const u32 b = (bmax != 0) ? bmax : om->bmax;

    const u64 weights = (u64) (om->kmax + 1) * (b + 1) * om->nctx;

    words += PCFG_OMEN_HEADER_WORDS
           + (om->nctx + 1)
           + (om->tr_cnt * PCFG_OMEN_TRANS_WORDS)
           + ((om->cbuf_len + 3) / 4)
           + (om->nip * 3)
           + (PCFG_OMEN_MAXLVL + 2)
           + (om->ln_cnt * 2)
           + ((weights + 31) / 32);                    // the liveness bits
  }

  return words;
}

static u64 omen_tail_words_at (const pcfg_global_t *pg, const u32 bmax)
{
  // Levels rather than models, for the reason in omen_head_words_at ().

  if ((pg->omen_want == false) || (pg->omen_lvl_cnt == 0)) return 0;

  u64 words = 0;

  for (u32 m = 0; m < pg->omen_cnt; m++)
  {
    const pcfg_omen_t *om = &pg->omen[m];

    const u32 b = (bmax != 0) ? bmax : om->bmax;

    const u64 weights   = (u64) (om->kmax + 1) * (b + 1) * om->nctx;
    const u64 startsums = (u64) (PCFG_OMEN_MAXLVL + 1) * (om->kmax + 1) * (b + 1);

    words += (weights * 2) + (startsums * 2);          // both are u64, two words each
  }

  return words;
}

static u64 omen_words_at (const pcfg_global_t *pg, const u32 bmax)
{
  const u64 words = omen_head_words_at (pg, bmax) + omen_tail_words_at (pg, bmax);

  return words;
}

// The longest candidate the escape can reach, in bytes: the widest opening a model has, plus the most
// steps any of its lengths takes at the widest character it emits. A different question from the
// three above, which answer what the tables come to rather than what a candidate does.

static u32 omen_maxbytes (const pcfg_global_t *pg)
{
  u32 most = 0;

  for (u32 m = 0; m < pg->omen_cnt; m++)
  {
    const u32 need = pg->omen[m].maxbytes;

    if (need > most) most = need;
  }

  return most;
}

// What the terminals and the per entry tables would come to if the entries were cut at a cost
// ceiling. Asked of the buckets rather than of a trial packing, so the search over ceilings costs a
// binary search per list and not a layout each.

static void pool_at (const pcfg_global_t *pg, const u64 ceiling, u64 *terms, u64 *tables)
{
  u64 tm = 4;
  u64 tb = 0;

  for (u32 i = 0; i < pg->lists_cnt; i++)
  {
    const pcfg_tlist_t *t = &pg->lists[i];

    const u32 keep = tlist_keep_at (t, ceiling);

    tm += t->off[keep];
    tm  = (tm + 3) & ~((u64) 3);

    if (t->ubuf != NULL)
    {
      tm += t->off[keep];
      tm  = (tm + 3) & ~((u64) 3);
    }

    if (pg->varlen == true) tb += ((u64) keep + 1) * 4;
  }

  terms[0]  = tm;
  tables[0] = tb;
}

// The pool's addresses, worked out without writing a byte. head_words is what is reserved ahead of
// the terminals for the escape's head, and the answer is where the pool ends.

static u64 pool_layout (pcfg_global_t *pg, const u64 head_words, u64 *ent_at_out)
{
  u64 need = 4 + (head_words * 4);

  for (u32 i = 0; i < pg->lists_cnt; i++)
  {
    const pcfg_tlist_t *t = &pg->lists[i];

    pg->pool_base[i] = (u32) need;

    need += t->off[t->cnt];

    need = (need + 3) & ~((u64) 3);

    if (t->ubuf == NULL) continue;

    pg->pool_ubase[i] = (u32) need;

    need += t->off[t->cnt];

    need = (need + 3) & ~((u64) 3);
  }

  u64 ent_at = 0;

  if (pg->varlen == true)
  {
    ent_at = need;

    for (u32 i = 0; i < pg->lists_cnt; i++)
    {
      pg->ent_base[i] = (u32) (need / 4);

      need += ((u64) pg->lists[i].cnt + 1) * 4;
    }
  }

  if (ent_at_out != NULL) *ent_at_out = ent_at;

  return need;
}

// Hand the run to the host engine, which reads the terminal lists themselves and never touches the
// pool, so it enumerates the whole grammar either way. The pool is handed over as it stands rather
// than as nothing: pcfg_expand () reads the escape's tables out of it to report what cracked.
//
// Three answers further up were settled from dev_enable while it was still true: how many threads
// build base words, the half the status line names, and lookup=. They are given again here.

static bool dev_to_host (generic_global_ctx_t *global_ctx, pcfg_global_t *pg, const u32 **pool, u64 *pool_size, u32 *il_cnt, u32 *maxword, u32 *avg, u32 *front, u32 *step, u32 *varlen, pcfg_cell_t *probe)
{
  global_ctx->dev_enable = false;

  // The device index goes with it. This engine reads no unit, and the level index below is rebuilt
  // under it, which is what the two are not allowed to disagree about.

  unit_index_free (pg);

  // The terminals the device's cost cut shortened go back to their full length. The cut was made to
  // fit a pool this engine does not read. The entries were never moved, so the widths and the bucket
  // counts are all there is to put back, and then the suffix counts, the ladder and the keyspace are
  // all taken again over the whole lists, exactly as the cut took them over the short ones.

  const bool term_back = (pg->term_save != NULL);

  if (term_back == true)
  {
    for (u32 i = 0; i < pg->lists_cnt; i++)
    {
      pcfg_tlist_t *t = &pg->lists[i];

      const pcfg_tsave_t *sv = &pg->term_save[i];

      if (sv->b_at != 0xffffffff) t->b_cnt[sv->b_at] = sv->b_cnt;

      t->cnt       = sv->cnt;
      t->nb        = sv->nb;
      t->fixed_len = sv->fixed_len;
      t->min_len   = sv->min_len;
      t->max_len   = sv->max_len;
    }

    hcfree (pg->term_save);

    pg->term_save = NULL;

    pg->term_costmax = pg->costmax;

    for (u32 i = 0; i < pg->structs_cnt; i++)
    {
      hcfree (pg->structs[i].suf);

      pg->structs[i].suf = NULL;
    }

    structs_sweep (pg, build_suffix);

    if (rows_complete (global_ctx, pg, false) == false) return false;
  }

  // Where the escape was taken out of the index because the pool could not hold its tables, it goes
  // back in: the host engine reads the model itself and never touches the pool, so what stopped the
  // device does not stop it. Without this a grammar whose mass sits on the escape would arrive here
  // and enumerate the grammar alone.

  if ((pg->omen_lvl_kept > 0) || (term_back == true))
  {
    index_free (pg);

    // Where the ceiling was lowered rather than the escape dropped, the array was compacted and the
    // count alone would read what the compaction wrote over.

    if (pg->omen_lvl_save != NULL)
    {
      memcpy (pg->omen_lvl, pg->omen_lvl_save, pg->omen_lvl_kept * sizeof (pcfg_omen_lvl_t));

      hcfree (pg->omen_lvl_save);

      pg->omen_lvl_save = NULL;
    }

    if (pg->omen_lvl_kept > 0)
    {
      pg->omen_lvl_cnt  = pg->omen_lvl_kept;
      pg->omen_lvl_kept = 0;
    }

    build_index (pg);
  }

  // The order was counted in base words until here and is counted in candidates from here on, so what
  // --skip says about the escape is not what it said before.

  if (omen_complete (global_ctx, pg, pg->omen_roots) == false) return false;

  pcfg_pick_workers (pg);

  pcfg_say_base (global_ctx, pg, pg->scale, (pg->omen_lvl_cnt > 0) ? "host, OMEN" : "host");

  if (pg->lookup != NULL) lookup_report (global_ctx, pg);

  pool[0]      = pg->pool;
  pool_size[0] = pg->pool_size;
  il_cnt[0]    = 0;
  maxword[0]   = pg->maxword;
  avg[0]       = 1;
  front[0]     = 1;
  step[0]      = 1;
  varlen[0]    = (pg->varlen == true) ? 1 : 0;

  memset (probe, 0, sizeof (pcfg_cell_t));

  return true;
}

bool global_dev_init (generic_global_ctx_t *global_ctx, const u32 **pool, u64 *pool_size, u32 *il_cnt, u32 *avg, u32 *maxword, u32 *front, u32 *step, u32 *varlen, pcfg_cell_t *probe)
{
  pcfg_global_t *pg = (pcfg_global_t *) global_ctx->gbldata;

  // An attack that takes its words from the hashes cannot run on the device engine. The words are a
  // different set for every hash and they live in host memory, so what the card would read is the one
  // placeholder byte a hint list holds, and thread_next_dev () has no way to ask which account a
  // position belongs to. Reported as an empty inner loop, the way the two refusals further down are,
  // so the core moves the run to the host engine rather than failing on the first candidate.
  //
  // -a 9 never arrives here, because the core clears the device engine for any attack mode that is not
  // -a 8. "-a 4 hashes.txt hints hintaccount=8" does, and ended the session on "thread_next_dev
  // returned -2" as soon as autotune finished.
  //
  // Answered here rather than through dev_to_host (), which the refusals below use: nothing is built
  // yet at this point, so there is no pool to hand back and no index to rebuild.

  if (pg->acct_cnt > 0)
  {
    if (global_ctx->quiet == false) pmsg (pg, "pcfg: the words come from the hashes, so the host engine takes the run");

    global_ctx->dev_enable = false;

    pcfg_pick_workers (pg);

    pcfg_say_base (global_ctx, pg, pg->scale, (pg->omen_lvl_cnt > 0) ? "host, OMEN" : "host");

    if (pg->lookup != NULL) lookup_report (global_ctx, pg);

    pool[0]      = NULL;
    pool_size[0] = 0;
    il_cnt[0]    = 0;
    maxword[0]   = pg->maxword;
    avg[0]       = 1;
    front[0]     = 1;
    step[0]      = 1;
    varlen[0]    = (pg->varlen == true) ? 1 : 0;

    memset (probe, 0, sizeof (pcfg_cell_t));

    return true;
  }

  pg->il_cnt = (u32) 1 << pg->kbits;

  // Two things bound the terminals and both are known here. Every offset into them is a u32 of bytes,
  // so they have to end inside the first 4 GiB of the pool. And what they take is room the escape does
  // not get, out of what the weakest device will hold. The entries are ordered by cost and the buckets
  // carry it, so a ceiling that satisfies both is a binary search per list rather than the run being
  // handed to the host engine or the escape thrown away whole.

  {
    u64 terms = 0;
    u64 tabs  = 0;

    // Where the escape's small tables go. They are read out of the first part alone, so at the tail
    // that part has to reach past every terminal before them, which on a large grammar is more than a
    // device hands out in one block, and that device steps aside rather than take the pool.
    // At the front it has to reach only as far as the tables, at the price of terminals, so it is done
    // only where the tail does not already fit.

    // In bytes here, because it is weighed against a device's single part and against what a u32 of
    // bytes reaches. Everywhere else in this function the head is counted in words, which is what
    // omen_head_words_at () answers and what the layout takes.

    const u64 head_bytes = omen_head_words_at (pg, 0) * 4;

    const u64 one = global_ctx->dev_pool_one;

    pool_at (pg, pg->costmax, &terms, &tabs);

    pg->omen_head_front = (head_bytes != 0) && (one != 0) && ((4 + terms + tabs + head_bytes) > one);

    const u64 hard = (pg->omen_head_front == true) ? (0xffffffffULL - head_bytes) : 0xffffffffULL;

    const u64 room = global_ctx->dev_pool_max;

    const u64 want_omen = omen_words_at (pg, 0) * 4;

    const u64 was = terms + tabs;

    if ((terms > hard) || ((room != 0) && ((terms + tabs + want_omen) > room)))
    {
      u64 pick  = 0;
      bool with = false;
      bool any  = false;

      // The highest ceiling that leaves the escape the tables it was trained with, and failing that
      // the highest that fits the pool at all, with the escape trimmed below as it already is.

      for (u64 c = pg->costmax + 1; c-- > 0; )
      {
        pool_at (pg, c, &terms, &tabs);

        if (terms > hard) continue;

        if ((room == 0) || ((terms + tabs + want_omen) <= room)) { pick = c; with = true; any = true; break; }

        if ((any == false) && ((room == 0) || ((terms + tabs) < room))) { pick = c; any = true; }
      }

      if (any == true)
      {
        u32 cut = 0;

        // What the cut writes over, kept for a fallback: the host engine reads the lists themselves
        // and never touches the pool, so a cut made to fit the pool must not follow the run there.

        pg->term_save = (pcfg_tsave_t *) hcmalloc (pg->lists_cnt * sizeof (pcfg_tsave_t));

        for (u32 i = 0; i < pg->lists_cnt; i++)
        {
          pcfg_tlist_t *t = &pg->lists[i];

          pcfg_tsave_t *sv = &pg->term_save[i];

          sv->cnt       = t->cnt;
          sv->nb        = t->nb;
          sv->fixed_len = t->fixed_len;
          sv->min_len   = t->min_len;
          sv->max_len   = t->max_len;
          sv->b_at      = 0xffffffff;
          sv->b_cnt     = 0;

          const u32 keep = tlist_keep_at (t, pick);

          if (keep >= t->cnt) continue;

          t->cnt = keep;

          u32 nb = 0;

          while ((nb < t->nb) && (t->b_start[nb] < keep)) nb++;

          t->nb = nb;

          if (t->nb > 0)
          {
            const u32 last = t->nb - 1;

            if ((t->b_start[last] + t->b_cnt[last]) > keep)
            {
              sv->b_at  = last;
              sv->b_cnt = t->b_cnt[last];

              t->b_cnt[last] = keep - t->b_start[last];
            }
          }

          // The three widths the slot sizing reads. A cut keeps a prefix, so the two maxima can only
          // shrink and the minimum can only grow, and all three are taken again over what is left.

          t->fixed_len = (keep > 0) ? (t->off[1] - t->off[0]) : 0;
          t->max_len   = 0;
          t->min_len   = (keep > 0) ? (t->off[1] - t->off[0]) : 0;

          for (u32 n = 0; n < keep; n++)
          {
            const u32 len = t->off[n + 1] - t->off[n];

            if (len != t->fixed_len) t->fixed_len = 0;
            if (len > t->max_len) t->max_len = len;
            if (len < t->min_len) t->min_len = len;
          }

          cut++;
        }

        if (cut == 0)
        {
          hcfree (pg->term_save);

          pg->term_save = NULL;
        }

        if (cut > 0)
        {
          pg->term_costmax = pick;

          pool_at (pg, pick, &terms, &tabs);

          if (global_ctx->quiet == false)
          {
            // Both costs are divided by scale, because costmax inside this feed is the setting times
            // scale and the setting is what the reader can act on. The same division the refusals
            // further up make.

            pmsg (pg, "pcfg: terminals cut at cost %" PRIu64 " instead of %" PRIu64 ", %u list%s shorter, %" PRIu64 " MiB instead of %" PRIu64 " MiB%s",
              pick / pg->scale, pg->costmax / pg->scale, cut, (cut == 1) ? "" : "s", (terms + tabs) / (1024 * 1024), was / (1024 * 1024),
              (with == true) ? ", which leaves the escape its tables" : ", and the escape is trimmed below");
          }

          // The suffix counts were taken over the entries this has just removed, and the ladder and
          // the keyspace are both built from them, so all three are built again. Rebuilding the
          // ladder alone would leave it addressing candidates that are no longer there.
          //
          // Freed first, because build_suffix () takes a fresh allocation per structure and does not
          // look at what is already there.

          for (u32 i = 0; i < pg->structs_cnt; i++)
          {
            hcfree (pg->structs[i].suf);

            pg->structs[i].suf = NULL;
          }

          structs_sweep (pg, build_suffix);

          if (rows_complete (global_ctx, pg, false) == false) return false;

          index_free (pg);

          build_index (pg);
        }
      }
    }
  }

  pg->pool_base  = (u32 *) hcmalloc (pg->lists_cnt * sizeof (u32));
  pg->pool_ubase = (u32 *) hccalloc (pg->lists_cnt, sizeof (u32));
  pg->ent_base   = (u32 *) hccalloc (pg->lists_cnt, sizeof (u32));

  // First pass, with nothing reserved ahead of the terminals. What the escape's small tables want at
  // the front is not known until the budget ceiling below is settled, and that needs this.

  u64 ent_at = 0;

  u64 need = pool_layout (pg, 0, &ent_at);

  // Every offset into the terminals is a u32 of bytes: pool_base and pool_ubase here, and the values
  // the per entry tables below are filled with. So the terminals and their uppercase copies have to
  // end inside the first 4 GiB of the pool however large the pool grows behind them. The cut above
  // normally answers this; what is left here is the grammar whose first buckets alone pass 4 GiB, and
  // those are kept whatever the ceiling says, because an empty list is a slot with nothing to choose.

  if (need > 0xffffffffULL)
  {
    if (global_ctx->quiet == false) pmsg (pg, "pcfg: the terminals come to %" PRIu64 " MiB and an offset into the pool stops at 4096 MiB, the host engine takes the run. Lower costmax to keep fewer of them", need / (1024 * 1024));

    return dev_to_host (global_ctx, pg, pool, pool_size, il_cnt, maxword, avg, front, step, varlen, probe);
  }

  // A ruleset can carry its whole mass on the escape, and then it has no terminals to pack: the
  // device engine still has the OMEN tables to walk, so there is something to amplify after all.
  // Whether those tables end up fitting the pool is settled further down, and a run that loses them
  // there falls out on the empty index below rather than here.

  if (pg->varlen == true)
  {
    // ent_base is a word index rather than a byte offset, so the tables reach four times as far as
    // the terminals do. Far enough that only a ruleset with billions of entries gets here, and it
    // wraps the same silent way if it does.

    if ((need / 4) > 0xffffffffULL)
    {
      if (global_ctx->quiet == false) pmsg (pg, "pcfg: the per entry tables end at %" PRIu64 " MiB and a table offset into the pool stops at 16384 MiB, the host engine takes the run", need / (1024 * 1024));

      return dev_to_host (global_ctx, pg, pool, pool_size, il_cnt, maxword, avg, front, step, varlen, probe);
    }
  }

  // The weights and the start sums get room at the tail of the pool, in the layout inc_types.h
  // names. Their small tables are already reserved at the front, above.

  u64 omen_words = 0;

  if ((pg->omen_want == true) && (pg->omen_lvl_cnt > 0))
  {
    omen_words = omen_tail_words_at (pg, 0);

    need = (need + 3) & ~((u64) 3);

    // A cell reaches the tables through slots[0].packed, one u32 of word offset, so their far end has
    // to sit inside the first 2^32 words of the pool however large the pool may be. Widening the
    // counters below would not move that, the cell is what cannot hold a larger number, so it is
    // checked here and the escape stays on the host rather than being packed at an offset that wraps.

    // Where the tables would start: after the need+8 pool header.

    const u64 base = (need / 4) + 2;

    // Two bounds apply and the smaller one wins: what a cell can address, and what the weakest
    // device can actually map. Asking only the first let a pool through that was addressable and
    // still larger than the card would hand out, which the run found out at clCreateBuffer ().

    u64 room = (base < 0xffffffffULL) ? (0xffffffffULL - base) : 0;

    if (global_ctx->dev_pool_max != 0)
    {
      // dev_pool_max is already what the parts come to on the weakest device, with the margin the
      // core keeps for the kernels and their own buffers taken off and the rounding to a part
      // applied, so it is used as it is rather than reduced a second time.

      const u64 words = global_ctx->dev_pool_max / 4;

      const u64 left = (words > (base + 8)) ? (words - base - 8) : 0;

      if (left < room) room = left;
    }

    // Both regions have to be counted, in both layouts. base comes from a layout asked with nothing
    // reserved ahead of the terminals, so the head is not inside need yet whichever layout wins: the
    // one that reserves it is asked for further down, after this check. Counted at the untrained
    // ceiling, which is the largest the head can be, because it shrinks as the ceiling comes down.

    const u64 head_words = omen_head_words_at (pg, 0);

    if ((omen_words + head_words) > room)
    {
      const u64 want_words = omen_words + head_words;

      // The tables are (kmax+1) x (bmax+1) x nctx, so the budget ceiling is the one dimension that
      // scales them and the one whose top holds the least probable guesses. Lowering it drops the
      // dearest OMEN levels and keeps the rest, where dropping the escape threw away all of them,
      // which is a large part of a trained ruleset's mass, lost because the tables were a few per
      // cent too large.

      u32 dev_bmax = 0;

      if (pg->omen_cnt == 1)
      {
        const pcfg_omen_t *om = &pg->omen[0];

        for (u32 b = om->bmax; b > 0; b--)
        {
          const u64 want = omen_tail_words_at (pg, b);

          // The head shrinks with the ceiling too, through the liveness bitmap, so it is asked for
          // this ceiling rather than for the untrimmed one.

          const u64 with_head = (pg->omen_head_front == true) ? want : (want + omen_head_words_at (pg, b));

          if (with_head <= room) { dev_bmax = b; omen_words = want; break; }
        }
      }

      if (dev_bmax != 0)
      {
        // What the whole run holds, read before the ladder is rebuilt below: build_index () writes
        // pg->keyspace from the ladder it is given, so after the rebuild it is the trimmed total and
        // there is nothing left to compare it against.

        const u128 all_run = pg->keyspace;

        if (global_ctx->quiet == false) pmsg (pg, "pcfg: OMEN escape trimmed for the device, budget ceiling %u instead of %u so its tables fit the pool", dev_bmax, pg->omen[0].bmax);

        pg->omen_dev_bmax = dev_bmax;

        // The levels above the new ceiling are not enumerable any more, so they leave the ladder
        // and the ladder is built again.

        // Kept whole, because the loop below writes over the levels it passes. build_index () buckets
        // the ladder by cost rather than reading it in order, so a copy restores it exactly.

        pg->omen_lvl_save = (pcfg_omen_lvl_t *) hcmalloc (pg->omen_lvl_cnt * sizeof (pcfg_omen_lvl_t));

        memcpy (pg->omen_lvl_save, pg->omen_lvl, pg->omen_lvl_cnt * sizeof (pcfg_omen_lvl_t));

        pg->omen_lvl_kept = pg->omen_lvl_cnt;

        u32 keep = 0;

        for (u32 i = 0; i < pg->omen_lvl_cnt; i++)
        {
          if (pg->omen_lvl[i].lvl > dev_bmax) continue;

          pg->omen_lvl[keep++] = pg->omen_lvl[i];
        }

        pg->omen_lvl_cnt = keep;

        index_free (pg);

        build_index (pg);

        // A ceiling the pool can hold is not the same as a ceiling worth running. Where the grammar
        // carries the run it takes out the dearest levels and leaves nearly all of it, which is the
        // case the trim was written for. Where the escape is the run it leaves a prefix of the model,
        // and the host engine reads the model itself. The device engine measured 278 times the host's
        // rate on such a ruleset, so below a hundredth of the run the host wins outright and takes it,
        // with the whole ladder restored.

        if (pg->keyspace < (all_run / 100))
        {
          if (global_ctx->quiet == false)
          {
            char kept_buf[U128_DEC_SIZE];
            char all_buf[U128_DEC_SIZE];

            pmsg (pg, "pcfg: the ceiling the pool can hold leaves %s candidates of %s, the host engine takes the run", u128_to_dec (kept_buf, pg->keyspace), u128_to_dec (all_buf, all_run));
          }

          return dev_to_host (global_ctx, pg, pool, pool_size, il_cnt, maxword, avg, front, step, varlen, probe);
        }
      }
      else
      {
        if (global_ctx->quiet == false)
        {
          pmsg (pg, "pcfg: OMEN escape dropped on the device, its tables want %" PRIu64 " MiB and the pool has room for %" PRIu64 " MiB",
            (want_words * 4) / (1024 * 1024), (room * 4) / (1024 * 1024));
        }

        omen_words = 0;

        // The level index was built with the escape in it, so its levels and their totals count guesses
        // the device will not make. Left as it is, the run's candidate total counts them, and a level
        // that held only the escape is a level with no base word in the device index.
        //
        // So the escape goes out of the index too and the ladder is built again.

        index_free (pg);

        // Kept, because the ladder is one ladder for both engines: this takes the escape off the host
        // engine as well, and where the run falls back to it below the escape goes back in.

        pg->omen_lvl_kept = pg->omen_lvl_cnt;

        pg->omen_lvl_cnt = 0;

        build_index (pg);

        // global_init () named the escape on the status line, because whether the pool can hold it is
        // not known until here. This run does not enumerate it, so take it back off.

        pcfg_say_base (global_ctx, pg, pg->scale, "device");
      }
    }

    // Whether the two branches above kept everything, trimmed the ceiling or dropped the escape,
    // this is where it takes its place in the pool.

    if (omen_words != 0)
    {
      // Second pass. The ceiling is settled now, so the head is reserved at the size it will
      // actually be packed at rather than at the largest it could have been. The two differ only by
      // the liveness bitmap, which is the one part of the head that scales with the ceiling, but the
      // terminals have to end inside the 4 GiB their offsets address and a reservation that turns
      // out not to be needed is what pushes them past it.

      const u64 head = omen_head_words_at (pg, pg->omen_dev_bmax);

      need = pool_layout (pg, (pg->omen_head_front == true) ? head : 0, &ent_at);

      if (need > 0xffffffffULL)
      {
        if (global_ctx->quiet == false) pmsg (pg, "pcfg: the terminals and the escape's tables come to %" PRIu64 " MiB and an offset into the pool stops at 4096 MiB, the host engine takes the run. Lower costmax to keep fewer of them", need / (1024 * 1024));

        return dev_to_host (global_ctx, pg, pool, pool_size, il_cnt, maxword, avg, front, step, varlen, probe);
      }

      if ((pg->varlen == true) && ((need / 4) > 0xffffffffULL))
      {
        if (global_ctx->quiet == false) pmsg (pg, "pcfg: the per entry tables end at %" PRIu64 " MiB and a table offset into the pool stops at 16384 MiB, the host engine takes the run", need / (1024 * 1024));

        return dev_to_host (global_ctx, pg, pool, pool_size, il_cnt, maxword, avg, front, step, varlen, probe);
      }

      // Both regions take their place here. At the front the small tables are already inside need and
      // the weights follow the terminals. At the tail the two sit one after the other exactly as the
      // whole region used to.

      pg->omen_head_words = head;

      if (pg->omen_head_front == true)
      {
        pg->omen_pool_base = 1;
        pg->omen_tail_base = (u32) ((need / 4) + 2);
      }
      else
      {
        pg->omen_pool_base = (u32) ((need / 4) + 2);
        pg->omen_tail_base = (u32) (pg->omen_pool_base + head);
      }

      pg->omen_dev = true;
    }
    else
    {
      pg->omen_pool_base = 0;
    }
  }

  hc_timer_t t_pack;

  hc_timer_set (&t_pack);

  // Page aligned and a whole number of pages long, which is what Metal and OpenCL ask before they
  // read these bytes instead of a copy. 64 KiB covers every page size hashcat runs on.

  // omen_words is the weights and the start sums. The small tables are inside need where they sit at
  // the front, and are not where they sit at the tail, so they are added here in that case only.

  u64 pool_full = need + 8 + (omen_words * 4)
                + (((pg->omen_dev == true) && (pg->omen_head_front == false)) ? (pg->omen_head_words * 4) : 0);

  pool_full = (pool_full + (PCFG_POOL_ALIGN - 1)) & ~((u64) (PCFG_POOL_ALIGN - 1));

  // Behind a stub the pool ends where the terminals do, and it is grown below if the tables turn out to
  // be wanted. Every offset is laid out for the whole pool either way.

  pg->pool_size = (pg->omen_stub == true) ? ((need + 8 + (PCFG_POOL_ALIGN - 1)) & ~((u64) (PCFG_POOL_ALIGN - 1))) : pool_full;

  pg->pool = (u32 *) hc_alloc_aligned (PCFG_POOL_ALIGN, pg->pool_size);

  if (pg->pool == NULL)
  {
    gerr (global_ctx, "the device pool wants %" PRIu64 " MiB and the host has none to give", pg->pool_size / (1024 * 1024));

    return false;
  }

  // Zeroed, because the escape's tables are not written end to end: the liveness bitmap rounds to a
  // word of bits and the weight planes are indexed rather than filled, so what is not written is read
  // as a zero weight and has to be one.

  memset (pg->pool, 0, pg->pool_size);

  u8 *bytes = (u8 *) pg->pool;

  for (u32 i = 0; i < pg->lists_cnt; i++)
  {
    const pcfg_tlist_t *t = &pg->lists[i];

    memcpy (bytes + pg->pool_base[i], t->buf, t->off[t->cnt]);

    if (t->ubuf == NULL) continue;

    memcpy (bytes + pg->pool_ubase[i], t->ubuf, t->off[t->cnt]);
  }

  if (pg->varlen == true)
  {
    for (u32 i = 0; i < pg->lists_cnt; i++)
    {
      const pcfg_tlist_t *t = &pg->lists[i];

      u32 *tab = pg->pool + pg->ent_base[i];

      for (u32 n = 0; n <= t->cnt; n++) tab[n] = pg->pool_base[i] + t->off[n];
    }

    if (global_ctx->quiet == false)
    {
      // From need and not from pool_size, which also carries the guard word and the page rounding.
      // And the escape's head comes off the second figure where it sits at the front, because what is
      // reserved ahead of the terminals is inside ent_at and is not terminal.

      const u64 ahead = (pg->omen_head_front == true) ? (pg->omen_head_words * 4) : 0;

      pmsg (pg, "pcfg: per entry offsets, %" PRIu64 " KiB of table behind %" PRIu64 " KiB of terminals",
        (need - ent_at) / 1024, (ent_at - ahead) / 1024);
    }
  }

  char display[32];

  if (global_ctx->quiet == false) pmsg (pg, "pcfg: device pool packed in %s, %" PRIu64 " MiB", pcfg_duration ((hc_timer_get (t_pack) / 1000.0), display, sizeof (display)), pg->pool_size / (1024 * 1024));

  const bool auto_maxword = (pg->maxword == 0);
  const bool auto_kbits   = (pg->kbits == 0);

  // The longest candidate the escape can reach. The candidate array has to be able to hold it, so it
  // decides the width chosen below, and whatever the array still cannot hold the device leaves out.

  const u32 omen_wide = (pg->omen_want == true) ? omen_maxbytes (pg) : 0;

  // Each round of the probe rebuilds the unit tables, which on a large grammar is the most
  // expensive thing the start does, and it runs several times. grammar.txt is most probable first,
  // so the head ranks the configurations the way the whole would. The final build below runs on
  // everything.

  if (pg->structs_cnt > PCFG_PROBE_STRUCTS) pg->probe_n = PCFG_PROBE_STRUCTS;

  pg->probing = true;

  if (auto_maxword == true)
  {

    const u32 probe = (auto_kbits == false) ? pg->kbits : PCFG_DEV_KBITS_PROBE;

    const u128 lo = cut_and_count (global_ctx, pg, PCFG_DEV_MAXWORD_LO, probe);
    const u128 hi = cut_and_count (global_ctx, pg, PCFG_DEV_MAXWORD_HI, probe);

    const double gain = (hi > 0) ? ((double) lo / (double) hi) : 1.0;

    pg->maxword = (gain >= pg->maxgain) ? PCFG_DEV_MAXWORD_HI : PCFG_DEV_MAXWORD_LO;

    // The rectangle decides this for the grammar, whose candidates are simply cut where they do not
    // fit. An OMEN candidate is not cut, so the bound has to hold the escape as well.

    if (omen_wide > ((PCFG_DEV_MAXWORD_LO * 4) - 1)) pg->maxword = PCFG_DEV_MAXWORD_HI;

    if (global_ctx->quiet == false)
    {
      pmsg (pg, "pcfg: candidate bound %u bytes, %u word array (rectangle gain %.2fx at %u words, taken at %.2fx)",
        (pg->maxword * 4) - 1, pg->maxword, gain, PCFG_DEV_MAXWORD_HI, pg->maxgain);
    }
  }

  // The rules are applied inside the kernel, and apply_rules () is written against a buffer that holds
  // 256 bytes whatever the grammar would have chosen here. So with them the width is not the ruleset's
  // to pick, nor the user's through maxword=, and it is taken after both rather than beside them.

  if (global_ctx->dev_rules == true)
  {
    if ((global_ctx->quiet == false) && (pg->maxword != PCFG_DEV_MAXWORD_RULES))
    {
      pmsg (pg, "pcfg: candidate bound raised to %u bytes, the rules run on the device and a rule writes up to that", (PCFG_DEV_MAXWORD_RULES * 4) - 1);
    }

    pg->maxword = PCFG_DEV_MAXWORD_RULES;
  }

  pg->maxbyte = (pg->maxword * 4) - 1;

  // A bound asked for by hand, or a model past the widest array there is. The kernel drops what does
  // not fit rather than writing past its array, so this costs coverage, and it says so.

  if (omen_wide > pg->maxbyte)
  {
    if (global_ctx->quiet == false) pmsg (pg, "pcfg: OMEN candidates reach %u bytes and the candidate bound is %u, the longest are skipped on the device", omen_wide, pg->maxbyte);
  }

  if (auto_kbits == true)
  {

    const bool trace = (getenv ("PCFG_KBITS_TRACE") != NULL);

    u32 best = PCFG_DEV_KBITS_MAX;

    if (trace == true)
    {
      for (u32 k = PCFG_DEV_KBITS_MIN; k <= PCFG_DEV_KBITS_MAX; k++)
      {
        cut_and_count (global_ctx, pg, pg->maxword, k);

        fprintf (stderr, "kbits=%u front_rect=%" PRIu64 "\n", k, pg->front_rect);
      }
    }

    // The rectangle only grows with the bit count, so the widest setting decides whether there is
    // anything to search for. A large ruleset spreads the front of the run across many cheap
    // structures and never reaches the width that is wanted, and then the answer is the widest
    // setting and one measurement has just found it. That is also the ruleset where a measurement
    // costs the most, so the case that used to be the slowest is now the cheapest.

    cut_and_count (global_ctx, pg, pg->maxword, PCFG_DEV_KBITS_MAX);

    if (pg->front_rect >= PCFG_DEV_RECT_WANT)
    {
      u32 lo = PCFG_DEV_KBITS_MIN;
      u32 hi = PCFG_DEV_KBITS_MAX;

      while (lo < hi)
      {
        const u32 mid = lo + ((hi - lo) / 2);

        cut_and_count (global_ctx, pg, pg->maxword, mid);

        if (pg->front_rect >= PCFG_DEV_RECT_WANT) hi = mid;
        else                                      lo = mid + 1;
      }

      best = lo;
    }

    pg->kbits = best;

    // front_rect is left over from the last kbits the search tried, so the figure is taken again at
    // the one it settled on. That is a rebuild, worth doing only when there is a line to put it in.

    if (global_ctx->quiet == false)
    {
      cut_and_count (global_ctx, pg, pg->maxword, pg->kbits);

      pmsg (pg, "pcfg: inner loop %u bits, %u candidates to a cell at the front of the run", pg->kbits, (u32) pg->front_rect);
    }
  }

  pg->il_cnt = (u32) 1 << pg->kbits;

  // global_init () keyed the run on the keyspace it knew then, and the cuts above move it: a device
  // that trims the escape's ceiling or drops it enumerates a different set from one that keeps it, and
  // two machines doing different things must not share an identity that --restore and the brain read
  // as the same attack. So the keyspace is mixed in again, here, after every cut has been made.

  global_ctx->source_ident = pcfg_ident_keyspace (pg, global_ctx->source_ident);

  global_ctx->source_ident ^= (u64) pg->maxword * 0x9e3779b97f4a7c15ULL;

  if (pg->varlen == true) global_ctx->source_ident ^= 0x5ecf6a1d3b2c9e77ULL;

  // The probe is over and maxword and kbits are settled, which is the first moment the cache can be
  // asked for anything: its name carries both. So whatever tables are in hand are dropped, a sample
  // covering part of the grammar or a small grammar's whole one, and the build below either reads
  // the file or makes them again.

  const bool sampled = (pg->probe_n != 0);

  pg->probe_n = 0;
  pg->probing = false;

  // Invalidated so that the cache is asked, which is only possible now that maxword and kbits are
  // settled. What the probe left still covers every structure when it never sampled, and that is
  // what lets a miss keep it rather than build it again.

  // Only true when tables actually exist and were built at this maxword and kbits: with both pinned
  // no probe runs, so there is nothing in hand to keep and the build below has to happen.

  pg->tables_final = (sampled == false) && (pg->built == true) && (pg->built_maxword == pg->maxword) && (pg->built_kbits == pg->kbits);

  pg->built        = false;

  unit_suffix_build (global_ctx, pg);

  if (rows_complete (global_ctx, pg, true) == false) return false;

  // Written here rather than inside the build, because a grammar too small to be sampled reaches
  // this with the tables the last probe round left, which are already the ones the run will use: the
  // build has nothing to do and would have nothing to write.

  if (pg->cache_hit == false) pcfg_cache_save (global_ctx, pg, true);

  if (getenv ("PCFG_BUCKET_STATS") != NULL)
  {
    u64 ents = 0;
    u64 bucks = 0;
    u64 sqsum = 0;
    u32 widest = 0;

    for (u32 i = 0; i < pg->lists_cnt; i++)
    {
      const pcfg_tlist_t *t = &pg->lists[i];

      ents  += t->cnt;
      bucks += t->nb;

      for (u32 b = 0; b < t->nb; b++)
      {
        sqsum += (u64) t->b_cnt[b] * (u64) t->b_cnt[b];

        if (t->b_cnt[b] > widest) widest = t->b_cnt[b];
      }
    }

    fprintf (stderr, "bucket stats: lists=%u entries=%" PRIu64 " buckets=%" PRIu64 " mean=%.2f entry_weighted_mean=%.2f widest=%u\n",
      pg->lists_cnt, ents, bucks, (bucks > 0) ? (double) ents / (double) bucks : 0.0, (ents > 0) ? (double) sqsum / (double) ents : 0.0, widest);

  }

  if (getenv ("PCFG_CUT_STATS") != NULL)
  {
    u32 none = 0, some = 0, blen = 0, wide = 0;

    for (u32 i = 0; i < pg->structs_cnt; i++)
    {
      const pcfg_struct_t *cs = &pg->structs[i];

      if (cs->cut == cs->nslot) none++; else some++;

      u32 nc = cs->nslot - 1;
      if (cs->kind[nc] == PCFG_SLOT_MASK && nc > 0) nc--;
      bool bad = false; u64 g = 1;
      for (u32 j = nc; j < cs->nslot; j++)
      {
        const pcfg_tlist_t *t = &pg->lists[cs->list[j]];
        u32 w = 0;
        for (u32 b = 0; b < t->nb; b++) { if (bucket_uni (pg, t, b) == false) bad = true; if (t->b_cnt[b] > w) w = t->b_cnt[b]; }
        g *= w;
      }
      if (cs->cut == cs->nslot) { if (bad) blen++; else if (g > pg->il_cnt) wide++; }
    }

    fprintf (stderr, "cut stats: structs=%u amplified=%u none=%u (blen_refused=%u too_wide=%u)\n", pg->structs_cnt, some, none, blen, wide);
  }

  // How many candidates one cell of the escape carries, which two things pull against. A cell pays one
  // rank walk over the model's tables and then only steps, and the walk is the dear half: on a ruleset
  // that is all escape, cells of 256 candidates measured 843 MH/s against 1990 at 32768. But a cell is
  // also what a launch is made of, and the autotuner sizes a launch against a probe cell taken from
  // the grammar, so a far wider cell makes a launch long enough for a display driver to give up on the
  // GPU. So the escape's weight in a batch is held at about one grammar cell, and no wider than
  // PCFG_OMEN_WIDE_MAX.

  {
    u64 wide = (pg->front_rect > 0) ? pg->front_rect : 1;

    // The share has to be taken from what the order actually holds, which is the level index and its
    // capped counts, and not from omen_keyspace: that one is the model's own guess count, on a large
    // model it overruns u64, and once it saturates no total can be greater than it. Then the share
    // reads as one, the cell stays as narrow as the grammar's, and the rank walk is paid once every
    // couple of candidates instead of once a cell, which is the twenty times a candidate of the
    // grammar the walk was written to avoid.

    u64 omen_run = 0;

    for (u32 i = 0; i < pg->omen_lvl_cnt; i++) omen_run = sat_add (omen_run, pg->omen_lvl[i].cnt);

    if (omen_run > 0)
    {
      if (pg->keyspace > omen_run)
      {
        const double share = (double) omen_run / (double) pg->keyspace;

        const double want = (double) wide / share;

        if (want > (double) PCFG_OMEN_WIDE_MAX) wide = PCFG_OMEN_WIDE_MAX;
        else if (want > (double) wide)          wide = (u64) want;
      }
      else
      {
        // The escape is the whole order, so there is nothing left to keep a cell narrow for.

        wide = PCFG_OMEN_WIDE_MAX;
      }
    }

    if (wide > pg->il_cnt) wide = pg->il_cnt;

    pg->omen_width = (wide > 0) ? wide : 1;
  }

  hc_timer_t t_ui;

  hc_timer_set (&t_ui);

  build_unit_index (pg);

  if (global_ctx->quiet == false) pmsg (pg, "pcfg: device index built in %s, %u levels", pcfg_duration ((hc_timer_get (t_ui) / 1000.0), display, sizeof (display)), pg->ulvl_cnt);

  // Not a failure. Nothing here is a base word this engine can carry, which is what a grammar whose
  // mass sits on the escape looks like from the device side, and the host engine still enumerates it.
  // Reported as an empty inner loop so the core can move the run there, the way it already does when
  // the kernel for this mode is missing.

  if (pg->units == 0)
  {
    if (global_ctx->quiet == false) pmsg (pg, "pcfg: no base words for the device engine, the host engine takes the run");

    return dev_to_host (global_ctx, pg, pool, pool_size, il_cnt, maxword, avg, front, step, varlen, probe);
  }

  if (omen_settle (global_ctx, pg, pg->omen_roots, pg->ulvl_cost, pg->ulvl_pref, pg->ulvl_cnt) == false) return false;

  if ((pg->omen_stub == false) && (pg->pool_size < pool_full))
  {
    u32 *pool_new = (u32 *) hc_alloc_aligned (PCFG_POOL_ALIGN, pool_full);

    if (pool_new == NULL)
    {
      gerr (global_ctx, "the device pool wants %" PRIu64 " MiB and the host has none to give", pool_full / (1024 * 1024));

      return false;
    }

    memset (pool_new, 0, pool_full);
    memcpy (pool_new, pg->pool, pg->pool_size);

    hc_free_aligned ((void **) &pg->pool);

    pg->pool      = pool_new;
    pg->pool_size = pool_full;
  }

  // The OMEN tables go into the pool in the layout inc_types.h names, in two places: the small ones
  // at the front, where the directory is, and the weights and start sums at the tail.

  if ((pg->omen_dev == true) && (pg->omen_stub == false))
  {
    u32 *dir = pg->pool + pg->omen_pool_base;

    // The first block sits just past the directory.

    u32 at_block = pg->omen_cnt;

    // The tail is filled with its own cursor. Every offset in a model header stays what it has
    // always been, words from the start of that model's block, so the kernel and pcfg_expand () read
    // the weights exactly as before. The only difference is that for those two tables the number is
    // large, because the block is at the front and they are not.

    u64 tail_at = 0;

    u64 lo_words = 0;

    for (u32 m = 0; m < pg->omen_cnt; m++)
    {
      const pcfg_omen_t *om = &pg->omen[m];

      dir[PCFG_OMEN_DIR_AT (m)] = at_block;

      u32 *model = dir + at_block;

      u32 at = PCFG_OMEN_HEADER_WORDS;

      model[PCFG_OMEN_CTX_CNT]    = om->nctx;
      model[PCFG_OMEN_STEP_MAX]   = om->kmax;

      // The ceiling the device was given, which is the one it must index with.

      const u32 dbm = (pg->omen_dev_bmax != 0) ? pg->omen_dev_bmax : om->bmax;

      model[PCFG_OMEN_BUDGET_MAX] = dbm;
      model[PCFG_OMEN_LEN_CNT]    = om->ln_cnt;

      model[PCFG_OMEN_CTX_AT] = at;

      for (u32 i = 0; i <= om->nctx; i++) model[at++] = om->ctx_off[i];

      model[PCFG_OMEN_TRANS_AT] = at;

      for (u32 e = 0; e < om->tr_cnt; e++)
      {
        model[at + PCFG_OMEN_TRANS_DST]  = om->tr[e].dst;
        model[at + PCFG_OMEN_TRANS_OFF]  = om->tr[e].coff;
        model[at + PCFG_OMEN_TRANS_LEN]  = om->tr[e].clen;
        model[at + PCFG_OMEN_TRANS_COST] = om->tr[e].lvl;

        at += PCFG_OMEN_TRANS_WORDS;
      }

      // Bytes rather than words, so the cursor steps over as many whole words as they filled.

      model[PCFG_OMEN_CHARS_AT] = at;

      {
        u8 *chars = (u8 *) (model + at);

        for (u32 i = 0; i < om->cbuf_len; i++) chars[i] = om->cbuf[i];

        at += (om->cbuf_len + 3) / 4;
      }

      model[PCFG_OMEN_START_CTX_AT] = at; for (u32 i = 0; i < om->nip; i++) model[at++] = om->ip_ctx[i];
      model[PCFG_OMEN_START_OFF_AT] = at; for (u32 i = 0; i < om->nip; i++) model[at++] = om->ip_off[i];
      model[PCFG_OMEN_START_LEN_AT] = at; for (u32 i = 0; i < om->nip; i++) model[at++] = om->ip_len[i];

      model[PCFG_OMEN_START_LVL_AT] = at;

      for (u32 i = 0; i < PCFG_OMEN_MAXLVL + 2; i++) model[at++] = om->ip_lvl_off[i];

      model[PCFG_OMEN_LEN_COST_AT]  = at; for (u32 i = 0; i < om->ln_cnt; i++) model[at++] = om->ln_lvl[i];
      model[PCFG_OMEN_LEN_STEPS_AT] = at; for (u32 i = 0; i < om->ln_cnt; i++) model[at++] = om->ln_k[i];

      // The liveness bitmap is packed ahead of the weights on purpose. Everything a walk reads
      // per step other than a weight has to land in the first buffer, because those reads go
      // straight to it rather than through the search. The weight table is over nine tenths of
      // the pool, so anything written after it would not. global_dev_init () checks the line.

      model[PCFG_OMEN_WBIT_AT] = at;

      {
        // The liveness bits index the same entries, so a trimmed table needs its bitmap rebuilt
        // over the entries that remain rather than copied.

        const u64 words = ((((u64) (om->kmax + 1) * (dbm + 1) * om->nctx) + 31) / 32);

        const u32 first = at;

        for (u64 i = 0; i < words; i++) model[at++] = 0;

        u64 o = 0;

        for (u32 k = 0; k <= om->kmax; k++)
        {
          for (u32 b = 0; b <= dbm; b++)
          {
            const u64 src = ((size_t) (k * (om->bmax + 1) + b)) * om->nctx;

            for (u32 c = 0; c < om->nctx; c++, o++)
            {
              const u64 i = src + c;

              if ((om->wbit[i / 32] >> (i % 32)) & 1) model[first + (o / 32)] |= (1u << (o % 32));
            }
          }
        }
      }

      // Both tables are u64 on the host and two words each here, low first, which is how the kernel
      // reads them back.
      //
      // Everything written above is read off the first buffer, so this is how far that buffer has to
      // reach. Models are packed one after another at the front, so the last one sets the line for
      // all of them, and that line is now the size of the small tables rather than of everything the
      // pool holds before them.

      lo_words = (u64) pg->omen_pool_base + at_block + at;

      {
        // The offset a model header carries is words from the start of its own block. The block is
        // at the front and these tables are at the tail, so the number is large, and that is all that
        // changes for the reader.

        u32 *tail = pg->pool + pg->omen_tail_base;

        const u64 model_abs = (u64) pg->omen_pool_base + at_block;

        model[PCFG_OMEN_WEIGHT_AT] = (u32) (((u64) pg->omen_tail_base + tail_at) - model_abs);

        // Budgets above the ceiling are not written. They sit as a tail inside each length's block,
        // so what goes out is a run per length rather than one run over the whole table.

        for (u32 k = 0; k <= om->kmax; k++)
        {
          for (u32 b = 0; b <= dbm; b++)
          {
            const u64 *pl = om->w + ((size_t) (k * (om->bmax + 1) + b)) * om->nctx;

            for (u32 c = 0; c < om->nctx; c++)
            {
              tail[tail_at++] = (u32)  pl[c];
              tail[tail_at++] = (u32) (pl[c] >> 32);
            }
          }
        }

        model[PCFG_OMEN_STARTSUM_AT] = (u32) (((u64) pg->omen_tail_base + tail_at) - model_abs);

        for (u32 l = 0; l <= PCFG_OMEN_MAXLVL; l++)
        {
          for (u32 k = 0; k <= om->kmax; k++)
          {
            const u64 *row = om->ipsum + ((size_t) (l * (om->kmax + 1) + k)) * (om->bmax + 1);

            for (u32 b = 0; b <= dbm; b++)
            {
              tail[tail_at++] = (u32)  row[b];
              tail[tail_at++] = (u32) (row[b] >> 32);
            }
          }
        }
      }

      at_block += at;
    }

    // The count above and the packing here are two readings of the same tables, and the pool was
    // allocated on the first. Nothing else compares them, so a change to one and not the other would
    // write past the pool and be found later as something else. Both regions are checked: the head
    // against what was reserved at the front, the tail against what was reserved past the terminals.

    if ((u64) at_block > pg->omen_head_words)
    {
      gerr (global_ctx, "pcfg: the escape's small tables packed %u words into room for %" PRIu64 ", which is a bug in this feed", at_block, pg->omen_head_words);

      return false;
    }

    if (tail_at > omen_words)
    {
      gerr (global_ctx, "pcfg: the escape's weights packed %" PRIu64 " words into room for %" PRIu64 ", which is a bug in this feed", tail_at, omen_words);

      return false;
    }

    global_ctx->dev_pool_lo = lo_words * 4;
  }

  // The device engine's half of lookup=, answered here rather than beside the host engine's. A base
  // word only has a number once build_unit_index () has laid the unit levels down, and the rectangle
  // those are counted against is not chosen until this function runs, so this is the earliest the
  // answer exists. It is also the last thing this run does, which is why the report reads last.

  if (pg->lookup != NULL) lookup_report (global_ctx, pg);

  pool[0]      = pg->pool;
  pool_size[0] = pg->pool_size;
  il_cnt[0]    = pg->il_cnt;
  maxword[0]   = pg->maxword;

  avg[0] = (u32) (pg->keyspace / pg->units);

  if (avg[0] == 0) avg[0] = 1;

  // The mean above is what a launch is sized with and it is an integer, so units times it is short of
  // the real number of candidates by whatever the division dropped. The real number is already known
  // here, so it is published rather than reconstructed.

  global_ctx->dev_total_u128 = pg->keyspace;

  if (pg->threads == PCFG_PF_WORKERS_AUTO) pg->threads = PCFG_PF_MAXW;

  const u64 probe_rect = front_rect (pg, PCFG_PROBE_UNITS);

  front[0] = (probe_rect > 0) ? (u32) probe_rect : avg[0];

  if (front[0] == 0) front[0] = 1;

  pcfg_thread_t *pth = (pcfg_thread_t *) hccalloc (1, sizeof (pcfg_thread_t));

  hint_seed (pg, pth);

  u64 seen = 0;
  u64 wide = 0;
  u64 dsum = 0;

  for (u64 u = 0; u < PCFG_STEP_UNITS; u++)
  {
    u8 bw[256];

    pcfg_cell_t cell;

    memset (&cell, 0, sizeof (cell));

    if (unit_emit (pg, pth, bw, sizeof (bw), &cell) < 0) break;

    if (cell.slot_cnt > 0)
    {
      const u32 last = (cell.slot_cnt < PCFG_DEV_MAXSLOT) ? (cell.slot_cnt - 1) : (PCFG_DEV_MAXSLOT - 1);

      wide += PCFG_SLOT_ENT_LEN (cell.slots[last].packed);
      dsum += PCFG_SLOT_DST_OFF (cell.slots[last].packed);
    }

    seen++;
  }

  thread_scratch_free (pth);

  hcfree (pth);

  step[0] = (seen > 0) ? (u32) (wide / seen) : 1;

  if (step[0] == 0) step[0] = 1;

  const u64 room = (pg->pool_size > 8) ? (pg->pool_size - 8) : 1;

  u64 wide_b = step[0];

  if (wide_b < 1)   wide_b = 1;
  if (wide_b > 255) wide_b = 255;

  u64 prect = (front[0] > 0) ? front[0] : 1;

  if (prect > pg->il_cnt) prect = pg->il_cnt;

  memset (probe, 0, sizeof (pcfg_cell_t));

  if (pg->varlen == false)
  {
    const u64 span = room / wide_b;

    if (prect > span) prect = (span > 0) ? span : 1;

    probe->slots[0].pool_off = 4;
    probe->slots[0].packed   = (u32) wide_b | (0 << 8) | (PCFG_SLOT_KIND_BYTES << 16);
  }
  else
  {
    u32 best_l = 0;
    u32 best_b = 0;
    u32 best_n = 0;

    // Where the hash mode bounds the buckets, the widest one in the grammar can be one this run never
    // walks, and a probe sized on it measures a cell the attack will not launch. So it is asked of the
    // structures instead, through the same predicate the enumeration reads. The head of the grammar
    // is enough for a sizing hint and it is the part the run starts on. Where nothing is bounded the
    // lists are walked as before, and the probe comes out exactly as it did.

    if (pg->bounded == true)
    {
      const u32 upto = (pg->structs_cnt > PCFG_PROBE_STRUCTS) ? PCFG_PROBE_STRUCTS : pg->structs_cnt;

      for (u32 i = 0; i < upto; i++)
      {
        const pcfg_struct_t *s = &pg->structs[i];

        for (u32 j = 0; j < s->nslot; j++)
        {
          const pcfg_tlist_t *t = &pg->lists[s->list[j]];

          for (u32 b = 0; b < t->nb; b++)
          {
            if (bucket_out (s, j, t, b) == true) continue;
            if (t->b_cnt[b] <= best_n) continue;

            best_l = s->list[j];
            best_b = b;
            best_n = t->b_cnt[b];
          }
        }
      }
    }
    else
    {
      for (u32 i = 0; i < pg->lists_cnt; i++)
      {
        const pcfg_tlist_t *t = &pg->lists[i];

        for (u32 b = 0; b < t->nb; b++)
        {
          if (t->b_cnt[b] <= best_n) continue;

          best_l = i;
          best_b = b;
          best_n = t->b_cnt[b];
        }
      }
    }

    if (prect > best_n) prect = (best_n > 0) ? best_n : 1;

    probe->slots[0].pool_off = pg->ent_base[best_l] + pg->lists[best_l].b_start[best_b];
    probe->slots[0].packed   = (u32) wide_b | ((u32) (dsum / ((seen > 0) ? seen : 1)) << 8) | (PCFG_SLOT_KIND_BYTES << 16);
  }

  probe->slot_cnt       = 1;
  probe->rect           = (u32) prect;
  probe->slots[0].radix = (u32) prect;
  probe->flags          = (pg->varlen == true) ? PCFG_CELL_VARLEN : 0;

  varlen[0] = (pg->varlen == true) ? 1 : 0;

  // Whether the kernel has to carry the walk. It reaches the backend as a build option, so it has to
  // be settled here, before anything is compiled.

  global_ctx->dev_omen = pg->omen_dev;

  if (getenv ("PCFG_BUCKET_STATS") != NULL)
  {
    fprintf (stderr, "probe cell: rect=%u radix=%u ent_len=%u dst_off=%u mean_step=%u mean_dst=%u\n",
      probe->rect, probe->slots[0].radix, PCFG_SLOT_ENT_LEN (probe->slots[0].packed), PCFG_SLOT_DST_OFF (probe->slots[0].packed),
      step[0], (seen > 0) ? (u32) (dsum / seen) : 0);
  }

  if (getenv ("PCFG_BUCKET_STATS") != NULL)
  {
    char keyspace_buf[U128_DEC_SIZE];
    char units_buf[U128_DEC_SIZE];

    fprintf (stderr, "index stats: keyspace=%s units=%s kbits=%u candidates_a_unit=%.1f\n",
      u128_to_dec (keyspace_buf, pg->keyspace), u128_to_dec (units_buf, pg->units), pg->kbits, (pg->units > 0) ? (double) pg->keyspace / (double) pg->units : 0.0);
  }

  const char *rectenv = getenv ("PCFG_RECT_STATS");

  if (rectenv != NULL)
  {
    const u64 want = strtoull (rectenv, NULL, 10);

    pcfg_thread_t *rp = (pcfg_thread_t *) hccalloc (1, sizeof (pcfg_thread_t));

    hint_seed (pg, rp);

    const char *cndenv = getenv ("PCFG_RECT_CANDS");

    const u64 wantc = (cndenv != NULL) ? strtoull (cndenv, NULL, 10) : 0;

    u64 cells = 0;
    u64 ones  = 0;
    u64 none  = 0;
    u64 rsum  = 0;
    u64 lsum  = 0;
    u64 rmax  = 0;

    u64 hist[33];

    memset (hist, 0, sizeof (hist));

    for (u64 u = 0; u < want; u++)
    {
      if ((wantc > 0) && (rsum >= wantc)) break;

      u8 bw[256];

      pcfg_cell_t cell;

      memset (&cell, 0, sizeof (cell));

      if (unit_emit (pg, rp, bw, sizeof (bw), &cell) < 0) break;

      const u64 rect = (cell.rect > 0) ? cell.rect : 1;

      cells++;

      if (rect == 1) ones++;

      if (cell.slot_cnt == 0) none++;

      rsum += rect;

      if (rect > rmax) rmax = rect;

      hist[bitlen (rect)]++;

      const u64 span  = (u64) PCFG_DEV_BLOCK * PCFG_DEV_WARP;
      const u64 asked = (rect + span - 1) / span;
      const u64 nwave = (asked < PCFG_DEV_FLOOR) ? PCFG_DEV_FLOOR : asked;

      lsum += nwave * PCFG_DEV_WARP;
    }

    thread_scratch_free (rp);

    hcfree (rp);

    fprintf (stderr, "rect stats: cells=%" PRIu64 " candidates=%" PRIu64 " rect_one=%.2f%% no_dev_slot=%.2f%% mean_rect=%.1f max_rect=%" PRIu64 " work_items_a_cell=%.1f candidates_a_work_item=%.3f\n",
      cells,
      rsum,
      (cells > 0) ? 100.0 * (double) ones / (double) cells : 0.0,
      (cells > 0) ? 100.0 * (double) none / (double) cells : 0.0,
      (cells > 0) ? (double) rsum / (double) cells : 0.0,
      rmax,
      (cells > 0) ? (double) lsum / (double) cells : 0.0,
      (lsum > 0) ? (double) rsum / (double) lsum : 0.0);

    for (u32 b = 0; b < 33; b++)
    {
      if (hist[b] == 0) continue;

      fprintf (stderr, "  rect 2^%-2u %10" PRIu64 "  %5.2f%%\n", b, hist[b], 100.0 * (double) hist[b] / (double) cells);
    }
  }

  if (global_ctx->quiet == false)
  {
    char units_buf[U128_DEC_SIZE];
    char keyspace_buf[U128_DEC_SIZE];

    pmsg (pg, "pcfg: device engine il=%u, terminal pool %" PRIu64 " KiB, %s base words for %s candidates (x%.0f)",
      pg->il_cnt, pg->pool_size / 1024, u128_to_dec (units_buf, pg->units), u128_to_dec (keyspace_buf, pg->keyspace), (double) pg->keyspace / (double) pg->units);
  }

  return true;
}

// How this candidate was made, for --debug-mode. A grammar does not replace one token with another,
// it picks a terminal out of a list for each slot of a structure, so what this reports is which
// terminals were picked. A capitalisation slot writes over the token in front of it rather than
// adding one of its own, so its mask is attached to that token with a slash.
//
// Only the part the card expanded is here. The slots in front of it are already assembled into the
// base word, which --debug-mode prints beside this.

int global_explain_u128 (MAYBE_UNUSED generic_global_ctx_t *global_ctx, const pcfg_cell_t *cell, const u32 *pool, MAYBE_UNUSED const u8 *base, MAYBE_UNUSED const int base_len, const u32 il_pos, MAYBE_UNUSED const u128 pos, char *out_buf, const int out_size)
{
  // Without a cell there is no rectangle here to walk. That is the account attack: it runs this feed on the
  // host and hands hashcat finished candidates, so what it has instead is the position, and the position
  // is enough. A round of that attack is one grammar rank over the whole hash list, so the rank divides
  // out of it, and unranking the rank gives the structure that made the candidate.
  //
  // The shape is what is written, "H1D2", and not the terminals. The terminals are in the candidate,
  // which the debug line already carries, and the hint terminal is a placeholder whose bytes say
  // little. The shape is the part a person tuning the grammar phase cannot see any other way.
  //
  // A thread of its own, because unranking memoises its suffix rows onto one and this may be called
  // from whichever thread found the crack. It runs once per crack, so the allocation is nothing.

  if (cell == NULL)
  {
    pcfg_global_t *pg = (pcfg_global_t *) global_ctx->gbldata;

    if (pg == NULL) return -1;

    if (pg->acct_cnt == 0) return -1;

    const u128 rank = pos / pg->acct_cnt;

    pcfg_thread_t *th = (pcfg_thread_t *) hccalloc (1, sizeof (pcfg_thread_t));

    if (th == NULL) return -1;

    int len = -1;

    if (unrank (pg, rank, th) == true)
    {
      if (th->omen == false)
      {
        char name[128];

        lookup_struct_name (pg, th->si, name, sizeof (name));

        len = snprintf (out_buf, (size_t) out_size, "%s", name);
      }
    }

    thread_scratch_free (th);

    hcfree (th);

    return len;
  }

  if (pool == NULL) return -1;

  const u32 slot_cnt = (cell->slot_cnt < PCFG_DEV_MAXSLOT) ? cell->slot_cnt : PCFG_DEV_MAXSLOT;

  if (slot_cnt == 0) return 0;

  // The same decomposition pcfg_expand () and the kernel make, so the digits name the same terminals.

  const bool varlen = ((cell->flags & PCFG_CELL_VARLEN) != 0);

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

  const u8 *pb = (const u8 *) pool;

  int len = 0;

  for (u32 j = 0; j < slot_cnt; j++)
  {
    const u32 packed = cell->slots[j].packed;

    const u32 kind = PCFG_SLOT_KIND (packed);

    const u32 ent_len = (varlen == true) ? (pool[cell->slots[j].pool_off + digit[j] + 1] - pool[cell->slots[j].pool_off + digit[j]]) : PCFG_SLOT_ENT_LEN (packed);
    const u32 src     = (varlen == true) ? pool[cell->slots[j].pool_off + digit[j]]                                                 : cell->slots[j].pool_off + (digit[j] * ent_len);

    // A mask belongs to the token in front of it, so it is joined to it rather than listed on its own.

    const char sep = (kind == PCFG_SLOT_KIND_CASE) ? '/' : ',';

    if (len > 0)
    {
      if (len >= out_size) break;

      out_buf[len] = sep;

      len++;
    }

    for (u32 k = 0; k < ent_len; k++)
    {
      if (len >= out_size) break;

      out_buf[len] = (char) pb[src + k];

      len++;
    }
  }

  return len;
}

int thread_next_dev (generic_global_ctx_t *global_ctx, generic_thread_ctx_t *thread_ctx, u8 *out_buf, const int out_size, pcfg_cell_t *cell)
{
  pcfg_global_t *pg = (pcfg_global_t *) global_ctx->gbldata;
  pcfg_thread_t *th = (pcfg_thread_t *) thread_ctx->thrdata;

  if ((th->pf == NULL) && (pg->threads > 0) && (pg->threads != PCFG_PF_WORKERS_AUTO))
  {
    th->pf = pf_start (pg, pg->threads, true, th->pos);
  }

  if ((th->pf != NULL) && (th->pf->amp == true)) return pf_next (th->pf, out_buf, out_size, cell, NULL);

  return unit_emit (pg, th, out_buf, out_size, cell);
}

bool thread_seek_u128 (generic_global_ctx_t *global_ctx, generic_thread_ctx_t *thread_ctx, const u128 offset)
{
  pcfg_global_t *pg = (pcfg_global_t *) global_ctx->gbldata;
  pcfg_thread_t *th = (pcfg_thread_t *) thread_ctx->thrdata;

  th->pos         = offset;
  th->valid       = false;
  th->round_valid = false;

  // An account attack's position is a round and an account rather than a grammar rank, and
  // account_emit () divides it and unranks the round itself. Unranking the raw position here would
  // build a template for a rank the run never reaches, throw it away a moment later, and let whether that
  // unrank happened to succeed decide whether the seek stands. It also rebuilds the structure's
  // suffix rows, which is the one expensive thing a round is meant to pay for once.

  if (pg->acct_cnt > 0) return true;

  if (th->pf != NULL)
  {
    pf_reset (th->pf, offset);

    return true;
  }

  if (pg->units > 0)
  {
    if (offset >= pg->units) return true;

    return unrank_unit (pg, offset, th);
  }

  if (offset >= pg->keyspace) return true;

  return unrank (pg, offset, th);
}
