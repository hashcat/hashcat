/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// RAR 1.5: a stream cipher keyed from the CRC32 of the password.
//
// The key is set up here, and a stored entry is verified here as well. A compressed entry goes to
// the host hook with the key, where it is decrypted and unpacked.
//
// The key stream does not depend on the data and a CRC32 is linear, so the module reduces a stored
// entry to the CRC32 its key stream has to give, started from zero and not inverted, and to its
// size. The kernel never reads the entry, whatever its size.

// The cipher is written from the format as https://github.com/bitplane/rar-research describes it
// (RAR15_40_FORMAT_SPECIFICATION.md section 14.3).

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_checksum_crc.cl)
#endif

// The hook record is all that crosses to the host and back for every candidate: the four 16 bit
// key words in two words on the way out, and the answer on the way back, 1 for a match. The answer
// is cleared here, so a candidate the host skips when a run is stopped reads as no match.

typedef struct rar15_tmp
{
  u32 key[4];

} rar15_tmp_t;

typedef struct rar15_hook
{
  u32 word[2];

  u32 hook_success;

} rar15_hook_t;

typedef struct rar1520
{
  u32 version;
  u32 method;
  u32 crc32;
  u32 unpack_size;
  u32 data_len;
  u32 in_kernel;
  u32 stream_crc32;

} rar1520_t;

KERNEL_FQ KERNEL_FA void m46500_init (KERN_ATTR_TMPS_HOOKS_ESALT (rar15_tmp_t, rar15_hook_t, rar1520_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  // The CRC32 table, from the shared memory of the work group.

  #ifdef REAL_SHM

  LOCAL_VK u32 s_crc32tab[256];

  for (u32 i = lid; i < 256; i += lsz) s_crc32tab[i] = crc32tab[i];

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_crc32tab = crc32tab;

  #endif

  if (gid >= GID_CNT) return;

  const u32 pw_len = pws[gid].pw_len;

  // Key words 0 and 1 are the two halves of the CRC32 register after the password, before the
  // inversion a CRC32 ends with. Word 2 is the XOR of every byte with the low half of its table
  // entry, word 3 the sum of every byte and the high half of its entry. Both are cut to 16 bits
  // once at the end, which gives what cutting them after every byte would.

  u32 reg = 0xffffffff;
  u32 mix = 0;
  u32 sum = 0;

  for (u32 i = 0; i < pw_len; i += 4)
  {
    const u32 word = pws[gid].i[i / 4];

    const u32 left = ((pw_len - i) < 4) ? (pw_len - i) : 4;

    for (u32 j = 0; j < left; j++)
    {
      const u32 c = (word >> (j * 8)) & 0xff;

      const u32 entry = s_crc32tab[c];

      reg = (reg >> 8) ^ s_crc32tab[(reg ^ c) & 0xff];

      mix ^= c ^ entry;
      sum += c + (entry >> 16);
    }
  }

  tmps[gid].key[0] = reg & 0xffff;
  tmps[gid].key[1] = reg >> 16;
  tmps[gid].key[2] = mix & 0xffff;
  tmps[gid].key[3] = sum & 0xffff;
}

KERNEL_FQ KERNEL_FA void m46500_loop (KERN_ATTR_TMPS_HOOKS_ESALT (rar15_tmp_t, rar15_hook_t, rar1520_t))
{
  // The cipher has no iterated key derivation.
}

KERNEL_FQ KERNEL_FA void m46500_hook23 (KERN_ATTR_TMPS_HOOKS_ESALT (rar15_tmp_t, rar15_hook_t, rar1520_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  // Only an entry the kernel does not verify itself goes to the host.

  if (esalt_bufs[DIGESTS_OFFSET_HOST].in_kernel == 1) return;

  hooks[gid].word[0] = tmps[gid].key[0] | (tmps[gid].key[1] << 16);
  hooks[gid].word[1] = tmps[gid].key[2] | (tmps[gid].key[3] << 16);

  hooks[gid].hook_success = 0;
}

// A 16 bit word rotated right by n bits.

DECLSPEC u32 rar15_ror16 (const u32 x, const u32 n)
{
  const u32 r = ((x >> n) | (x << (16 - n))) & 0xffff;

  return r;
}

// Moves the key words w on by one byte and answers the byte of key stream that goes with it, the
// high half of word 0. Words 1 and 3 are kept to 16 bits, since the rotations read all of both.
// Word 0 is cut to 16 bits once a byte, after the step, and word 2 never: only their low 16 bits
// reach the table index and the key stream. A rotation distributes over XOR, so rotating word 3
// by one, XORing word 1 in and rotating by one again is word 3 rotated by two XOR word 1 rotated
// by one, which takes one step less after the table lookup.

DECLSPEC u32 rar15_key_step (PRIVATE_AS u32 *w, SHM_TYPE u32 *s_crc32tab)
{
  w[0] += 0x1234;

  const u32 mix = s_crc32tab[(w[0] >> 1) & 0xff];

  w[1] = (w[1] ^ mix) & 0xffff;
  w[2] -= mix >> 16;
  w[3] = rar15_ror16 (w[3], 2) ^ rar15_ror16 (w[1], 1);
  w[0] = (w[0] ^ w[2] ^ w[3]) & 0xffff;

  const u32 stream = w[0] >> 8;

  return stream;
}

// Whether len bytes of key stream from key have the CRC32 crc, from a register of zero and not
// inverted, which the module derived from the stored entry and the CRC32 of the file.

DECLSPEC u32 rar15_stream_matches (GLOBAL_AS const u32 *key, const u32 len, const u32 crc, SHM_TYPE u32 *s_crc32tab)
{
  u32 w[4];

  for (u32 i = 0; i < 4; i++) w[i] = key[i];

  u32 reg = 0;

  for (u32 i = 0; i < len; i++)
  {
    const u32 stream = rar15_key_step (w, s_crc32tab);

    reg = (reg >> 8) ^ s_crc32tab[(reg ^ stream) & 0xff];
  }

  const u32 matches = (reg == crc) ? 1 : 0;

  return matches;
}

KERNEL_FQ KERNEL_FA void m46500_comp (KERN_ATTR_TMPS_HOOKS_ESALT (rar15_tmp_t, rar15_hook_t, rar1520_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  // The CRC32 table is read twice for every byte of the entry, so it is copied to where a device
  // reads it fastest, the shared memory of the work group.

  #ifdef REAL_SHM

  LOCAL_VK u32 s_crc32tab[256];

  for (u32 i = lid; i < 256; i += lsz) s_crc32tab[i] = crc32tab[i];

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_crc32tab = crc32tab;

  #endif

  if (gid >= GID_CNT) return;

  const u32 in_kernel = esalt_bufs[DIGESTS_OFFSET_HOST].in_kernel;

  const u32 matched = (in_kernel == 1) ? rar15_stream_matches (tmps[gid].key, esalt_bufs[DIGESTS_OFFSET_HOST].unpack_size, esalt_bufs[DIGESTS_OFFSET_HOST].stream_crc32, s_crc32tab) : hooks[gid].hook_success;

  if (matched == 1)
  {
    if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
    }
  }
}
