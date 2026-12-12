/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 * NOTE........: the parts derived from UnRAR 7.3.2 come under UnRAR's license, paragraph 2 below
 */

// RAR 1.5: a stream cipher keyed from the CRC32 of the password.
//
// The key is set up here, and a stored entry is verified here as well. A compressed entry goes to
// the host hook with the key, where it is decrypted and unpacked.
//
// The key stream does not depend on the data and a CRC32 is linear, so the module reduces a stored
// entry to the CRC32 its key stream has to give, started from zero and not inverted, and to its
// size. The kernel never reads the entry, whatever its size.

// The cipher follows UnRAR 7.3.2 (crypt1.cpp).
//
// UnRAR's license, paragraph 2, which has to accompany code derived from its source:
//
//   UnRAR source code may be used in any software to handle
//   RAR archives without limitations free of charge, but cannot be
//   used to develop RAR (WinRAR) compatible archiver and to
//   re-create RAR compression algorithm, which is proprietary.
//   Distribution of modified UnRAR source code in separate form
//   or as a part of other software is permitted, provided that
//   full text of this paragraph, starting from "UnRAR source code"
//   words, is included in license, or in documentation if license
//   is not available, and in source code comments of resulting package.
//
// The full license is in docs/license_libs/UNRAR_LICENSE.txt.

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

  // The CRC32 of the password, without the final inversion, gives the first two key words.

  u32 psw_crc = 0xffffffff;

  u32 k2 = 0;
  u32 k3 = 0;

  for (u32 i = 0; i < pw_len; i++)
  {
    const u32 p = (pws[gid].i[i / 4] >> ((i & 3) * 8)) & 0xff;

    psw_crc = (psw_crc >> 8) ^ s_crc32tab[(psw_crc ^ p) & 0xff];

    k2 = (k2 ^ p ^ s_crc32tab[p]) & 0xffff;
    k3 = (k3 + p + (s_crc32tab[p] >> 16)) & 0xffff;
  }

  tmps[gid].key[0] = (psw_crc >>  0) & 0xffff;
  tmps[gid].key[1] = (psw_crc >> 16) & 0xffff;
  tmps[gid].key[2] = k2;
  tmps[gid].key[3] = k3;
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

  u32 matched = 0;

  if (esalt_bufs[DIGESTS_OFFSET_HOST].in_kernel == 1)
  {
    u32 k0 = tmps[gid].key[0];
    u32 k1 = tmps[gid].key[1];
    u32 k2 = tmps[gid].key[2];
    u32 k3 = tmps[gid].key[3];

    const u32 len = esalt_bufs[DIGESTS_OFFSET_HOST].unpack_size;

    // The CRC32 of the key stream, started from zero and not inverted.
    //
    // The four key words are 16 bits wide. k1, k3 and at the end k0 are cut to that; k0 and k2 run
    // on in 32 bits in between, where only their low 16 bits are used. The two rotations of k3 by
    // one, with k1 taken in between them, are one rotation of k3 by two and one of k1 by one.

    u32 crc = 0;

    for (u32 i = 0; i < len; i++)
    {
      k0 += 0x1234;

      const u32 t = s_crc32tab[(k0 >> 1) & 0xff];

      k1 = (k1 ^ t) & 0xffff;
      k2 -= t >> 16;
      k3 = (((k3 >> 2) | (k3 << 14)) ^ ((k1 >> 1) | (k1 << 15))) & 0xffff;
      k0 = (k0 ^ k2 ^ k3) & 0xffff;

      crc = (crc >> 8) ^ s_crc32tab[(crc ^ (k0 >> 8)) & 0xff];
    }

    if (crc == esalt_bufs[DIGESTS_OFFSET_HOST].stream_crc32) matched = 1;
  }
  else
  {
    matched = hooks[gid].hook_success;
  }

  if (matched == 1)
  {
    if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
    }
  }
}
