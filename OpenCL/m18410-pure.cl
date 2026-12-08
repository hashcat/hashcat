/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#define INFLATE_SMALL_DICT

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_blake2b.cl)
#include M2S(INCLUDE_PATH/inc_hash_argon2.cl)
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#include M2S(INCLUDE_PATH/inc_zip_inflate.cl)
#endif

#define ODF_CT_MAX 512

typedef struct argon2_tmp
{
  u32 state[4];

} argon2_tmp_t;

typedef struct odf_wholesome
{
  u32 iv[3];
  u32 ct[ODF_CT_MAX / 4];
  u32 ct_len;

} odf_wholesome_t;

typedef struct merged_options
{
  argon2_options_t argon2_options;
  odf_wholesome_t  odf;

} merged_options_t;

// The encrypted package is the raw deflate of an ODF package, and an ODF package starts with its
// mimetype file, stored. So the first local header has a fixed shape and names a fixed media type
// prefix.

CONSTANT_VK u8 odf_mimetype_prefix[] = "mimetypeapplication/vnd.oasis.opendocument.";

#define ODF_PREFIX_LEN 43
#define ODF_CHECK_LEN  (30 + ODF_PREFIX_LEN)

DECLSPEC bool odf_package_start (PRIVATE_AS const u8 *pt, const u32 len)
{
  if (len < ODF_CHECK_LEN) return false;

  if (pt[0] != 'P')  return false;
  if (pt[1] != 'K')  return false;
  if (pt[2] != 0x03) return false;
  if (pt[3] != 0x04) return false;

  // file name length 8, no extra field

  if (pt[26] != 8) return false;
  if (pt[27] != 0) return false;
  if (pt[28] != 0) return false;
  if (pt[29] != 0) return false;

  for (u32 i = 0; i < ODF_PREFIX_LEN; i++)
  {
    if (pt[30 + i] != odf_mimetype_prefix[i]) return false;
  }

  return true;
}

KERNEL_FQ KERNEL_FA void m18410_init (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 gd4 = gid / 4;
  const u32 gm4 = gid % 4;

  GLOBAL_AS void *V;

  switch (gm4)
  {
    case 0: V = d_extra0_buf; break;
    case 1: V = d_extra1_buf; break;
    case 2: V = d_extra2_buf; break;
    case 3: V = d_extra3_buf; break;
  }

  const argon2_options_t argon2_options = esalt_bufs[DIGESTS_OFFSET_HOST].argon2_options;

  GLOBAL_AS argon2_block_t *argon2_block = get_argon2_block (&argon2_options, V, gd4);

  // the Argon2 password is the SHA-256 start key of the UTF-8 password

  sha256_ctx_t ctx;

  sha256_init (&ctx);

  sha256_update_global_swap (&ctx, pws[gid].i, pws[gid].pw_len);

  sha256_final (&ctx);

  u32 start_key[8];

  for (u32 i = 0; i < 8; i++) start_key[i] = hc_swap32_S (ctx.h[i]);

  const u32 salt_len = salt_bufs[SALT_POS_HOST].salt_len;

  u32 salt_buf[64] = { 0 };

  for (u32 i = 0, idx = 0; i < salt_len; i += 4, idx += 1)
  {
    salt_buf[idx] = salt_bufs[SALT_POS_HOST].salt_buf[idx];
  }

  argon2_init_main (start_key, 32, salt_buf, salt_len, &argon2_options, argon2_block);
}

KERNEL_FQ KERNEL_FA void m18410_loop (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
{
  const u64 gid = get_global_id (0);
  const u64 bid = get_group_id (0);
  const u64 lid = get_local_id (1);
  const u64 lsz = get_local_size (1);

  if (bid >= GID_CNT) return;

  const u32 argon2_thread = get_local_id (0);
  const u32 argon2_lsz = get_local_size (0);

  #ifdef ARGON2_PARALLELISM
  LOCAL_VK u64 shuffle_bufs[ARGON2_PARALLELISM][32];
  #else
  LOCAL_VK u64 shuffle_bufs[32][32];
  #endif

  LOCAL_AS u64 *shuffle_buf = shuffle_bufs[lid];

  SYNC_THREADS ();

  const u32 bd4 = bid / 4;
  const u32 bm4 = bid % 4;

  GLOBAL_AS void *V;

  switch (bm4)
  {
    case 0: V = d_extra0_buf; break;
    case 1: V = d_extra1_buf; break;
    case 2: V = d_extra2_buf; break;
    case 3: V = d_extra3_buf; break;
  }

  argon2_options_t argon2_options = esalt_bufs[DIGESTS_OFFSET_HOST_BID].argon2_options;

  #ifdef IS_APPLE
  // it doesn't work on Apple, so we won't set it up
  #else
  #ifdef ARGON2_PARALLELISM
  argon2_options.parallelism = ARGON2_PARALLELISM;
  #endif
  #endif

  GLOBAL_AS argon2_block_t *argon2_block = get_argon2_block (&argon2_options, V, bd4);

  argon2_pos_t pos;

  pos.pass  = (LOOP_POS / ARGON2_SYNC_POINTS);
  pos.slice = (LOOP_POS % ARGON2_SYNC_POINTS);

  const u32 lanes = argon2_lane_limit (argon2_options.parallelism, lsz);

  for (u32 i = 0; i < LOOP_CNT; i++)
  {
    for (pos.lane = lid; pos.lane < lanes; pos.lane += lsz)
    {
      argon2_fill_segment (argon2_block, &argon2_options, &pos, shuffle_buf, argon2_thread, argon2_lsz);
    }

    SYNC_THREADS ();

    pos.slice++;

    if (pos.slice == ARGON2_SYNC_POINTS)
    {
      pos.slice = 0;
      pos.pass++;
    }
  }
}

KERNEL_FQ KERNEL_FA void m18410_comp (KERN_ATTR_TMPS_ESALT (argon2_tmp_t, merged_options_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * aes shared
   */

  #ifdef REAL_SHM

  LOCAL_VK u32 s_te0[256];
  LOCAL_VK u32 s_te1[256];
  LOCAL_VK u32 s_te2[256];
  LOCAL_VK u32 s_te3[256];
  LOCAL_VK u32 s_te4[256];

  for (u32 i = lid; i < 256; i += lsz)
  {
    s_te0[i] = te0[i];
    s_te1[i] = te1[i];
    s_te2[i] = te2[i];
    s_te3[i] = te3[i];
    s_te4[i] = te4[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_te0 = te0;
  CONSTANT_AS u32a *s_te1 = te1;
  CONSTANT_AS u32a *s_te2 = te2;
  CONSTANT_AS u32a *s_te3 = te3;
  CONSTANT_AS u32a *s_te4 = te4;

  #endif

  if (gid >= GID_CNT) return;

  const u32 gd4 = gid / 4;
  const u32 gm4 = gid % 4;

  GLOBAL_AS void *V;

  switch (gm4)
  {
    case 0: V = d_extra0_buf; break;
    case 1: V = d_extra1_buf; break;
    case 2: V = d_extra2_buf; break;
    case 3: V = d_extra3_buf; break;
  }

  const argon2_options_t argon2_options = esalt_bufs[DIGESTS_OFFSET_HOST].argon2_options;

  GLOBAL_AS argon2_block_t *argon2_block = get_argon2_block (&argon2_options, V, gd4);

  GLOBAL_AS const odf_wholesome_t *odf = &esalt_bufs[DIGESTS_OFFSET_HOST].odf;

  // the words are in memory byte order, which is what the AES functions take

  u32 key[8];

  argon2_final (argon2_block, &argon2_options, key);

  u32 ks[60];

  aes256_set_encrypt_key (ks, key, s_te0, s_te1, s_te2, s_te3);

  // GCM encrypts with counter mode from the counter block IV || 2, the block after the one that
  // masks the tag

  const u32 ct_len = odf->ct_len;

  u8 pt_buf[ODF_CT_MAX];

  for (u32 off = 0, ctr = 2; off < ct_len; off += 16, ctr++)
  {
    u32 cb[4];

    cb[0] = odf->iv[0];
    cb[1] = odf->iv[1];
    cb[2] = odf->iv[2];
    cb[3] = hc_swap32_S (ctr);

    u32 ks_out[4];

    aes256_encrypt (ks, cb, ks_out, s_te0, s_te1, s_te2, s_te3, s_te4);

    for (u32 j = 0; j < 4; j++)
    {
      const u32 p = odf->ct[(off / 4) + j] ^ ks_out[j];

      pt_buf[off + (j * 4) + 0] = (u8) (p >>  0);
      pt_buf[off + (j * 4) + 1] = (u8) (p >>  8);
      pt_buf[off + (j * 4) + 2] = (u8) (p >> 16);
      pt_buf[off + (j * 4) + 3] = (u8) (p >> 24);
    }
  }

  // the decoder wraps back to the start of the output buffer itself and resolves back references
  // out of it, so the buffer has to be one dictionary wide. See the comment on
  // TINFL_FLAG_FLUSH_WINDOW in inc_zip_inflate.cl.

  u8 out_buf[TINFL_LZ_DICT_SIZE];

  inflate_state pStream;

  mz_stream infstream;

  infstream.next_in   = pt_buf;
  infstream.avail_in  = ct_len;
  infstream.next_out  = out_buf;
  infstream.avail_out = TINFL_LZ_DICT_SIZE;
  infstream.opaque    = Z_NULL;

  mz_inflateInit2 (&infstream, -MAX_WBITS, &pStream);

  // the stream is cut off after at most 512 bytes of input, so it can end in a data error once it
  // runs out of them. What it produced before that is kept.

  hc_inflate (&infstream);

  if (odf_package_start (out_buf, (u32) infstream.total_out) == false) return;

  if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
  {
    mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
  }
}
