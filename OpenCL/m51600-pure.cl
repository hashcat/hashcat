/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_scrypt.cl)
#endif

#define KEPLR_DATA_MAX 4096

// what the MAC covers after the key, big-endian words

typedef struct keplr
{
  u32 data[KEPLR_DATA_MAX / 4];
  u32 data_len;

} keplr_t;

KERNEL_FQ KERNEL_FA void m51600_init (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, keplr_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  scrypt_pbkdf2_ggg (pws[gid].i, pws[gid].pw_len, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len, tmps[gid].in, SCRYPT_SZ);

  scrypt_blockmix_in (tmps[gid].in, tmps[gid].out, SCRYPT_SZ);
}

KERNEL_FQ KERNEL_FA void m51600_loop_prepare (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, keplr_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_init_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE);
}

KERNEL_FQ KERNEL_FA void m51600_loop (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, keplr_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_loop_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE, LOOP_CNT);
}

KERNEL_FQ KERNEL_FA void m51600_comp (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, keplr_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  scrypt_blockmix_out (tmps[gid].out, tmps[gid].in, SCRYPT_SZ);

  u32 out[8];

  scrypt_pbkdf2_ggp (pws[gid].i, pws[gid].pw_len, tmps[gid].in, SCRYPT_SZ, out, 32);

  // the second half of the key opens the MAC input

  u32 w[16] = { 0 };

  w[0] = hc_swap32_S (out[4]);
  w[1] = hc_swap32_S (out[5]);
  w[2] = hc_swap32_S (out[6]);
  w[3] = hc_swap32_S (out[7]);

  sha256_ctx_t ctx0;

  sha256_init (&ctx0);

  sha256_update (&ctx0, w, 16);

  // hashes that share a salt each carry their own ciphertext

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    sha256_ctx_t ctx = ctx0;

    sha256_update_global (&ctx, esalt_bufs[final_hash_pos].data, esalt_bufs[final_hash_pos].data_len);

    sha256_final (&ctx);

    if (ctx.h[0] != digests_buf[final_hash_pos].digest_buf[DGST_R0]) continue;
    if (ctx.h[1] != digests_buf[final_hash_pos].digest_buf[DGST_R1]) continue;
    if (ctx.h[2] != digests_buf[final_hash_pos].digest_buf[DGST_R2]) continue;
    if (ctx.h[3] != digests_buf[final_hash_pos].digest_buf[DGST_R3]) continue;

    if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
    }
  }
}
