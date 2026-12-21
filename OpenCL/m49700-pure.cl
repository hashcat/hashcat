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

#define AEA_AUTH_DATA_MAX 65536

#define AEA_MAC_BUF_MAX   (32 + AEA_AUTH_DATA_MAX + 48 + 8)

typedef struct aea
{
  u32 main_salt[8];
  u32 hkdf_salt[8];

  u32 header;

  u32 mac_len;
  u32 mac_buf[AEA_MAC_BUF_MAX / 4];

} aea_t;

KERNEL_FQ KERNEL_FA void m49700_init (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, aea_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  scrypt_pbkdf2_ggg (pws[gid].i, pws[gid].pw_len, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len, tmps[gid].in, SCRYPT_SZ);

  scrypt_blockmix_in (tmps[gid].in, tmps[gid].out, SCRYPT_SZ);
}

KERNEL_FQ KERNEL_FA void m49700_loop_prepare (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, aea_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_init_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE);
}

KERNEL_FQ KERNEL_FA void m49700_loop (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, aea_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 bid = get_group_id (0);

  scrypt_smix_loop_kernel (tmps[0].out, sizeof (tmps[0]), d_extra0_buf, d_extra1_buf, d_extra2_buf, d_extra3_buf, gid, lid, bid, GID_CNT, SALT_REPEAT, MODULE_TUNE, LOOP_CNT);
}

KERNEL_FQ KERNEL_FA void m49700_comp (KERN_ATTR_TMPS_ESALT (scrypt_tmp_t, aea_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  scrypt_blockmix_out (tmps[gid].out, tmps[gid].in, SCRYPT_SZ);

  // the scrypt output, in memory byte order

  u32 key[8];

  scrypt_pbkdf2_ggp (pws[gid].i, pws[gid].pw_len, tmps[gid].in, SCRYPT_SZ, key, 32);

  // Hashes that share the scrypt salt share the main salt, but each line carries its own HKDF salt,
  // header and MAC input, so all of it is read per digest.

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    // main key, HKDF-SHA256 (scrypt output, HKDF salt, "AEA_AMK" || header, 32)

    sha256_hmac_ctx_t ctx;

    sha256_hmac_init_global_swap (&ctx, esalt_bufs[final_hash_pos].hkdf_salt, 32);

    sha256_hmac_update_swap (&ctx, key, 32);

    sha256_hmac_final (&ctx);

    u32 w0[4];
    u32 w1[4];
    u32 w2[4];
    u32 w3[4];

    w0[0] = ctx.opad.h[0];
    w0[1] = ctx.opad.h[1];
    w0[2] = ctx.opad.h[2];
    w0[3] = ctx.opad.h[3];
    w1[0] = ctx.opad.h[4];
    w1[1] = ctx.opad.h[5];
    w1[2] = ctx.opad.h[6];
    w1[3] = ctx.opad.h[7];
    w2[0] = 0;
    w2[1] = 0;
    w2[2] = 0;
    w2[3] = 0;
    w3[0] = 0;
    w3[1] = 0;
    w3[2] = 0;
    w3[3] = 0;

    sha256_hmac_init_64 (&ctx, w0, w1, w2, w3);

    const u32 header = esalt_bufs[final_hash_pos].header;

    w0[0] = 0x4145415f;
    w0[1] = 0x414d4b00 | (header & 0xff);
    w0[2] = (hc_swap32_S (header) << 8) | 0x01;
    w0[3] = 0;
    w1[0] = 0;
    w1[1] = 0;
    w1[2] = 0;
    w1[3] = 0;

    sha256_hmac_update_64 (&ctx, w0, w1, w2, w3, 12);

    sha256_hmac_final (&ctx);

    // root header key, HKDF-SHA256 (main key, empty salt, "AEA_RHEK", 80). Its first 32 bytes, the
    // first expand block, are the MAC key.

    w0[0] = ctx.opad.h[0];
    w0[1] = ctx.opad.h[1];
    w0[2] = ctx.opad.h[2];
    w0[3] = ctx.opad.h[3];
    w1[0] = ctx.opad.h[4];
    w1[1] = ctx.opad.h[5];
    w1[2] = ctx.opad.h[6];
    w1[3] = ctx.opad.h[7];

    // the empty salt is a key of zero bytes, and w2 and w3 are zero

    sha256_hmac_init_64 (&ctx, w2, w3, w2, w3);

    sha256_hmac_update_64 (&ctx, w0, w1, w2, w3, 32);

    sha256_hmac_final (&ctx);

    w0[0] = ctx.opad.h[0];
    w0[1] = ctx.opad.h[1];
    w0[2] = ctx.opad.h[2];
    w0[3] = ctx.opad.h[3];
    w1[0] = ctx.opad.h[4];
    w1[1] = ctx.opad.h[5];
    w1[2] = ctx.opad.h[6];
    w1[3] = ctx.opad.h[7];

    sha256_hmac_init_64 (&ctx, w0, w1, w2, w3);

    w0[0] = 0x4145415f;
    w0[1] = 0x5248454b;
    w0[2] = 0x01000000;
    w0[3] = 0;
    w1[0] = 0;
    w1[1] = 0;
    w1[2] = 0;
    w1[3] = 0;

    sha256_hmac_update_64 (&ctx, w0, w1, w2, w3, 9);

    sha256_hmac_final (&ctx);

    // root header MAC, HMAC-SHA256 over the MAC input the module built

    w0[0] = ctx.opad.h[0];
    w0[1] = ctx.opad.h[1];
    w0[2] = ctx.opad.h[2];
    w0[3] = ctx.opad.h[3];
    w1[0] = ctx.opad.h[4];
    w1[1] = ctx.opad.h[5];
    w1[2] = ctx.opad.h[6];
    w1[3] = ctx.opad.h[7];

    sha256_hmac_init_64 (&ctx, w0, w1, w2, w3);

    sha256_hmac_update_global_swap (&ctx, esalt_bufs[final_hash_pos].mac_buf, esalt_bufs[final_hash_pos].mac_len);

    sha256_hmac_final (&ctx);

    if (ctx.opad.h[0] != digests_buf[final_hash_pos].digest_buf[DGST_R0]) continue;
    if (ctx.opad.h[1] != digests_buf[final_hash_pos].digest_buf[DGST_R1]) continue;
    if (ctx.opad.h[2] != digests_buf[final_hash_pos].digest_buf[DGST_R2]) continue;
    if (ctx.opad.h[3] != digests_buf[final_hash_pos].digest_buf[DGST_R3]) continue;
    if (ctx.opad.h[4] != digests_buf[final_hash_pos].digest_buf[4])       continue;
    if (ctx.opad.h[5] != digests_buf[final_hash_pos].digest_buf[5])       continue;
    if (ctx.opad.h[6] != digests_buf[final_hash_pos].digest_buf[6])       continue;
    if (ctx.opad.h[7] != digests_buf[final_hash_pos].digest_buf[7])       continue;

    if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
    }
  }
}
