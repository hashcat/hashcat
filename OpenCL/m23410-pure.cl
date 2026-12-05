/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#define NEW_SIMD_CODE

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_simd.cl)
#include M2S(INCLUDE_PATH/inc_hash_md5.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha1.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha512.cl)
#include M2S(INCLUDE_PATH/inc_pbkdf2.cl)
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

typedef struct bitwarden_server
{
  u32 email_buf[64];
  u32 email_len;

  u32 salt_buf[16];
  u32 salt_len;

} bitwarden_server_t;

typedef struct bitwarden_server_tmp
{
  u32 ipad[8];
  u32 opad[8];

  u32 dgst[8];
  u32 out[8];

} bitwarden_server_tmp_t;

CONSTANT_VK u32a bitwarden_server_base64_table[64] =
{
  'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H',
  'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
  'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X',
  'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f',
  'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n',
  'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
  'w', 'x', 'y', 'z', '0', '1', '2', '3',
  '4', '5', '6', '7', '8', '9', '+', '/',
};

// Four base64 characters of the 24 bit group v, packed big endian as the SHA-2 HMAC functions take them.

DECLSPEC u32 bitwarden_server_base64_group (const u32 v)
{
  const u32 c0 = bitwarden_server_base64_table[(v >> 18) & 0x3f];
  const u32 c1 = bitwarden_server_base64_table[(v >> 12) & 0x3f];
  const u32 c2 = bitwarden_server_base64_table[(v >>  6) & 0x3f];
  const u32 c3 = bitwarden_server_base64_table[(v >>  0) & 0x3f];

  const u32 r = (c0 << 24) | (c1 << 16) | (c2 << 8) | (c3 << 0);

  return r;
}

// The 44 character base64 of a 32 byte digest given as big endian words, the master password hash
// the client sends. The last group holds two bytes, so its final character is the '=' pad.

DECLSPEC void bitwarden_server_base64_32 (PRIVATE_AS u32 *out, PRIVATE_AS const u32 *in)
{
  out[ 0] = bitwarden_server_base64_group (                 (in[0] >>  8));
  out[ 1] = bitwarden_server_base64_group ((in[0] << 16) | (in[1] >> 16));
  out[ 2] = bitwarden_server_base64_group ((in[1] <<  8) | (in[2] >> 24));
  out[ 3] = bitwarden_server_base64_group ((in[2] <<  0));
  out[ 4] = bitwarden_server_base64_group (                 (in[3] >>  8));
  out[ 5] = bitwarden_server_base64_group ((in[3] << 16) | (in[4] >> 16));
  out[ 6] = bitwarden_server_base64_group ((in[4] <<  8) | (in[5] >> 24));
  out[ 7] = bitwarden_server_base64_group ((in[5] <<  0));
  out[ 8] = bitwarden_server_base64_group (                 (in[6] >>  8));
  out[ 9] = bitwarden_server_base64_group ((in[6] << 16) | (in[7] >> 16));
  out[10] = bitwarden_server_base64_group ((in[7] <<  8));

  out[10] = (out[10] & 0xffffff00) | '=';
}

KERNEL_FQ KERNEL_FA void m23410_init (KERN_ATTR_TMPS_ESALT (bitwarden_server_tmp_t, bitwarden_server_t))
{
  /**
   * base
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  // client: PBKDF2-HMAC-SHA256 (pass, email), first iteration

  sha256_hmac_ctx_t sha256_hmac_ctx;

  sha256_hmac_init_global_swap (&sha256_hmac_ctx, pws[gid].i, pws[gid].pw_len);

  for (u32 i = 0; i < 8; i++) tmps[gid].ipad[i] = sha256_hmac_ctx.ipad.h[i];
  for (u32 i = 0; i < 8; i++) tmps[gid].opad[i] = sha256_hmac_ctx.opad.h[i];

  sha256_hmac_update_global_swap (&sha256_hmac_ctx, esalt_bufs[DIGESTS_OFFSET_HOST].email_buf, esalt_bufs[DIGESTS_OFFSET_HOST].email_len);

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = 1;
  w0[1] = 0;
  w0[2] = 0;
  w0[3] = 0;
  w1[0] = 0;
  w1[1] = 0;
  w1[2] = 0;
  w1[3] = 0;
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  sha256_hmac_update_64 (&sha256_hmac_ctx, w0, w1, w2, w3, 4);

  sha256_hmac_final (&sha256_hmac_ctx);

  for (u32 i = 0; i < 8; i++) tmps[gid].dgst[i] = sha256_hmac_ctx.opad.h[i];
  for (u32 i = 0; i < 8; i++) tmps[gid].out[i]  = sha256_hmac_ctx.opad.h[i];
}

KERNEL_FQ KERNEL_FA void m23410_loop (KERN_ATTR_TMPS_ESALT (bitwarden_server_tmp_t, bitwarden_server_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x ipad[8];
  u32x opad[8];

  for (u32 i = 0; i < 8; i++) ipad[i] = packv (tmps, ipad, gid, i);
  for (u32 i = 0; i < 8; i++) opad[i] = packv (tmps, opad, gid, i);

  u32x dgst[8];
  u32x out[8];

  for (u32 i = 0; i < 8; i++) dgst[i] = packv (tmps, dgst, gid, i);
  for (u32 i = 0; i < 8; i++) out[i]  = packv (tmps, out,  gid, i);

  for (u32 j = 0; j < LOOP_CNT; j++)
  {
    pbkdf2_sha256_run_V (ipad, opad, dgst);

    for (u32 i = 0; i < 8; i++) out[i] ^= dgst[i];
  }

  for (u32 i = 0; i < 8; i++)
  {
    unpackv (tmps, dgst, gid, i, dgst[i]);
    unpackv (tmps, out,  gid, i, out[i]);
  }
}

KERNEL_FQ KERNEL_FA void m23410_init2 (KERN_ATTR_TMPS_ESALT (bitwarden_server_tmp_t, bitwarden_server_t))
{
  /**
   * base
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  // client: the master password hash, PBKDF2-HMAC-SHA256 (master key, pass, 1)

  u32 mk[16] = { 0 };

  for (u32 i = 0; i < 8; i++) mk[i] = tmps[gid].out[i];

  sha256_hmac_ctx_t sha256_hmac_ctx;

  sha256_hmac_init (&sha256_hmac_ctx, mk, 32);

  sha256_hmac_update_global_swap (&sha256_hmac_ctx, pws[gid].i, pws[gid].pw_len);

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = 1;
  w0[1] = 0;
  w0[2] = 0;
  w0[3] = 0;
  w1[0] = 0;
  w1[1] = 0;
  w1[2] = 0;
  w1[3] = 0;
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  sha256_hmac_update_64 (&sha256_hmac_ctx, w0, w1, w2, w3, 4);

  sha256_hmac_final (&sha256_hmac_ctx);

  // server: PBKDF2-HMAC-SHA256 (base64 (master password hash), server salt), first iteration

  u32 h[16] = { 0 };

  bitwarden_server_base64_32 (h, sha256_hmac_ctx.opad.h);

  sha256_hmac_ctx_t sha256_hmac_ctx2;

  sha256_hmac_init (&sha256_hmac_ctx2, h, 44);

  for (u32 i = 0; i < 8; i++) tmps[gid].ipad[i] = sha256_hmac_ctx2.ipad.h[i];
  for (u32 i = 0; i < 8; i++) tmps[gid].opad[i] = sha256_hmac_ctx2.opad.h[i];

  sha256_hmac_update_global_swap (&sha256_hmac_ctx2, esalt_bufs[DIGESTS_OFFSET_HOST].salt_buf, esalt_bufs[DIGESTS_OFFSET_HOST].salt_len);

  w0[0] = 1;
  w0[1] = 0;
  w0[2] = 0;
  w0[3] = 0;
  w1[0] = 0;
  w1[1] = 0;
  w1[2] = 0;
  w1[3] = 0;
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  sha256_hmac_update_64 (&sha256_hmac_ctx2, w0, w1, w2, w3, 4);

  sha256_hmac_final (&sha256_hmac_ctx2);

  for (u32 i = 0; i < 8; i++) tmps[gid].dgst[i] = sha256_hmac_ctx2.opad.h[i];
  for (u32 i = 0; i < 8; i++) tmps[gid].out[i]  = sha256_hmac_ctx2.opad.h[i];
}

KERNEL_FQ KERNEL_FA void m23410_loop2 (KERN_ATTR_TMPS_ESALT (bitwarden_server_tmp_t, bitwarden_server_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x ipad[8];
  u32x opad[8];

  for (u32 i = 0; i < 8; i++) ipad[i] = packv (tmps, ipad, gid, i);
  for (u32 i = 0; i < 8; i++) opad[i] = packv (tmps, opad, gid, i);

  u32x dgst[8];
  u32x out[8];

  for (u32 i = 0; i < 8; i++) dgst[i] = packv (tmps, dgst, gid, i);
  for (u32 i = 0; i < 8; i++) out[i]  = packv (tmps, out,  gid, i);

  for (u32 j = 0; j < LOOP_CNT; j++)
  {
    pbkdf2_sha256_run_V (ipad, opad, dgst);

    for (u32 i = 0; i < 8; i++) out[i] ^= dgst[i];
  }

  for (u32 i = 0; i < 8; i++)
  {
    unpackv (tmps, dgst, gid, i, dgst[i]);
    unpackv (tmps, out,  gid, i, out[i]);
  }
}

KERNEL_FQ KERNEL_FA void m23410_comp (KERN_ATTR_TMPS_ESALT (bitwarden_server_tmp_t, bitwarden_server_t))
{
  /**
   * base
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 r0 = tmps[gid].out[0];
  const u32 r1 = tmps[gid].out[1];
  const u32 r2 = tmps[gid].out[2];
  const u32 r3 = tmps[gid].out[3];

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
