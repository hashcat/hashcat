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
#include M2S(INCLUDE_PATH/inc_hash_sha1.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#endif

typedef struct knxproj_tmp
{
  u32 ipad[8];
  u32 opad[8];

  u32 dgst[8];
  u32 out[8];

  u32 ipad2[5];
  u32 opad2[5];

  u32 dgst2[15];
  u32 out2[15];

} knxproj_tmp_t;

#define KNXPROJ_CT_MAX 262144

typedef struct knxproj
{
  u32 verifier;
  u32 ct_len;

  u32 ct[KNXPROJ_CT_MAX / 4];

} knxproj_t;

CONSTANT_VK u32a knxproj_base64_table[64] =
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

DECLSPEC u32 knxproj_base64_group (const u32 v)
{
  const u32 c0 = knxproj_base64_table[(v >> 18) & 0x3f];
  const u32 c1 = knxproj_base64_table[(v >> 12) & 0x3f];
  const u32 c2 = knxproj_base64_table[(v >>  6) & 0x3f];
  const u32 c3 = knxproj_base64_table[(v >>  0) & 0x3f];

  const u32 r = (c0 << 24) | (c1 << 16) | (c2 << 8) | (c3 << 0);

  return r;
}

// The 44 character base64 of a 32 byte key given as big-endian words, packed big-endian. The last
// group holds two bytes, so its final character is the '=' pad.

DECLSPEC void knxproj_base64_32 (PRIVATE_AS u32 *out, PRIVATE_AS const u32 *in)
{
  out[ 0] = knxproj_base64_group (                 (in[0] >>  8));
  out[ 1] = knxproj_base64_group ((in[0] << 16) | (in[1] >> 16));
  out[ 2] = knxproj_base64_group ((in[1] <<  8) | (in[2] >> 24));
  out[ 3] = knxproj_base64_group ((in[2] <<  0));
  out[ 4] = knxproj_base64_group (                 (in[3] >>  8));
  out[ 5] = knxproj_base64_group ((in[3] << 16) | (in[4] >> 16));
  out[ 6] = knxproj_base64_group ((in[4] <<  8) | (in[5] >> 24));
  out[ 7] = knxproj_base64_group ((in[5] <<  0));
  out[ 8] = knxproj_base64_group (                 (in[6] >>  8));
  out[ 9] = knxproj_base64_group ((in[6] << 16) | (in[7] >> 16));
  out[10] = knxproj_base64_group ((in[7] <<  8));

  out[10] = (out[10] & 0xffffff00) | '=';
}

DECLSPEC void hmac_sha256_run_V (PRIVATE_AS u32x *w0, PRIVATE_AS u32x *w1, PRIVATE_AS u32x *w2, PRIVATE_AS u32x *w3, PRIVATE_AS u32x *ipad, PRIVATE_AS u32x *opad, PRIVATE_AS u32x *digest)
{
  digest[0] = ipad[0];
  digest[1] = ipad[1];
  digest[2] = ipad[2];
  digest[3] = ipad[3];
  digest[4] = ipad[4];
  digest[5] = ipad[5];
  digest[6] = ipad[6];
  digest[7] = ipad[7];

  sha256_transform_vector (w0, w1, w2, w3, digest);

  w0[0] = digest[0];
  w0[1] = digest[1];
  w0[2] = digest[2];
  w0[3] = digest[3];
  w1[0] = digest[4];
  w1[1] = digest[5];
  w1[2] = digest[6];
  w1[3] = digest[7];
  w2[0] = 0x80000000;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = (64 + 32) * 8;

  digest[0] = opad[0];
  digest[1] = opad[1];
  digest[2] = opad[2];
  digest[3] = opad[3];
  digest[4] = opad[4];
  digest[5] = opad[5];
  digest[6] = opad[6];
  digest[7] = opad[7];

  sha256_transform_vector (w0, w1, w2, w3, digest);
}

DECLSPEC void hmac_sha1_run_V (PRIVATE_AS u32x *w0, PRIVATE_AS u32x *w1, PRIVATE_AS u32x *w2, PRIVATE_AS u32x *w3, PRIVATE_AS u32x *ipad, PRIVATE_AS u32x *opad, PRIVATE_AS u32x *digest)
{
  digest[0] = ipad[0];
  digest[1] = ipad[1];
  digest[2] = ipad[2];
  digest[3] = ipad[3];
  digest[4] = ipad[4];

  sha1_transform_vector (w0, w1, w2, w3, digest);

  w0[0] = digest[0];
  w0[1] = digest[1];
  w0[2] = digest[2];
  w0[3] = digest[3];
  w1[0] = digest[4];
  w1[1] = 0x80000000;
  w1[2] = 0;
  w1[3] = 0;
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = (64 + 20) * 8;

  digest[0] = opad[0];
  digest[1] = opad[1];
  digest[2] = opad[2];
  digest[3] = opad[3];
  digest[4] = opad[4];

  sha1_transform_vector (w0, w1, w2, w3, digest);
}

// WinZip AES derives 2 * keylen + 2 bytes, the AES key, the HMAC key and the 2 byte verifier.
// The AES key is not needed, so only the SHA1 blocks that hold the HMAC key and the verifier are
// derived: blocks 1 and 2 for AES-128, 2 and 3 for AES-192, 2 to 4 for AES-256.

DECLSPEC u32 knxproj_first_block (const u32 strength)
{
  const u32 first = (strength == 1) ? 0 : 1;

  return first;
}

DECLSPEC u32 knxproj_block_cnt (const u32 strength)
{
  const u32 cnt = (strength == 3) ? 3 : 2;

  return cnt;
}

KERNEL_FQ KERNEL_FA void m50500_init (KERN_ATTR_TMPS_ESALT (knxproj_tmp_t, knxproj_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  // ETS6 encodes the project password as UTF-16LE, with surrogate pairs above U+FFFF

  sha256_hmac_ctx_t ctx;

  sha256_hmac_init_global_utf16le_swap (&ctx, pws[gid].i, pws[gid].pw_len);

  tmps[gid].ipad[0] = ctx.ipad.h[0];
  tmps[gid].ipad[1] = ctx.ipad.h[1];
  tmps[gid].ipad[2] = ctx.ipad.h[2];
  tmps[gid].ipad[3] = ctx.ipad.h[3];
  tmps[gid].ipad[4] = ctx.ipad.h[4];
  tmps[gid].ipad[5] = ctx.ipad.h[5];
  tmps[gid].ipad[6] = ctx.ipad.h[6];
  tmps[gid].ipad[7] = ctx.ipad.h[7];

  tmps[gid].opad[0] = ctx.opad.h[0];
  tmps[gid].opad[1] = ctx.opad.h[1];
  tmps[gid].opad[2] = ctx.opad.h[2];
  tmps[gid].opad[3] = ctx.opad.h[3];
  tmps[gid].opad[4] = ctx.opad.h[4];
  tmps[gid].opad[5] = ctx.opad.h[5];
  tmps[gid].opad[6] = ctx.opad.h[6];
  tmps[gid].opad[7] = ctx.opad.h[7];

  // the fixed salt "21.project.ets.knx.org" (22 bytes), then the block index 1

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = 0x32312e70;
  w0[1] = 0x726f6a65;
  w0[2] = 0x63742e65;
  w0[3] = 0x74732e6b;
  w1[0] = 0x6e782e6f;
  w1[1] = 0x72670000;
  w1[2] = 0x00010000;
  w1[3] = 0;
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  sha256_hmac_update_64 (&ctx, w0, w1, w2, w3, 22 + 4);

  sha256_hmac_final (&ctx);

  tmps[gid].dgst[0] = ctx.opad.h[0];
  tmps[gid].dgst[1] = ctx.opad.h[1];
  tmps[gid].dgst[2] = ctx.opad.h[2];
  tmps[gid].dgst[3] = ctx.opad.h[3];
  tmps[gid].dgst[4] = ctx.opad.h[4];
  tmps[gid].dgst[5] = ctx.opad.h[5];
  tmps[gid].dgst[6] = ctx.opad.h[6];
  tmps[gid].dgst[7] = ctx.opad.h[7];

  tmps[gid].out[0] = tmps[gid].dgst[0];
  tmps[gid].out[1] = tmps[gid].dgst[1];
  tmps[gid].out[2] = tmps[gid].dgst[2];
  tmps[gid].out[3] = tmps[gid].dgst[3];
  tmps[gid].out[4] = tmps[gid].dgst[4];
  tmps[gid].out[5] = tmps[gid].dgst[5];
  tmps[gid].out[6] = tmps[gid].dgst[6];
  tmps[gid].out[7] = tmps[gid].dgst[7];
}

KERNEL_FQ KERNEL_FA void m50500_loop (KERN_ATTR_TMPS_ESALT (knxproj_tmp_t, knxproj_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x ipad[8];
  u32x opad[8];

  ipad[0] = packv (tmps, ipad, gid, 0);
  ipad[1] = packv (tmps, ipad, gid, 1);
  ipad[2] = packv (tmps, ipad, gid, 2);
  ipad[3] = packv (tmps, ipad, gid, 3);
  ipad[4] = packv (tmps, ipad, gid, 4);
  ipad[5] = packv (tmps, ipad, gid, 5);
  ipad[6] = packv (tmps, ipad, gid, 6);
  ipad[7] = packv (tmps, ipad, gid, 7);

  opad[0] = packv (tmps, opad, gid, 0);
  opad[1] = packv (tmps, opad, gid, 1);
  opad[2] = packv (tmps, opad, gid, 2);
  opad[3] = packv (tmps, opad, gid, 3);
  opad[4] = packv (tmps, opad, gid, 4);
  opad[5] = packv (tmps, opad, gid, 5);
  opad[6] = packv (tmps, opad, gid, 6);
  opad[7] = packv (tmps, opad, gid, 7);

  u32x dgst[8];
  u32x out[8];

  dgst[0] = packv (tmps, dgst, gid, 0);
  dgst[1] = packv (tmps, dgst, gid, 1);
  dgst[2] = packv (tmps, dgst, gid, 2);
  dgst[3] = packv (tmps, dgst, gid, 3);
  dgst[4] = packv (tmps, dgst, gid, 4);
  dgst[5] = packv (tmps, dgst, gid, 5);
  dgst[6] = packv (tmps, dgst, gid, 6);
  dgst[7] = packv (tmps, dgst, gid, 7);

  out[0] = packv (tmps, out, gid, 0);
  out[1] = packv (tmps, out, gid, 1);
  out[2] = packv (tmps, out, gid, 2);
  out[3] = packv (tmps, out, gid, 3);
  out[4] = packv (tmps, out, gid, 4);
  out[5] = packv (tmps, out, gid, 5);
  out[6] = packv (tmps, out, gid, 6);
  out[7] = packv (tmps, out, gid, 7);

  for (u32 j = 0; j < LOOP_CNT; j++)
  {
    u32x w0[4];
    u32x w1[4];
    u32x w2[4];
    u32x w3[4];

    w0[0] = dgst[0];
    w0[1] = dgst[1];
    w0[2] = dgst[2];
    w0[3] = dgst[3];
    w1[0] = dgst[4];
    w1[1] = dgst[5];
    w1[2] = dgst[6];
    w1[3] = dgst[7];
    w2[0] = 0x80000000;
    w2[1] = 0;
    w2[2] = 0;
    w2[3] = 0;
    w3[0] = 0;
    w3[1] = 0;
    w3[2] = 0;
    w3[3] = (64 + 32) * 8;

    hmac_sha256_run_V (w0, w1, w2, w3, ipad, opad, dgst);

    out[0] ^= dgst[0];
    out[1] ^= dgst[1];
    out[2] ^= dgst[2];
    out[3] ^= dgst[3];
    out[4] ^= dgst[4];
    out[5] ^= dgst[5];
    out[6] ^= dgst[6];
    out[7] ^= dgst[7];
  }

  unpackv (tmps, dgst, gid, 0, dgst[0]);
  unpackv (tmps, dgst, gid, 1, dgst[1]);
  unpackv (tmps, dgst, gid, 2, dgst[2]);
  unpackv (tmps, dgst, gid, 3, dgst[3]);
  unpackv (tmps, dgst, gid, 4, dgst[4]);
  unpackv (tmps, dgst, gid, 5, dgst[5]);
  unpackv (tmps, dgst, gid, 6, dgst[6]);
  unpackv (tmps, dgst, gid, 7, dgst[7]);

  unpackv (tmps, out, gid, 0, out[0]);
  unpackv (tmps, out, gid, 1, out[1]);
  unpackv (tmps, out, gid, 2, out[2]);
  unpackv (tmps, out, gid, 3, out[3]);
  unpackv (tmps, out, gid, 4, out[4]);
  unpackv (tmps, out, gid, 5, out[5]);
  unpackv (tmps, out, gid, 6, out[6]);
  unpackv (tmps, out, gid, 7, out[7]);
}

KERNEL_FQ KERNEL_FA void m50500_init2 (KERN_ATTR_TMPS_ESALT (knxproj_tmp_t, knxproj_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  // the zip password is the base64 of the first PBKDF2, 44 ASCII bytes

  u32 key[8];

  key[0] = tmps[gid].out[0];
  key[1] = tmps[gid].out[1];
  key[2] = tmps[gid].out[2];
  key[3] = tmps[gid].out[3];
  key[4] = tmps[gid].out[4];
  key[5] = tmps[gid].out[5];
  key[6] = tmps[gid].out[6];
  key[7] = tmps[gid].out[7];

  u32 b64[11];

  knxproj_base64_32 (b64, key);

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = b64[ 0];
  w0[1] = b64[ 1];
  w0[2] = b64[ 2];
  w0[3] = b64[ 3];
  w1[0] = b64[ 4];
  w1[1] = b64[ 5];
  w1[2] = b64[ 6];
  w1[3] = b64[ 7];
  w2[0] = b64[ 8];
  w2[1] = b64[ 9];
  w2[2] = b64[10];
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  sha1_hmac_ctx_t ctx;

  sha1_hmac_init_64 (&ctx, w0, w1, w2, w3);

  tmps[gid].ipad2[0] = ctx.ipad.h[0];
  tmps[gid].ipad2[1] = ctx.ipad.h[1];
  tmps[gid].ipad2[2] = ctx.ipad.h[2];
  tmps[gid].ipad2[3] = ctx.ipad.h[3];
  tmps[gid].ipad2[4] = ctx.ipad.h[4];

  tmps[gid].opad2[0] = ctx.opad.h[0];
  tmps[gid].opad2[1] = ctx.opad.h[1];
  tmps[gid].opad2[2] = ctx.opad.h[2];
  tmps[gid].opad2[3] = ctx.opad.h[3];
  tmps[gid].opad2[4] = ctx.opad.h[4];

  w0[0] = salt_bufs[SALT_POS_HOST].salt_buf[0];
  w0[1] = salt_bufs[SALT_POS_HOST].salt_buf[1];
  w0[2] = salt_bufs[SALT_POS_HOST].salt_buf[2];
  w0[3] = salt_bufs[SALT_POS_HOST].salt_buf[3];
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

  sha1_hmac_update_64 (&ctx, w0, w1, w2, w3, salt_bufs[SALT_POS_HOST].salt_len);

  const u32 strength = salt_bufs[SALT_POS_HOST].salt_buf[4];

  const u32 first = knxproj_first_block (strength);
  const u32 cnt   = knxproj_block_cnt   (strength);

  for (u32 k = 0; k < cnt; k++)
  {
    sha1_hmac_ctx_t ctx2 = ctx;

    w0[0] = first + k + 1;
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

    sha1_hmac_update_64 (&ctx2, w0, w1, w2, w3, 4);

    sha1_hmac_final (&ctx2);

    const u32 k5 = k * 5;

    tmps[gid].dgst2[k5 + 0] = ctx2.opad.h[0];
    tmps[gid].dgst2[k5 + 1] = ctx2.opad.h[1];
    tmps[gid].dgst2[k5 + 2] = ctx2.opad.h[2];
    tmps[gid].dgst2[k5 + 3] = ctx2.opad.h[3];
    tmps[gid].dgst2[k5 + 4] = ctx2.opad.h[4];

    tmps[gid].out2[k5 + 0] = ctx2.opad.h[0];
    tmps[gid].out2[k5 + 1] = ctx2.opad.h[1];
    tmps[gid].out2[k5 + 2] = ctx2.opad.h[2];
    tmps[gid].out2[k5 + 3] = ctx2.opad.h[3];
    tmps[gid].out2[k5 + 4] = ctx2.opad.h[4];
  }
}

KERNEL_FQ KERNEL_FA void m50500_loop2 (KERN_ATTR_TMPS_ESALT (knxproj_tmp_t, knxproj_t))
{
  const u64 gid = get_global_id (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  u32x ipad[5];
  u32x opad[5];

  ipad[0] = packv (tmps, ipad2, gid, 0);
  ipad[1] = packv (tmps, ipad2, gid, 1);
  ipad[2] = packv (tmps, ipad2, gid, 2);
  ipad[3] = packv (tmps, ipad2, gid, 3);
  ipad[4] = packv (tmps, ipad2, gid, 4);

  opad[0] = packv (tmps, opad2, gid, 0);
  opad[1] = packv (tmps, opad2, gid, 1);
  opad[2] = packv (tmps, opad2, gid, 2);
  opad[3] = packv (tmps, opad2, gid, 3);
  opad[4] = packv (tmps, opad2, gid, 4);

  const u32 cnt = knxproj_block_cnt (salt_bufs[SALT_POS_HOST].salt_buf[4]);

  for (u32 k = 0; k < cnt; k++)
  {
    const u32 k5 = k * 5;

    u32x dgst[5];
    u32x out[5];

    dgst[0] = packv (tmps, dgst2, gid, k5 + 0);
    dgst[1] = packv (tmps, dgst2, gid, k5 + 1);
    dgst[2] = packv (tmps, dgst2, gid, k5 + 2);
    dgst[3] = packv (tmps, dgst2, gid, k5 + 3);
    dgst[4] = packv (tmps, dgst2, gid, k5 + 4);

    out[0] = packv (tmps, out2, gid, k5 + 0);
    out[1] = packv (tmps, out2, gid, k5 + 1);
    out[2] = packv (tmps, out2, gid, k5 + 2);
    out[3] = packv (tmps, out2, gid, k5 + 3);
    out[4] = packv (tmps, out2, gid, k5 + 4);

    for (u32 j = 0; j < LOOP_CNT; j++)
    {
      u32x w0[4];
      u32x w1[4];
      u32x w2[4];
      u32x w3[4];

      w0[0] = dgst[0];
      w0[1] = dgst[1];
      w0[2] = dgst[2];
      w0[3] = dgst[3];
      w1[0] = dgst[4];
      w1[1] = 0x80000000;
      w1[2] = 0;
      w1[3] = 0;
      w2[0] = 0;
      w2[1] = 0;
      w2[2] = 0;
      w2[3] = 0;
      w3[0] = 0;
      w3[1] = 0;
      w3[2] = 0;
      w3[3] = (64 + 20) * 8;

      hmac_sha1_run_V (w0, w1, w2, w3, ipad, opad, dgst);

      out[0] ^= dgst[0];
      out[1] ^= dgst[1];
      out[2] ^= dgst[2];
      out[3] ^= dgst[3];
      out[4] ^= dgst[4];
    }

    unpackv (tmps, dgst2, gid, k5 + 0, dgst[0]);
    unpackv (tmps, dgst2, gid, k5 + 1, dgst[1]);
    unpackv (tmps, dgst2, gid, k5 + 2, dgst[2]);
    unpackv (tmps, dgst2, gid, k5 + 3, dgst[3]);
    unpackv (tmps, dgst2, gid, k5 + 4, dgst[4]);

    unpackv (tmps, out2, gid, k5 + 0, out[0]);
    unpackv (tmps, out2, gid, k5 + 1, out[1]);
    unpackv (tmps, out2, gid, k5 + 2, out[2]);
    unpackv (tmps, out2, gid, k5 + 3, out[3]);
    unpackv (tmps, out2, gid, k5 + 4, out[4]);
  }
}

KERNEL_FQ KERNEL_FA void m50500_comp (KERN_ATTR_TMPS_ESALT (knxproj_tmp_t, knxproj_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u32 strength = salt_bufs[SALT_POS_HOST].salt_buf[4];

  const u32 key_len = 8 + (strength * 8);

  // word positions in out2, which starts at the first derived block

  const u32 base    = knxproj_first_block (strength) * 20;
  const u32 key_pos = (key_len - base) / 4;
  const u32 ver_pos = ((2 * key_len) - base) / 4;

  const u32 verifier = tmps[gid].out2[ver_pos] >> 16;

  // an AES-128 or AES-192 HMAC key leaves the upper words of the 64 byte key block zero

  u32 key[8] = { 0 };

  for (u32 i = 0; i < (key_len / 4); i++) key[i] = tmps[gid].out2[key_pos + i];

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = key[0];
  w0[1] = key[1];
  w0[2] = key[2];
  w0[3] = key[3];
  w1[0] = key[4];
  w1[1] = key[5];
  w1[2] = key[6];
  w1[3] = key[7];
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  sha1_hmac_ctx_t ctx0;

  sha1_hmac_init_64 (&ctx0, w0, w1, w2, w3);

  // lines of one salt share the key, each has its own ciphertext and authentication code

  for (u32 digest_pos = 0; digest_pos < DIGESTS_CNT; digest_pos++)
  {
    const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

    GLOBAL_AS const knxproj_t *knxproj = &esalt_bufs[final_hash_pos];

    if (knxproj->verifier != verifier) continue;

    sha1_hmac_ctx_t ctx = ctx0;

    sha1_hmac_update_global_swap (&ctx, knxproj->ct, knxproj->ct_len);

    sha1_hmac_final (&ctx);

    const u32 r0 = ctx.opad.h[0];
    const u32 r1 = ctx.opad.h[1];
    const u32 r2 = ctx.opad.h[2] & 0xffff0000;

    if (r0 != digests_buf[final_hash_pos].digest_buf[DGST_R0]) continue;
    if (r1 != digests_buf[final_hash_pos].digest_buf[DGST_R1]) continue;
    if (r2 != digests_buf[final_hash_pos].digest_buf[DGST_R2]) continue;

    if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
    {
      mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, 0, 0, 0);
    }
  }
}
