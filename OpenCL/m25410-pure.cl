/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// https://web.archive.org/web/20220306152229/https://www.adobe.com/content/dam/acom/en/devnet/pdf/pdfs/pdf_reference_archives/PDFReference.pdf

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_hash_md5.cl)
#include M2S(INCLUDE_PATH/inc_cipher_rc4.cl)
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

typedef struct pdf
{
  int V;
  int R;
  int P;

  int enc_md;

  u32 id_buf[8];
  u32 u_buf[32];
  u32 o_buf[32];
  u32 u_pass_buf[8];

  int id_len;
  int o_len;
  int u_len;
  int u_pass_len;

  u32 rc4key[2];
  u32 rc4data[4];

  int P_minus;

} pdf_t;

typedef struct pdf14_tmp
{
  u32 digest[4];
  u32 out[8];

} pdf14_tmp_t;

KERNEL_FQ KERNEL_FA void m25410_init (KERN_ATTR_TMPS_ESALT (pdf14_tmp_t, pdf_t))
{
  /**
   * base
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  u32 w0[4];

  w0[0] = pws[gid].i[ 0];
  w0[1] = pws[gid].i[ 1];
  w0[2] = pws[gid].i[ 2];
  w0[3] = pws[gid].i[ 3];

  u32 w1[4];

  w1[0] = pws[gid].i[ 4];
  w1[1] = pws[gid].i[ 5];
  w1[2] = pws[gid].i[ 6];
  w1[3] = pws[gid].i[ 7];

  const u32 pw_len = pws[gid].pw_len;

  const u32 padding[8] =
  {
    0x5e4ebf28,
    0x418a754e,
    0x564e0064,
    0x0801faff,
    0xb6002e2e,
    0x803e68d0,
    0xfea90c2f,
    0x7a695364
  };

  /**
   * main init
   */

  u32 w0_t[4];
  u32 w1_t[4];
  u32 w2_t[4];
  u32 w3_t[4];

  // max length supported by pdf11 is 32

  w0_t[0] = padding[0];
  w0_t[1] = padding[1];
  w0_t[2] = padding[2];
  w0_t[3] = padding[3];
  w1_t[0] = padding[4];
  w1_t[1] = padding[5];
  w1_t[2] = padding[6];
  w1_t[3] = padding[7];
  w2_t[0] = 0;
  w2_t[1] = 0;
  w2_t[2] = 0;
  w2_t[3] = 0;
  w3_t[0] = 0;
  w3_t[1] = 0;
  w3_t[2] = 0;
  w3_t[3] = 0;

  switch_buffer_by_offset_le (w0_t, w1_t, w2_t, w3_t, pw_len);

  // add password
  // truncate at 32 is wanted, not a bug!
  // add padding

  w0_t[0] |= w0[0];
  w0_t[1] |= w0[1];
  w0_t[2] |= w0[2];
  w0_t[3] |= w0[3];
  w1_t[0] |= w1[0];
  w1_t[1] |= w1[1];
  w1_t[2] |= w1[2];
  w1_t[3] |= w1[3];
  w2_t[0] = 0x80;
  w2_t[1] = 0;
  w2_t[2] = 0;
  w2_t[3] = 0;
  w3_t[0] = 0;
  w3_t[1] = 0;
  w3_t[2] = 32 * 8;
  w3_t[3] = 0;

  u32 digest[4];

  digest[0] = MD5M_A;
  digest[1] = MD5M_B;
  digest[2] = MD5M_C;
  digest[3] = MD5M_D;

  md5_transform (w0_t, w1_t, w2_t, w3_t, digest);

  // a 40 bit key is the first five bytes of the digest

  tmps[gid].digest[0] = digest[0];
  tmps[gid].digest[1] = digest[1] & 0xff;
  tmps[gid].digest[2] = 0;
  tmps[gid].digest[3] = 0;

  tmps[gid].out[0] = 0;
  tmps[gid].out[1] = 0;
  tmps[gid].out[2] = 0;
  tmps[gid].out[3] = 0;
  tmps[gid].out[4] = 0;
  tmps[gid].out[5] = 0;
  tmps[gid].out[6] = 0;
  tmps[gid].out[7] = 0;
}

KERNEL_FQ KERNEL_FA void m25410_loop (KERN_ATTR_TMPS_ESALT (pdf14_tmp_t, pdf_t))
{
  /**
   * base
   */

  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);

  if (gid >= GID_CNT) return;

  /**
   * shared
   */

  LOCAL_VK u32 S[64 * FIXED_LOCAL_SIZE];

  /**
   * loop
   */

  const u32 R = esalt_bufs[DIGESTS_OFFSET_HOST].R;

  u32 digest[4];

  digest[0] = tmps[gid].digest[0];
  digest[1] = tmps[gid].digest[1];
  digest[2] = tmps[gid].digest[2];
  digest[3] = tmps[gid].digest[3];

  // Revision 2 takes the owner key from the first MD5 alone. Revision 3 and up hash it 50 more
  // times, each time over the first five bytes of the digest before. The spec text hashes all 16
  // bytes here, but Acrobat, Ghostscript, PDFBox and qpdf write and read the short form, and a file
  // made the other way does not open with its owner password in Acrobat.

  if (R >= 3)
  {
    for (u32 i = 0, j = LOOP_POS; i < LOOP_CNT; i++, j++)
    {
      if (j >= 50) continue;

      u32 w0_t[4];
      u32 w1_t[4];
      u32 w2_t[4];
      u32 w3_t[4];

      w0_t[0] = digest[0];
      w0_t[1] = 0x8000 + (digest[1] & 0xff);
      w0_t[2] = 0;
      w0_t[3] = 0;
      w1_t[0] = 0;
      w1_t[1] = 0;
      w1_t[2] = 0;
      w1_t[3] = 0;
      w2_t[0] = 0;
      w2_t[1] = 0;
      w2_t[2] = 0;
      w2_t[3] = 0;
      w3_t[0] = 0;
      w3_t[1] = 0;
      w3_t[2] = 5 * 8;
      w3_t[3] = 0;

      digest[0] = MD5M_A;
      digest[1] = MD5M_B;
      digest[2] = MD5M_C;
      digest[3] = MD5M_D;

      md5_transform (w0_t, w1_t, w2_t, w3_t, digest);
    }
  }

  u32 key[2];

  key[0] = digest[0];
  key[1] = digest[1] & 0xff;

  u32 out[4];

  out[0] = esalt_bufs[DIGESTS_OFFSET_HOST].o_buf[0];
  out[1] = esalt_bufs[DIGESTS_OFFSET_HOST].o_buf[1];
  out[2] = esalt_bufs[DIGESTS_OFFSET_HOST].o_buf[2];
  out[3] = esalt_bufs[DIGESTS_OFFSET_HOST].o_buf[3];

  u32 out2[4];

  out2[0] = esalt_bufs[DIGESTS_OFFSET_HOST].o_buf[4];
  out2[1] = esalt_bufs[DIGESTS_OFFSET_HOST].o_buf[5];
  out2[2] = esalt_bufs[DIGESTS_OFFSET_HOST].o_buf[6];
  out2[3] = esalt_bufs[DIGESTS_OFFSET_HOST].o_buf[7];

  // Decrypting O gives the padded user password. Revision 3 and up encrypted it 19 more times, each
  // with every key byte xored with the round number.

  if (R >= 3)
  {
    for (u32 i = 19; i > 0; i--)
    {
      const u32 xv = i <<  0
                   | i <<  8
                   | i << 16
                   | i << 24;

      u32 tmp[2];

      tmp[0] = (key[0] ^ xv);
      tmp[1] = (key[1] ^ xv) & 0xff;

      rc4_init_40 (S, tmp, lid);

      const u8 j = rc4_next_16 (S, 0, 0, out, out, lid);

      rc4_next_16 (S, 16, j, out2, out2, lid);
    }
  }

  rc4_init_40 (S, key, lid);

  const u8 j = rc4_next_16 (S, 0, 0, out, out, lid);

  rc4_next_16 (S, 16, j, out2, out2, lid);

  tmps[gid].out[0] = out[0];
  tmps[gid].out[1] = out[1];
  tmps[gid].out[2] = out[2];
  tmps[gid].out[3] = out[3];
  tmps[gid].out[4] = out2[0];
  tmps[gid].out[5] = out2[1];
  tmps[gid].out[6] = out2[2];
  tmps[gid].out[7] = out2[3];

  tmps[gid].digest[0] = key[0];
  tmps[gid].digest[1] = key[1];
  tmps[gid].digest[2] = 0;
  tmps[gid].digest[3] = 0;
}

KERNEL_FQ KERNEL_FA void m25410_comp (KERN_ATTR_TMPS_ESALT (pdf14_tmp_t, pdf_t))
{
  /**
   * modifier
   */

  // DIGESTS_OFFSET_HOST reads gid under -a 9, so gid has to be in hand before the first use of it.

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  const u64 lid = get_local_id (0);

  const u32 digest[4] =
  {
    esalt_bufs[DIGESTS_OFFSET_HOST].o_buf[0],
    esalt_bufs[DIGESTS_OFFSET_HOST].o_buf[1],
    0,
    0
  };

  const u32 padding[8] =
  {
    0x5e4ebf28,
    0x418a754e,
    0x564e0064,
    0x0801faff,
    0xb6002e2e,
    0x803e68d0,
    0xfea90c2f,
    0x7a695364
  };

  #define il_pos 0

  const u32 out[8] =
  {
    tmps[gid].out[0],
    tmps[gid].out[1],
    tmps[gid].out[2],
    tmps[gid].out[3],
    tmps[gid].out[4],
    tmps[gid].out[5],
    tmps[gid].out[6],
    tmps[gid].out[7]
  };

  // A cheap filter first: the decrypted O has to be printable characters followed by the head of
  // the padding. Almost every wrong candidate fails it.

  PRIVATE_AS const u8 *out_u8 = (PRIVATE_AS const u8 *) out;
  PRIVATE_AS const u8 *pad_u8 = (PRIVATE_AS const u8 *) padding;

  u32 i_padding = 0;

  for (u32 i = 0; i < 32; i++)
  {
    if (out_u8[i] == pad_u8[i_padding])
    {
      i_padding++;

      continue;
    }

    if (is_valid_printable_8 (out_u8[i]) == 1) continue;

    return;
  }

  // What passes is a user password candidate, and it has to produce U the way a PDF reader checks a
  // user password. The file key is the MD5 of the padded user password, O, P and the first ID,
  // with four 0xff bytes on a revision 4 file that leaves its metadata unencrypted.

  const u32 R      = esalt_bufs[DIGESTS_OFFSET_HOST].R;
  const u32 enc_md = esalt_bufs[DIGESTS_OFFSET_HOST].enc_md;
  const u32 id_len = esalt_bufs[DIGESTS_OFFSET_HOST].id_len;

  u32 msg[26];

  for (u32 i = 0; i < 8; i++) msg[i] = out[i];

  for (u32 i = 0; i < 8; i++) msg[8 + i] = esalt_bufs[DIGESTS_OFFSET_HOST].o_buf[i];

  msg[16] = esalt_bufs[DIGESTS_OFFSET_HOST].P;

  for (u32 i = 0; i < 8; i++) msg[17 + i] = esalt_bufs[DIGESTS_OFFSET_HOST].id_buf[i];

  msg[25] = 0;

  u32 msg_len = 68 + id_len;

  if ((R >= 4) && (enc_md != 1))
  {
    msg[17 + (id_len / 4)] = 0xffffffff;

    msg_len += 4;
  }

  md5_ctx_t ctx;

  md5_init (&ctx);

  md5_update (&ctx, msg, msg_len);

  md5_final (&ctx);

  u32 fk[4];

  fk[0] = ctx.h[0];
  fk[1] = ctx.h[1] & 0xff;
  fk[2] = 0;
  fk[3] = 0;

  if (R >= 3)
  {
    for (u32 i = 0; i < 50; i++)
    {
      u32 w0_t[4];
      u32 w1_t[4];
      u32 w2_t[4];
      u32 w3_t[4];

      w0_t[0] = fk[0];
      w0_t[1] = 0x8000 + (fk[1] & 0xff);
      w0_t[2] = 0;
      w0_t[3] = 0;
      w1_t[0] = 0;
      w1_t[1] = 0;
      w1_t[2] = 0;
      w1_t[3] = 0;
      w2_t[0] = 0;
      w2_t[1] = 0;
      w2_t[2] = 0;
      w2_t[3] = 0;
      w3_t[0] = 0;
      w3_t[1] = 0;
      w3_t[2] = 5 * 8;
      w3_t[3] = 0;

      fk[0] = MD5M_A;
      fk[1] = MD5M_B;
      fk[2] = MD5M_C;
      fk[3] = MD5M_D;

      md5_transform (w0_t, w1_t, w2_t, w3_t, fk);
    }

    fk[1] &= 0xff;
  }

  LOCAL_VK u32 S[64 * FIXED_LOCAL_SIZE];

  if (R >= 3)
  {
    // U is the MD5 of the padding and the first ID, encrypted once with the file key and 19 more
    // times with the key xored with the round number. Only its first 16 bytes are defined.

    u32 u[4];

    u[0] = esalt_bufs[DIGESTS_OFFSET_HOST].rc4data[0];
    u[1] = esalt_bufs[DIGESTS_OFFSET_HOST].rc4data[1];
    u[2] = esalt_bufs[DIGESTS_OFFSET_HOST].rc4data[2];
    u[3] = esalt_bufs[DIGESTS_OFFSET_HOST].rc4data[3];

    for (u32 x = 0; x < 20; x++)
    {
      const u32 xv = x <<  0
                   | x <<  8
                   | x << 16
                   | x << 24;

      u32 tmp[2];

      tmp[0] = (fk[0] ^ xv);
      tmp[1] = (fk[1] ^ xv) & 0xff;

      rc4_init_40 (S, tmp, lid);

      rc4_next_16 (S, 0, 0, u, u, lid);
    }

    if (u[0] != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[0]) return;
    if (u[1] != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[1]) return;
    if (u[2] != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[2]) return;
    if (u[3] != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[3]) return;
  }
  else
  {
    // Revision 2 U is the padding encrypted once with the file key, all 32 bytes of it.

    u32 u[4];

    u[0] = padding[0];
    u[1] = padding[1];
    u[2] = padding[2];
    u[3] = padding[3];

    u32 u2[4];

    u2[0] = padding[4];
    u2[1] = padding[5];
    u2[2] = padding[6];
    u2[3] = padding[7];

    rc4_init_40 (S, fk, lid);

    const u8 j = rc4_next_16 (S, 0, 0, u, u, lid);

    rc4_next_16 (S, 16, j, u2, u2, lid);

    if (u[0]  != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[0]) return;
    if (u[1]  != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[1]) return;
    if (u[2]  != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[2]) return;
    if (u[3]  != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[3]) return;
    if (u2[0] != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[4]) return;
    if (u2[1] != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[5]) return;
    if (u2[2] != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[6]) return;
    if (u2[3] != esalt_bufs[DIGESTS_OFFSET_HOST].u_buf[7]) return;
  }

  const u32 digest_pos = find_hash (digest, DIGESTS_CNT, &digests_buf[DIGESTS_OFFSET_HOST]);

  if (digest_pos == (u32) -1) return;

  const u32 final_hash_pos = DIGESTS_OFFSET_HOST + digest_pos;

  if (hc_atomic_inc (&hashes_shown[final_hash_pos]) == 0)
  {
    mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, digest_pos, final_hash_pos, gid, il_pos, 0, 0);
  }
}
