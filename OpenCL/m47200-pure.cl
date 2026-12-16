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
#include M2S(INCLUDE_PATH/inc_cipher_aes.cl)
#endif

#define WDSEC_JMS538S   1
#define WDSEC_INIC1607E 2
#define WDSEC_OXUF943SE 3

// The module stores each block already reordered the way the bridge feeds it to AES, so every
// bridge below is a plain AES-256-ECB decryption with its own key order. The AES functions take
// words in memory byte order, while the SHA-256 state is big-endian.

typedef struct wdsec
{
  u32 type;
  u32 ct_cnt;
  u32 ct[32][4];

} wdsec_t;

typedef struct wdsec_tmp
{
  u32 dgst[8];

} wdsec_tmp_t;

KERNEL_FQ KERNEL_FA void m47200_init (KERN_ATTR_TMPS_ESALT (wdsec_tmp_t, wdsec_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  u32 w[128] = { 0 };

  hc_enc_t hc_enc;

  hc_enc_init (&hc_enc);

  const int w_len = hc_enc_next_global (&hc_enc, pws[gid].i, pws[gid].pw_len, 256, w, sizeof (w));

  if (w_len == -1) return;

  sha256_ctx_t ctx;

  sha256_init (&ctx);

  sha256_update_global_swap (&ctx, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len);

  sha256_update_swap (&ctx, w, w_len);

  sha256_final (&ctx);

  for (u32 i = 0; i < 8; i++) tmps[gid].dgst[i] = ctx.h[i];
}

KERNEL_FQ KERNEL_FA void m47200_loop (KERN_ATTR_TMPS_ESALT (wdsec_tmp_t, wdsec_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  u32 h[8];

  for (u32 i = 0; i < 8; i++) h[i] = tmps[gid].dgst[i];

  for (u32 i = 0; i < LOOP_CNT; i++)
  {
    u32 w0[4];
    u32 w1[4];
    u32 w2[4];
    u32 w3[4];

    w0[0] = h[0];
    w0[1] = h[1];
    w0[2] = h[2];
    w0[3] = h[3];
    w1[0] = h[4];
    w1[1] = h[5];
    w1[2] = h[6];
    w1[3] = h[7];
    w2[0] = 0x80000000;
    w2[1] = 0;
    w2[2] = 0;
    w2[3] = 0;
    w3[0] = 0;
    w3[1] = 0;
    w3[2] = 0;
    w3[3] = 32 * 8;

    h[0] = SHA256M_A;
    h[1] = SHA256M_B;
    h[2] = SHA256M_C;
    h[3] = SHA256M_D;
    h[4] = SHA256M_E;
    h[5] = SHA256M_F;
    h[6] = SHA256M_G;
    h[7] = SHA256M_H;

    sha256_transform (w0, w1, w2, w3, h);
  }

  for (u32 i = 0; i < 8; i++) tmps[gid].dgst[i] = h[i];
}

KERNEL_FQ KERNEL_FA void m47200_comp (KERN_ATTR_TMPS_ESALT (wdsec_tmp_t, wdsec_t))
{
  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * aes shared
   */

  #ifdef REAL_SHM

  LOCAL_VK u32 s_td0[256];
  LOCAL_VK u32 s_td1[256];
  LOCAL_VK u32 s_td2[256];
  LOCAL_VK u32 s_td3[256];
  LOCAL_VK u32 s_td4[256];

  LOCAL_VK u32 s_te0[256];
  LOCAL_VK u32 s_te1[256];
  LOCAL_VK u32 s_te2[256];
  LOCAL_VK u32 s_te3[256];
  LOCAL_VK u32 s_te4[256];

  for (u32 i = lid; i < 256; i += lsz)
  {
    s_td0[i] = td0[i];
    s_td1[i] = td1[i];
    s_td2[i] = td2[i];
    s_td3[i] = td3[i];
    s_td4[i] = td4[i];

    s_te0[i] = te0[i];
    s_te1[i] = te1[i];
    s_te2[i] = te2[i];
    s_te3[i] = te3[i];
    s_te4[i] = te4[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_td0 = td0;
  CONSTANT_AS u32a *s_td1 = td1;
  CONSTANT_AS u32a *s_td2 = td2;
  CONSTANT_AS u32a *s_td3 = td3;
  CONSTANT_AS u32a *s_td4 = td4;

  CONSTANT_AS u32a *s_te0 = te0;
  CONSTANT_AS u32a *s_te1 = te1;
  CONSTANT_AS u32a *s_te2 = te2;
  CONSTANT_AS u32a *s_te3 = te3;
  CONSTANT_AS u32a *s_te4 = te4;

  #endif

  if (gid >= GID_CNT) return;

  u32 h[8];

  for (u32 i = 0; i < 8; i++) h[i] = tmps[gid].dgst[i];

  const u32 type   = esalt_bufs[DIGESTS_OFFSET_HOST].type;
  const u32 ct_cnt = esalt_bufs[DIGESTS_OFFSET_HOST].ct_cnt;

  // JMS538S reverses the whole KEK, INIC-1607E reverses each half and OXUF943SE reverses the
  // order of its words.

  u32 key[8];

  if (type == WDSEC_JMS538S)
  {
    for (u32 i = 0; i < 8; i++) key[i] = h[7 - i];
  }
  else if (type == WDSEC_INIC1607E)
  {
    for (u32 i = 0; i < 4; i++)
    {
      key[i + 0] = h[3 - i];
      key[i + 4] = h[7 - i];
    }
  }
  else
  {
    // Intel's GPU compiler gets this loop wrong once it unrolls it. The last four key words keep
    // the low 16 bits of their digest word in place of the swapped ones, so the key is wrong and a
    // correct password is never recovered. hc_swap32_S () is right elsewhere on the same device
    // and the other bridges reorder whole words without swapping bytes, so only this loop needs it.

    #if defined IS_INTEL_SDK && defined IS_GPU
    #pragma unroll 1
    #endif
    for (u32 i = 0; i < 8; i++) key[i] = hc_swap32_S (h[7 - i]);
  }

  u32 ks[60];

  aes256_set_decrypt_key (ks, key, s_te0, s_te1, s_te2, s_te3, s_td0, s_td1, s_td2, s_td3);

  u32 ct[4];
  u32 pt[4];

  bool found = false;

  if (type == WDSEC_JMS538S)
  {
    // The DEK1 record sits at no fixed offset. Its block reads "DEK1" and the block five later
    // holds the key size 0x20 followed by seven zero bytes. Both are byte reversed here.

    for (u32 i = 0; i + 5 < ct_cnt; i++)
    {
      for (u32 j = 0; j < 4; j++) ct[j] = esalt_bufs[DIGESTS_OFFSET_HOST].ct[i][j];

      aes256_decrypt (ks, ct, pt, s_td0, s_td1, s_td2, s_td3, s_td4);

      if (pt[3] != 0x44454b31) continue;

      for (u32 j = 0; j < 4; j++) ct[j] = esalt_bufs[DIGESTS_OFFSET_HOST].ct[i + 5][j];

      aes256_decrypt (ks, ct, pt, s_td0, s_td1, s_td2, s_td3, s_td4);

      if (pt[0] != 0x00000000) continue;
      if (pt[1] != 0x20000000) continue;

      found = true;

      break;
    }
  }
  else if (type == WDSEC_INIC1607E)
  {
    for (u32 j = 0; j < 4; j++) ct[j] = esalt_bufs[DIGESTS_OFFSET_HOST].ct[0][j];

    aes256_decrypt (ks, ct, pt, s_td0, s_td1, s_td2, s_td3, s_td4);

    if ((pt[0] == 0x35ba5d27) && (pt[2] == 0x20000000)) found = true;
  }
  else
  {
    // One block per SInE blob, the one after the DEK, which decrypts to zeros.

    for (u32 i = 0; i < ct_cnt; i++)
    {
      for (u32 j = 0; j < 4; j++) ct[j] = esalt_bufs[DIGESTS_OFFSET_HOST].ct[i][j];

      aes256_decrypt (ks, ct, pt, s_td0, s_td1, s_td2, s_td3, s_td4);

      if ((pt[0] | pt[1] | pt[2] | pt[3]) != 0) continue;

      found = true;

      break;
    }
  }

  if (found == false) return;

  if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
  {
    mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
  }
}
