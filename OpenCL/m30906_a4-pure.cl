/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */


#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_pcfg.h)
#include M2S(INCLUDE_PATH/inc_pcfg.cl)
#include M2S(INCLUDE_PATH/inc_scalar.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#include M2S(INCLUDE_PATH/inc_hash_ripemd160.cl)
#include M2S(INCLUDE_PATH/inc_bitcoin_address.cl)
#include M2S(INCLUDE_PATH/inc_ecc_secp256k1.cl)
#endif

DECLSPEC u32 hex_convert_u32 (PRIVATE_AS const u32 c)
{
  return (c & 15) + (c >> 6) * 9;
}

DECLSPEC u32 hex_u32_to_u32 (PRIVATE_AS const u32 hex0, PRIVATE_AS const u32 hex1)
{
  u32 v = 0;

  v |= hex_convert_u32 ((hex0 >>  0) & 0xff) << 28;
  v |= hex_convert_u32 ((hex0 >>  8) & 0xff) << 24;
  v |= hex_convert_u32 ((hex0 >> 16) & 0xff) << 20;
  v |= hex_convert_u32 ((hex0 >> 24) & 0xff) << 16;

  v |= hex_convert_u32 ((hex1 >>  0) & 0xff) << 12;
  v |= hex_convert_u32 ((hex1 >>  8) & 0xff) <<  8;
  v |= hex_convert_u32 ((hex1 >> 16) & 0xff) <<  4;
  v |= hex_convert_u32 ((hex1 >> 24) & 0xff) <<  0;

  return (v);
}

typedef struct pcfg_hash_ctx
{
  GLOBAL_AS const u32 *gtable; // comb table of G, bound from the extra0 buffer

} pcfg_hash_ctx_t;

DECLSPEC void pcfg_hash_init (MAYBE_UNUSED PRIVATE_AS pcfg_hash_ctx_t *hc, MAYBE_UNUSED GLOBAL_AS const salt_t *salt_bufs, MAYBE_UNUSED const u32 salt_pos, MAYBE_UNUSED GLOBAL_AS const void *esalt_bufs, MAYBE_UNUSED GLOBAL_AS const digest_t *digests_buf, MAYBE_UNUSED const u32 digest_pos)
{
  // gtable is bound by PCFG_HASH_SHARED_BIND
}

DECLSPEC void pcfg_hash_setup (MAYBE_UNUSED PRIVATE_AS pcfg_hash_ctx_t *hc, MAYBE_UNUSED PRIVATE_AS u32 *w, MAYBE_UNUSED const u32 pw_len)
{
}

DECLSPEC bool pcfg_hash (PRIVATE_AS const pcfg_hash_ctx_t *hc, PRIVATE_AS u32 *w, const u32 len, PRIVATE_AS u32 *dgst)
{
  if (len != 64) return false;

  u32 e = 0;

  for (u32 i = 0; i < 16; i++)
  {
    if (is_valid_hex_32 (w[i]) != 0) continue;

    e = 1;

    break;
  }

  if (e == 1) return false;

  u32 tmp[16] = { 0 };

  for (u32 i = 0, j = 0; i < 8; i += 1, j += 2)
  {
    tmp[i] = hex_u32_to_u32 (w[j + 0], w[j + 1]);
  }

  u32 prv_key[9] = { 0 };

  prv_key[0] = tmp[7];
  prv_key[1] = tmp[6];
  prv_key[2] = tmp[5];
  prv_key[3] = tmp[4];
  prv_key[4] = tmp[3];
  prv_key[5] = tmp[2];
  prv_key[6] = tmp[1];
  prv_key[7] = tmp[0];

  u32 x[8] = { 0 };
  u32 y[8] = { 0 };

  point_mul_g (x, y, prv_key, hc->gtable);

  // to the address hash, by way of the P2SH redeem script wrapping the P2WPKH

  u32 h160[5];
  u32 script_h160[5];

  hash160_pubkey_uncompressed (h160, x, y);
  hash160_p2sh_p2wpkh (script_h160, h160);

  dgst[0] = script_h160[0];
  dgst[1] = script_h160[1];
  dgst[2] = script_h160[2];
  dgst[3] = script_h160[3];

  return true;
}

DECLSPEC bool pcfg_hash_global (PRIVATE_AS const pcfg_hash_ctx_t *hc, GLOBAL_AS const u32 *w, const u32 len, PRIVATE_AS u32 *dgst)
{
  u32 t[64];

  for (u32 i = 0; i < 64; i++) t[i] = w[i];

  const bool ok = pcfg_hash (hc, t, len, dgst);

  return ok;
}

#define PCFG_HASH_SHARED_BIND(hc) (hc)->gtable = (GLOBAL_AS const u32 *) d_extra0_buf;

#define PCFG_KERNEL_MXX m30906_mxx
#define PCFG_KERNEL_SXX m30906_sxx

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_pcfg_kernel.cl)
#endif
