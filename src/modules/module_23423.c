/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "modules.h"
#include "bitops.h"
#include "convert.h"
#include "shared.h"
#include "parser.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_PASSWORD_MANAGER;
static const char *HASH_NAME      = "Bitwarden PIN envelope (PBKDF2-HMAC-SHA256)";
static const u64   KERN_TYPE      = 23423;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "1234";
static const char *ST_HASH        = "$bitwarden-pin-envelope$0*5000*1*vrVb6ueEVlD/PO/8aSJzSQ==*h4oHfREOo2x59GvA*pQEDAxhlOgABFVxQtvWO6/tuP9lWVMiCkUyxgzoAATiBAToAATiAAQ==*qhxmcKhPpk2+PzzV7txjCGmRhqUhvZ+OvhakkDiFw8AreCbOCpwrYiVhOCnwnSF2no1ox5N+rxi0BMCKwRW3l2J4UGs=*ls1Jlu9iFOBHzzayj5Pjqw==";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "Use tools/bitwarden2hashcat.py --pin to extract the hashes. The line is a PIN envelope sealed with PBKDF2 (FIPS). Use -m 23422 for the Argon2id envelope";
}

typedef struct bitwarden_pin_tmp
{
  u32 ipad[8];
  u32 opad[8];

  u32 dgst[8];
  u32 out[8];

} bitwarden_pin_tmp_t;

// The envelope is a COSE_Encrypt. In the FIPS suite its key is PBKDF2-HMAC-SHA256 (pin, salt) with
// the envelope's own random 16 byte salt and iteration count, used directly as the AES-256-GCM key.
// The nonce is 12 bytes. The associated data is the COSE Enc_structure ["Encrypt", protected, h''],
// which the decoder builds from the protected header on the line.

#define BW_ENV_SALT_LEN     16
#define BW_ENV_NONCE_LEN    12
#define BW_ENV_PROT_LEN_MAX 255
#define BW_ENV_CT_LEN_MIN   16
#define BW_ENV_CT_LEN_MAX   192
#define BW_ENV_TAG_LEN      16

// the COSE content algorithm in the protected header

#define BW_ENV_COSE_A256GCM 3

// the nonce and the ciphertext go into salt_buf_pc, so two envelopes only share a salt when these,
// the salt and the iteration count are all equal

#define BW_ENV_PC_NONCE_POS    0
#define BW_ENV_PC_CT_POS       3

// The protected header is part of the AAD, but it is kept in the esalt, which sort_by_salt () never
// reads. Its length and a 64 bit FNV-1a sum of it go into the last words of salt_buf_pc, after the
// longest ciphertext, so that two envelopes that differ only in the header are not merged

#define BW_ENV_PC_PROT_LEN_POS 61
#define BW_ENV_PC_PROT_SUM_POS 62

typedef struct bitwarden_pin_envelope
{
  u32 aad_buf[68];
  u32 aad_len;

  u32 prot_len;
  u32 nonce_len;

} bitwarden_pin_envelope_t;

static const char *SIGNATURE_BITWARDEN_PIN_ENVELOPE = "$bitwarden-pin-envelope$";

static char *module_jit_build_options (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  char *jit_build_options = NULL;

  // Extra treatment for Apple systems

  if (device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) return jit_build_options;

  // NVIDIA GPU

  if (device_param->opencl_device_vendor_id == VENDOR_ID_NV)
  {
    hc_asprintf (&jit_build_options, "-D _unroll");
  }

  // HIP

  if (device_param->opencl_device_vendor_id == VENDOR_ID_AMD_USE_HIP)
  {
    hc_asprintf (&jit_build_options, "-D _unroll");
  }

  // ROCM

  if ((device_param->opencl_device_vendor_id == VENDOR_ID_AMD) && (device_param->has_vperm == true))
  {
    hc_asprintf (&jit_build_options, "-D _unroll");
  }

  return jit_build_options;
}

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (bitwarden_pin_envelope_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (bitwarden_pin_tmp_t);

  return tmp_size;
}

static u32 bw_env_prot_offset (const u32 prot_len)
{
  const u32 offset = (prot_len >= 24) ? 11 : 10;

  return offset;
}

// A minimal CBOR reader for the protected header. It only has to find the content algorithm (label
// 1) in the header map and step over everything else. COSE headers have no indefinite lengths.

#define BW_ENV_ALG_BAD    -1
#define BW_ENV_ALG_ABSENT  0
#define BW_ENV_ALG_FOUND   1

static bool bw_cbor_head (const u8 *buf, const u32 len, u32 *pos, u32 *major, u64 *arg)
{
  if (*pos >= len) return false;

  const u32 ib = buf[*pos];

  *pos += 1;

  *major = ib >> 5;

  const u32 ai = ib & 0x1f;

  if (ai < 24)
  {
    *arg = ai;

    return true;
  }

  if (ai > 27) return false;

  const u32 n = 1u << (ai - 24);

  if ((len - *pos) < n) return false;

  u64 v = 0;

  for (u32 i = 0; i < n; i++) v = (v << 8) | buf[*pos + i];

  *pos += n;

  *arg = v;

  return true;
}

static bool bw_cbor_skip (const u8 *buf, const u32 len, u32 *pos, const u32 depth)
{
  if (depth > 16) return false;

  u32 major = 0;
  u64 arg   = 0;

  if (bw_cbor_head (buf, len, pos, &major, &arg) == false) return false;

  // integers and simple values end with their head

  if ((major == 0) || (major == 1) || (major == 7)) return true;

  if ((major == 2) || (major == 3))
  {
    if (arg > (len - *pos)) return false;

    *pos += (u32) arg;

    return true;
  }

  if (major == 6) return bw_cbor_skip (buf, len, pos, depth + 1);

  // arrays and maps, where every item takes at least one byte

  if (arg > len) return false;

  const u64 items = (major == 5) ? (arg * 2) : arg;

  for (u64 i = 0; i < items; i++)
  {
    if (bw_cbor_skip (buf, len, pos, depth + 1) == false) return false;
  }

  return true;
}

static int bw_env_prot_alg (const u8 *prot, const u32 prot_len, i64 *alg)
{
  u32 pos = 0;

  u32 major = 0;
  u64 count = 0;

  if (bw_cbor_head (prot, prot_len, &pos, &major, &count) == false) return BW_ENV_ALG_BAD;

  if (major != 5)       return BW_ENV_ALG_BAD;
  if (count > prot_len) return BW_ENV_ALG_BAD;

  int state = BW_ENV_ALG_ABSENT;

  for (u64 i = 0; i < count; i++)
  {
    const u32 key_pos = pos;

    u32 key_major = 0;
    u64 key_arg   = 0;

    if (bw_cbor_head (prot, prot_len, &pos, &key_major, &key_arg) == false) return BW_ENV_ALG_BAD;

    // a key that is not an integer is stepped over as a whole

    const bool key_is_int = (key_major == 0) || (key_major == 1);

    if (key_is_int == false)
    {
      pos = key_pos;

      if (bw_cbor_skip (prot, prot_len, &pos, 1) == false) return BW_ENV_ALG_BAD;
    }

    const bool key_is_alg = (key_major == 0) && (key_arg == 1);

    if (key_is_alg == false)
    {
      if (bw_cbor_skip (prot, prot_len, &pos, 1) == false) return BW_ENV_ALG_BAD;

      continue;
    }

    if (state == BW_ENV_ALG_FOUND) return BW_ENV_ALG_BAD;

    u32 val_major = 0;
    u64 val_arg   = 0;

    if (bw_cbor_head (prot, prot_len, &pos, &val_major, &val_arg) == false) return BW_ENV_ALG_BAD;

    if (val_arg > 0x7fffffff) return BW_ENV_ALG_BAD;

    if (val_major == 0)
    {
      *alg = (i64) val_arg;
    }
    else if (val_major == 1)
    {
      *alg = -1 - (i64) val_arg;
    }
    else
    {
      return BW_ENV_ALG_BAD;
    }

    state = BW_ENV_ALG_FOUND;
  }

  if (pos != prot_len) return BW_ENV_ALG_BAD;

  return state;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  bitwarden_pin_envelope_t *bitwarden_pin_envelope = (bitwarden_pin_envelope_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 9;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_BITWARDEN_PIN_ENVELOPE;

  token.len[0]     = 24;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // the KDF, 0 is PBKDF2-HMAC-SHA256

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 10;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // the AEAD, 1 is AES-256-GCM, the only one the FIPS suite seals with

  token.sep[3]     = '*';
  token.len[3]     = 1;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len[4]     = ((BW_ENV_SALT_LEN + 2) / 3) * 4;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[5]     = '*';
  token.len[5]     = ((BW_ENV_NONCE_LEN + 2) / 3) * 4;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[6]     = '*';
  token.len_min[6] = 4;
  token.len_max[6] = ((BW_ENV_PROT_LEN_MAX + 2) / 3) * 4;
  token.attr[6]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[7]     = '*';
  token.len_min[7] = ((BW_ENV_CT_LEN_MIN + 2) / 3) * 4;
  token.len_max[7] = ((BW_ENV_CT_LEN_MAX + 2) / 3) * 4;
  token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[8]     = '*';
  token.len[8]     = ((BW_ENV_TAG_LEN + 2) / 3) * 4;
  token.attr[8]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // kdf

  if (token.buf[1][0] != '0') return (PARSER_SALT_VALUE);

  // iter

  const u64 iter = hc_strtoull ((const char *) token.buf[2], NULL, 10);

  if (iter == 0)          return (PARSER_SALT_ITERATION);
  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) (iter - 1);

  // aead

  if (token.buf[3][0] != '1') return (PARSER_HASH_VALUE);

  // base64_decode writes ceil (in_len / 4) * 3 bytes, which can be more than the length it returns,
  // so every buffer has room for the token's full length

  // salt

  u8 salt_tmp[BW_ENV_SALT_LEN + 4] = { 0 };

  const int salt_len = base64_decode (base64_to_int, token.buf[4], token.len[4], salt_tmp);

  if (salt_len != BW_ENV_SALT_LEN) return (PARSER_SALT_LENGTH);

  memcpy (salt->salt_buf, salt_tmp, BW_ENV_SALT_LEN);

  salt->salt_len = BW_ENV_SALT_LEN;

  // nonce

  u8 nonce_buf[BW_ENV_NONCE_LEN + 4] = { 0 };

  const int nonce_len = base64_decode (base64_to_int, token.buf[5], token.len[5], nonce_buf);

  if (nonce_len != BW_ENV_NONCE_LEN) return (PARSER_IV_LENGTH);

  memcpy (&salt->salt_buf_pc[BW_ENV_PC_NONCE_POS], nonce_buf, BW_ENV_NONCE_LEN);

  bitwarden_pin_envelope->nonce_len = BW_ENV_NONCE_LEN;

  // protected header, and the Enc_structure built from it

  u8 prot_buf[BW_ENV_PROT_LEN_MAX + 4] = { 0 };

  const int prot_len = base64_decode (base64_to_int, token.buf[6], token.len[6], prot_buf);

  if (prot_len <                   1) return (PARSER_SALT_LENGTH);
  if (prot_len > BW_ENV_PROT_LEN_MAX) return (PARSER_SALT_LENGTH);

  // the protected header has to name AES-256-GCM (alg 3), which the tag covers

  i64 alg = 0;

  const int alg_state = bw_env_prot_alg (prot_buf, prot_len, &alg);

  if (alg_state != BW_ENV_ALG_FOUND) return (PARSER_SALT_VALUE);
  if (alg != BW_ENV_COSE_A256GCM)    return (PARSER_SALT_VALUE);

  // the header's share of the salt identity, see BW_ENV_PC_PROT_LEN_POS

  u64 prot_sum = 0xcbf29ce484222325;

  for (u32 i = 0; i < (u32) prot_len; i++) prot_sum = (prot_sum ^ prot_buf[i]) * 0x100000001b3;

  salt->salt_buf_pc[BW_ENV_PC_PROT_LEN_POS + 0] = prot_len;
  salt->salt_buf_pc[BW_ENV_PC_PROT_SUM_POS + 0] = (u32) (prot_sum >>  0);
  salt->salt_buf_pc[BW_ENV_PC_PROT_SUM_POS + 1] = (u32) (prot_sum >> 32);

  u8 *aad = (u8 *) bitwarden_pin_envelope->aad_buf;

  memset (aad, 0, sizeof (bitwarden_pin_envelope->aad_buf));

  aad[0] = 0x83;
  aad[1] = 0x67;

  memcpy (&aad[2], "Encrypt", 7);

  const u32 prot_off = bw_env_prot_offset (prot_len);

  if (prot_off == 11)
  {
    aad[ 9] = 0x58;
    aad[10] = prot_len;
  }
  else
  {
    aad[ 9] = 0x40 + prot_len;
  }

  memcpy (&aad[prot_off], prot_buf, prot_len);

  aad[prot_off + prot_len] = 0x40;

  bitwarden_pin_envelope->aad_len  = prot_off + prot_len + 1;
  bitwarden_pin_envelope->prot_len = prot_len;

  // ciphertext without the tag

  u8 ct_buf[BW_ENV_CT_LEN_MAX + 4] = { 0 };

  const int ct_len = base64_decode (base64_to_int, token.buf[7], token.len[7], ct_buf);

  if (ct_len < BW_ENV_CT_LEN_MIN) return (PARSER_CT_LENGTH);
  if (ct_len > BW_ENV_CT_LEN_MAX) return (PARSER_CT_LENGTH);

  memcpy (&salt->salt_buf_pc[BW_ENV_PC_CT_POS], ct_buf, ct_len);

  salt->salt_len_pc = ct_len;

  // tag, as the big endian words that GCM computes

  u8 tag_buf[BW_ENV_TAG_LEN + 4] = { 0 };

  const int tag_len = base64_decode (base64_to_int, token.buf[8], token.len[8], tag_buf);

  if (tag_len != BW_ENV_TAG_LEN) return (PARSER_HASH_LENGTH);

  memcpy (digest, tag_buf, BW_ENV_TAG_LEN);

  digest[0] = byte_swap_32 (digest[0]);
  digest[1] = byte_swap_32 (digest[1]);
  digest[2] = byte_swap_32 (digest[2]);
  digest[3] = byte_swap_32 (digest[3]);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const bitwarden_pin_envelope_t *bitwarden_pin_envelope = (const bitwarden_pin_envelope_t *) esalt_buf;

  u8 salt_b64[((BW_ENV_SALT_LEN + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) salt->salt_buf, BW_ENV_SALT_LEN, salt_b64);

  u8 nonce_b64[((BW_ENV_NONCE_LEN + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) &salt->salt_buf_pc[BW_ENV_PC_NONCE_POS], BW_ENV_NONCE_LEN, nonce_b64);

  const u8 *aad = (const u8 *) bitwarden_pin_envelope->aad_buf;

  const u32 prot_len = bitwarden_pin_envelope->prot_len;

  u8 prot_b64[((BW_ENV_PROT_LEN_MAX + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, &aad[bw_env_prot_offset (prot_len)], prot_len, prot_b64);

  u8 ct_b64[((BW_ENV_CT_LEN_MAX + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) &salt->salt_buf_pc[BW_ENV_PC_CT_POS], salt->salt_len_pc, ct_b64);

  u32 tag[4];

  tag[0] = byte_swap_32 (digest[0]);
  tag[1] = byte_swap_32 (digest[1]);
  tag[2] = byte_swap_32 (digest[2]);
  tag[3] = byte_swap_32 (digest[3]);

  u8 tag_b64[((BW_ENV_TAG_LEN + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) tag, BW_ENV_TAG_LEN, tag_b64);

  const int line_len = snprintf (line_buf, line_size, "%s0*%u*1*%s*%s*%s*%s*%s",
    SIGNATURE_BITWARDEN_PIN_ENVELOPE,
    salt->salt_iter + 1,
    salt_b64,
    nonce_b64,
    prot_b64,
    ct_b64,
    tag_b64);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_jit_build_options        = module_jit_build_options;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
