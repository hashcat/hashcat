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
#include "memory.h"

#include "argon2_common.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_PASSWORD_MANAGER;
static const char *HASH_NAME      = "Bitwarden PIN envelope (Argon2id)";
static const u64   KERN_TYPE      = 23422;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE
                                  | OPTI_TYPE_SLOW_HASH_DIMY_LOOP;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_MP_MULTI_DISABLE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "1234";
static const char *ST_HASH        = "$bitwarden-pin-envelope$1*3*65536*4*1*dC2WZfCt33wLGNsX+mYeRw==*I45waQJwCsyr8qxS*pQEDAxhlOgABFVxQHqQoi4AwYa2gpn3VsrzgOToAATiBAToAATiAAQ==*9eys8rq3+UqbO1EzgUNBFJJgY9V338H8iXM0YqK9Nx8Q7SrGprKHIC5NNOci3EV2BiPXGuOEn257vWB1UoIyNlNnz1E=*OjvbmiJv+JmlsGVIX9Mbcg==";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "Use tools/bitwarden2hashcat.py --pin to extract the hashes. The line is a PIN envelope sealed with Argon2id. Use -m 23423 for the PBKDF2 (FIPS) envelope";
}

// The envelope is a COSE_Encrypt. Its key is Argon2id (pin, salt) with the envelope's own random 16
// byte salt and cost, used directly as the AEAD key. AES-256-GCM envelopes carry alg 3 in the
// protected header and a 12 byte nonce. The first envelopes carried no alg and were sealed with
// XChaCha20-Poly1305 and a 24 byte nonce. The associated data is the COSE Enc_structure
// ["Encrypt", protected, h''], which the decoder builds from the protected header on the line.

#define BW_ENV_AEAD_XCHACHA20_POLY1305 0
#define BW_ENV_AEAD_AES256_GCM         1

#define BW_ENV_SALT_LEN          16
#define BW_ENV_NONCE_LEN_GCM     12
#define BW_ENV_NONCE_LEN_XCHACHA 24
#define BW_ENV_PROT_LEN_MAX      255
#define BW_ENV_CT_LEN_MIN        16
#define BW_ENV_CT_LEN_MAX        192
#define BW_ENV_TAG_LEN           16

// the COSE content algorithms in the protected header

#define BW_ENV_COSE_A256GCM            3
#define BW_ENV_COSE_XCHACHA20_POLY1305 -70000

// 0x83, 0x67 "Encrypt", a bstr header of at most two bytes, the protected header and 0x40

#define BW_ENV_AAD_LEN_MAX  (1 + 1 + 7 + 2 + BW_ENV_PROT_LEN_MAX + 1)

// Bitwarden seals with 64 MiB and four lanes, or 32 MiB on iOS. The limits here are looser and only
// keep the arithmetic in range

#define BW_ENV_MEM_KIB_MAX  (4096 * 1024)
#define BW_ENV_LANES_MAX    32

// salt_buf_pc holds m and p in its first two words, as in the other Argon2 modes. The AEAD, the
// nonce and the ciphertext follow, so two envelopes only share a salt when all of them are equal

#define BW_ENV_PC_AEAD_POS     2
#define BW_ENV_PC_NONCE_POS    3
#define BW_ENV_PC_CT_POS       9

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

// this must exist so that argon2_common.c can work with correct sizes

typedef struct merged_options
{
  argon2_options_t argon2_options;

  bitwarden_pin_envelope_t bitwarden_pin_envelope;

} merged_options_t;

static const char *SIGNATURE_BITWARDEN_PIN_ENVELOPE = "$bitwarden-pin-envelope$";

#include "argon2_common.c"

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (merged_options_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) 4;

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

  merged_options_t *merged_options = (merged_options_t *) esalt_buf;

  argon2_options_t *argon2_options = &merged_options->argon2_options;

  bitwarden_pin_envelope_t *bitwarden_pin_envelope = &merged_options->bitwarden_pin_envelope;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 11;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_BITWARDEN_PIN_ENVELOPE;

  token.len[0]     = 24;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  // the KDF, 1 is Argon2id

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // t, m in KiB and p, as the envelope gives them

  token.sep[2]     = '*';
  token.len_min[2] = 1;
  token.len_max[2] = 10;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]     = '*';
  token.len_min[3] = 1;
  token.len_max[3] = 10;
  token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]     = '*';
  token.len_min[4] = 1;
  token.len_max[4] = 2;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  // the AEAD, 0 is XChaCha20-Poly1305 and 1 is AES-256-GCM

  token.sep[5]     = '*';
  token.len[5]     = 1;
  token.attr[5]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[6]     = '*';
  token.len[6]     = ((BW_ENV_SALT_LEN + 2) / 3) * 4;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[7]     = '*';
  token.len_min[7] = ((BW_ENV_NONCE_LEN_GCM     + 2) / 3) * 4;
  token.len_max[7] = ((BW_ENV_NONCE_LEN_XCHACHA + 2) / 3) * 4;
  token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[8]     = '*';
  token.len_min[8] = 4;
  token.len_max[8] = ((BW_ENV_PROT_LEN_MAX + 2) / 3) * 4;
  token.attr[8]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[9]     = '*';
  token.len_min[9] = ((BW_ENV_CT_LEN_MIN + 2) / 3) * 4;
  token.len_max[9] = ((BW_ENV_CT_LEN_MAX + 2) / 3) * 4;
  token.attr[9]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[10]    = '*';
  token.len[10]    = ((BW_ENV_TAG_LEN + 2) / 3) * 4;
  token.attr[10]   = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // kdf

  if (token.buf[1][0] != '1') return (PARSER_SALT_VALUE);

  // argon2 parameters

  const u64 t     = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u64 m_kib = hc_strtoull ((const char *) token.buf[3], NULL, 10);
  const u32 p     = hc_strtoul ((const char *) token.buf[4], NULL, 10);

  if (t < 1) return (PARSER_SALT_ITERATION);

  // t is multiplied by ARGON2_SYNC_POINTS for salt_iter below

  if (t > (0xffffffff / ARGON2_SYNC_POINTS)) return (PARSER_SALT_ITERATION);

  if (p < 1)                return (PARSER_HASH_VALUE);
  if (p > BW_ENV_LANES_MAX) return (PARSER_HASH_VALUE);

  // Argon2 needs at least eight blocks of 1 KiB per lane

  if (m_kib < (8 * p))            return (PARSER_HASH_VALUE);
  if (m_kib > BW_ENV_MEM_KIB_MAX) return (PARSER_HASH_VALUE);

  // aead

  const u32 aead = token.buf[5][0] - '0';

  if (aead > BW_ENV_AEAD_AES256_GCM) return (PARSER_HASH_VALUE);

  argon2_options->type    = 2;
  argon2_options->version = 19;

  argon2_options->iterations          = (u32) t;
  argon2_options->memory_usage_in_kib = (u32) m_kib;
  argon2_options->parallelism         = p;

  argon2_options->segment_length     = MAX (2, (argon2_options->memory_usage_in_kib / (ARGON2_SYNC_POINTS * argon2_options->parallelism)));
  argon2_options->lane_length        = argon2_options->segment_length * ARGON2_SYNC_POINTS;
  argon2_options->memory_block_count = argon2_options->lane_length * argon2_options->parallelism;
  argon2_options->digest_len         = 32;

  salt->salt_iter = argon2_options->iterations * ARGON2_SYNC_POINTS;
  salt->salt_dimy = argon2_options->parallelism;

  // sort_by_salt () never reads the esalt, so m and p go into salt_buf_pc, same as the other Argon2
  // modes

  salt->salt_buf_pc[0] = argon2_options->memory_usage_in_kib;
  salt->salt_buf_pc[1] = argon2_options->parallelism;

  salt->salt_buf_pc[BW_ENV_PC_AEAD_POS] = aead;

  // base64_decode writes ceil (in_len / 4) * 3 bytes, which can be more than the length it returns,
  // so every buffer has room for the token's full length

  // salt

  u8 salt_tmp[BW_ENV_SALT_LEN + 4] = { 0 };

  const int salt_len = base64_decode (base64_to_int, token.buf[6], token.len[6], salt_tmp);

  if (salt_len != BW_ENV_SALT_LEN) return (PARSER_SALT_LENGTH);

  memcpy (salt->salt_buf, salt_tmp, BW_ENV_SALT_LEN);

  salt->salt_len = BW_ENV_SALT_LEN;

  // nonce, its length fixed by the AEAD

  u8 nonce_buf[BW_ENV_NONCE_LEN_XCHACHA + 4] = { 0 };

  const int nonce_len = base64_decode (base64_to_int, token.buf[7], token.len[7], nonce_buf);

  const int nonce_len_want = (aead == BW_ENV_AEAD_AES256_GCM) ? BW_ENV_NONCE_LEN_GCM : BW_ENV_NONCE_LEN_XCHACHA;

  if (nonce_len != nonce_len_want) return (PARSER_IV_LENGTH);

  memcpy (&salt->salt_buf_pc[BW_ENV_PC_NONCE_POS], nonce_buf, nonce_len);

  bitwarden_pin_envelope->nonce_len = nonce_len;

  // protected header, and the Enc_structure built from it

  u8 prot_buf[BW_ENV_PROT_LEN_MAX + 4] = { 0 };

  const int prot_len = base64_decode (base64_to_int, token.buf[8], token.len[8], prot_buf);

  if (prot_len <                   1) return (PARSER_SALT_LENGTH);
  if (prot_len > BW_ENV_PROT_LEN_MAX) return (PARSER_SALT_LENGTH);

  // The AEAD field has to agree with the content algorithm in the protected header, which the tag
  // covers. GCM envelopes carry alg 3. XChaCha20-Poly1305 envelopes carry no alg, or -70000

  i64 alg = 0;

  const int alg_state = bw_env_prot_alg (prot_buf, prot_len, &alg);

  if (alg_state == BW_ENV_ALG_BAD) return (PARSER_SALT_VALUE);

  if (aead == BW_ENV_AEAD_AES256_GCM)
  {
    if (alg_state == BW_ENV_ALG_ABSENT) return (PARSER_SALT_VALUE);
    if (alg != BW_ENV_COSE_A256GCM)     return (PARSER_SALT_VALUE);
  }
  else
  {
    if ((alg_state == BW_ENV_ALG_FOUND) && (alg != BW_ENV_COSE_XCHACHA20_POLY1305)) return (PARSER_SALT_VALUE);
  }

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

  const int ct_len = base64_decode (base64_to_int, token.buf[9], token.len[9], ct_buf);

  if (ct_len < BW_ENV_CT_LEN_MIN) return (PARSER_CT_LENGTH);
  if (ct_len > BW_ENV_CT_LEN_MAX) return (PARSER_CT_LENGTH);

  memcpy (&salt->salt_buf_pc[BW_ENV_PC_CT_POS], ct_buf, ct_len);

  salt->salt_len_pc = ct_len;

  // tag. GCM computes it as big endian words, Poly1305 as little endian words

  u8 tag_buf[BW_ENV_TAG_LEN + 4] = { 0 };

  const int tag_len = base64_decode (base64_to_int, token.buf[10], token.len[10], tag_buf);

  if (tag_len != BW_ENV_TAG_LEN) return (PARSER_HASH_LENGTH);

  memcpy (digest, tag_buf, BW_ENV_TAG_LEN);

  if (aead == BW_ENV_AEAD_AES256_GCM)
  {
    digest[0] = byte_swap_32 (digest[0]);
    digest[1] = byte_swap_32 (digest[1]);
    digest[2] = byte_swap_32 (digest[2]);
    digest[3] = byte_swap_32 (digest[3]);
  }

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const merged_options_t *merged_options = (const merged_options_t *) esalt_buf;

  const argon2_options_t *argon2_options = &merged_options->argon2_options;

  const bitwarden_pin_envelope_t *bitwarden_pin_envelope = &merged_options->bitwarden_pin_envelope;

  const u32 aead = salt->salt_buf_pc[BW_ENV_PC_AEAD_POS];

  u8 salt_b64[((BW_ENV_SALT_LEN + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) salt->salt_buf, BW_ENV_SALT_LEN, salt_b64);

  u8 nonce_b64[((BW_ENV_NONCE_LEN_XCHACHA + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) &salt->salt_buf_pc[BW_ENV_PC_NONCE_POS], bitwarden_pin_envelope->nonce_len, nonce_b64);

  const u8 *aad = (const u8 *) bitwarden_pin_envelope->aad_buf;

  const u32 prot_len = bitwarden_pin_envelope->prot_len;

  u8 prot_b64[((BW_ENV_PROT_LEN_MAX + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, &aad[bw_env_prot_offset (prot_len)], prot_len, prot_b64);

  u8 ct_b64[((BW_ENV_CT_LEN_MAX + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) &salt->salt_buf_pc[BW_ENV_PC_CT_POS], salt->salt_len_pc, ct_b64);

  u32 tag[4];

  tag[0] = digest[0];
  tag[1] = digest[1];
  tag[2] = digest[2];
  tag[3] = digest[3];

  if (aead == BW_ENV_AEAD_AES256_GCM)
  {
    tag[0] = byte_swap_32 (tag[0]);
    tag[1] = byte_swap_32 (tag[1]);
    tag[2] = byte_swap_32 (tag[2]);
    tag[3] = byte_swap_32 (tag[3]);
  }

  u8 tag_b64[((BW_ENV_TAG_LEN + 2) / 3) * 4 + 1] = { 0 };

  base64_encode (int_to_base64, (const u8 *) tag, BW_ENV_TAG_LEN, tag_b64);

  const int line_len = snprintf (line_buf, line_size, "%s1*%u*%u*%u*%u*%s*%s*%s*%s*%s",
    SIGNATURE_BITWARDEN_PIN_ENVELOPE,
    argon2_options->iterations,
    argon2_options->memory_usage_in_kib,
    argon2_options->parallelism,
    aead,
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

  module_ctx->module_benchmark_cost           = argon2_module_benchmark_cost;
  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_extra_buffer_size        = argon2_module_extra_buffer_size;
  module_ctx->module_extra_tuningdb_block     = argon2_module_extra_tuningdb_block;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_jit_build_options        = argon2_module_jit_build_options;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
