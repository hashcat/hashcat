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

static const u32   ATTACK_EXEC    = ATTACK_EXEC_INSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_8;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_NETWORK_PROTOCOL;
static const char *HASH_NAME      = "WPA3-SAE-H2E-PT-P256";
static const u64   KERN_TYPE      = 51200;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_BE
                                  | OPTS_TYPE_COMBI_PURE_SWAP;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "SAE*02*1320eefa5e0a94ba3d2b851932e32a0e43c35af12e225ba40c06c2f52eeac8da*020000000000*025f8972810e*68617368636174*";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/derv82/wifit3/blob/master/scripts/sae/pcap2hashcat.py to extract the lines from a capture of a vulnerable AP's SAE Commit.";
}

typedef struct sae_h2e
{
  u8 mac_ap[6];
  u8 mac_sta[6];

} sae_h2e_t;

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (sae_h2e_t);

  return esalt_size;
}

// The network name a person chose and the password identifier, which names a user, then both MAC
// addresses as the twelve hex digits a factory password is derived from, as -m 22000 does. The
// kernels never read the esalt.

static u32 module_hash_hints (MAYBE_UNUSED const hashconfig_t *hashconfig, const salt_t *salt, const void *esalt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, hlfmt_word_t *out_words, const u32 out_max, char *scratch, const u32 scratch_size)
{
  if (esalt_buf == NULL) return 0;

  const sae_h2e_t *sae_h2e = (const sae_h2e_t *) esalt_buf;

  u32 cnt = 0;
  u32 at  = 0;

  const u8 *names[2]     = { (const u8 *) salt->salt_buf, (const u8 *) salt->salt_buf_pc };
  const u32 names_len[2] = { salt->salt_len, salt->salt_len_pc };

  for (u32 n = 0; n < 2; n++)
  {
    if (names_len[n] == 0) continue;

    bool printable = true;

    for (u32 i = 0; i < names_len[n]; i++)
    {
      if ((names[n][i] >= 0x20) && (names[n][i] != 0x7f)) continue;

      printable = false;

      break;
    }

    if (printable == false) continue;

    if (cnt == out_max) break;

    if ((at + names_len[n]) >= scratch_size) break;

    memcpy (&scratch[at], names[n], names_len[n]);

    out_words[cnt].buf = &scratch[at];
    out_words[cnt].len = names_len[n];

    cnt++;
    at += names_len[n];
  }

  const u8 *macs[2] = { (const u8 *) sae_h2e->mac_ap, (const u8 *) sae_h2e->mac_sta };

  for (u32 m = 0; m < 2; m++)
  {
    if (cnt == out_max) break;

    if ((at + 12) >= scratch_size) break;

    for (u32 i = 0; i < 6; i++)
    {
      static const char hex[] = "0123456789abcdef";

      scratch[at + (i * 2) + 0] = hex[macs[m][i] >> 4];
      scratch[at + (i * 2) + 1] = hex[macs[m][i] & 15];
    }

    out_words[cnt].buf = &scratch[at];
    out_words[cnt].len = 12;

    cnt++;
    at += 12;
  }

  return cnt;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  sae_h2e_t *sae_h2e = (sae_h2e_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 7;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = "SAE";

  token.sep[0]     = '*';
  token.len[0]     = 3;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len[1]     = 2;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[2]     = '*';
  token.len[2]     = 64;
  token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[3]     = '*';
  token.len[3]     = 12;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[4]     = '*';
  token.len[4]     = 12;
  token.attr[4]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[5]     = '*';
  token.len_min[5] = 2;
  token.len_max[5] = 64;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  // A Password Identifier element holds at most 254 bytes

  token.len_min[6] = 0;
  token.len_max[6] = 508;
  token.attr[6]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // type 02 is hash-to-element

  const u8 type = hex_to_u8 (token.buf[1]);

  if (type != 2) return (PARSER_SALT_VALUE);

  // pt_x

  const u8 *pt_x_pos = token.buf[2];

  digest[0] = hex_to_u32 (&pt_x_pos[ 0]);
  digest[1] = hex_to_u32 (&pt_x_pos[ 8]);
  digest[2] = hex_to_u32 (&pt_x_pos[16]);
  digest[3] = hex_to_u32 (&pt_x_pos[24]);
  digest[4] = hex_to_u32 (&pt_x_pos[32]);
  digest[5] = hex_to_u32 (&pt_x_pos[40]);
  digest[6] = hex_to_u32 (&pt_x_pos[48]);
  digest[7] = hex_to_u32 (&pt_x_pos[56]);

  digest[0] = byte_swap_32 (digest[0]);
  digest[1] = byte_swap_32 (digest[1]);
  digest[2] = byte_swap_32 (digest[2]);
  digest[3] = byte_swap_32 (digest[3]);
  digest[4] = byte_swap_32 (digest[4]);
  digest[5] = byte_swap_32 (digest[5]);
  digest[6] = byte_swap_32 (digest[6]);
  digest[7] = byte_swap_32 (digest[7]);

  // pt_x is a coordinate, so it is below the P-256 prime

  static const u32 p256_prime[8] = { 0xffffffff, 0x00000001, 0x00000000, 0x00000000, 0x00000000, 0xffffffff, 0xffffffff, 0xffffffff };

  bool below_prime = false;

  for (u32 i = 0; i < 8; i++)
  {
    if (digest[i] > p256_prime[i]) break;

    if (digest[i] < p256_prime[i])
    {
      below_prime = true;

      break;
    }
  }

  if (below_prime == false) return (PARSER_HASH_VALUE);

  // mac_ap and mac_sta

  const u8 *mac_ap_pos  = token.buf[3];
  const u8 *mac_sta_pos = token.buf[4];

  for (u32 i = 0; i < 6; i++)
  {
    sae_h2e->mac_ap[i]  = hex_to_u8 (&mac_ap_pos[i * 2]);
    sae_h2e->mac_sta[i] = hex_to_u8 (&mac_sta_pos[i * 2]);
  }

  // The salt is what the password element depends on besides the password: the ESSID, the key of
  // the password seed HMAC, and the password identifier, which follows the password in its message

  const u8 *essid_pos = token.buf[5];
  const int essid_len = token.len[5];

  salt->salt_len = hex_decode (essid_pos, essid_len, (u8 *) salt->salt_buf);

  const u8 *identifier_pos = token.buf[6];
  const int identifier_len = token.len[6];

  salt->salt_len_pc = hex_decode (identifier_pos, identifier_len, (u8 *) salt->salt_buf_pc);

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const u32 *digest = (const u32 *) digest_buf;

  const sae_h2e_t *sae_h2e = (const sae_h2e_t *) esalt_buf;

  char essid_hex[65];

  const int essid_hex_len = hex_encode ((const u8 *) salt->salt_buf, salt->salt_len, (u8 *) essid_hex);

  essid_hex[essid_hex_len] = 0;

  char identifier_hex[509];

  const int identifier_hex_len = hex_encode ((const u8 *) salt->salt_buf_pc, salt->salt_len_pc, (u8 *) identifier_hex);

  identifier_hex[identifier_hex_len] = 0;

  const int line_len = snprintf (line_buf, line_size, "SAE*02*%08x%08x%08x%08x%08x%08x%08x%08x*%02x%02x%02x%02x%02x%02x*%02x%02x%02x%02x%02x%02x*%s*%s",
    digest[0],
    digest[1],
    digest[2],
    digest[3],
    digest[4],
    digest[5],
    digest[6],
    digest[7],
    sae_h2e->mac_ap[0],
    sae_h2e->mac_ap[1],
    sae_h2e->mac_ap[2],
    sae_h2e->mac_ap[3],
    sae_h2e->mac_ap[4],
    sae_h2e->mac_ap[5],
    sae_h2e->mac_sta[0],
    sae_h2e->mac_sta[1],
    sae_h2e->mac_sta[2],
    sae_h2e->mac_sta[3],
    sae_h2e->mac_sta[4],
    sae_h2e->mac_sta[5],
    essid_hex,
    identifier_hex);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_hash_hints               = module_hash_hints;
  module_ctx->module_usage_notice             = module_usage_notice;
}
