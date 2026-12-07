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
static const u32   HASH_CATEGORY  = HASH_CATEGORY_FDE;
static const char *HASH_NAME      = "WD Security (JMS538S, INIC-1607E, OXUF943SE bridge)";
static const u64   KERN_TYPE      = 47200;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_HASH_COPY;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$wdsec$1000$5700440043002e00$57447631bb75e938160cd20e7418e5bc497360fa7215ece5839a130358a54b2ba95d5be1f40af26fa1f66bfd7c801d10776957d79f3706e1f8c8c5a24ff710cdd378d353e247c8d340c6f04b8d42ff152911e16ea730ae438d9c63b3574476312b1a0168120080ec0e655485e14ece934c4d5ef1ac0bd758e04578425778569d4ac548abc50a3a42b1635e662b037944ec36227936b0cc885c0a97511ee6ab855ad74895d816ab3978f3bc6894327e76be533e7c0bcbd3a4068b0b7f4ee6e4d4aa02830ff773924f090356cc9da1a8c230b7023a763ab050de48dc07ab6ea978b5d38716ea1a76d3ee1791bd7ca8960e5a83f21fd760d9af5451951b2c20d04cab3f822d664caf0bd2eaff02b0fee17d4868031255d1af5fee38490b804126c354435c7f50782292bbace765b7036b1f0a06e0c67e35434d9e2d4df5a4fec2c060b4d403ca730a6f50e3846ed16dbb68f24820d11516128299e89e1bfed12a7b211f310f105026489c6cd6b322675f39bd158728ebcb9cb05fc3dc451c46f5ab2348c63ba16fbdfc1e9308b82f04af94da6b321b06aaee9f2aef0f12b9940004d72c668ca2057fe6bc2e8c3fd76573325ad7b6594225d73d08e058f4ef8104815a82dae1056a1abaccdbe384759ad0f28052df70f0f4709dd6ecb8d54abffed3f99d9e6032b7f4f8d4441d2f424902238246d031f568f95bbb94aa3fff475833";

#include "hooks_common.c"

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/wd2hashcat.py to extract the hashes";
}

#define WDSEC_JMS538S   1
#define WDSEC_INIC1607E 2
#define WDSEC_OXUF943SE 3

#define WDSEC_SECTOR_LEN 512
#define WDSEC_SALT_MAX   32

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

static const char *SIGNATURE_WDSEC = "$wdsec$";

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (wdsec_t);

  return esalt_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (wdsec_tmp_t);

  return tmp_size;
}

// The four bytes at off as the kernel's AES reads them, in memory byte order.

static u32 sector_le32 (const u8 *sector, const u32 off)
{
  const u32 v = ((u32) sector[off + 0] <<  0)
              | ((u32) sector[off + 1] <<  8)
              | ((u32) sector[off + 2] << 16)
              | ((u32) sector[off + 3] << 24);

  return v;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  wdsec_t *wdsec = (wdsec_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 4;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_WDSEC;

  token.len[0]     = 7;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '$';
  token.len_min[1] = 1;
  token.len_max[1] = 10;
  token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]     = '$';
  token.len_min[2] = 0;
  token.len_max[2] = WDSEC_SALT_MAX * 2;
  token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  token.sep[3]     = '$';
  token.len[3]     = WDSEC_SECTOR_LEN * 2;
  token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_HEX;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // iterations, the SHA-256 count from the drive, the first of which hashes the password

  const u64 iter = hc_strtoull ((const char *) token.buf[1], NULL, 10);

  if (iter < 1)          return (PARSER_SALT_ITERATION);
  if (iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter = (u32) (iter - 1);

  // salt, the bytes hashed before the UTF-16LE password, "WDC." in UTF-16LE by default

  salt->salt_len = hex_decode (token.buf[2], token.len[2], (u8 *) salt->salt_buf);

  // key sector

  u8 sector[WDSEC_SECTOR_LEN];

  hex_decode (token.buf[3], token.len[3], sector);

  memset (wdsec, 0, sizeof (wdsec_t));

  if (memcmp (sector, "WDv1", 4) == 0)
  {
    // Each block is fed to AES byte reversed.

    wdsec->type   = WDSEC_JMS538S;
    wdsec->ct_cnt = 32;

    for (u32 i = 0; i < 32; i++)
    {
      u8 block[16];

      for (u32 j = 0; j < 16; j++) block[j] = sector[(i * 16) + 15 - j];

      for (u32 j = 0; j < 4; j++) wdsec->ct[i][j] = sector_le32 (block, j * 4);
    }
  }
  else if (memcmp (sector, "WD\x01\x14", 4) == 0)
  {
    // Only the block at 0x190 is needed. Its words are fed to AES byte swapped.

    wdsec->type   = WDSEC_INIC1607E;
    wdsec->ct_cnt = 1;

    for (u32 j = 0; j < 4; j++) wdsec->ct[0][j] = byte_swap_32 (sector_le32 (sector, 0x190 + (j * 4)));
  }
  else if (memcmp (sector, "SInE", 4) == 0)
  {
    // The bridge keeps an older blob beside the current one, so every blob in the sector is
    // tried. Only the block at 0x44 into each is needed.

    wdsec->type   = WDSEC_OXUF943SE;
    wdsec->ct_cnt = 0;

    for (u32 off = 0; off + 0x54 <= WDSEC_SECTOR_LEN; off += 4)
    {
      if (memcmp (sector + off, "SInE", 4) != 0) continue;

      if (wdsec->ct_cnt == 32) break;

      const u32 idx = wdsec->ct_cnt;

      for (u32 j = 0; j < 4; j++) wdsec->ct[idx][j] = sector_le32 (sector, off + 0x44 + (j * 4));

      wdsec->ct_cnt++;
    }
  }
  else
  {
    return (PARSER_SIGNATURE_UNMATCHED);
  }

  // Two drives with the same salt and count must still be two salts, because the kernel reads
  // the esalt of the first digest of a salt only.

  const u32 id = (wdsec->type == WDSEC_JMS538S) ? 6 : 0;

  for (u32 j = 0; j < 4; j++)
  {
    digest[j] = wdsec->ct[id][j];

    salt->salt_buf[8 + j] = wdsec->ct[id][j];
  }

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const int line_len = snprintf (line_buf, line_size, "%s", hash_info->orighash);

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
