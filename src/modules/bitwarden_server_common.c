/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// The esalt, the line decoder and the line encoder of the Bitwarden server modes 23410 and 23411.
//
// The client turns the master password into the master password hash, base64 of
// PBKDF2-HMAC-SHA256 (PBKDF2-HMAC-SHA256 (pass, email, client_iter), pass, 1), and the server stores
// PBKDF2 of those 44 base64 characters under its own salt and count. The first field of the line is
// the PRF of that server PBKDF2, as ASP.NET Core Identity V3 records it: 1 for HMAC-SHA256 (23410,
// also Vaultwarden) and 2 for HMAC-SHA512 (23411). Each mode takes only its own.
//
// $bitwarden-server$<prf>*<client_iter>*<server_iter>*<base64 email>*<base64 server salt>*<base64 hash>

#include "emu_inc_hash_md5.h"

static const char *SIGNATURE_BITWARDEN_SERVER = "$bitwarden-server$";

// Bitwarden writes a 16 byte salt and Vaultwarden a 64 byte salt.

#define BITWARDEN_SERVER_SALT_MAX 64

typedef struct bitwarden_server
{
  u32 email_buf[64];
  u32 email_len;

  u32 salt_buf[16];
  u32 salt_len;

} bitwarden_server_t;

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (bitwarden_server_t);

  return esalt_size;
}

static int bitwarden_server_hash_decode (u32 *digest, salt_t *salt, bitwarden_server_t *bitwarden_server, const u32 prf, const char *line_buf, const int line_len)
{
  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 7;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_BITWARDEN_SERVER;

  token.len[0]     = 18;
  token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]     = '*';
  token.len[1]     = 1;
  token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_DIGIT;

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
  token.len_min[4] = 4;
  token.len_max[4] = ((SALT_MAX * 8) / 6) + 3;
  token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[5]     = '*';
  token.len_min[5] = 4;
  token.len_max[5] = ((BITWARDEN_SERVER_SALT_MAX * 8) / 6) + 3;
  token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  token.sep[6]     = '*';
  token.len[6]     = 44;
  token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                   | TOKEN_ATTR_VERIFY_BASE64A;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  // prf

  const u32 line_prf = token.buf[1][0] - '0';

  if (line_prf != prf) return (PARSER_SIGNATURE_UNMATCHED);

  // iterations: the client count first, then the server count

  const u64 client_iter = hc_strtoull ((const char *) token.buf[2], NULL, 10);
  const u64 server_iter = hc_strtoull ((const char *) token.buf[3], NULL, 10);

  if (client_iter < 1)          return (PARSER_SALT_ITERATION);
  if (client_iter > 0xffffffff) return (PARSER_SALT_ITERATION);
  if (server_iter < 1)          return (PARSER_SALT_ITERATION);
  if (server_iter > 0xffffffff) return (PARSER_SALT_ITERATION);

  salt->salt_iter  = (u32) client_iter - 1;
  salt->salt_iter2 = (u32) server_iter - 1;

  memset (bitwarden_server, 0, sizeof (bitwarden_server_t));

  // email: base64_decode writes ceil (in_len / 4) * 3 bytes, which is more than the length it
  // returns. The token reaches 344 characters, so the write reaches 258 bytes.

  u8 tmp_buf[SALT_MAX + 4];

  memset (tmp_buf, 0, sizeof (tmp_buf));

  const size_t email_len = base64_decode (base64_to_int, token.buf[4], token.len[4], tmp_buf);

  if (email_len < 1)        return (PARSER_SALT_LENGTH);
  if (email_len > SALT_MAX) return (PARSER_SALT_LENGTH);

  memcpy (bitwarden_server->email_buf, tmp_buf, email_len);

  bitwarden_server->email_len = (u32) email_len;

  // server salt

  memset (tmp_buf, 0, sizeof (tmp_buf));

  const size_t salt_len = base64_decode (base64_to_int, token.buf[5], token.len[5], tmp_buf);

  if (salt_len < 1)                         return (PARSER_SALT_LENGTH);
  if (salt_len > BITWARDEN_SERVER_SALT_MAX) return (PARSER_SALT_LENGTH);

  memcpy (bitwarden_server->salt_buf, tmp_buf, salt_len);

  bitwarden_server->salt_len = (u32) salt_len;

  // Hashes that share a salt_t share one run of both loops, so salt_buf has to tell apart every
  // email and server salt pair. The whole esalt goes into it as an md5, as 27500 does.

  md5_ctx_t md5_ctx;

  md5_init   (&md5_ctx);
  md5_update (&md5_ctx, (const u32 *) bitwarden_server, sizeof (bitwarden_server_t));
  md5_final  (&md5_ctx);

  memcpy (salt->salt_buf, md5_ctx.h, 16);

  salt->salt_len = 16;

  // hash

  memset (tmp_buf, 0, sizeof (tmp_buf));

  const size_t hash_len = base64_decode (base64_to_int, token.buf[6], token.len[6], tmp_buf);

  if (hash_len != 32) return (PARSER_HASH_LENGTH);

  memcpy (digest, tmp_buf, 32);

  digest[0] = byte_swap_32 (digest[0]);
  digest[1] = byte_swap_32 (digest[1]);
  digest[2] = byte_swap_32 (digest[2]);
  digest[3] = byte_swap_32 (digest[3]);
  digest[4] = byte_swap_32 (digest[4]);
  digest[5] = byte_swap_32 (digest[5]);
  digest[6] = byte_swap_32 (digest[6]);
  digest[7] = byte_swap_32 (digest[7]);

  return (PARSER_OK);
}

static int bitwarden_server_hash_encode (const u32 *digest, const salt_t *salt, const bitwarden_server_t *bitwarden_server, const u32 prf, char *line_buf, const int line_size)
{
  u8 email_buf[((SALT_MAX * 8) / 6) + 4];

  const size_t email_len = base64_encode (int_to_base64, (const u8 *) bitwarden_server->email_buf, bitwarden_server->email_len, email_buf);

  email_buf[email_len] = 0;

  u8 salt_buf[((BITWARDEN_SERVER_SALT_MAX * 8) / 6) + 4];

  const size_t salt_len = base64_encode (int_to_base64, (const u8 *) bitwarden_server->salt_buf, bitwarden_server->salt_len, salt_buf);

  salt_buf[salt_len] = 0;

  u32 tmp_buf[8];

  tmp_buf[0] = byte_swap_32 (digest[0]);
  tmp_buf[1] = byte_swap_32 (digest[1]);
  tmp_buf[2] = byte_swap_32 (digest[2]);
  tmp_buf[3] = byte_swap_32 (digest[3]);
  tmp_buf[4] = byte_swap_32 (digest[4]);
  tmp_buf[5] = byte_swap_32 (digest[5]);
  tmp_buf[6] = byte_swap_32 (digest[6]);
  tmp_buf[7] = byte_swap_32 (digest[7]);

  u8 hash_buf[48];

  const size_t hash_len = base64_encode (int_to_base64, (const u8 *) tmp_buf, 32, hash_buf);

  hash_buf[hash_len] = 0;

  const int line_len = snprintf (line_buf, line_size, "%s%u*%u*%u*%s*%s*%s",
    SIGNATURE_BITWARDEN_SERVER,
    prf,
    salt->salt_iter  + 1,
    salt->salt_iter2 + 1,
    email_buf,
    salt_buf,
    hash_buf);

  return line_len;
}
