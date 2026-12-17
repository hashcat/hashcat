#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 48500 from an encrypted andOTP backup (otp_accounts.json.aes),
# as andOTP 0.6.3 and later write it.
#
# The file is the PBKDF2-HMAC-SHA1 iteration count as a big-endian 32 bit integer, a 12 byte salt,
# a 12 byte nonce, and the backup sealed with AES-256-GCM. andOTP 0.6.3 to 0.7.0 pick a random
# count from 1000 to 5000, later versions one from 140000 to 160000.
#
# Older versions wrote the nonce first and used the SHA-256 of the password as the key. That
# format has no header, so a file that does not start with one of the counts above is taken to be
# one and refused.
#
# Hash format: $andotp$*iterations*salt*nonce*ciphertext*tag, the last four in hex.
#

import struct
import sys

from typing import Optional, Tuple

SIGNATURE = "$andotp$*"

ITER_RANGES = ((1000, 5000), (140000, 160000))

HEADER_LEN = 4
SALT_LEN   = 12
NONCE_LEN  = 12
TAG_LEN    = 16

# what the module takes. An empty backup is the two bytes [].

CT_LEN_MIN = 2
CT_LEN_MAX = 262144

READ_LEN = HEADER_LEN + SALT_LEN + NONCE_LEN + CT_LEN_MAX + TAG_LEN


def is_backup_count(iterations: int) -> bool:
  for lo, hi in ITER_RANGES:
    if (iterations >= lo) and (iterations <= hi):
      return True

  return False


def extract(path: str) -> Tuple[Optional[str], Optional[str]]:
  try:
    with open(path, "rb") as f:
      data = f.read(READ_LEN + 1)
  except OSError as e:
    return None, "cannot read: %s" % e.strerror

  # the count in an encrypted backup is below 2^24, so its first byte is 0 and never matches these

  text = data

  if text.startswith(b"\xef\xbb\xbf"):
    text = text[3:]

  stripped = text.lstrip()

  if stripped.startswith(b"-----BEGIN PGP"):
    return None, "an OpenPGP backup, which this mode does not cover"

  if stripped.startswith(b"["):
    inner = stripped[1:].lstrip()

    if inner.startswith(b"{") or inner.startswith(b"]"):
      return None, "a plain-text backup, it is not encrypted"

  if len(data) < (HEADER_LEN + SALT_LEN + NONCE_LEN + CT_LEN_MIN + TAG_LEN):
    return None, "too short for an encrypted andOTP backup"

  iterations = struct.unpack(">I", data[:HEADER_LEN])[0]

  if is_backup_count(iterations) == False:
    return None, "no PBKDF2 header, this looks like the old andOTP backup format (before 0.6.3) with the SHA-256 of the password as the key, which this mode does not cover"

  if len(data) > READ_LEN:
    return None, "more than the %d bytes of ciphertext the mode takes (about 1000 entries)" % CT_LEN_MAX

  pos = HEADER_LEN

  salt = data[pos:pos + SALT_LEN]

  pos += SALT_LEN

  nonce = data[pos:pos + NONCE_LEN]

  pos += NONCE_LEN

  ct  = data[pos:-TAG_LEN]
  tag = data[-TAG_LEN:]

  line = "%s%d*%s*%s*%s*%s" % (SIGNATURE, iterations, salt.hex(), nonce.hex(), ct.hex(), tag.hex())

  return line, None


def main() -> int:
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s otp_accounts.json.aes [otp_accounts.json.aes ...]\n" % sys.argv[0])

    return 1

  rc = 0

  for path in sys.argv[1:]:
    line, err = extract(path)

    if line is None:
      sys.stderr.write("%s: %s\n" % (path, err))

      rc = 1

      continue

    sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
