#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 48600 from a Matrix room key export, the file Element writes with
# "Export E2E room keys" (element-keys.txt) and other clients write the same way.
#
# The file is base64 between -----BEGIN MEGOLM SESSION DATA----- and -----END MEGOLM SESSION
# DATA-----. Decoded, it is the version byte 1, a 16 byte salt, a 16 byte IV, the PBKDF2 rounds
# as a big-endian 32 bit integer, the AES-256-CTR ciphertext and a 32 byte HMAC-SHA256 over all
# of the bytes in front of it.
#
# Hash format: $megolm$*rounds*salt*iv*ciphertext*mac, the last four in hex.
#

import base64
import binascii
import re
import struct
import sys

from typing import List, Optional, Tuple

SIGNATURE = "$megolm$*"

BEGIN = "-----BEGIN MEGOLM SESSION DATA-----"
END   = "-----END MEGOLM SESSION DATA-----"

HEADER_LEN = 1 + 16 + 16 + 4
MAC_LEN    = 32

# what the module takes. An empty export is the two bytes [].

CT_LEN_MIN = 2
CT_LEN_MAX = 4194304

# base64 grows the data by a third, the rest is room for line breaks and the armor

READ_LEN = (2 * (HEADER_LEN + CT_LEN_MAX + MAC_LEN)) + 65536

B64_LINE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def b64decode(text: str) -> bytes:
  data = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)

  return data


def unarmor(lines: List[str]) -> Tuple[Optional[bytes], Optional[str]]:
  parts = []

  for l in lines:
    l = l.strip()

    if len(l) == 0:
      continue

    if B64_LINE.match(l) is None:
      return None, "a line between the armor lines is not base64"

    parts.append(l)

  if len(parts) == 0:
    return None, "nothing between the armor lines"

  # Element and Element iOS encode each line on its own, so padding can end any line there

  try:
    if "=" in "".join(parts[:-1]):
      data = b"".join(b64decode(p.rstrip("=")) for p in parts)
    else:
      data = b64decode("".join(parts).rstrip("="))
  except (binascii.Error, ValueError):
    return None, "the base64 does not decode"

  return data, None


def to_line(data: bytes) -> Tuple[Optional[str], Optional[str]]:
  if len(data) < (HEADER_LEN + CT_LEN_MIN + MAC_LEN):
    return None, "too short for a key export"

  if data[0] != 1:
    return None, "export format version %d, only version 1 exists" % data[0]

  salt   = data[1:17]
  iv     = data[17:33]
  rounds = struct.unpack(">I", data[33:37])[0]
  ct     = data[HEADER_LEN:-MAC_LEN]
  mac    = data[-MAC_LEN:]

  if rounds == 0:
    return None, "PBKDF2 rounds of 0"

  if len(ct) > CT_LEN_MAX:
    return None, "%d bytes of ciphertext, more than the %d the mode takes (about 7000 room keys)" % (len(ct), CT_LEN_MAX)

  line = "%s%d*%s*%s*%s*%s" % (SIGNATURE, rounds, salt.hex(), iv.hex(), ct.hex(), mac.hex())

  return line, None


def extract(path: str) -> Tuple[List[str], List[str]]:
  try:
    with open(path, "rb") as f:
      raw = f.read(READ_LEN + 1)
  except OSError as e:
    return [], ["cannot read: %s" % e.strerror]

  if len(raw) > READ_LEN:
    return [], ["file larger than %d bytes, the most this reads. That is room for an armored export at the mode's limit of %d bytes of ciphertext." % (READ_LEN, CT_LEN_MAX)]

  if raw.startswith(b"\xef\xbb\xbf"):
    raw = raw[3:]

  stripped = raw.lstrip()

  if stripped.startswith(b"[") or stripped.startswith(b"{"):
    return [], ["JSON, not an encrypted key export (unencrypted room keys, or account data such as a secret storage key, which is mode 48200)"]

  try:
    text = raw.decode("ascii")
  except UnicodeDecodeError:
    return [], ["not an ASCII armored key export"]

  lines = text.replace("\r", "").split("\n")

  # a bad block is reported on its own, the good blocks of the file are still printed

  res  = []
  errs = []

  block = 0

  pos = 0

  while pos < len(lines):
    if lines[pos].strip() != BEGIN:
      pos += 1

      continue

    block += 1

    end = pos + 1

    while (end < len(lines)) and (lines[end].strip() != END):
      end += 1

    if end == len(lines):
      errs.append("block %d: no END line after the BEGIN MEGOLM SESSION DATA line" % block)

      break

    data, err = unarmor(lines[pos + 1:end])

    pos = end + 1

    if data is None:
      errs.append("block %d: %s" % (block, err))

      continue

    line, err = to_line(data)

    if line is None:
      errs.append("block %d: %s" % (block, err))

      continue

    res.append(line)

  if block == 0:
    errs.append("no -----BEGIN MEGOLM SESSION DATA----- line")

  return res, errs


def main() -> int:
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s element-keys.txt [element-keys.txt ...]\n" % sys.argv[0])

    return 1

  rc = 0

  for path in sys.argv[1:]:
    lines, errs = extract(path)

    for line in lines:
      sys.stdout.write("%s\n" % line)

    for err in errs:
      sys.stderr.write("%s: %s\n" % (path, err))

      rc = 1

  return rc


if __name__ == "__main__":
  sys.exit(main())
