#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 47800 from a file encrypted with a passphrase by age (age -p) or by
# another implementation of the age v1 format, binary or ASCII armoured.
#
# The header holds one scrypt stanza: a 16 byte salt, the work factor logN and a body that seals the
# 16 byte file key with ChaCha20-Poly1305 under a key derived with scrypt (N = 2^logN, r = 8, p = 1).
#
# Hash format: $age$*logN*salt*body, the salt and the body in hex.
#
# A file encrypted to public keys (X25519, SSH, plugins) has no scrypt stanza and no passphrase to
# crack.
#

import base64
import binascii
import re
import sys

SIGNATURE = "$age$*"

HEADER_INTRO = b"age-encryption.org/v1"

ARMOR_BEGIN = b"-----BEGIN AGE ENCRYPTED FILE-----"
ARMOR_END   = b"-----END AGE ENCRYPTED FILE-----"

# the header comes first and is small, so this much of the file always holds it

READ_LEN = 1 << 20

LOG_N_MAX = 31


def b64_canonical(value):
  # age writes base64 without padding and refuses any other encoding of the same bytes

  if re.fullmatch(rb"[A-Za-z0-9+/]*", value) is None:
    return None

  try:
    raw = base64.b64decode(value + (b"=" * (-len(value) % 4)), validate=True)
  except (binascii.Error, ValueError):
    return None

  if base64.b64encode(raw).rstrip(b"=") != value:
    return None

  return raw


def dearmor(data):
  lines = data.strip().split(b"\n")

  lines = [line.rstrip(b"\r") for line in lines]

  if lines[0] != ARMOR_BEGIN:
    return None

  b64 = b""

  for line in lines[1:]:
    if line == ARMOR_END:
      break

    b64 += line

  # only the start of a large file was read, so decode the whole groups that are there

  b64 = b64[:len(b64) - (len(b64) % 4)]

  try:
    raw = base64.b64decode(b64, validate=True)
  except (binascii.Error, ValueError):
    return None

  return raw


def stanzas(header):
  lines = header.split(b"\n")

  if lines[0] != HEADER_INTRO:
    return None

  found = []

  i = 1

  while i < len(lines):
    line = lines[i]

    if line.startswith(b"---"):
      return found

    if line.startswith(b"-> ") == False:
      return None

    args = line[3:].split(b" ")

    i += 1

    # the body runs until the first line shorter than 64 characters

    body = b""

    while i < len(lines):
      body += lines[i]

      i += 1

      if len(lines[i - 1]) < 64:
        break

    found.append((args, body))

  # the header did not end within what was read

  return None


def extract(path):
  try:
    with open(path, "rb") as f:
      data = f.read(READ_LEN)
  except OSError as e:
    sys.stderr.write("%s: %s\n" % (path, e))
    return None

  if data.lstrip().startswith(ARMOR_BEGIN) == True:
    data = dearmor(data)

    if data is None:
      sys.stderr.write("%s: bad ASCII armour\n" % path)
      return None

  found = stanzas(data)

  if found is None:
    sys.stderr.write("%s: not an age v1 file\n" % path)
    return None

  scrypt = [args for args, body in found if args[0] == b"scrypt"]

  if len(scrypt) == 0:
    sys.stderr.write("%s: no scrypt stanza, the file is encrypted to a public key and not with a passphrase\n" % path)
    return None

  if len(found) != 1:
    sys.stderr.write("%s: a scrypt stanza has to be the only one in the header\n" % path)
    return None

  args, body = found[0]

  if len(args) != 3:
    sys.stderr.write("%s: the scrypt stanza needs a salt and a work factor\n" % path)
    return None

  salt = b64_canonical(args[1])

  if (salt is None) or (len(salt) != 16):
    sys.stderr.write("%s: the scrypt salt is not 16 bytes of canonical base64\n" % path)
    return None

  if re.fullmatch(rb"[1-9][0-9]{0,1}", args[2]) is None:
    sys.stderr.write("%s: bad scrypt work factor\n" % path)
    return None

  log_n = int(args[2], 10)

  if log_n > LOG_N_MAX:
    sys.stderr.write("%s: scrypt work factor %d is above the %d that mode 47800 takes\n" % (path, log_n, LOG_N_MAX))
    return None

  body_raw = b64_canonical(body)

  if (body_raw is None) or (len(body_raw) != 32):
    sys.stderr.write("%s: the scrypt stanza body is not 32 bytes of canonical base64\n" % path)
    return None

  line = "%s%d*%s*%s" % (SIGNATURE, log_n, salt.hex(), body_raw.hex())

  return line


def main():
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s <file.age> [...]\n" % sys.argv[0])
    return 1

  rc = 0

  for path in sys.argv[1:]:
    line = extract(path)

    if line is None:
      rc = 1
      continue

    print(line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
