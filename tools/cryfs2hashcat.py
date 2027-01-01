#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 51500 from a CryFS config file. That is the file cryfs.config in the
# folder with the encrypted blocks, or a file the user named with --config. A folder is accepted
# too, then its cryfs.config is read.
#
# The file starts with a header string, "cryfs.config;1;scrypt" or the older "cryfs.config;0;scrypt",
# and the scrypt parameters. The rest is AES-256-GCM: a 16 byte nonce, the ciphertext and the tag.
# The plaintext starts with a 4 byte size and the string "cryfs.config.inner;0". The hash carries the
# ciphertext of the first 16 characters of that string and nothing else of the config, so it does not
# give away the key of the file system to someone who cracks it.
#
# Hash format: $cryfs$*N*r*p*salt*nonce*ciphertext, the last three in hex.
#

import os
import struct
import sys

SIGNATURE = "$cryfs$*"

CONFIG_NAME = "cryfs.config"

HEADER_ANY = b"cryfs.config;"
HEADER_V0  = b"cryfs.config;0;scrypt\x00"
HEADER_V1  = b"cryfs.config;1;scrypt\x00"

# a config is about 1150 bytes, so this is far more than any real one

READ_LEN = 1 << 20

SCRYPT_N_MAX = 1 << 31

# the module reads r and p with six digits each

SCRYPT_RP_MAX = 999999

SALT_LEN  = 32
NONCE_LEN = 16
TAG_LEN   = 16
SIZE_LEN  = 4
CT_LEN    = 16

# CryFS pads the plaintext to this size

PLAIN_LEN = 1024


def parse(data):
  # version 1 puts a length before the whole block of scrypt parameters, version 0 before the salt

  if data.startswith(HEADER_V1) == True:
    pos = len(HEADER_V1)

    if len(data) < (pos + 8 + 16):
      return None, None, "the file ends inside the scrypt parameters"

    kdf_len, n, r, p = struct.unpack_from("<QQII", data, pos)

    if kdf_len < 16:
      return None, None, "the block of scrypt parameters is too short"

    salt_len = kdf_len - 16
  elif data.startswith(HEADER_V0) == True:
    pos = len(HEADER_V0)

    if len(data) < (pos + 16 + 8):
      return None, None, "the file ends inside the scrypt parameters"

    n, r, p, salt_len = struct.unpack_from("<QIIQ", data, pos)
  elif data.startswith(HEADER_ANY) == True:
    return None, None, "unsupported CryFS config version, only scrypt configs of version 0 and 1 are known"
  else:
    return None, None, "not a CryFS config file"

  pos += 24

  if (n < 2) or (n > SCRYPT_N_MAX) or ((n & (n - 1)) != 0):
    return None, None, "scrypt N %d is not a power of two from 2 to 2^31" % n

  if (r < 1) or (r > SCRYPT_RP_MAX) or (p < 1) or (p > SCRYPT_RP_MAX):
    return None, None, "scrypt r %d or p %d is out of range" % (r, p)

  if salt_len != SALT_LEN:
    return None, None, "the salt has %d bytes, CryFS writes %d" % (salt_len, SALT_LEN)

  salt = data[pos:pos + SALT_LEN]

  pos += SALT_LEN

  sealed = data[pos:]

  if len(sealed) < (NONCE_LEN + SIZE_LEN + CT_LEN):
    return None, None, "the file ends before the encrypted config"

  note = None

  if len(sealed) != (NONCE_LEN + PLAIN_LEN + TAG_LEN):
    note = "the encrypted config has %d bytes and not %d, so the file is damaged. The hash only needs its start." % (len(sealed), NONCE_LEN + PLAIN_LEN + TAG_LEN)

  nonce = sealed[:NONCE_LEN]

  pos = NONCE_LEN + SIZE_LEN

  ct = sealed[pos:pos + CT_LEN]

  line = "%s%d*%d*%d*%s*%s*%s" % (SIGNATURE, n, r, p, salt.hex(), nonce.hex(), ct.hex())

  return line, note, None


def extract(path):
  if os.path.isdir(path) == True:
    path = os.path.join(path, CONFIG_NAME)

    if os.path.exists(path) == False:
      return None, None, "the folder has no %s" % CONFIG_NAME

  try:
    with open(path, "rb") as f:
      data = f.read(READ_LEN + 1)
  except (OSError, ValueError) as e:
    return None, None, "cannot read: %s" % e

  if len(data) > READ_LEN:
    return None, None, "larger than any CryFS config file"

  return parse(data)


def main():
  args = sys.argv[1:]

  if (len(args) > 0) and (args[0] == "--"):
    args = args[1:]
  elif (len(args) > 0) and (args[0] in ("-h", "--help")):
    args = []

  if len(args) == 0:
    print("usage: %s [--] <cryfs.config or its folder> [...]" % sys.argv[0], file=sys.stderr)

    return 1

  rc = 0

  for path in args:
    name = ascii(path)

    line, note, err = extract(path)

    if line is None:
      print("%s: %s" % (name, err), file=sys.stderr)

      rc = 1

      continue

    if note is not None:
      print("%s: %s" % (name, note), file=sys.stderr)

    print(line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
