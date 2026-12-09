#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Write the hash line of a restic repository key for hash-mode 47300.
#
# Every password of a restic repository has a key file of its own under keys/ in the repository.
# The file is plain JSON and carries the scrypt parameters, the salt and the data field: an IV,
# the master key encrypted with AES-256-CTR and a Poly1305-AES MAC over the ciphertext. The MAC
# verifies the password on its own, which is what hash-mode 47300 checks.
#
# The line is the one JtR's restic format reads, so a line works with either tool.

import argparse
import base64
import binascii
import json
import os
import sys

SALT_LEN = 64
IV_LEN   = 16
MAC_LEN  = 16

# restic writes a 128 byte ciphertext. hash-mode 47300 takes anything up to 512 bytes.

CT_LEN_MAX = 512

SCRYPT_N_MAX  = 1 << 31
SCRYPT_RP_MAX = 99999

KEYS_DIR = "keys"


def key_files(path: str) -> list:
  if os.path.exists(path) == False: raise ValueError("no such file or directory")

  if os.path.isfile(path) == True: return [path]

  keys = os.path.join(path, KEYS_DIR)

  if os.path.isdir(keys) == False: raise ValueError("not a key file, and no %s directory in it" % KEYS_DIR)

  names = sorted(os.listdir(keys))

  files = [os.path.join(keys, name) for name in names if os.path.isfile(os.path.join(keys, name)) == True]

  if len(files) == 0: raise ValueError("the %s directory holds no key file" % KEYS_DIR)

  return files


def b64_field(obj: dict, name: str) -> bytes:
  if (name in obj) == False: raise ValueError("the key file has no %s" % name)

  value = obj[name]

  if isinstance(value, str) == False: raise ValueError("%s is not a string" % name)

  try:
    raw = base64.b64decode(value, validate=True)
  except binascii.Error:
    raise ValueError("%s is not base64" % name)

  return raw


def int_field(obj: dict, name: str) -> int:
  if (name in obj) == False: raise ValueError("the key file has no %s" % name)

  value = obj[name]

  if (isinstance(value, int) == False) or (isinstance(value, bool) == True): raise ValueError("%s is not an integer" % name)

  if value < 1: raise ValueError("%s is %d, expected at least 1" % (name, value))

  return value


def hash_line(key: dict) -> str:
  if isinstance(key, dict) == False: raise ValueError("not a restic key file")

  kdf = key.get("kdf")

  if kdf != "scrypt": raise ValueError("kdf %r is not supported, only scrypt is" % kdf)

  n = int_field(key, "N")
  r = int_field(key, "r")
  p = int_field(key, "p")

  # the bounds hash-mode 47300 accepts, so a line is never written that hashcat would refuse

  if n < 2: raise ValueError("N is %d, expected at least 2" % n)

  if n > SCRYPT_N_MAX: raise ValueError("N is %d, larger than hash-mode 47300 takes" % n)

  if (n & (n - 1)) != 0: raise ValueError("N is %d, which is not a power of two" % n)

  if r > SCRYPT_RP_MAX: raise ValueError("r is %d, larger than hash-mode 47300 takes" % r)
  if p > SCRYPT_RP_MAX: raise ValueError("p is %d, larger than hash-mode 47300 takes" % p)

  salt = b64_field(key, "salt")

  if len(salt) != SALT_LEN: raise ValueError("salt is %d bytes, expected %d" % (len(salt), SALT_LEN))

  data = b64_field(key, "data")

  ct_len = len(data) - IV_LEN - MAC_LEN

  if ct_len < 1: raise ValueError("data is %d bytes, too short to hold a key" % len(data))

  if ct_len > CT_LEN_MAX: raise ValueError("data is %d bytes, longer than hash-mode 47300 takes" % len(data))

  line = "$restic$scrypt*%d*%d*%d*%s*%s" % (n, r, p, salt.hex(), data.hex())

  return line


def main() -> int:
  parser = argparse.ArgumentParser(description="Write the hash line of a restic repository key for hash-mode 47300.")

  parser.add_argument("path", nargs="+", help="a key file from keys/ of a restic repository, or the repository directory")

  args = parser.parse_args()

  rc = 0

  for path in args.path:
    try:
      files = key_files(path)
    except ValueError as e:
      sys.stderr.write("%s: %s\n" % (path, e))

      rc = 1

      continue
    except OSError as e:
      sys.stderr.write("%s: %s\n" % (path, e.strerror))

      rc = 1

      continue

    for name in files:
      try:
        with open(name, "rb") as fd:
          key = json.loads(fd.read().decode("utf-8"))

        print(hash_line(key))
      except ValueError as e:
        sys.stderr.write("%s: %s\n" % (name, e))

        rc = 1
      except RecursionError:
        sys.stderr.write("%s: the JSON is nested too deeply\n" % name)

        rc = 1
      except OSError as e:
        sys.stderr.write("%s: %s\n" % (name, e.strerror))

        rc = 1

  return rc


if __name__ == "__main__":
  sys.exit(main())
