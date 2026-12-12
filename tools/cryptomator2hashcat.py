#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 47600 from a Cryptomator vault. Give it the masterkey.cryptomator
# file, or the vault folder that holds it.
#
# masterkey.cryptomator is JSON. scrypt (scryptCostParam N, scryptBlockSize r, p fixed at 1) turns
# the password and scryptSalt into a key that wraps primaryMasterKey and hmacMasterKey with RFC
# 3394. Vaults made by Cryptomator 1.x up to vault format 8 all use this file.
#
# Hash format: $cryptomator$*N*r*salt*primaryMasterKey*hmacMasterKey, the binary fields in hex.
#
# Vaults unlocked through Cryptomator Hub have no masterkey.cryptomator and no password to crack.
#

import base64
import binascii
import json
import os
import sys

SIGNATURE = "$cryptomator$*"

SALT_LEN_MAX = 64


def b64(value):
  # Cryptomator writes padded base64, and some third-party tools leave the padding off

  if isinstance(value, str) == False:
    raise TypeError("not a string")

  raw = base64.b64decode(value + ("=" * (-len(value) % 4)), validate=True)

  return raw


def integer(value):
  # Cryptomator reads these fields into Java ints, which take a whole number written as an
  # integer, a float or a string, but not a boolean

  if isinstance(value, bool) == True:
    return None

  if isinstance(value, int) == True:
    return value

  if isinstance(value, float) == True:
    if value.is_integer() == False:
      return None

    v = int(value)

    return v

  if isinstance(value, str) == True:
    try:
      v = int(value, 10)
    except ValueError:
      return None

    return v

  return None


def extract(path):
  if os.path.isdir(path) == True:
    path = os.path.join(path, "masterkey.cryptomator")

  try:
    with open(path, "rb") as f:
      data = f.read()
  except OSError as e:
    sys.stderr.write("%s: %s\n" % (path, e))
    return None

  try:
    mk = json.loads(data)
  except (ValueError, UnicodeDecodeError, RecursionError) as e:
    sys.stderr.write("%s: not JSON: %s\n" % (path, e))
    return None

  if isinstance(mk, dict) == False:
    sys.stderr.write("%s: not a masterkey.cryptomator file\n" % path)
    return None

  for field in ("scryptSalt", "scryptCostParam", "scryptBlockSize", "primaryMasterKey", "hmacMasterKey"):
    if (field in mk) == False:
      sys.stderr.write("%s: no %s field, not a masterkey.cryptomator file\n" % (path, field))
      return None

  n = integer(mk["scryptCostParam"])
  r = integer(mk["scryptBlockSize"])

  if (n is None) or (r is None):
    sys.stderr.write("%s: scryptCostParam and scryptBlockSize have to be whole numbers\n" % path)
    return None

  # the limits of the mode: N a power of two that fits 32 bits, and r of at most five digits

  if (n < 2) or (n > 0x80000000) or ((n & (n - 1)) != 0) or (r < 1) or (r > 99999):
    sys.stderr.write("%s: scrypt N %d and r %d are not valid for mode 47600\n" % (path, n, r))
    return None

  try:
    salt = b64(mk["scryptSalt"])
    enc  = b64(mk["primaryMasterKey"])
    mac  = b64(mk["hmacMasterKey"])
  except (binascii.Error, TypeError, ValueError) as e:
    sys.stderr.write("%s: bad base64: %s\n" % (path, e))
    return None

  if (len(salt) < 1) or (len(salt) > SALT_LEN_MAX):
    sys.stderr.write("%s: a salt of %d bytes, mode 47600 takes 1 to %d\n" % (path, len(salt), SALT_LEN_MAX))
    return None

  if (len(enc) != 40) or (len(mac) != 40):
    sys.stderr.write("%s: the wrapped keys are not 40 bytes each\n" % path)
    return None

  line = "%s%d*%d*%s*%s*%s" % (SIGNATURE, n, r, salt.hex(), enc.hex(), mac.hex())

  return line


def main():
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s <masterkey.cryptomator or vault folder> [...]\n" % sys.argv[0])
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
