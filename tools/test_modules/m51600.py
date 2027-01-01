#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from lib.test_helpers import random_bytes, random_number, test_iteration_parameters

# Keplr wallet, keyring of the older releases with kdf "scrypt". scrypt over the UTF-8 password and
# the 32 byte salt gives a 32 byte key. The second half of the key opens the MAC: SHA-256
# (key[16:32] . ciphertext).
#
#   $keplr$scrypt*N*r*p*salt_hex*ciphertext_hex*mac_hex

SIGNATURE = "$keplr$scrypt*"

# what Keplr writes, 128 MiB per candidate

SCRYPT_N = 131072
SCRYPT_R = 8
SCRYPT_P = 1

DATA_MAX = 4096


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
    },
    'reduced': {'parameters': {'scrypt_n': 1024}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def number(data: str) -> int:
  # digits only and no leading zero, as the module wants it

  if (data.isascii() == False) or (data.isdigit() == False) or (data[0] == "0") or (len(data) > 10):
    raise ValueError("not a number the module takes")

  value = int(data, 10)

  return value


def unhex(data: str) -> bytes:
  if all(c in "0123456789abcdefABCDEF" for c in data) == False:
    raise ValueError("not hex")

  out = bytes.fromhex(data)

  return out


def key_mac(key: bytes, data: bytes) -> bytes:
  mac = hashlib.sha256(key[16:32] + data).digest()

  return mac


def derive(word: bytes, salt: bytes, n: int, r: int, p: int) -> bytes:
  maxmem = (128 * r * (n + p + 2)) + (1 << 20)

  key = hashlib.scrypt(word, salt=salt, n=n, r=r, p=p, dklen=32, maxmem=maxmem)

  return key


def module_generate_hash(word, salt=None, iterations=None, scrypt_n=None):
  n = SCRYPT_N if scrypt_n is None else int(scrypt_n)

  salt_bytes = random_bytes(32)

  # a private key has 64 bytes, a mnemonic of 12 to 24 words up to 215

  data = random_bytes(random_number(50, 215))

  key = derive(word, salt_bytes, n, SCRYPT_R, SCRYPT_P)

  return "%s%d*%d*%d*%s*%s*%s" % (SIGNATURE, n, SCRYPT_R, SCRYPT_P, salt_bytes.hex(), data.hex(), key_mac(key, data).hex())


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False:
    return None

  fields = hash_in[len(SIGNATURE):].split("*")

  if len(fields) != 6:
    return None

  if (len(fields[1]) > 6) or (len(fields[2]) > 6):
    return None

  try:
    n    = number(fields[0])
    r    = number(fields[1])
    p    = number(fields[2])
    salt = unhex(fields[3])
    data = unhex(fields[4])
    mac  = unhex(fields[5])
  except (ValueError, IndexError):
    return None

  if (n < 2) or (n > 0x80000000) or ((n & (n - 1)) != 0):
    return None

  if (len(salt) != 32) or (len(data) < 1) or (len(data) > DATA_MAX) or (len(mac) != 32):
    return None

  try:
    key = derive(word, salt, n, r, p)
  except (ValueError, MemoryError):
    return None

  if key_mac(key, data) != mac:
    return None

  return (hash_in, word)
