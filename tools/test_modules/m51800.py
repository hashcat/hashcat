#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import AES, CAST

from lib.pytwofish import Twofish
from lib.test_helpers import random_bytes, random_number, test_iteration_parameters

# PGP Virtual Disk (.pgd). The derived key encrypts its own first block and the disk stores the result.
#
#   $pgpdisk$0*algorithm*iterations*salt*check
#
# This is the line of pgpdisk2john.py. The algorithm is 3 for CAST5, 4 for Twofish and 5 for AES-256.
# 6 and 7 are the EME and EME2 modes of AES-256, with the same check. CAST5 takes the first 8 bytes of
# the salt only, and its check has 8 bytes, filled up with zeros.

SIGNATURE = "$pgpdisk$"

ALG_CAST5   = 3
ALG_TWOFISH = 4
ALG_EME2    = 7

ITER_MAX = 65535


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
      'association_parameters': [{"algorithm": 3}, {"algorithm": (4, 7)}],
    },
    'normal': {
      'parameters': {'iterations': 16000},
    },
    'reduced': {
      'parameters': {'iterations': 1000},
    },
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def derive(word: bytes, salt: bytes, iterations: int, size: int) -> bytes:
  key = b""

  while len(key) < size:
    part = min(size - len(key), 20)

    unit = hashlib.sha1(key + word).digest()[0:part]

    ctx = hashlib.sha1(salt)

    for i in range(iterations): ctx.update(unit + bytes([i & 0xff]))

    key += ctx.digest()[0:part]

  return key


def compute(algorithm: int, word: bytes, salt: bytes, iterations: int) -> bytes:
  if algorithm == ALG_CAST5:
    key = derive(word, salt[0:8], iterations, 16)

    check = CAST.new(key, CAST.MODE_ECB).encrypt(key[0:8]) + bytes(8)

    return check

  key = derive(word, salt, iterations, 32)

  if algorithm == ALG_TWOFISH:
    check = Twofish(key).encrypt(key[0:16])
  else:
    check = AES.new(key, AES.MODE_ECB).encrypt(key[0:16])

  return check


def module_generate_hash(word, salt=None, iterations=None, algorithm=None):
  if iterations is None:
    iterations = ITERATION_PARAMETERS["iterations"]

  # CAST5 has no second loop, and an association attack refuses hashes with and without one together.
  # association_parameters keeps them apart there.

  if algorithm is None:
    algorithm = random_number(ALG_CAST5, ALG_EME2)

  disk_salt = random_bytes(16)

  check = compute(algorithm, word, disk_salt, iterations)

  hash_out = "%s0*%d*%d*%s*%s" % (SIGNATURE, algorithm, iterations, disk_salt.hex(), check.hex())

  return hash_out


def is_hex(s: str) -> bool:
  out = (len(s) == 32) and all(c in "0123456789abcdefABCDEF" for c in s)

  return out


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False:
    return None

  fields = hash_in[len(SIGNATURE):].split("*")

  if len(fields) != 5:
    return None

  if (fields[0] != "0") or ((fields[1] in ("3", "4", "5", "6", "7")) == False):
    return None

  # the module takes digits only and no leading zero

  if (fields[2].isascii() == False) or (fields[2].isdigit() == False) or (fields[2][0] == "0") or (len(fields[2]) > 5):
    return None

  if (is_hex(fields[3]) == False) or (is_hex(fields[4]) == False):
    return None

  algorithm  = int(fields[1])
  iterations = int(fields[2])

  if iterations > ITER_MAX:
    return None

  if compute(algorithm, word, bytes.fromhex(fields[3]), iterations) != bytes.fromhex(fields[4]):
    return None

  return (hash_in, word)
