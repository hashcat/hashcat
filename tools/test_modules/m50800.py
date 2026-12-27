#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from lib.test_helpers import random_bytes, random_number, split_hash_word, test_iteration_parameters

# Prim'X Zed! container, password check with the SHA256 variant of the PKCS#12 KDF (RFC 7292
# Appendix B, diversifier ID 3). The password is UTF-16BE with a 00 00 terminator, and the container
# stores the first 8 derived bytes. That is less than one SHA256 output, so the KDF ends after its
# first block.
#
#   $zed$version$22$iterations$salt_hex$check_hex

SIGNATURE = "$zed$"

ALGO = "22"

BLOCK = 64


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
    'normal': {'parameters': {'iterations': 200000}},
    'reduced': {'parameters': {'iterations': 1000}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def zed_check(word, salt, iterations):
  # a word that is not UTF-8 has no UTF-16 form

  try:
    pw = word.decode("utf-8").encode("utf-16-be") + b"\x00\x00"
  except UnicodeDecodeError:
    return None

  p_len = ((len(pw) + BLOCK - 1) // BLOCK) * BLOCK

  p = (pw * ((p_len // len(pw)) + 1))[0:p_len]

  dgst = (b"\x03" * BLOCK) + (salt * (BLOCK // len(salt))) + p

  for _ in range(iterations):
    dgst = hashlib.sha256(dgst).digest()

  return dgst[0:8]


def module_generate_hash(word, salt=None, iterations=None):
  iterations = ITERATION_PARAMETERS["iterations"] if iterations is None else int(iterations)

  zed_salt = random_bytes(8)

  check = zed_check(word, zed_salt, iterations)

  if check is None:
    return None

  hash_line = "%s%d$%s$%d$%s$%s" % (SIGNATURE, random_number(1, 2), ALGO, iterations, zed_salt.hex(), check.hex())

  return hash_line


def is_hex16(s):
  out = (len(s) == 16) and all(c in "0123456789abcdefABCDEF" for c in s)

  return out


def module_verify_hash(line):
  res = split_hash_word(line)

  if res is None:
    return None

  hash_in, word = res

  if hash_in.startswith(SIGNATURE) == False:
    return None

  fields = hash_in[len(SIGNATURE):].split("$")

  if len(fields) != 5:
    return None

  version, algo, iterations, salt_hex, check_hex = fields

  if (version in ("1", "2")) == False:
    return None

  if algo != ALGO:
    return None

  # the module takes 1 to 9 digits without a leading zero

  if (iterations.isascii() == False) or (iterations.isdigit() == False):
    return None

  if (len(iterations) > 9) or (iterations[0] == "0"):
    return None

  if (is_hex16(salt_hex) == False) or (is_hex16(check_hex) == False):
    return None

  check = zed_check(word, bytes.fromhex(salt_hex), int(iterations))

  if check != bytes.fromhex(check_hex):
    return None

  return (hash_in, word)
