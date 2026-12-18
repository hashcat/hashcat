#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import struct

from Crypto.Cipher import ChaCha20

from lib.test_helpers import random_bytes, test_iteration_parameters, utf16le

# Inno Setup 6.4 and later. PBKDF2-HMAC-SHA256 over the UTF-16LE password and a 16 byte salt
# gives a 32 byte key. The 24 byte base nonce has its bytes 8 to 11 XORed with 0xff, and
# PasswordTest is a zero 32 bit Integer encrypted with XChaCha20 under that key and nonce, so
# the first four keystream bytes.
#
#   $innosetup$*iterations*salt_hex*nonce_hex*passwordtest_hex

SIGNATURE = "$innosetup$*"

# the compiler default since 6.5.0, 6.4.x used 200000

ITERATIONS = 220000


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
    'reduced': {'parameters': {'iterations': 1000}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def password_test(word: bytes, salt: bytes, rounds: int, nonce: bytes) -> bytes:
  key = hashlib.pbkdf2_hmac("sha256", utf16le(word, "utf-8"), salt, rounds, 32)

  first_slice = struct.unpack_from("<I", nonce, 8)[0] ^ 0xffffffff

  test_nonce = nonce[0:8] + struct.pack("<I", first_slice) + nonce[12:24]

  # pycryptodome takes a 24 byte nonce as XChaCha20

  test = ChaCha20.new(key=key, nonce=test_nonce).encrypt(b"\x00" * 4)

  return test


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  salt_bytes = random_bytes(16)
  nonce      = random_bytes(24)

  test = password_test(word, salt_bytes, rounds, nonce)

  hash_line = "%s%d*%s*%s*%s" % (SIGNATURE, rounds, salt_bytes.hex(), nonce.hex(), test.hex())

  return hash_line


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False:
    return None

  fields = hash_in[len(SIGNATURE):].split("*")

  if len(fields) != 4:
    return None

  try:
    rounds = int(fields[0], 10)
    salt   = bytes.fromhex(fields[1])
    nonce  = bytes.fromhex(fields[2])
    test   = bytes.fromhex(fields[3])
  except ValueError:
    return None

  if (rounds < 1) or (rounds > 0x7fffffff):
    return None

  if (len(salt) != 16) or (len(nonce) != 24) or (len(test) != 4):
    return None

  got = password_test(word, salt, rounds, nonce)

  if got != test:
    return None

  return (hash_in, word)
