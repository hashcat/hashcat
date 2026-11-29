#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import hashlib

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, runtime_iterations


# Terra Station wallet, legacy export. Same scheme as 29600 (PBKDF2-HMAC-SHA1 100 rounds,
# AES-256-CBC, salt and iv in front of the base64 ciphertext), but the plaintext is the raw
# 32-byte private key followed by a full 0x10 padding block, so the ciphertext is 48 bytes
# (64 base64 characters, no padding) instead of 80.

def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [16, 16],
      },
      'optimized': None,
      'combined_length': None,
    },
    'runtime': {'limit': 2},
    'normal': {'parameters': {'iterations': 100}},
  }


ITERATION_DEFAULTS = module_test_properties()['normal']['parameters']
ITERATIONS = runtime_iterations(ITERATION_DEFAULTS['iterations'], initial=1)


def module_generate_hash(word, salt, iv=None, data=None):
  salt_bin = salt.encode("latin-1") if isinstance(salt, str) else salt

  key = hashlib.pbkdf2_hmac("sha1", word, salt_bin, ITERATIONS, 32)

  if iv is None:
    iv = random_bytes(16)

  if data is None:
    data = random_bytes(32) + b"\x10" * 16
  else:
    data = AES.new(key, AES.MODE_CBC, iv).decrypt(data)

    if data[32:48] != b"\x10" * 16:
      data = b"\x00" * 48

  encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(data)

  return "%s%s%s" % (salt_bin.hex(), iv.hex(), base64.b64encode(encrypted).decode("ascii"))


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 0:
    return None

  hash_in, word = line[:idx].decode(errors="replace"), line[idx + 1:]

  if len(hash_in) != 32 + 32 + 64:
    return None

  salt, iv, data = hash_in[0:32], hash_in[32:64], hash_in[64:128]

  try:
    salt = bytes.fromhex(salt)
    iv = bytes.fromhex(iv)
    data = base64.b64decode(data)
  except (ValueError, base64.binascii.Error):
    return None

  if len(data) != 48:
    return None

  return (module_generate_hash(word, salt, iv, data), word)
