#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# 2FAS Authenticator backup. PBKDF2-HMAC-SHA256 over the password and the backup's salt gives a 32
# byte key. The backup seals a fixed reference string with AES-256-GCM, a 12 byte nonce and no
# associated data. The Android app writes a 256 byte salt, the iOS app a 32 byte one.
#
#   $2fas$*iterations*salt_hex*nonce_hex*ciphertext_hex*tag_hex

SIGNATURE = "$2fas$*"

ITERATIONS = 10000

SALT_LEN = 256

REFERENCE_LEN = 256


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


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  salt_bytes = random_bytes(SALT_LEN)
  nonce      = random_bytes(12)

  key = hashlib.pbkdf2_hmac("sha256", word, salt_bytes, rounds, 32)

  aead = AES.new(key, AES.MODE_GCM, nonce=nonce)

  ct, tag = aead.encrypt_and_digest(random_bytes(REFERENCE_LEN))

  hash_line = "%s%d*%s*%s*%s*%s" % (SIGNATURE, rounds, salt_bytes.hex(), nonce.hex(), ct.hex(), tag.hex())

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

  if len(fields) != 5:
    return None

  try:
    rounds = int(fields[0], 10)
    salt   = bytes.fromhex(fields[1])
    nonce  = bytes.fromhex(fields[2])
    ct     = bytes.fromhex(fields[3])
    tag    = bytes.fromhex(fields[4])
  except ValueError:
    return None

  if rounds < 1:
    return None

  if (len(salt) < 1) or (len(salt) > 256):
    return None

  if (len(nonce) != 12) or (len(ct) < 1) or (len(ct) > 4096) or (len(tag) != 16):
    return None

  key = hashlib.pbkdf2_hmac("sha256", word, salt, rounds, 32)

  aead = AES.new(key, AES.MODE_GCM, nonce=nonce)

  try:
    aead.decrypt_and_verify(ct, tag)
  except ValueError:
    return None

  return (hash_in, word)
