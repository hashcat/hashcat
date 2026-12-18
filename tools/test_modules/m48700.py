#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# Joplin end-to-end encryption master key, encryption method 8 (KeyV1). PBKDF2-HMAC-SHA512 over the
# UTF-8 password and a 32 byte salt gives a 32 byte key. The master key, 256 random bytes, is sealed
# with AES-256-GCM, a 12 byte nonce and no associated data.
#
#   $joplin$*8*iterations*salt_hex*nonce_hex*ciphertext_hex*tag_hex

SIGNATURE = "$joplin$*"

METHOD_KEYV1 = 8

ITERATIONS = 220000

MASTER_KEY_LEN = 256

CT_LEN_MAX = 1024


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

  salt_bytes = random_bytes(32)
  nonce      = random_bytes(12)

  key = hashlib.pbkdf2_hmac("sha512", word, salt_bytes, rounds, 32)

  aead = AES.new(key, AES.MODE_GCM, nonce=nonce)

  ct, tag = aead.encrypt_and_digest(random_bytes(MASTER_KEY_LEN))

  hash_line = "%s%d*%d*%s*%s*%s*%s" % (SIGNATURE, METHOD_KEYV1, rounds, salt_bytes.hex(), nonce.hex(), ct.hex(), tag.hex())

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

  if len(fields) != 6:
    return None

  try:
    method = int(fields[0], 10)
    rounds = int(fields[1], 10)
    salt   = bytes.fromhex(fields[2])
    nonce  = bytes.fromhex(fields[3])
    ct     = bytes.fromhex(fields[4])
    tag    = bytes.fromhex(fields[5])
  except ValueError:
    return None

  if method != METHOD_KEYV1:
    return None

  if rounds < 1:
    return None

  if (len(salt) != 32) or (len(nonce) != 12) or (len(tag) != 16):
    return None

  if (len(ct) < 1) or (len(ct) > CT_LEN_MAX):
    return None

  key = hashlib.pbkdf2_hmac("sha512", word, salt, rounds, 32)

  aead = AES.new(key, AES.MODE_GCM, nonce=nonce)

  try:
    aead.decrypt_and_verify(ct, tag)
  except ValueError:
    return None

  return (hash_in, word)
