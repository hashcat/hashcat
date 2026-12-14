#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# Aegis Authenticator vault, password slot. scrypt with the slot's N, r and p over the UTF-8
# password and the 32 byte salt gives the slot key. The slot key wraps the 32 byte master key with
# AES-256-GCM, a 12 byte nonce and no associated data.
#
#   $aegis$*N*r*p*salt_hex*nonce_hex*key_hex*tag_hex

SIGNATURE = "$aegis$*"

# what Aegis writes, 32 MiB per candidate

SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1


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


def derive(word: bytes, salt: bytes, n: int, r: int, p: int) -> bytes:
  maxmem = (128 * r * (n + p + 2)) + (1 << 20)

  key = hashlib.scrypt(word, salt=salt, n=n, r=r, p=p, dklen=32, maxmem=maxmem)

  return key


def module_generate_hash(word, salt=None, iterations=None, scrypt_n=None):
  n = SCRYPT_N if scrypt_n is None else int(scrypt_n)

  salt_bytes = random_bytes(32)
  nonce      = random_bytes(12)

  key = derive(word, salt_bytes, n, SCRYPT_R, SCRYPT_P)

  aead = AES.new(key, AES.MODE_GCM, nonce=nonce)

  ct, tag = aead.encrypt_and_digest(random_bytes(32))

  hash_line = "%s%d*%d*%d*%s*%s*%s*%s" % (SIGNATURE, n, SCRYPT_R, SCRYPT_P, salt_bytes.hex(), nonce.hex(), ct.hex(), tag.hex())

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

  if len(fields) != 7:
    return None

  try:
    n     = int(fields[0], 10)
    r     = int(fields[1], 10)
    p     = int(fields[2], 10)
    salt  = bytes.fromhex(fields[3])
    nonce = bytes.fromhex(fields[4])
    ct    = bytes.fromhex(fields[5])
    tag   = bytes.fromhex(fields[6])
  except ValueError:
    return None

  if (n < 2) or ((n & (n - 1)) != 0):
    return None

  if (r < 1) or (p < 1):
    return None

  if (len(salt) != 32) or (len(nonce) != 12) or (len(ct) != 32) or (len(tag) != 16):
    return None

  try:
    key = derive(word, salt, n, r, p)
  except (ValueError, MemoryError):
    return None

  aead = AES.new(key, AES.MODE_GCM, nonce=nonce)

  try:
    aead.decrypt_and_verify(ct, tag)
  except ValueError:
    return None

  return (hash_in, word)
