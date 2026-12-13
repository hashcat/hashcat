#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import ChaCha20_Poly1305

from lib.test_helpers import random_bytes, test_iteration_parameters

# age, passphrase recipient. scrypt with N = 2^logN, r = 8 and p = 1 derives the wrap key from the
# password and the label "age-encryption.org/v1/scrypt" followed by the 16 byte salt. The stanza
# body is the 16 byte file key sealed with ChaCha20-Poly1305 under that key, an all-zero nonce and
# no associated data.
#
#   $age$*logN*salt_hex*body_hex

SIGNATURE = "$age$*"

LABEL = b"age-encryption.org/v1/scrypt"

# what age -p writes, 256 MiB per candidate

LOG_N = 18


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


def derive(word: bytes, salt: bytes, log_n: int) -> bytes:
  n = 1 << log_n

  maxmem = (128 * 8 * (n + 3)) + (1 << 20)

  key = hashlib.scrypt(word, salt=LABEL + salt, n=n, r=8, p=1, dklen=32, maxmem=maxmem)

  return key


def module_generate_hash(word, salt=None, iterations=None, scrypt_n=None):
  work = LOG_N if scrypt_n is None else int(scrypt_n).bit_length() - 1

  salt_bytes = random_bytes(16)

  key = derive(word, salt_bytes, work)

  aead = ChaCha20_Poly1305.new(key=key, nonce=bytes(12))

  ct, tag = aead.encrypt_and_digest(random_bytes(16))

  hash_line = "%s%d*%s*%s" % (SIGNATURE, work, salt_bytes.hex(), (ct + tag).hex())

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

  if len(fields) != 3:
    return None

  try:
    log_n = int(fields[0], 10)
    salt  = bytes.fromhex(fields[1])
    body  = bytes.fromhex(fields[2])
  except ValueError:
    return None

  if (log_n < 1) or (log_n > 31):
    return None

  if (len(salt) != 16) or (len(body) != 32):
    return None

  try:
    key = derive(word, salt, log_n)
  except (ValueError, MemoryError):
    return None

  aead = ChaCha20_Poly1305.new(key=key, nonce=bytes(12))

  try:
    aead.decrypt_and_verify(body[:16], body[16:])
  except ValueError:
    return None

  return (hash_in, word)
