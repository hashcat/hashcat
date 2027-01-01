#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# CryFS config file. scrypt over the password and the 32 byte salt gives the AES-256-GCM key of the
# outer config, with a 16 byte nonce and no associated data. The plaintext is a 4 byte size, the
# string "cryfs.config.inner;0", the name of the inner cipher, the inner ciphertext and padding.
#
#   $cryfs$*N*r*p*salt_hex*nonce_hex*ct_hex
#
# The last field is bytes 4 to 19 of the ciphertext, where the plaintext is known.

SIGNATURE = "$cryfs$*"

INNER_HEADER = b"cryfs.config.inner;0\x00"

SIZE_LEN = 4
CT_LEN   = 16

# what CryFS 1.0 writes, 512 MiB per candidate

SCRYPT_N = 1048576
SCRYPT_R = 4
SCRYPT_P = 8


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
  nonce      = random_bytes(16)

  key = derive(word, salt_bytes, n, SCRYPT_R, SCRYPT_P)

  inner = INNER_HEADER + b"xchacha20-poly1305\x00" + random_bytes(500)
  plain = len(inner).to_bytes(SIZE_LEN, "little") + inner

  ct = AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt(plain)

  hash_line = "%s%d*%d*%d*%s*%s*%s" % (SIGNATURE, n, SCRYPT_R, SCRYPT_P, salt_bytes.hex(), nonce.hex(), ct[SIZE_LEN:SIZE_LEN + CT_LEN].hex())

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
    n     = int(fields[0], 10)
    r     = int(fields[1], 10)
    p     = int(fields[2], 10)
    salt  = bytes.fromhex(fields[3])
    nonce = bytes.fromhex(fields[4])
    ct    = bytes.fromhex(fields[5])
  except ValueError:
    return None

  if (n < 2) or ((n & (n - 1)) != 0):
    return None

  if (r < 1) or (p < 1):
    return None

  if (len(salt) != 32) or (len(nonce) != 16) or (len(ct) != CT_LEN):
    return None

  try:
    key = derive(word, salt, n, r, p)
  except (ValueError, OverflowError, MemoryError):
    return None

  plain = AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt(bytes(SIZE_LEN) + ct)

  if plain[SIZE_LEN:] != INNER_HEADER[:CT_LEN]:
    return None

  return (hash_in, word)
