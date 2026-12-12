#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import struct

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# Cryptomator masterkey.cryptomator. scrypt derives the 32 byte key encryption key from the UTF-8
# password and the salt, with p fixed at 1. It wraps the vault's 32 byte encryption key and its 32
# byte MAC key with RFC 3394, 40 bytes each. A crack is both unwraps passing the integrity check.
#
#   $cryptomator$*N*r*salt_hex*primaryMasterKey_hex*hmacMasterKey_hex

SIGNATURE = "$cryptomator$*"

SALT_LEN = 8

# what Cryptomator writes, 32 MiB per candidate

SCRYPT_N = 32768
SCRYPT_R = 8

IV = 0xa6a6a6a6a6a6a6a6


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


def derive(word: bytes, salt: bytes, n: int, r: int) -> bytes:
  maxmem = (128 * r * (n + 3)) + (1 << 20)

  kek = hashlib.scrypt(word, salt=salt, n=n, r=r, p=1, dklen=32, maxmem=maxmem)

  return kek


def aes_wrap(kek: bytes, key: bytes) -> bytes:
  aes = AES.new(kek, AES.MODE_ECB)

  n = len(key) // 8

  a = IV
  r = [key[i * 8:(i + 1) * 8] for i in range(n)]

  for j in range(6):
    for i in range(n):
      b = aes.encrypt(struct.pack(">Q", a) + r[i])

      t = (n * j) + i + 1

      a    = struct.unpack(">Q", b[0:8])[0] ^ t
      r[i] = b[8:16]

  wrapped = struct.pack(">Q", a) + b"".join(r)

  return wrapped


def aes_unwrap_ok(kek: bytes, wrapped: bytes) -> bool:
  aes = AES.new(kek, AES.MODE_ECB)

  n = (len(wrapped) // 8) - 1

  a = struct.unpack(">Q", wrapped[0:8])[0]
  r = [wrapped[(i + 1) * 8:(i + 2) * 8] for i in range(n)]

  for j in range(5, -1, -1):
    for i in range(n - 1, -1, -1):
      t = (n * j) + i + 1

      b = aes.decrypt(struct.pack(">Q", a ^ t) + r[i])

      a    = struct.unpack(">Q", b[0:8])[0]
      r[i] = b[8:16]

  ok = (a == IV)

  return ok


def module_generate_hash(word, salt=None, iterations=None, scrypt_n=None):
  n = SCRYPT_N if scrypt_n is None else int(scrypt_n)

  salt_bytes = random_bytes(SALT_LEN)

  kek = derive(word, salt_bytes, n, SCRYPT_R)

  enc = aes_wrap(kek, random_bytes(32))
  mac = aes_wrap(kek, random_bytes(32))

  hash_line = "%s%d*%d*%s*%s*%s" % (SIGNATURE, n, SCRYPT_R, salt_bytes.hex(), enc.hex(), mac.hex())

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
    n    = int(fields[0])
    r    = int(fields[1])
    salt = bytes.fromhex(fields[2])
    enc  = bytes.fromhex(fields[3])
    mac  = bytes.fromhex(fields[4])
  except ValueError:
    return None

  if (len(enc) != 40) or (len(mac) != 40):
    return None

  try:
    kek = derive(word, salt, n, r)
  except (ValueError, MemoryError):
    return None

  if aes_unwrap_ok(kek, enc) == False:
    return None

  if aes_unwrap_ok(kek, mac) == False:
    return None

  return (hash_in, word)
