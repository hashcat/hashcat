#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import binascii
import hashlib
import json

from Crypto.Cipher import AES
from Crypto.Hash import Poly1305

from lib.test_helpers import random_bytes, test_iteration_parameters

# restic repository key file. scrypt derives 64 bytes from the password and the 64 byte salt. The
# first 32 are the AES-256-CTR key, the next 16 the AES-128 key K and the last 16 the Poly1305 key
# R of the Poly1305-AES MAC. The data field of the key file is IV || ciphertext || MAC, where the
# ciphertext is the master key JSON and the MAC covers the ciphertext only. A crack is the MAC
# matching. The line is the one JtR's restic format reads:
#
#   $restic$scrypt*N*r*p*salt_hex*data_hex

SIGNATURE = "$restic$scrypt"

SALT_LEN = 64
IV_LEN   = 16
MAC_LEN  = 16

# restic calibrates N for 60 MiB with r fixed at 8, which gives N=32768, and raises p only to fill
# its time budget. p=1 is what a slow host keeps.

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

  key = hashlib.scrypt(word, salt=salt, n=n, r=r, p=p, dklen=64, maxmem=maxmem)

  return key


def mac(key: bytes, iv: bytes, ct: bytes) -> bytes:
  # pycryptodome's Poly1305-AES takes the AES key first and r second, the order restic stores them

  tag = Poly1305.new(key=key[32:64], cipher=AES, nonce=iv, data=ct).digest()

  return tag


def master_key_json() -> bytes:
  # what restic's crypto.Key marshals to: 128 bytes, since every field has a fixed length

  mk = {
    "mac": {
      "k": base64.b64encode(random_bytes(16)).decode(),
      "r": base64.b64encode(random_bytes(16)).decode(),
    },
    "encrypt": base64.b64encode(random_bytes(32)).decode(),
  }

  pt = json.dumps(mk, separators=(",", ":")).encode()

  return pt


def module_generate_hash(word, salt=None, iterations=None, n=None, r=SCRYPT_R, p=SCRYPT_P, scrypt_n=None):
  if n is None:
    n = SCRYPT_N if scrypt_n is None else scrypt_n

  n = int(n)

  salt_bytes = random_bytes(SALT_LEN)

  # restic refuses an all zero nonce

  iv = random_bytes(IV_LEN)

  if iv == bytes(IV_LEN):
    iv = b"\x01" + iv[1:]

  key = derive(word, salt_bytes, n, r, p)

  ct = AES.new(key[0:32], AES.MODE_CTR, nonce=b"", initial_value=iv).encrypt(master_key_json())

  data = iv + ct + mac(key, iv, ct)

  return "%s*%d*%d*%d*%s*%s" % (SIGNATURE, n, r, p, salt_bytes.hex(), data.hex())


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  fields = hash_in.split("*")

  if (len(fields) != 6) or (fields[0] != SIGNATURE):
    return None

  try:
    n, r, p = int(fields[1]), int(fields[2]), int(fields[3])
    salt = bytes.fromhex(fields[4])
    data = bytes.fromhex(fields[5])
  except ValueError:
    return None

  if len(salt) != SALT_LEN:
    return None

  if len(data) <= (IV_LEN + MAC_LEN):
    return None

  iv  = data[:IV_LEN]
  ct  = data[IV_LEN:-MAC_LEN]
  tag = data[-MAC_LEN:]

  try:
    key = derive(word, salt, n, r, p)
  except (ValueError, MemoryError):
    return None

  if mac(key, iv, ct) != tag:
    return None

  return (hash_in, word)
