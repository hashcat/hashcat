#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import binascii
import hashlib
import hmac
import os
import re

from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import AES

from lib.test_helpers import random_number, split_hash_word, test_iteration_parameters

# Bitwarden PIN, legacy EncString with an Argon2id account. The PIN key is Argon2id v1.3 of the PIN,
# salted with the SHA-256 of the e-mail address as stored, m given in MiB. It is stretched by
# HKDF-Expand without an extract step. The line carries the type 2 EncString that wraps the master
# key (48 byte ct) or the user key (80 byte ct), and a crack is its HMAC-SHA256 over iv || ct
# matching.


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [1, 256],
      },
      'optimized': None,
      'combined_length': None,
      'association_parameters': [{"t": (1, 3), "m": 1, "p": 1}],
    },
    'reduced': {'parameters': {'argon2_memory_max': 1024, 'argon2_passes_max': 2}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def _hkdf_expand_one(prk, info):
  return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def _pin_key(word, email, t, m, p):
  salt_sha = hashlib.sha256(email).digest()

  return hash_secret_raw(word, salt_sha, int(t), int(m) * 1024, int(p), 32, Type.ID, version=19)


def _cap(value, limit):
  # the reduced test parameters, when test.py passes them

  if limit is None:
    return value

  return min(value, int(limit))


def module_generate_hash(word, salt, t=None, m=None, p=None, iv=None, ct=None,
                         argon2_memory_max=None, argon2_passes_max=None):
  if t is None:
    t = random_number(1, 3)

    t = _cap(t, argon2_passes_max)

  # m is in MiB on the line, argon2_memory_max is in KiB like in the other Argon2 modules

  if m is None:
    m = random_number(1, 4)

    m = max(1, _cap(m * 1024, argon2_memory_max) // 1024)

  if p is None:
    p = random_number(1, 4)

  email = salt.encode("latin-1") if isinstance(salt, str) else salt

  if iv is None:
    iv = os.urandom(16)

  k = _pin_key(word, email, t, m, p)

  if ct is None:
    # a 32 byte master key (format A) or a 64 byte user key (format B), PKCS7 padded

    enc_key = _hkdf_expand_one(k, b"enc")

    pt_len = (32, 64)[random_number(0, 1)]

    pt = os.urandom(pt_len) + bytes([16] * 16)

    ct = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(pt)

  mac_key = _hkdf_expand_one(k, b"mac")

  mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()

  b64 = lambda x: base64.b64encode(x).decode()

  return "$bitwarden-pin$1*%d*%d*%d*%s*%s*%s*%s" % (int(t), int(m), int(p), b64(email), b64(iv), b64(ct), b64(mac))


def module_verify_hash(line):
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_in, word = parts

  data = hash_in.split("*")

  if (len(data) != 8) or (data[0] != "$bitwarden-pin$1"):
    return None

  for field in data[1:4]:
    if re.fullmatch(r"[0-9]{1,10}", field) is None:
      return None

  for field in data[4:]:
    if re.fullmatch(r"[a-zA-Z0-9+/=]+", field) is None:
      return None

  try:
    email = base64.b64decode(data[4])
    iv    = base64.b64decode(data[5])
    ct    = base64.b64decode(data[6])
  except binascii.Error:
    return None

  return (module_generate_hash(word, email, data[1], data[2], data[3], iv, ct), word)
