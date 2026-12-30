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

from Crypto.Cipher import AES

from lib.test_helpers import split_hash_word, test_iteration_parameters

# Bitwarden vault, user key wrapped under the master key with a PBKDF2 account. The master key is
# PBKDF2-HMAC-SHA256 of the master password salted with the trimmed and lowercased e-mail address,
# stretched by HKDF-Expand without an extract step. The line carries the type 2 EncString that
# wraps the 64 byte user key (80 byte ct), and a crack is its HMAC-SHA256 over iv || ct matching.


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [1, 256],
      },
      'optimized': None,
      'combined_length': None,
    },
    'reduced': {'parameters': {'iterations': 2}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def _hkdf_expand_one(prk, info):
  return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def _mac(word, email, iterations, iv, ct):
  k = hashlib.pbkdf2_hmac("sha256", word, email, iterations, 32)

  mac_key = _hkdf_expand_one(k, b"mac")

  return hmac.new(mac_key, iv + ct, hashlib.sha256).digest()


def module_generate_hash(word, salt, iterations=None, iv=None, ct=None):
  iterations = 100000 if iterations is None else int(iterations)

  email = salt.encode("latin-1") if isinstance(salt, str) else salt

  if iv is None:
    iv = os.urandom(16)

  if ct is None:
    # 64 byte user key, PKCS7 padded to 80 bytes

    k = hashlib.pbkdf2_hmac("sha256", word, email, iterations, 32)

    enc_key = _hkdf_expand_one(k, b"enc")

    pt = os.urandom(64) + bytes([16] * 16)

    ct = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(pt)

  mac = _mac(word, email, iterations, iv, ct)

  b64 = lambda x: base64.b64encode(x).decode()

  return "$bitwarden-vault$0*%d*%s*%s*%s*%s" % (iterations, b64(email), b64(iv), b64(ct), b64(mac))


def module_verify_hash(line):
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_in, word = parts

  data = hash_in.split("*")

  if (len(data) != 6) or (data[0] != "$bitwarden-vault$0"):
    return None

  if re.fullmatch(r"[0-9]{1,10}", data[1]) is None:
    return None

  for field in data[2:]:
    if re.fullmatch(r"[a-zA-Z0-9+/=]+", field) is None:
      return None

  try:
    email = base64.b64decode(data[2])
    iv    = base64.b64decode(data[3])
    ct    = base64.b64decode(data[4])
  except binascii.Error:
    return None

  return (module_generate_hash(word, email, data[1], iv, ct), word)
