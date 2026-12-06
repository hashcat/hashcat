#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import binascii
import hashlib
import os
import re

from Crypto.Cipher import AES

from lib.test_helpers import random_number, split_hash_word, test_iteration_parameters

# Bitwarden PIN envelope sealed with the FIPS suite. The key is PBKDF2-HMAC-SHA256 (pin, salt16,
# iterations, 32), used directly as the AES-256-GCM key of a COSE_Encrypt with a 12 byte nonce. The
# AAD is the Enc_structure ["Encrypt", protected, h''], and a crack is the 16 byte tag matching.
# Line: $bitwarden-pin-envelope$0*iterations*1*salt*nonce*protected*ct*tag, base64, the 1 is
# AES-256-GCM.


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
    'reduced': {'parameters': {'iterations': 2}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def _enc_structure(prot):
  # CBOR ["Encrypt", bstr protected, h'']

  head = bytes([0x40 + len(prot)]) if len(prot) < 24 else bytes([0x58, len(prot)])

  return b"\x83\x67Encrypt" + head + prot + b"\x40"


def _protected():
  # alg 3, content type 101, a contained key id and both namespaces, as sealed today

  return b"\xa5\x01\x03\x03\x18\x65\x3a\x00\x01\x15\x5c\x50" + os.urandom(16) + b"\x3a\x00\x01\x38\x81\x01\x3a\x00\x01\x38\x80\x01"


def module_generate_hash(word, salt, iterations=None, nonce=None, prot=None, ct=None):
  iterations = 5000 if iterations is None else int(iterations)

  salt = salt.encode("latin-1") if isinstance(salt, str) else salt

  if nonce is None:
    nonce = os.urandom(12)

  if prot is None:
    prot = _protected()

  key = hashlib.pbkdf2_hmac("sha256", word, salt, iterations, 32)

  # a 64 byte legacy user key or a 68 byte COSE key. With a known ciphertext the candidate's key
  # decrypts it and encrypts it again, which gives the same ciphertext and the tag of that key.

  if ct is None:
    pt = os.urandom((64, 68)[random_number(0, 1)])
  else:
    pt = AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt(ct)

  c = AES.new(key, AES.MODE_GCM, nonce=nonce)

  c.update(_enc_structure(prot))

  ct, tag = c.encrypt_and_digest(pt)

  b64 = lambda x: base64.b64encode(x).decode()

  return "$bitwarden-pin-envelope$0*%d*1*%s*%s*%s*%s*%s" % (iterations, b64(salt), b64(nonce), b64(prot), b64(ct), b64(tag))


def module_verify_hash(line):
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_in, word = parts

  data = hash_in.split("*")

  if (len(data) != 8) or (data[0] != "$bitwarden-pin-envelope$0"):
    return None

  if re.fullmatch(r"[0-9]{1,10}", data[1]) is None:
    return None

  if data[2] != "1":
    return None

  for field in data[3:]:
    if re.fullmatch(r"[a-zA-Z0-9+/=]+", field) is None:
      return None

  try:
    salt  = base64.b64decode(data[3])
    nonce = base64.b64decode(data[4])
    prot  = base64.b64decode(data[5])
    ct    = base64.b64decode(data[6])
  except binascii.Error:
    return None

  if len(nonce) != 12:
    return None

  if (len(prot) == 0) or (len(prot) > 255):
    return None

  return (module_generate_hash(word, salt, data[1], nonce, prot, ct), word)
