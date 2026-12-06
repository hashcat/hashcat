#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import binascii
import os
import re

from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import AES, ChaCha20_Poly1305

from lib.test_helpers import random_number, split_hash_word, test_iteration_parameters

# Bitwarden PIN envelope sealed with Argon2id. The key is Argon2id v1.3 (pin, salt16, t, m KiB, p,
# 32), used directly as the content key of a COSE_Encrypt. AES-256-GCM envelopes carry alg 3 and a
# 12 byte nonce, the first envelopes no alg and XChaCha20-Poly1305 with a 24 byte nonce. The AAD is
# the Enc_structure ["Encrypt", protected, h''], and a crack is the 16 byte tag matching.
# Line: $bitwarden-pin-envelope$1*t*m*p*aead*salt*nonce*protected*ct*tag, base64, aead 0 is
# XChaCha20-Poly1305 and 1 is AES-256-GCM.

AEAD_XCHACHA20_POLY1305 = 0
AEAD_AES256_GCM = 1


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [16, 16],
      },
      'optimized': None,
      'combined_length': None,
      'association_parameters': [{"t": (1, 3), "m": 64, "p": 1}],
    },
    'reduced': {'parameters': {'argon2_memory_max': 1024, 'argon2_passes_max': 2}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def _enc_structure(prot):
  # CBOR ["Encrypt", bstr protected, h'']

  head = bytes([0x40 + len(prot)]) if len(prot) < 24 else bytes([0x58, len(prot)])

  return b"\x83\x67Encrypt" + head + prot + b"\x40"


def _protected(aead):
  # a GCM envelope as sealed today: alg 3, content type 101, a contained key id and both
  # namespaces. The first XChaCha20-Poly1305 envelopes carried only the content type.

  if aead == AEAD_AES256_GCM:
    return b"\xa5\x01\x03\x03\x18\x65\x3a\x00\x01\x15\x5c\x50" + os.urandom(16) + b"\x3a\x00\x01\x38\x81\x01\x3a\x00\x01\x38\x80\x01"

  return b"\xa1\x03\x18\x65"


def _cipher(key, aead, nonce):
  if aead == AEAD_AES256_GCM:
    return AES.new(key, AES.MODE_GCM, nonce=nonce)

  # a 24 byte nonce makes this XChaCha20-Poly1305

  return ChaCha20_Poly1305.new(key=key, nonce=nonce)


def _cap(value, limit):
  # the reduced test parameters, when test.py passes them

  if limit is None:
    return value

  return min(value, int(limit))


def module_generate_hash(word, salt, t=None, m=None, p=None, aead=None, nonce=None, prot=None, ct=None,
                         argon2_memory_max=None, argon2_passes_max=None):
  if t is None:
    t = random_number(1, 3)

    t = _cap(t, argon2_passes_max)

  if p is None:
    p = random_number(1, 4)

  # m is in KiB, as the envelope stores it

  if m is None:
    m = random_number(8 * int(p), 4096)

    m = _cap(m, argon2_memory_max)

  m = max(int(m), 8 * int(p))

  if aead is None:
    aead = random_number(0, 1)

  aead = int(aead)

  salt = salt.encode("latin-1") if isinstance(salt, str) else salt

  if nonce is None:
    nonce = os.urandom(12 if aead == AEAD_AES256_GCM else 24)

  if prot is None:
    prot = _protected(aead)

  key = hash_secret_raw(word, salt, int(t), int(m), int(p), 32, Type.ID, version=19)

  # a 64 byte legacy user key or a 68 byte COSE key. With a known ciphertext the candidate's key
  # decrypts it and encrypts it again, which gives the same ciphertext and the tag of that key.

  if ct is None:
    pt = os.urandom((64, 68)[random_number(0, 1)])
  else:
    pt = _cipher(key, aead, nonce).decrypt(ct)

  c = _cipher(key, aead, nonce)

  c.update(_enc_structure(prot))

  ct, tag = c.encrypt_and_digest(pt)

  b64 = lambda x: base64.b64encode(x).decode()

  return "$bitwarden-pin-envelope$1*%d*%d*%d*%d*%s*%s*%s*%s*%s" % (int(t), int(m), int(p), aead, b64(salt), b64(nonce), b64(prot), b64(ct), b64(tag))


def module_verify_hash(line):
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_in, word = parts

  data = hash_in.split("*")

  if (len(data) != 10) or (data[0] != "$bitwarden-pin-envelope$1"):
    return None

  for field in data[1:5]:
    if re.fullmatch(r"[0-9]{1,10}", field) is None:
      return None

  if (data[4] != "0") and (data[4] != "1"):
    return None

  for field in data[5:]:
    if re.fullmatch(r"[a-zA-Z0-9+/=]+", field) is None:
      return None

  try:
    salt  = base64.b64decode(data[5])
    nonce = base64.b64decode(data[6])
    prot  = base64.b64decode(data[7])
    ct    = base64.b64decode(data[8])
  except binascii.Error:
    return None

  if len(nonce) != (12 if data[4] == "1" else 24):
    return None

  if (len(prot) == 0) or (len(prot) > 255):
    return None

  return (module_generate_hash(word, salt, data[1], data[2], data[3], data[4], nonce, prot, ct), word)
