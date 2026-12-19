#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import hashlib
import json

from Crypto.Cipher import ChaCha20_Poly1305
from argon2.low_level import Type, hash_secret_raw

from lib.test_helpers import random_bytes, random_number, split_hash_word, test_iteration_parameters

# Standard Notes protocol 004 root key. Argon2id over the UTF-8 password, with the first 16 bytes of
# SHA-256 over "identifier:seed" as the salt, gives 64 bytes. The first 32 are the masterKey. An
# items key payload carries enc_item_key, a random 64 hex character key sealed with the masterKey by
# XChaCha20-Poly1305. The associated data is the base64 string stored in that payload.
#
#   $standardnotes$*004*t*m_kib*p*salt_hex*nonce_hex*ad_base64*ct_hex*tag_hex
#
# Standard Notes always uses t 5, m 65536 and p 1.

SIGNATURE = "$standardnotes$"

AD_MAX = 2048

HEX_CHARS = b"0123456789abcdefABCDEF"


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
      'association_parameters': [{"m": 4096, "t": (1, 2), "p": 1}],
    },
    'reduced': {'parameters': {'argon2_memory_max': 4096, 'argon2_passes_max': 2}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def master_key(word, salt_raw, t, m, p):
  derived = hash_secret_raw(word, salt_raw, time_cost=t, memory_cost=m, parallelism=p, hash_len=64, type=Type.ID, version=19)

  return derived[:32]


def authenticated_data():
  # the shape Standard Notes gives an items key payload: the root key params under kp, the item
  # uuid and the protocol version

  identifier = "%s@example.com" % random_bytes(random_number(1, 16)).hex()
  seed       = random_bytes(32).hex()

  kp = {"identifier": identifier, "pw_nonce": seed, "version": "004", "origination": "registration", "created": str(random_number(1500000000000, 1800000000000))}

  uuid = random_bytes(16).hex()

  uuid = "%s-%s-%s-%s-%s" % (uuid[0:8], uuid[8:12], uuid[12:16], uuid[16:20], uuid[20:32])

  ad = base64.b64encode(json.dumps({"kp": kp, "u": uuid, "v": "004"}, separators=(",", ":")).encode()).decode()

  salt_raw = hashlib.sha256((identifier + ":" + seed).encode()).digest()[:16]

  return (salt_raw, ad)


def hash_line(t, m, p, salt_raw, nonce, ad, ct, tag):
  return "%s*004*%d*%d*%d*%s*%s*%s*%s*%s" % (SIGNATURE, t, m, p, salt_raw.hex(), nonce.hex(), ad, ct.hex(), tag.hex())


def module_generate_hash(word, salt, t=None, m=None, p=None, argon2_memory_max=None, argon2_passes_max=None, salt_raw=None, nonce=None, ad=None, ct=None, tag=None):
  if ct is None:
    if t is None:
      t = random_number(1, 5)

      t = t if (argon2_passes_max is None) else min(t, int(argon2_passes_max))

    if m is None:
      m = 1 << random_number(12, 16)

      m = m if (argon2_memory_max is None) else min(m, int(argon2_memory_max))

    if p is None:
      p = random_number(1, 4)

    t = int(t)
    m = int(m)
    p = int(p)

    salt_raw, ad = authenticated_data()

    nonce = random_bytes(24)

    key = master_key(word, salt_raw, t, m, p)

    aead = ChaCha20_Poly1305.new(key=key, nonce=nonce)

    aead.update(ad.encode())

    ct, tag = aead.encrypt_and_digest(random_bytes(32).hex().encode())

    return hash_line(t, m, p, salt_raw, nonce, ad, ct, tag)

  key = master_key(word, salt_raw, t, m, p)

  aead = ChaCha20_Poly1305.new(key=key, nonce=nonce)

  aead.update(ad.encode())

  try:
    pt = aead.decrypt_and_verify(ct, tag)
  except ValueError:
    return None

  if all(c in HEX_CHARS for c in pt) == False:
    return None

  return hash_line(t, m, p, salt_raw, nonce, ad, ct, tag)


def module_verify_hash(line):
  res = split_hash_word(line)

  if res is None:
    return None

  hash_in, word = res

  fields = hash_in.split("*")

  if len(fields) != 10:
    return None

  if (fields[0] != SIGNATURE) or (fields[1] != "004"):
    return None

  if all(f.isascii() and f.isdecimal() for f in fields[2:5]) == False:
    return None

  t, m, p = (int(f) for f in fields[2:5])

  if (t < 1) or (p < 1) or (m < (8 * p)):
    return None

  ad = fields[7]

  if (len(ad) < 4) or (len(ad) > AD_MAX) or (ad.isascii() == False):
    return None

  try:
    salt_raw = bytes.fromhex(fields[5])
    nonce    = bytes.fromhex(fields[6])
    ct       = bytes.fromhex(fields[8])
    tag      = bytes.fromhex(fields[9])
  except ValueError:
    return None

  if (len(salt_raw) != 16) or (len(nonce) != 24) or (len(ct) != 64) or (len(tag) != 16):
    return None

  new_hash = module_generate_hash(word, None, t, m, p, None, None, salt_raw, nonce, ad, ct, tag)

  if new_hash is None:
    return None

  return (new_hash, word)
