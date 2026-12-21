#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac

from Crypto.Cipher import AES
from argon2.low_level import Type, hash_secret_raw

from lib.test_helpers import random_bytes, random_number, split_hash_word, test_iteration_parameters

# Dashlane flexible payload, "$1$argon2d$<salt len>$<t>$<m>$<p>$aes256$cbchmac$16$" followed by
# the salt, the IV, the HMAC and the ciphertext. key = Argon2d v1.3 (UTF-8 password, salt, t, m KiB,
# p, 32 bytes). SHA-512 of the key gives the AES-256-CBC key (first half) and the HMAC-SHA256 key
# (second half). The HMAC covers the IV followed by the ciphertext.
#
#   $dashlane-argon2d$*t*m_kib*p*salt_hex*iv_hex*hmac_hex*ct_hex
#
# Dashlane writes t 3, m 32768 and p 2 with a 16 byte salt.

SIGNATURE = "$dashlane-argon2d$"

CT_MAX = 16384


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
      'association_parameters': [{"m": 4096, "t": (1, 2), "p": 2}],
    },
    'reduced': {'parameters': {'argon2_memory_max': 4096, 'argon2_passes_max': 2}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def keys(word, salt_raw, t, m, p):
  key = hash_secret_raw(word, salt_raw, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.D, version=19)

  combined = hashlib.sha512(key).digest()

  return (combined[:32], combined[32:])


def hash_line(t, m, p, salt_raw, iv, mac, ct):
  return "%s*%d*%d*%d*%s*%s*%s*%s" % (SIGNATURE, t, m, p, salt_raw.hex(), iv.hex(), mac.hex(), ct.hex())


def module_generate_hash(word, salt, t=None, m=None, p=None, argon2_memory_max=None, argon2_passes_max=None, salt_raw=None, iv=None, mac=None, ct=None):
  if ct is None:
    if t is None:
      t = random_number(1, 3)

      t = t if (argon2_passes_max is None) else min(t, int(argon2_passes_max))

    if m is None:
      m = 1 << random_number(12, 15)

      m = m if (argon2_memory_max is None) else min(m, int(argon2_memory_max))

    if p is None:
      p = random_number(1, 4)

    t = int(t)
    m = int(m)
    p = int(p)

    salt_raw = random_bytes(16)

    iv = random_bytes(16)

    aes_key, mac_key = keys(word, salt_raw, t, m, p)

    # a local key is 32 random bytes, a vault transaction a compressed XML document

    pt = random_bytes(random_number(1, 96))

    pad = 16 - (len(pt) % 16)

    ct = AES.new(aes_key, AES.MODE_CBC, iv).encrypt(pt + bytes([pad]) * pad)

    mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()

    return hash_line(t, m, p, salt_raw, iv, mac, ct)

  aes_key, mac_key = keys(word, salt_raw, t, m, p)

  if hmac.compare_digest(hmac.new(mac_key, iv + ct, hashlib.sha256).digest(), mac) == False:
    return None

  return hash_line(t, m, p, salt_raw, iv, mac, ct)


def module_verify_hash(line):
  res = split_hash_word(line)

  if res is None:
    return None

  hash_in, word = res

  fields = hash_in.split("*")

  if len(fields) != 8:
    return None

  if fields[0] != SIGNATURE:
    return None

  if all(f.isascii() and f.isdecimal() for f in fields[1:4]) == False:
    return None

  t, m, p = (int(f) for f in fields[1:4])

  if (t < 1) or (p < 1) or (p > 32) or (m < (8 * p)) or (m > 0xffffffff):
    return None

  try:
    salt_raw = bytes.fromhex(fields[4])
    iv       = bytes.fromhex(fields[5])
    mac      = bytes.fromhex(fields[6])
    ct       = bytes.fromhex(fields[7])
  except ValueError:
    return None

  if (len(salt_raw) < 8) or (len(salt_raw) > 64) or (len(iv) != 16) or (len(mac) != 32):
    return None

  if (len(ct) == 0) or (len(ct) > CT_MAX) or ((len(ct) % 16) != 0):
    return None

  new_hash = module_generate_hash(word, None, t=t, m=m, p=p, salt_raw=salt_raw, iv=iv, mac=mac, ct=ct)

  if new_hash is None:
    return None

  return (new_hash, word)
