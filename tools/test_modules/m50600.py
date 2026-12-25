#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac

from argon2.low_level import Type, hash_secret_raw

from lib.test_helpers import random_bytes, random_number, split_hash_word, test_iteration_parameters

# Home Assistant backup, SecureTar v3. root key = Argon2id v1.3 (UTF-8 password, 16 byte root salt,
# t, m KiB, p, 32 bytes). validation key = BLAKE2b-256 keyed with the root key, with the 16 byte
# validation salt and the personalization "SecureTarv3", over no message. securetar uses libsodium
# crypto_pwhash with opslimit 8 and memlimit 16 MiB, so t 8, m 16384 and p 1.
#
#   $securetar$*3*t*m_kib*p*root_salt_hex*validation_salt_hex*validation_key_hex

SIGNATURE = "$securetar$"

PERSON = b"SecureTarv3"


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


def validation_key(word, root_salt, val_salt, t, m, p):
  root_key = hash_secret_raw(word, root_salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID, version=19)

  vk = hashlib.blake2b(b"", digest_size=32, key=root_key, salt=val_salt, person=PERSON).digest()

  return vk


def hash_line(t, m, p, root_salt, val_salt, vk):
  return "%s*3*%d*%d*%d*%s*%s*%s" % (SIGNATURE, t, m, p, root_salt.hex(), val_salt.hex(), vk.hex())


def module_generate_hash(word, salt, t=None, m=None, p=None, argon2_memory_max=None, argon2_passes_max=None, root_salt=None, val_salt=None, vk=None):
  if vk is None:
    if t is None:
      t = random_number(1, 8)

      t = t if (argon2_passes_max is None) else min(t, int(argon2_passes_max))

    if m is None:
      m = 1 << random_number(12, 14)

      m = m if (argon2_memory_max is None) else min(m, int(argon2_memory_max))

    if p is None:
      p = random_number(1, 4)

    t = int(t)
    m = int(m)
    p = int(p)

    m = max(m, 8 * p)

    root_salt = random_bytes(16)
    val_salt  = random_bytes(16)

    return hash_line(t, m, p, root_salt, val_salt, validation_key(word, root_salt, val_salt, t, m, p))

  if hmac.compare_digest(validation_key(word, root_salt, val_salt, t, m, p), vk) == False:
    return None

  return hash_line(t, m, p, root_salt, val_salt, vk)


def is_count(field, digits_max):
  # digits only, no leading zero, as module_hash_decode () takes them

  if (len(field) < 1) or (len(field) > digits_max):
    return False

  if all((c >= "0") and (c <= "9") for c in field) == False:
    return False

  if (len(field) > 1) and (field[0] == "0"):
    return False

  return True


def is_hex(field, length):
  if len(field) != length:
    return False

  ok = all(c in "0123456789abcdefABCDEF" for c in field)

  return ok


def module_verify_hash(line):
  res = split_hash_word(line)

  if res is None:
    return None

  hash_in, word = res

  fields = hash_in.split("*")

  if len(fields) != 8:
    return None

  if (fields[0] != SIGNATURE) or (fields[1] != "3"):
    return None

  if (is_count(fields[2], 5) == False) or (is_count(fields[3], 7) == False) or (is_count(fields[4], 2) == False):
    return None

  t, m, p = (int(f) for f in fields[2:5])

  if (t < 1) or (t > 0xffff) or (p < 1) or (p > 32) or (m < (8 * p)) or (m > 4194304):
    return None

  if (is_hex(fields[5], 32) == False) or (is_hex(fields[6], 32) == False) or (is_hex(fields[7], 64) == False):
    return None

  root_salt = bytes.fromhex(fields[5])
  val_salt  = bytes.fromhex(fields[6])
  vk        = bytes.fromhex(fields[7])

  new_hash = module_generate_hash(word, None, t=t, m=m, p=p, root_salt=root_salt, val_salt=val_salt, vk=vk)

  if new_hash is None:
    return None

  return (new_hash, word)
