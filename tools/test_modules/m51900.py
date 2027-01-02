#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac
import struct

from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, random_number, split_hash_word, test_iteration_parameters

# Telegram Desktop 7.3.0 and later. The auth key is Argon2id v1.3 (UTF-8 passcode, 32 byte salt, t,
# m KiB, p, 256 bytes). The first 16 bytes of the data are the message key, which is the start of
# the SHA1 of the plaintext. An AES-256 key and IV are made of the auth key and the message key as in
# MTProto 1.0, and the other 272 bytes of the data are the plaintext in AES-256-IGE. The plaintext is
# its length without the padding (260, 32 bit little-endian), the 256 byte local key and 12 random
# bytes as padding. Telegram Desktop writes t 8 (4 in the 32 bit build for Windows), m 65536 and p 1.
#
#   $telegram$3*t*m_kib*p*salt_hex*data_hex

SIGNATURE = "$telegram$3"

SALT_LEN = 32
DATA_LEN = 288
BLOCK    = 16


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
      # an explicit count switches the reduced caps off, so the group brings its own memory cap

      'association_parameters': [{"iterations": (1, 2), "argon2_memory_max": 16384}],
    },
    'reduced': {'parameters': {'argon2_memory_max': 4096, 'argon2_passes_max': 2}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def xor(a, b):
  out = bytes(x ^ y for x, y in zip(a, b))

  return out


def aes_key_iv(auth_key, msg_key):
  a = hashlib.sha1(msg_key + auth_key[8:40]).digest()
  b = hashlib.sha1(auth_key[40:56] + msg_key + auth_key[56:72]).digest()
  c = hashlib.sha1(auth_key[72:104] + msg_key).digest()
  d = hashlib.sha1(msg_key + auth_key[104:136]).digest()

  key = a[0:8] + b[8:20] + c[4:16]
  iv  = a[8:20] + b[0:8] + c[16:20] + d[0:8]

  return key, iv


def ige_encrypt(key, iv, pt):
  ecb = AES.new(key, AES.MODE_ECB)

  ct_prev = iv[0:BLOCK]
  pt_prev = iv[BLOCK:2 * BLOCK]

  ct = b""

  for i in range(0, len(pt), BLOCK):
    block = pt[i:i + BLOCK]

    ct_prev = xor(ecb.encrypt(xor(block, ct_prev)), pt_prev)
    pt_prev = block

    ct += ct_prev

  return ct


def ige_decrypt(key, iv, ct):
  ecb = AES.new(key, AES.MODE_ECB)

  ct_prev = iv[0:BLOCK]
  pt_prev = iv[BLOCK:2 * BLOCK]

  pt = b""

  for i in range(0, len(ct), BLOCK):
    block = ct[i:i + BLOCK]

    pt_prev = xor(ecb.decrypt(xor(block, pt_prev)), ct_prev)
    ct_prev = block

    pt += pt_prev

  return pt


def hash_line(t, m, p, salt_bin, data):
  line = "%s*%d*%d*%d*%s*%s" % (SIGNATURE, t, m, p, salt_bin.hex(), data.hex())

  return line


def module_generate_hash(word, salt, iterations=None, m=None, p=None, argon2_memory_max=None, argon2_passes_max=None, salt_bin=None, data=None):
  if data is None:
    # with full costs, half of the hashes have the cost that Telegram Desktop writes

    if (iterations is None) and (m is None) and (p is None) and (argon2_passes_max is None) and (random_number(0, 1) == 1):
      iterations = 8

      m = 65536
      p = 1

    if iterations is None:
      iterations = random_number(1, 8)

      iterations = iterations if (argon2_passes_max is None) else min(iterations, int(argon2_passes_max))

    if m is None:
      m = 1 << random_number(12, 16)

      m = m if (argon2_memory_max is None) else min(m, int(argon2_memory_max))

    if p is None:
      p = random_number(1, 4)

    iterations = int(iterations)

    m = int(m)
    p = int(p)

    m = max(m, 8 * p)

    salt_bin = random_bytes(SALT_LEN)

  auth_key = hash_secret_raw(word, salt_bin, time_cost=iterations, memory_cost=m, parallelism=p, hash_len=256, type=Type.ID, version=19)

  if data is None:
    pt = struct.pack("<I", 260) + random_bytes(256) + random_bytes(12)

    msg_key = hashlib.sha1(pt).digest()[0:16]

    key, iv = aes_key_iv(auth_key, msg_key)

    data = msg_key + ige_encrypt(key, iv, pt)

    return hash_line(iterations, m, p, salt_bin, data)

  msg_key = data[0:16]

  key, iv = aes_key_iv(auth_key, msg_key)

  pt = ige_decrypt(key, iv, data[16:])

  if hmac.compare_digest(hashlib.sha1(pt).digest()[0:16], msg_key) == False:
    return None

  return hash_line(iterations, m, p, salt_bin, data)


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

  if len(fields) != 6:
    return None

  if fields[0] != SIGNATURE:
    return None

  if (is_count(fields[1], 5) == False) or (is_count(fields[2], 7) == False) or (is_count(fields[3], 2) == False):
    return None

  t, m, p = (int(f) for f in fields[1:4])

  if (t < 1) or (t > 0xffff) or (p < 1) or (p > 32) or (m < (8 * p)) or (m > 4194304):
    return None

  if (is_hex(fields[4], SALT_LEN * 2) == False) or (is_hex(fields[5], DATA_LEN * 2) == False):
    return None

  salt_bin = bytes.fromhex(fields[4])
  data     = bytes.fromhex(fields[5])

  new_hash = module_generate_hash(word, None, iterations=t, m=m, p=p, salt_bin=salt_bin, data=data)

  if new_hash is None:
    return None

  return (new_hash, word)
