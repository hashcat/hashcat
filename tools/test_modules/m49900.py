#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import random
import struct

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# OpenZFS native encryption, keyformat=passphrase. The wrapping key is PBKDF2-HMAC-SHA1 over the
# passphrase, the u64 pbkdf2salt as 8 little-endian bytes and pbkdf2iters, 32 bytes, AES-256 for
# every suite. The master key (16, 24 or 32 bytes for the suite) and the 64 byte HMAC key are
# wrapped with the suite's mode, AES-CCM or AES-GCM, a 12 byte IV and a 16 byte MAC. The AAD is the
# key guid as a u64le, for key version 1 followed by the suite and the version as u64le.
#
#   $zfs$*version*suite*iterations*salt*guid*iv*wrapped_keys*mac
#
# Suites: 3 to 5 aes-128/192/256-ccm, 6 to 8 aes-128/192/256-gcm.

SIGNATURE = "$zfs$*"

ITERATIONS = 350000

KEY_LEN = {3: 16, 4: 24, 5: 32, 6: 16, 7: 24, 8: 32}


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
    'reduced': {'parameters': {'iterations': 1000}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def aad(guid: int, suite: int, version: int) -> bytes:
  if version == 0: return struct.pack("<Q", guid)

  out = struct.pack("<QQQ", guid, suite, version)

  return out


def cipher(key: bytes, suite: int, iv: bytes):
  if suite <= 5: return AES.new(key, AES.MODE_CCM, nonce=iv, mac_len=16)

  out = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=16)

  return out


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  suite   = random.choice(list(KEY_LEN))
  version = random.choice([0, 1, 1, 1])

  salt_v = struct.unpack("<Q", random_bytes(8))[0]
  guid   = struct.unpack("<Q", random_bytes(8))[0]

  iv = random_bytes(12)

  keys = random_bytes(KEY_LEN[suite] + 64)

  wkey = hashlib.pbkdf2_hmac("sha1", word, struct.pack("<Q", salt_v), rounds, 32)

  c = cipher(wkey, suite, iv)

  c.update(aad(guid, suite, version))

  ct, mac = c.encrypt_and_digest(keys)

  hash_line = "%s%d*%d*%d*%d*%d*%s*%s*%s" % (SIGNATURE, version, suite, rounds, salt_v, guid, iv.hex(), ct.hex(), mac.hex())

  return hash_line


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1: return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False: return None

  fields = hash_in[len(SIGNATURE):].split("*")

  if len(fields) != 8: return None

  try:
    version = int(fields[0], 10)
    suite   = int(fields[1], 10)
    rounds  = int(fields[2], 10)
    salt_v  = int(fields[3], 10)
    guid    = int(fields[4], 10)
    iv      = bytes.fromhex(fields[5])
    ct      = bytes.fromhex(fields[6])
    mac     = bytes.fromhex(fields[7])
  except ValueError:
    return None

  if (version in (0, 1)) == False: return None

  if (suite in KEY_LEN) == False: return None

  if (rounds < 1) or (rounds > 0xffffffff): return None

  if (salt_v < 0) or (salt_v > 0xffffffffffffffff) or (guid < 0) or (guid > 0xffffffffffffffff): return None

  if (len(iv) != 12) or (len(mac) != 16) or (len(ct) != (KEY_LEN[suite] + 64)): return None

  wkey = hashlib.pbkdf2_hmac("sha1", word, struct.pack("<Q", salt_v), rounds, 32)

  c = cipher(wkey, suite, iv)

  c.update(aad(guid, suite, version))

  try:
    c.decrypt_and_verify(ct, mac)
  except ValueError:
    return None

  return (hash_in, word)
