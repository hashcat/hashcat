#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac
import struct

from typing import Tuple

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, random_number, test_iteration_parameters

# Signal Android .backup file. One SHA-512 context takes the 32 byte salt, then each of the 250000
# rounds hashes the previous result and the password, and the first round's previous result is the
# password itself. So round 1 is SHA-512 (salt | pw | pw) and later rounds SHA-512 (prev | pw).
# HKDF-SHA256 with a zero salt and info "Backup Export" turns the first 32 bytes into a 32 byte
# AES-256-CTR key and a 32 byte HMAC-SHA256 key. Every frame ends in the first 10 bytes of the MAC
# over its ciphertext. Version 1 encrypts the 4 byte frame length too and puts it under the MAC.
# The first frame is the database version.
#
#   $signalbackup$*version*iterations*salt_hex*mac_input_hex*mac_hex

SIGNATURE = "$signalbackup$*"

ITERATIONS = 250000

SALT_LEN = 32
MAC_LEN  = 10


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 47],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
    },
    'reduced': {'parameters': {'iterations': 1000}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def backup_key(word: bytes, salt: bytes, rounds: int) -> bytes:
  h = hashlib.sha512(salt + word + word).digest()

  for _ in range(rounds - 1):
    h = hashlib.sha512(h + word).digest()

  key = h[0:32]

  return key


def hkdf_keys(key: bytes) -> Tuple[bytes, bytes]:
  prk = hmac.new(bytes(32), key, hashlib.sha256).digest()

  t1 = hmac.new(prk, b"Backup Export\x01", hashlib.sha256).digest()
  t2 = hmac.new(prk, t1 + b"Backup Export\x02", hashlib.sha256).digest()

  return t1, t2


def varint(v: int) -> bytes:
  out = b""

  while v >= 0x80:
    out += bytes([(v & 0x7f) | 0x80])

    v >>= 7

  out += bytes([v])

  return out


def first_frame(word: bytes, salt: bytes, iv: bytes, rounds: int) -> Tuple[bytes, bytes]:
  # BackupFrame { version: DatabaseVersion { version } }, encrypted and authenticated as
  # BackupFrameOutputStream.write () does in version 1

  cipher_key, mac_key = hkdf_keys(backup_key(word, salt, rounds))

  inner = b"\x08" + varint(random_number(128, 400))

  frame = b"\x2a" + varint(len(inner)) + inner

  aes = AES.new(cipher_key, AES.MODE_CTR, nonce=b"", initial_value=iv)

  enc = aes.encrypt(struct.pack(">I", len(frame) + MAC_LEN) + frame)

  mac = hmac.new(mac_key, enc, hashlib.sha256).digest()[0:MAC_LEN]

  return enc, mac


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  salt_bytes = random_bytes(SALT_LEN)

  iv = random_bytes(16)

  data, mac = first_frame(word, salt_bytes, iv, rounds)

  hash_line = "%s1*%d*%s*%s*%s" % (SIGNATURE, rounds, salt_bytes.hex(), data.hex(), mac.hex())

  return hash_line


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False:
    return None

  fields = hash_in[len(SIGNATURE):].split("*")

  if len(fields) != 5:
    return None

  try:
    version = int(fields[0], 10)
    rounds  = int(fields[1], 10)
    salt    = bytes.fromhex(fields[2])
    data    = bytes.fromhex(fields[3])
    mac     = bytes.fromhex(fields[4])
  except ValueError:
    return None

  if (version < 0) or (version > 1):
    return None

  if (rounds < 1) or (rounds > 0xffffffff):
    return None

  if (len(salt) != SALT_LEN) or (len(mac) != MAC_LEN):
    return None

  if (len(data) < 1) or (len(data) > 128):
    return None

  if (version == 1) and (len(data) < 5):
    return None

  if len(word) > 47:
    return None

  _, mac_key = hkdf_keys(backup_key(word, salt, rounds))

  if hmac.new(mac_key, data, hashlib.sha256).digest()[0:MAC_LEN] != mac:
    return None

  return (hash_in, word)
