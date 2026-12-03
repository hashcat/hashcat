#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import math
import struct

from lib.test_helpers import random_number


SIGNATURE_SQLANYWHERE17 = "$sqlanywhere17$"


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [1, 64],
      },
      'optimized': None,
      'combined_length': None,
    },
  }


def normalize_username(salt):
  username = []

  for idx, value in enumerate(salt.encode("utf-8")):
    char = chr(ord("a") + value % 26)

    username.append(char.upper() if idx & 1 else char)

  return "".join(username)


def encode_verifier(username, word, salt_num):
  material = username.lower().encode("ascii") + word + str(salt_num).encode("ascii")
  digest = hashlib.sha256(material).digest()

  encoded = bytearray(36)
  encoded[0] = digest[0]

  step = encoded[0]

  while math.gcd(step, 35) != 1:
    step += 1

  cursor = step

  for value in digest[1:]:
    encoded[cursor % 35 + 1] = value

    cursor += step

  for value in struct.pack("<I", salt_num):
    encoded[cursor % 35 + 1] = value

    cursor += step

  return bytes([1]) + encoded


def decode_salt_num(blob):
  encoded = blob[1:]
  step = encoded[0]

  while math.gcd(step, 35) != 1:
    step += 1

  cursor = step * 32
  salt_raw = bytearray()

  for _ in range(4):
    salt_raw.append(encoded[cursor % 35 + 1])

    cursor += step

  return struct.unpack("<I", salt_raw)[0]


def module_generate_hash(word, salt, iterations=None, salt_num=None, raw_username=None):
  username = raw_username if raw_username is not None else normalize_username(salt)

  if salt_num is None:
    salt_num = random_number(0, 0xffffffff)

  blob = encode_verifier(username, word, salt_num)

  return "%s*%s*%s" % (SIGNATURE_SQLANYWHERE17, username, blob.hex())


def module_verify_hash(line):
  separator = line.find(b":")

  if separator < 0:
    return None

  try:
    hash_in = line[:separator].decode("ascii", errors="strict")
  except UnicodeDecodeError:
    return None

  word = line[separator + 1:]
  fields = hash_in.split("*")

  if len(fields) != 3 or fields[0] != SIGNATURE_SQLANYWHERE17:
    return None

  username = fields[1]

  if len(username) < 1 or len(username) > 64:
    return None

  try:
    blob = bytes.fromhex(fields[2])
  except ValueError:
    return None

  if len(blob) != 37 or blob[0] != 1:
    return None

  salt_num = decode_salt_num(blob)

  return (module_generate_hash(word, username, None, salt_num, username), word)
