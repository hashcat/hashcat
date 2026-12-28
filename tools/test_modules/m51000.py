#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from lib.test_helpers import random_bytes, random_number

# Java KeyStore store password (JKS and JCEKS). The store ends with
#
#   SHA-1 (UTF-16BE password . "Mighty Aphrodite" . every byte before the digest)
#
#   $jksstore$*body_len*body_hex*digest_hex
#
# Java hashes the UTF-16 code units of the password. The keytool prompt widens each byte of the
# typed password to one code unit instead, so a non-ASCII password has two valid digests.

SIGNATURE = "$jksstore$*"

WHITENER = b"Mighty Aphrodite"

BODY_MIN = 12
BODY_MAX = 262144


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
  }


def password_readings(word: bytes) -> list:
  out = [word.decode("latin-1").encode("utf-16-be")]

  # a word that is not UTF-8 has only the widened reading

  try:
    decoded = word.decode("utf-8").encode("utf-16-be")
  except UnicodeDecodeError:
    return out

  if decoded != out[0]: out.append(decoded)

  return out


def store_digest(wide: bytes, body: bytes) -> bytes:
  digest = hashlib.sha1(wide + WHITENER + body).digest()

  return digest


def module_generate_hash(word, salt=None, iterations=None):
  # The kernel reads the body as bytes only, so random bytes stand in for the entries. test.py passes
  # the line as an argument, which bounds the body. One in four is short, to reach a body that ends
  # in the first two blocks.

  magic = bytes.fromhex(("feedfeed", "cececece")[random_number(0, 1)])

  entries_max = 100 if random_number(0, 3) == 0 else 4000

  body = magic + bytes([0, 0, 0, 2, 0, 0, 0, 1]) + random_bytes(random_number(1, entries_max))

  readings = password_readings(word)

  wide = readings[random_number(0, len(readings) - 1)]

  hash_line = "%s%d*%s*%s" % (SIGNATURE, len(body), body.hex(), store_digest(wide, body).hex())

  return hash_line


def is_hex(s: str) -> bool:
  out = all(c in "0123456789abcdefABCDEF" for c in s)

  return out


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False:
    return None

  fields = hash_in[len(SIGNATURE):].split("*")

  if len(fields) != 3:
    return None

  # the module takes digits only, no sign or space, and no leading zero

  if (fields[0].isascii() == False) or (fields[0].isdigit() == False) or (len(fields[0]) > 6) or (fields[0][0] == "0"):
    return None

  if (is_hex(fields[1]) == False) or (is_hex(fields[2]) == False):
    return None

  body_len = int(fields[0])

  if (body_len < BODY_MIN) or (body_len > BODY_MAX):
    return None

  if (len(fields[1]) != (body_len * 2)) or (len(fields[2]) != 40):
    return None

  body   = bytes.fromhex(fields[1])
  digest = bytes.fromhex(fields[2])

  for wide in password_readings(word):
    if store_digest(wide, body) == digest:
      return (hash_in, word)

  return None
