#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac

from typing import Optional

from lib.test_helpers import random_bytes, random_number, test_iteration_parameters

# Passphrase of Signal Android, TextSecure and Silence, from SecureSMS-Preferences.xml. The PKCS#12
# KDF (RFC 7292 Appendix B) with SHA1 and ID 1 gives a 16 byte key, and HMAC-SHA1 under that key
# covers the 48 byte encrypted master secret.
#
#   $signal$1$iterations$encryption_salt$mac_salt$master_secret$mac
#
# The master_secret field ends with the MAC, and the last field repeats it. The encryption salt is
# not part of the check. The line is the one signal2john.py writes.

SIGNATURE = "$signal$"

SECRET_LEN = 48
MAC_LEN    = 20

ITER_MAX = 0x7fffffff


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
    'normal': {
      'parameters': {'iterations': 10000},
    },
    'reduced': {
      'parameters': {'iterations': 100},
    },
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def repeat(data: bytes) -> bytes:
  size = ((len(data) + 63) // 64) * 64

  out = (data * 64)[0:size]

  return out


def derive(word: bytes, mac_salt: bytes, iterations: int) -> Optional[bytes]:
  # the passphrase is text to the KDF, so a word that is not UTF-8 has no key

  try:
    password = word.decode("utf-8").encode("utf-16-be")
  except UnicodeDecodeError:
    return None

  # Bouncy Castle gives an empty password no terminator

  if len(password) > 0:
    password += b"\x00\x00"

  digest = b"\x01" * 64 + repeat(mac_salt) + repeat(password)

  for _ in range(iterations): digest = hashlib.sha1(digest).digest()

  key = digest[0:16]

  return key


def module_generate_hash(word, salt=None, iterations=None):
  if iterations is None:
    iterations = ITERATION_PARAMETERS["iterations"]

  # TextSecure up to 2.0.8 has 8 byte salts

  salt_len = 8 if (random_number(0, 3) == 0) else 16

  encryption_salt = random_bytes(salt_len)
  mac_salt        = random_bytes(salt_len)

  key = derive(word, mac_salt, iterations)

  if key is None:
    return None

  secret = random_bytes(SECRET_LEN)

  mac = hmac.new(key, secret, hashlib.sha1).digest()

  return "%s1$%d$%s$%s$%s%s$%s" % (SIGNATURE, iterations, encryption_salt.hex(), mac_salt.hex(), secret.hex(), mac.hex(), mac.hex())


def unhex(data: str) -> Optional[bytes]:
  if (len(data) % 2) != 0:
    return None

  if all(c in "0123456789abcdefABCDEF" for c in data) == False:
    return None

  out = bytes.fromhex(data)

  return out


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False:
    return None

  fields = hash_in[len(SIGNATURE):].split("$")

  if (len(fields) != 6) or (fields[0] != "1"):
    return None

  # the module takes digits only and no leading zero

  if (fields[1].isascii() == False) or (fields[1].isdigit() == False):
    return None

  if (len(fields[1]) > 10) or (fields[1][0] == "0"):
    return None

  iterations = int(fields[1])

  if iterations > ITER_MAX:
    return None

  encryption_salt, mac_salt, blob, mac = [unhex(x) for x in fields[2:6]]

  if (encryption_salt is None) or (mac_salt is None) or (blob is None) or (mac is None):
    return None

  if ((len(mac_salt) in (8, 16)) == False) or (len(encryption_salt) != len(mac_salt)):
    return None

  if len(blob) != (SECRET_LEN + MAC_LEN):
    return None

  if blob[SECRET_LEN:] != mac:
    return None

  key = derive(word, mac_salt, iterations)

  if key is None:
    return None

  if hmac.new(key, blob[0:SECRET_LEN], hashlib.sha1).digest() != mac:
    return None

  return (hash_in, word)
