#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import hashlib
import hmac

from lib.test_helpers import random_bytes, random_number

# KNX ETS6 project password. ETS6 protects the project with an inner WinZip AES archive whose
# password is derived from the project password:
#
#   zippw = base64 (PBKDF2-HMAC-SHA256 (UTF-16LE password, "21.project.ets.knx.org", 65536, 32))
#   dk    = PBKDF2-HMAC-SHA1 (zippw, salt, 1000, 2 * keylen + 2)
#   auth  = HMAC-SHA1 (dk[keylen:2 * keylen], ciphertext)[0:10], verifier = dk[2 * keylen:]
#
#   $knxproj$*strength*salt_hex*verifier_hex*ciphertext_len*ciphertext_hex*auth_hex
#
# Both counts are fixed, so there is no reduced setting. The HMAC does not depend on the AES key,
# so a random ciphertext stands in for an encrypted entry.

SIGNATURE = "$knxproj$*"

ETS6_SALT = b"21.project.ets.knx.org"

CT_MAX = 262144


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


def winzip_keys(word: bytes, strength: int, salt: bytes) -> tuple:
  # ETS6 takes the password as a .NET string, so a word that is not UTF-8 has no project password

  try:
    password = word.decode("utf-8")
  except UnicodeDecodeError:
    return None

  zippw = base64.b64encode(hashlib.pbkdf2_hmac("sha256", password.encode("utf-16-le"), ETS6_SALT, 65536, 32))

  key_len = 8 + (strength * 8)

  dk = hashlib.pbkdf2_hmac("sha1", zippw, salt, 1000, (2 * key_len) + 2)

  out = (dk[key_len:2 * key_len], dk[2 * key_len:])

  return out


def module_generate_hash(word, salt=None, iterations=None):
  strength = random_number(1, 3)

  zip_salt = random_bytes(4 + (strength * 4))

  ct = random_bytes(random_number(0, 200))

  keys = winzip_keys(word, strength, zip_salt)

  if keys is None:
    return None

  mac_key, verifier = keys

  auth = hmac.new(mac_key, ct, hashlib.sha1).digest()[0:10]

  hash_line = "%s%d*%s*%s*%d*%s*%s" % (SIGNATURE, strength, zip_salt.hex(), verifier.hex(), len(ct), ct.hex(), auth.hex())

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

  if len(fields) != 6:
    return None

  if (fields[0] in ("1", "2", "3")) == False:
    return None

  strength = int(fields[0])

  # the module takes digits only, no sign or space, and no leading zero

  if (fields[3].isascii() == False) or (fields[3].isdigit() == False) or (len(fields[3]) > 6):
    return None

  if (len(fields[3]) > 1) and (fields[3][0] == "0"):
    return None

  if (is_hex(fields[1]) == False) or (is_hex(fields[2]) == False) or (is_hex(fields[4]) == False) or (is_hex(fields[5]) == False):
    return None

  try:
    zip_salt = bytes.fromhex(fields[1])
    verifier = bytes.fromhex(fields[2])
    ct       = bytes.fromhex(fields[4])
    auth     = bytes.fromhex(fields[5])
  except ValueError:
    return None

  if (len(zip_salt) != (4 + (strength * 4))) or (len(verifier) != 2) or (len(auth) != 10):
    return None

  if (len(ct) != int(fields[3])) or (len(ct) > CT_MAX):
    return None

  keys = winzip_keys(word, strength, zip_salt)

  if keys is None:
    return None

  mac_key, verifier_calc = keys

  if verifier_calc != verifier:
    return None

  if hmac.new(mac_key, ct, hashlib.sha1).digest()[0:10] != auth:
    return None

  return (hash_in, word)
