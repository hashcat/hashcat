#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from lib.test_helpers import random_bytes, random_number, test_iteration_parameters

# Keplr wallet, PBKDF2-HMAC-SHA256 to a 32 byte key. The second half of the key opens the MAC:
# SHA-256 (key[16:32] . data). Two records use it.
#
# The vault of newer releases has a 16 byte salt, and data is the second half of the 32 byte
# passwordCipher. The keyring of the older releases with kdf "pbkdf2" takes the 64 hex digits of its
# salt as text, and data is the whole ciphertext.
#
#   $keplr$pbkdf2*iterations*salt_hex*data_hex*mac_hex

SIGNATURE = "$keplr$pbkdf2*"

# what Keplr uses for both

ITERATIONS = 4000

ITER_MAX = 0x7fffffff
DATA_MAX = 4096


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
    'reduced': {'parameters': {'iterations': 500}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def number(data: str) -> int:
  # digits only and no leading zero, as the module wants it

  if (data.isascii() == False) or (data.isdigit() == False) or (data[0] == "0") or (len(data) > 10):
    raise ValueError("not a number the module takes")

  value = int(data, 10)

  return value


def unhex(data: str) -> bytes:
  if all(c in "0123456789abcdefABCDEF" for c in data) == False:
    raise ValueError("not hex")

  out = bytes.fromhex(data)

  return out


def key_mac(key: bytes, data: bytes) -> bytes:
  mac = hashlib.sha256(key[16:32] + data).digest()

  return mac


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  salt_bytes = random_bytes(16)
  data       = random_bytes(16)

  if random_number(0, 1) == 1:
    salt_bytes = random_bytes(32).hex().encode()

    # a private key has 64 bytes, a mnemonic of 12 to 24 words up to 215

    data = random_bytes(random_number(50, 215))

  key = hashlib.pbkdf2_hmac("sha256", word, salt_bytes, rounds, 32)

  return "%s%d*%s*%s*%s" % (SIGNATURE, rounds, salt_bytes.hex(), data.hex(), key_mac(key, data).hex())


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False:
    return None

  fields = hash_in[len(SIGNATURE):].split("*")

  if len(fields) != 4:
    return None

  try:
    rounds = number(fields[0])
    salt   = unhex(fields[1])
    data   = unhex(fields[2])
    mac    = unhex(fields[3])
  except (ValueError, IndexError):
    return None

  if rounds > ITER_MAX:
    return None

  if (len(salt) in (16, 64)) == False:
    return None

  if (len(data) < 1) or (len(data) > DATA_MAX) or (len(mac) != 32):
    return None

  key = hashlib.pbkdf2_hmac("sha256", word, salt, rounds, 32)

  if key_mac(key, data) != mac:
    return None

  return (hash_in, word)
