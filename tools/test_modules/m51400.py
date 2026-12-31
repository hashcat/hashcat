#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import AES

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import ec

from lib.test_helpers import random_bytes, test_iteration_parameters

# Armory Bitcoin wallet, up to 0.96.x. A ROMix over SHA-512 gives an AES-256 key, which decrypts the
# private key of one address in CFB mode. The hash160 of its uncompressed public key is the check.
#
#   $armory$1*memory*iterations*seed_hex*iv_hex*encrypted_key_hex*hash160_hex

SIGNATURE = "$armory$1*"

SECP256K1_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

ENTRY_LEN = 64

# 8 MiB per candidate, the reduced count of table entries takes 64 KiB

ENTRIES    = 131072
ITERATIONS = 2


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
    'reduced': {'parameters': {'scrypt_n': 1024}},
  }


PARAMETERS = test_iteration_parameters(module_test_properties())


def romix(key: bytes, seed: bytes, entries: int) -> bytes:
  x = hashlib.sha512(key + seed).digest()

  table = [x]

  for _ in range(entries - 1):
    x = hashlib.sha512(x).digest()

    table.append(x)

  for _ in range(entries // 2):
    v = table[int.from_bytes(x[60:64], "little") % entries]

    x = hashlib.sha512(bytes(a ^ b for a, b in zip(x, v))).digest()

  return x[0:32]


def derive(word: bytes, seed: bytes, memory: int, iterations: int) -> bytes:
  key = word

  for _ in range(iterations): key = romix(key, seed, memory // ENTRY_LEN)

  return key


def address_hash(private: bytes) -> bytes:
  key = ec.derive_private_key(int.from_bytes(private, "big"), ec.SECP256K1(), default_backend())

  numbers = key.public_key().public_numbers()

  public = b"\x04" + numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")

  digest = hashlib.new("ripemd160", hashlib.sha256(public).digest()).digest()

  return digest


def valid_private(private: bytes) -> bool:
  out = 0 < int.from_bytes(private, "big") < SECP256K1_ORDER

  return out


def module_generate_hash(word, salt=None, iterations=None, scrypt_n=None):
  entries = PARAMETERS.get("scrypt_n", ENTRIES) if scrypt_n is None else int(scrypt_n)

  memory = entries * ENTRY_LEN

  seed = random_bytes(32)
  iv   = random_bytes(16)

  private = random_bytes(32)

  while valid_private(private) == False: private = random_bytes(32)

  key = derive(word, seed, memory, ITERATIONS)

  ct = AES.new(key, AES.MODE_CFB, iv, segment_size=128).encrypt(private)

  return "%s%d*%d*%s*%s*%s*%s" % (SIGNATURE, memory, ITERATIONS, seed.hex(), iv.hex(), ct.hex(), address_hash(private).hex())


def is_decimal(s: str) -> bool:
  # the module takes digits only and no leading zero

  if (s.isascii() == False) or (s.isdigit() == False):
    return False

  out = (s[0] != "0") and (len(s) <= 10)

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

  if (is_decimal(fields[0]) == False) or (is_decimal(fields[1]) == False):
    return None

  memory     = int(fields[0])
  iterations = int(fields[1])

  if (memory < 1024) or (memory > (1 << 31)) or ((memory & (memory - 1)) != 0):
    return None

  if iterations > 0xffffffff:
    return None

  for field, size in zip(fields[2:], (32, 16, 32, 20)):
    if len(field) != (size * 2):
      return None

    if all(c in "0123456789abcdefABCDEF" for c in field) == False:
      return None

  seed, iv, ct, digest = [bytes.fromhex(field) for field in fields[2:]]

  key = derive(word, seed, memory, iterations)

  private = AES.new(key, AES.MODE_CFB, iv, segment_size=128).decrypt(ct)

  if valid_private(private) == False:
    return None

  if address_hash(private) != digest:
    return None

  return (hash_in, word)
