#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import Salsa20

from lib.test_helpers import random_bytes, random_number, test_iteration_parameters

# Threema ID backup. PBKDF2-HMAC-SHA256 over the UTF-8 password and an 8 byte salt gives a 32 byte
# key. XSalsa20 with that key and a zero nonce encrypts the identity (8 characters), the private
# key (32 bytes) and the first two bytes of SHA-256 over both. The backup string is the base32 of
# salt and ciphertext.
#
#   $threema$*iterations*salt_hex*ciphertext_hex

SIGNATURE = "$threema$*"

ITERATIONS = 100000

ID_FIRST = b"*0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ID_REST  = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

MASK = 0xffffffff

SIGMA = (0x61707865, 0x3320646e, 0x79622d32, 0x6b206574)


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


def _rotl(v, c):
  return ((v << c) & MASK) | (v >> (32 - c))


def _quarter(x, a, b, c, d):
  x[b] ^= _rotl((x[a] + x[d]) & MASK,  7)
  x[c] ^= _rotl((x[b] + x[a]) & MASK,  9)
  x[d] ^= _rotl((x[c] + x[b]) & MASK, 13)
  x[a] ^= _rotl((x[d] + x[c]) & MASK, 18)


def _hsalsa20(key, nonce16):
  k = [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
  n = [int.from_bytes(nonce16[i:i + 4], "little") for i in range(0, 16, 4)]

  x = [SIGMA[0], k[0], k[1], k[2], k[3], SIGMA[1], n[0], n[1], n[2], n[3], SIGMA[2], k[4], k[5], k[6], k[7], SIGMA[3]]

  for _ in range(10):
    _quarter(x,  0,  4,  8, 12)
    _quarter(x,  5,  9, 13,  1)
    _quarter(x, 10, 14,  2,  6)
    _quarter(x, 15,  3,  7, 11)
    _quarter(x,  0,  1,  2,  3)
    _quarter(x,  5,  6,  7,  4)
    _quarter(x, 10, 11,  8,  9)
    _quarter(x, 15, 12, 13, 14)

  subkey = b"".join(x[i].to_bytes(4, "little") for i in (0, 5, 10, 15, 6, 7, 8, 9))

  return subkey


def xsalsa20_zero_nonce(key, data):
  # NaCl crypto_stream_xor from the first keystream byte, no secretbox

  subkey = _hsalsa20(key, bytes(16))

  out = Salsa20.new(key=subkey, nonce=bytes(8)).encrypt(data)

  return out


def valid_identity(ident):
  if (ident[0] in ID_FIRST) == False:
    return False

  for c in ident[1:8]:
    if (c in ID_REST) == False:
      return False

  return True


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  salt_bytes = random_bytes(8)

  ident = bytes([ID_FIRST[random_number(1, len(ID_FIRST)) - 1]] + [ID_REST[random_number(1, len(ID_REST)) - 1] for _ in range(7)])

  private_key = random_bytes(32)

  plain = ident + private_key + hashlib.sha256(ident + private_key).digest()[0:2]

  key = hashlib.pbkdf2_hmac("sha256", word, salt_bytes, rounds, 32)

  ct = xsalsa20_zero_nonce(key, plain)

  hash_line = "%s%d*%s*%s" % (SIGNATURE, rounds, salt_bytes.hex(), ct.hex())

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

  if len(fields) != 3:
    return None

  try:
    rounds = int(fields[0], 10)
    salt   = bytes.fromhex(fields[1])
    ct     = bytes.fromhex(fields[2])
  except ValueError:
    return None

  if (rounds < 1) or (rounds > MASK):
    return None

  if (len(salt) != 8) or (len(ct) != 42):
    return None

  key = hashlib.pbkdf2_hmac("sha256", word, salt, rounds, 32)

  plain = xsalsa20_zero_nonce(key, ct)

  if valid_identity(plain[0:8]) == False:
    return None

  if hashlib.sha256(plain[0:40]).digest()[0:2] != plain[40:42]:
    return None

  return (hash_in, word)
