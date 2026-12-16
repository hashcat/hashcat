#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from lib.test_helpers import random_bytes, test_iteration_parameters

# FileZilla client master password, as libfilezilla's private_key::from_password derives it.
# PBKDF2-HMAC-SHA256 over the UTF-8 password and a 32 byte salt gives an X25519 private key. The
# public key, the private key times the base point u = 9, is what FileZilla stores next to the salt.
#
#   $filezilla$*iterations*salt_hex*pubkey_hex

SIGNATURE = "$filezilla$*"

# libfilezilla's private_key::min_iterations, the only count FileZilla uses

ITERATIONS = 100000

SALT_LEN = 32

P = (1 << 255) - 19

A24 = 121665


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [1, 256],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
    },
    'reduced': {'parameters': {'iterations': 1000}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


# RFC 7748 section 5, the Montgomery ladder on the u coordinate

def x25519(scalar: bytes, u_bytes: bytes) -> bytes:
  k = bytearray(scalar)

  k[ 0] &= 248
  k[31] &= 127
  k[31] |= 64

  k_int = int.from_bytes(bytes(k), "little")

  x_1 = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
  x_2 = 1
  z_2 = 0
  x_3 = x_1
  z_3 = 1

  swap = 0

  for t in range(254, -1, -1):
    k_t = (k_int >> t) & 1

    swap ^= k_t

    if swap == 1:
      x_2, x_3 = x_3, x_2
      z_2, z_3 = z_3, z_2

    swap = k_t

    a  = (x_2 + z_2) % P
    aa = (a * a) % P
    b  = (x_2 - z_2) % P
    bb = (b * b) % P
    e  = (aa - bb) % P
    c  = (x_3 + z_3) % P
    d  = (x_3 - z_3) % P
    da = (d * a) % P
    cb = (c * b) % P

    x_3 = ((da + cb) * (da + cb)) % P
    z_3 = (x_1 * (da - cb) * (da - cb)) % P
    x_2 = (aa * bb) % P
    z_2 = (e * (aa + A24 * e)) % P

  if swap == 1:
    x_2, x_3 = x_3, x_2
    z_2, z_3 = z_3, z_2

  u = (x_2 * pow(z_2, P - 2, P)) % P

  return u.to_bytes(32, "little")


def public_key(word: bytes, salt: bytes, rounds: int) -> bytes:
  key = hashlib.pbkdf2_hmac("sha256", word, salt, rounds, 32)

  pub = x25519(key, (9).to_bytes(32, "little"))

  return pub


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  salt_bytes = random_bytes(SALT_LEN)

  pub = public_key(word, salt_bytes, rounds)

  hash_line = "%s%d*%s*%s" % (SIGNATURE, rounds, salt_bytes.hex(), pub.hex())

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
    pub    = bytes.fromhex(fields[2])
  except ValueError:
    return None

  if rounds < 1:
    return None

  if (len(salt) != SALT_LEN) or (len(pub) != 32):
    return None

  if public_key(word, salt, rounds) != pub:
    return None

  return (hash_in, word)
