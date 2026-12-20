#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import struct

from lib.test_helpers import random_bytes, test_iteration_parameters

# Threema Safe. scrypt over the UTF-8 password with the Threema ID as the salt gives a 64 byte
# master key. Bytes 0 to 31 are the backup ID, which names the backup on the server, bytes 32 to
# 63 the key the backup is encrypted with.
#
#   $threemasafe$*N*r*p*threema_id*backup_id_hex

SIGNATURE = "$threemasafe$*"

SCRYPT_N = 65536
SCRYPT_R = 8
SCRYPT_P = 1

# the apps hold no Gateway ID (one starting with '*'), so Threema Safe never sees one

ID_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# OpenSSL refuses N >= 2^(16 r), as RFC 7914 asks, but the module takes it. Such a line is checked
# with the scrypt below, which is slow, so only up to this N.

PY_SCRYPT_N_MAX = 1 << 20


def rotl32(v: int, c: int) -> int:
  result = ((v << c) & 0xffffffff) | (v >> (32 - c))

  return result


def salsa20_8(b: bytes) -> bytes:
  x = list(struct.unpack("<16I", b))
  i = list(x)

  for _ in range(4):
    x[ 4] ^= rotl32((x[ 0] + x[12]) & 0xffffffff,  7)
    x[ 8] ^= rotl32((x[ 4] + x[ 0]) & 0xffffffff,  9)
    x[12] ^= rotl32((x[ 8] + x[ 4]) & 0xffffffff, 13)
    x[ 0] ^= rotl32((x[12] + x[ 8]) & 0xffffffff, 18)
    x[ 9] ^= rotl32((x[ 5] + x[ 1]) & 0xffffffff,  7)
    x[13] ^= rotl32((x[ 9] + x[ 5]) & 0xffffffff,  9)
    x[ 1] ^= rotl32((x[13] + x[ 9]) & 0xffffffff, 13)
    x[ 5] ^= rotl32((x[ 1] + x[13]) & 0xffffffff, 18)
    x[14] ^= rotl32((x[10] + x[ 6]) & 0xffffffff,  7)
    x[ 2] ^= rotl32((x[14] + x[10]) & 0xffffffff,  9)
    x[ 6] ^= rotl32((x[ 2] + x[14]) & 0xffffffff, 13)
    x[10] ^= rotl32((x[ 6] + x[ 2]) & 0xffffffff, 18)
    x[ 3] ^= rotl32((x[15] + x[11]) & 0xffffffff,  7)
    x[ 7] ^= rotl32((x[ 3] + x[15]) & 0xffffffff,  9)
    x[11] ^= rotl32((x[ 7] + x[ 3]) & 0xffffffff, 13)
    x[15] ^= rotl32((x[11] + x[ 7]) & 0xffffffff, 18)
    x[ 1] ^= rotl32((x[ 0] + x[ 3]) & 0xffffffff,  7)
    x[ 2] ^= rotl32((x[ 1] + x[ 0]) & 0xffffffff,  9)
    x[ 3] ^= rotl32((x[ 2] + x[ 1]) & 0xffffffff, 13)
    x[ 0] ^= rotl32((x[ 3] + x[ 2]) & 0xffffffff, 18)
    x[ 6] ^= rotl32((x[ 5] + x[ 4]) & 0xffffffff,  7)
    x[ 7] ^= rotl32((x[ 6] + x[ 5]) & 0xffffffff,  9)
    x[ 4] ^= rotl32((x[ 7] + x[ 6]) & 0xffffffff, 13)
    x[ 5] ^= rotl32((x[ 4] + x[ 7]) & 0xffffffff, 18)
    x[11] ^= rotl32((x[10] + x[ 9]) & 0xffffffff,  7)
    x[ 8] ^= rotl32((x[11] + x[10]) & 0xffffffff,  9)
    x[ 9] ^= rotl32((x[ 8] + x[11]) & 0xffffffff, 13)
    x[10] ^= rotl32((x[ 9] + x[ 8]) & 0xffffffff, 18)
    x[12] ^= rotl32((x[15] + x[14]) & 0xffffffff,  7)
    x[13] ^= rotl32((x[12] + x[15]) & 0xffffffff,  9)
    x[14] ^= rotl32((x[13] + x[12]) & 0xffffffff, 13)
    x[15] ^= rotl32((x[14] + x[13]) & 0xffffffff, 18)

  result = struct.pack("<16I", *[(x[k] + i[k]) & 0xffffffff for k in range(16)])

  return result


def xor_bytes(a: bytes, b: bytes) -> bytes:
  result = (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(len(a), "little")

  return result


def block_mix(b: bytes, r: int) -> bytes:
  x = b[(2 * r - 1) * 64:]

  ys = []

  for k in range(2 * r):
    x = salsa20_8(xor_bytes(x, b[k * 64:(k + 1) * 64]))

    ys.append(x)

  result = b"".join(ys[0::2]) + b"".join(ys[1::2])

  return result


def ro_mix(b: bytes, n: int, r: int) -> bytes:
  x = b
  v = []

  for _ in range(n):
    v.append(x)

    x = block_mix(x, r)

  for _ in range(n):
    j = int.from_bytes(x[(2 * r - 1) * 64:(2 * r - 1) * 64 + 8], "little") % n

    x = block_mix(xor_bytes(x, v[j]), r)

  return x


def scrypt_py(word: bytes, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
  size = 128 * r

  b = hashlib.pbkdf2_hmac("sha256", word, salt, 1, p * size)

  mixed = b"".join(ro_mix(b[k * size:(k + 1) * size], n, r) for k in range(p))

  result = hashlib.pbkdf2_hmac("sha256", word, mixed, 1, dklen)

  return result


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


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def backup_id(word: bytes, threema_id: bytes, n: int, r: int, p: int) -> bytes:
  if n >= (1 << (16 * r)):
    if n > PY_SCRYPT_N_MAX:
      raise ValueError("N too large for the Python scrypt")

    master_key = scrypt_py(word, threema_id, n, r, p, 64)
  else:
    maxmem = (128 * r * (n + p + 2)) + (1 << 20)

    master_key = hashlib.scrypt(word, salt=threema_id, n=n, r=r, p=p, dklen=64, maxmem=maxmem)

  result = master_key[0:32]

  return result


def valid_id(threema_id: str) -> bool:
  if len(threema_id) != 8:
    return False

  for c in threema_id:
    if (c in ID_CHARS) == False:
      return False

  return True


def random_id() -> str:
  rnd = random_bytes(8)

  threema_id = "".join(ID_CHARS[b % len(ID_CHARS)] for b in rnd)

  return threema_id


def module_generate_hash(word, salt=None, iterations=None, scrypt_n=None):
  n = SCRYPT_N if scrypt_n is None else int(scrypt_n)

  threema_id = random_id()

  digest = backup_id(word, threema_id.encode(), n, SCRYPT_R, SCRYPT_P)

  hash_line = "%s%d*%d*%d*%s*%s" % (SIGNATURE, n, SCRYPT_R, SCRYPT_P, threema_id, digest.hex())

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
    n      = int(fields[0], 10)
    r      = int(fields[1], 10)
    p      = int(fields[2], 10)
    digest = bytes.fromhex(fields[4])
  except ValueError:
    return None

  if (n < 2) or ((n & (n - 1)) != 0):
    return None

  if (r < 1) or (p < 1):
    return None

  threema_id = fields[3]

  if valid_id(threema_id) == False:
    return None

  if len(digest) != 32:
    return None

  try:
    computed = backup_id(word, threema_id.encode(), n, r, p)
  except (ValueError, MemoryError):
    return None

  if computed != digest:
    return None

  return (hash_in, word)
