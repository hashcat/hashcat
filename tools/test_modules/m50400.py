#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import hashlib
import random
import re
import struct

from lib.test_helpers import random_bytes

# KNX ETS keyring (.knxkeys). The key is PBKDF2-HMAC-SHA256 over the password, the fixed salt
# "1.keyring.ets.knx.org" and 65536 iterations, 16 bytes. The Signature attribute is the first 16
# bytes of SHA-256 over the element stream of the file, then 0x18 and the base64 of the key. The
# stream does not depend on the password, so the hash line carries the SHA-256 state after its
# whole blocks, their length and the last 1 to 64 bytes.
#
#   $knxkeys$*midstate*processed_length*tail*signature

SIGNATURE = "$knxkeys$*"

SALT = b"1.keyring.ets.knx.org"

ITERATIONS = 65536

K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

H0 = (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)

M32 = 0xffffffff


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


def ror(x: int, n: int) -> int:
  out = ((x >> n) | (x << (32 - n))) & M32

  return out


# hashlib keeps the SHA-256 state to itself, so the blocks before the tail are hashed here

def compress(state: tuple, block: bytes) -> tuple:
  w = list(struct.unpack(">16I", block)) + [0] * 48

  for t in range(16, 64):
    w[t] = (w[t - 16] + (ror(w[t - 15], 7) ^ ror(w[t - 15], 18) ^ (w[t - 15] >> 3)) + w[t - 7] + (ror(w[t - 2], 17) ^ ror(w[t - 2], 19) ^ (w[t - 2] >> 10))) & M32

  v = list(state)

  for t in range(64):
    ch  = (v[4] & v[5]) ^ (~v[4] & v[6])
    maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2])

    t1 = (v[7] + (ror(v[4], 6) ^ ror(v[4], 11) ^ ror(v[4], 25)) + ch + K[t] + w[t]) & M32
    t2 = ((ror(v[0], 2) ^ ror(v[0], 13) ^ ror(v[0], 22)) + maj) & M32

    v = [(t1 + t2) & M32, v[0], v[1], v[2], (v[3] + t1) & M32, v[4], v[5], v[6]]

  out = tuple((a + b) & M32 for a, b in zip(state, v))

  return out


def finish(state: tuple, processed: int, data: bytes) -> bytes:
  total = processed + len(data)

  msg = data + b"\x80" + b"\x00" * ((55 - total) % 64) + struct.pack(">Q", total * 8)

  for i in range(0, len(msg), 64):
    state = compress(state, msg[i:i + 64])

  out = struct.pack(">8I", *state)

  return out


def key_suffix(word: bytes) -> bytes:
  key = hashlib.pbkdf2_hmac("sha256", word, SALT, ITERATIONS, 16)

  b64 = base64.b64encode(key)

  out = bytes([len(b64)]) + b64

  return out


def put(value: bytes) -> bytes:
  out = bytes([len(value)]) + value

  return out


def random_value() -> bytes:
  alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=.:- "

  out = bytes(random.choice(alphabet) for _ in range(random.randint(0, 48)))

  return out


# a Keyring element with a few child elements, the shape ETS writes, with random values

def random_stream() -> bytes:
  out = b"\x01" + put(b"Keyring")

  out += put(b"Created") + put(b"2024-%02d-%02dT%02d:%02d:%02d" % (random.randint(1, 12), random.randint(1, 28), random.randint(0, 23), random.randint(0, 59), random.randint(0, 59)))
  out += put(b"CreatedBy") + put(b"ETS 5.7.7 (Build 1428)")
  out += put(b"Project") + put(random_value())

  for _ in range(random.randint(0, 12)):
    out += b"\x01" + put(b"Group") + put(b"Address") + put(b"%d" % random.randint(1, 65535)) + put(b"Key") + put(base64.b64encode(random_bytes(16))) + b"\x02"

  out += b"\x02"

  return out


def module_generate_hash(word, salt=None, iterations=None):
  stream = random_stream()

  signature = hashlib.sha256(stream + key_suffix(word)).digest()[:16]

  tail_len  = ((len(stream) - 1) % 64) + 1
  processed = len(stream) - tail_len

  state = H0

  for i in range(0, processed, 64):
    state = compress(state, stream[i:i + 64])

  hash_line = "%s%s*%d*%s*%s" % (SIGNATURE, struct.pack(">8I", *state).hex(), processed, stream[processed:].hex(), signature.hex())

  return hash_line


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1: return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False: return None

  fields = hash_in[len(SIGNATURE):].split("*")

  if len(fields) != 4: return None

  if re.fullmatch(r"[0-9a-fA-F]{64}", fields[0]) is None: return None
  if re.fullmatch(r"[1-9][0-9]{0,8}|0", fields[1]) is None: return None
  if re.fullmatch(r"([0-9a-fA-F]{2}){1,64}", fields[2]) is None: return None
  if re.fullmatch(r"[0-9a-fA-F]{32}", fields[3]) is None: return None

  midstate  = bytes.fromhex(fields[0])
  tail      = bytes.fromhex(fields[2])
  signature = bytes.fromhex(fields[3])

  processed = int(fields[1], 10)

  if (processed % 64) != 0: return None

  if processed > 128 * 1024 * 1024: return None

  state = struct.unpack(">8I", midstate)

  if finish(state, processed, tail + key_suffix(word))[:16] != signature: return None

  return (hash_in, word)
