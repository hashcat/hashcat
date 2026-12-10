#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import hashlib

from Crypto.Cipher import Salsa20

from lib.test_helpers import random_bytes, random_number

# rclone encrypted configuration. The key is SHA-256 ("[" . $pass . "][rclone-config]") and the
# config text is sealed in one NaCl secretbox (XSalsa20-Poly1305) under a random 24-byte nonce.
# rclone writes base64 (nonce || tag || ciphertext) after a RCLONE_ENCRYPT_V0: line, and the hash
# line carries that base64 unchanged:
#
#   $rclone$0$<base64>

SIGNATURE = "$rclone$0$"

M32 = 0xffffffff

SIGMA = b"expand 32-byte k"


def rotl(v, c):
  r = ((v << c) | (v >> (32 - c))) & M32

  return r


def words(b):
  w = [int.from_bytes(b[i:i + 4], "little") for i in range(0, len(b), 4)]

  return w


def hsalsa20(key: bytes, nonce16: bytes) -> bytes:
  s = words(SIGMA)
  k = words(key)
  n = words(nonce16)

  x = [s[0], k[0], k[1], k[2], k[3], s[1], n[0], n[1], n[2], n[3], s[2], k[4], k[5], k[6], k[7], s[3]]

  for _ in range(10):
    for a, b, c, d in ((0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11), (0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14)):
      x[b] ^= rotl((x[a] + x[d]) & M32, 7)
      x[c] ^= rotl((x[b] + x[a]) & M32, 9)
      x[d] ^= rotl((x[c] + x[b]) & M32, 13)
      x[a] ^= rotl((x[d] + x[c]) & M32, 18)

  sub = b"".join(x[i].to_bytes(4, "little") for i in (0, 5, 10, 15, 6, 7, 8, 9))

  return sub


def poly1305(key: bytes, msg: bytes) -> bytes:
  r = int.from_bytes(key[0:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
  s = int.from_bytes(key[16:32], "little")
  p = (1 << 130) - 5
  h = 0

  for i in range(0, len(msg), 16):
    h = ((h + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r) % p

  tag = ((h + s) & ((1 << 128) - 1)).to_bytes(16, "little")

  return tag


def keystream_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
  # the first 32 bytes of the XSalsa20 stream are the Poly1305 key, the rest encrypts

  sub = hsalsa20(key, nonce[0:16])

  out = Salsa20.new(key=sub, nonce=nonce[16:24]).encrypt(bytes(32) + data)

  return out


def config_key(word: bytes) -> bytes:
  key = hashlib.sha256(b"[" + word + b"][rclone-config]").digest()

  return key


def config_text() -> bytes:
  # INI text the way rclone writes it, up to a few KiB. One in eight is empty and one in eight is
  # cut to 1 to 31 bytes, so that the Poly1305 tail, a short plaintext check and the multi-block
  # paths are all reached.

  remotes = random_number(1, 12)

  lines = []

  for i in range(remotes):
    lines.append("[remote%d]" % i)
    lines.append("type = s3")
    lines.append("access_key_id = %s" % random_bytes(10).hex().upper())
    lines.append("secret_access_key = %s" % base64.b64encode(random_bytes(random_number(15, 300))).decode())
    lines.append("")

  pt = "\n".join(lines).encode()

  kind = random_number(0, 7)

  if kind == 0:
    pt = b""

  if kind == 1:
    pt = pt[0:random_number(1, 31)]

  return pt


def seal(word: bytes, nonce: bytes, pt: bytes) -> bytes:
  out = keystream_xor(config_key(word), nonce, pt)

  ct  = out[32:]
  tag = poly1305(out[0:32], ct)

  blob = nonce + tag + ct

  return blob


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


def module_generate_hash(word, salt=None, iterations=None):
  blob = seal(word, random_bytes(24), config_text())

  hash_line = SIGNATURE + base64.b64encode(blob).decode()

  return hash_line


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False:
    return None

  try:
    blob = base64.b64decode(hash_in[len(SIGNATURE):], validate=True)
  except ValueError:
    return None

  if len(blob) < (24 + 16):
    return None

  nonce = blob[0:24]
  tag   = blob[24:40]
  ct    = blob[40:]

  out = keystream_xor(config_key(word), nonce, ct)

  if poly1305(out[0:32], ct) != tag:
    return None

  return (hash_in, word)
