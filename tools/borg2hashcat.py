#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Extracts a BorgBackup 1.x key into the $borg$ hash line accepted by hashcat mode 47400.
#
# Accepted input, any number of paths:
#   a keyfile, ~/.config/borg/keys/* or the output of 'borg key export': 'BORG_KEY <repo id>',
#     then the base64 key
#   a repository config file in repokey mode, or the repository directory that holds it: the
#     same base64 key in the 'key' entry of the [repository] section
#
# The key decodes to a msgpack map {version, algorithm, iterations, salt, hash, data}. Borg 1.x
# only ever writes algorithm 'sha256' (PBKDF2-HMAC-SHA256, AES-256-CTR, HMAC-SHA256). The BLAKE2b
# key types differ in the chunk id hash only, and their key is protected the same way. Borg 2
# protects its key with Argon2 and ChaCha20-Poly1305, which this mode does not cover.

import binascii
import configparser
import os
import sys

SALT_LEN = 32
HASH_LEN = 32
DATA_MAX = 512


class MsgpackReader:
  # just enough msgpack for the key map: maps, raw/str, bin, integers, booleans and nil

  def __init__(self, buf: bytes):
    self.buf = buf
    self.pos = 0

  def take(self, n: int) -> bytes:
    if (self.pos + n) > len(self.buf):
      raise ValueError("truncated msgpack data")

    out = self.buf[self.pos:self.pos + n]

    self.pos += n

    return out

  def uint(self, n: int) -> int:
    return int.from_bytes(self.take(n), "big")

  def sint(self, n: int) -> int:
    return int.from_bytes(self.take(n), "big", signed=True)

  def read(self, depth: int = 0):
    if depth > 4:
      raise ValueError("msgpack data nested too deep")

    t = self.uint(1)

    if t <= 0x7f:
      return t

    if t >= 0xe0:
      return t - 0x100

    if (t & 0xf0) == 0x80:
      return self.read_map(t & 0x0f, depth)

    if (t & 0xe0) == 0xa0:
      return self.take(t & 0x1f)

    simple = {0xc0: None, 0xc2: False, 0xc3: True}

    if t in simple:
      return simple[t]

    raw_len = {0xc4: 1, 0xc5: 2, 0xc6: 4, 0xd9: 1, 0xda: 2, 0xdb: 4}

    if t in raw_len:
      return self.take(self.uint(raw_len[t]))

    uint_len = {0xcc: 1, 0xcd: 2, 0xce: 4, 0xcf: 8}

    if t in uint_len:
      return self.uint(uint_len[t])

    sint_len = {0xd0: 1, 0xd1: 2, 0xd2: 4, 0xd3: 8}

    if t in sint_len:
      return self.sint(sint_len[t])

    if t == 0xde:
      return self.read_map(self.uint(2), depth)

    if t == 0xdf:
      return self.read_map(self.uint(4), depth)

    raise ValueError("unexpected msgpack type 0x%02x" % t)

  def read_map(self, count: int, depth: int) -> dict:
    out = {}

    for _ in range(count):
      k = self.read(depth + 1)
      v = self.read(depth + 1)

      if isinstance(k, bytes):
        k = k.decode("ascii", errors="replace")

      out[k] = v

    return out


def key_from_file(path: str) -> str:
  if os.path.isdir(path):
    path = os.path.join(path, "config")

  with open(path, "rb") as f:
    raw = f.read(1024 * 1024)

  if raw.startswith(b"BORG_KEY "):
    lines = raw.decode("ascii", errors="replace").splitlines()

    return "".join(lines[1:])

  # A paper export opens with a line on how to import it, and the BORG PAPER KEY line follows

  head = raw[:512]

  if (b"BORG PAPER KEY" in head) or (head.lower().startswith(b"<!doctype html>")):
    raise ValueError("paper and HTML key exports are not supported, export the key with 'borg key export' instead")

  config = configparser.ConfigParser(interpolation=None)

  try:
    config.read_string(raw.decode("utf-8", errors="replace"))
  except configparser.Error:
    raise ValueError("neither a borg keyfile nor a repository config file") from None

  if config.has_section("repository") == False:
    raise ValueError("neither a borg keyfile nor a repository config file")

  key = config.get("repository", "key", fallback="").strip()

  if key == "":
    raise ValueError("repository config holds no key (keyfile mode, or an unencrypted repository)")

  return key


def extract(path: str) -> str:
  key_b64 = key_from_file(path)

  try:
    blob = binascii.a2b_base64(key_b64)
  except (ValueError, binascii.Error):
    raise ValueError("key is not valid base64") from None

  reader = MsgpackReader(blob)

  enc_key = reader.read()

  if isinstance(enc_key, dict) == False:
    raise ValueError("key is not a msgpack map")

  algorithm = enc_key.get("algorithm")

  if isinstance(algorithm, bytes):
    algorithm = algorithm.decode("ascii", errors="replace")

  if (isinstance(algorithm, str)) and (algorithm.startswith("argon2")):
    raise ValueError("borg 2 key (%s) is not supported, mode 47400 covers borg 1.x keys only" % algorithm)

  if algorithm != "sha256":
    raise ValueError("unsupported key algorithm %r" % (algorithm,))

  if enc_key.get("version") != 1:
    raise ValueError("unsupported key version %r" % (enc_key.get("version"),))

  iterations = enc_key.get("iterations")
  salt       = enc_key.get("salt")
  mac        = enc_key.get("hash")
  data       = enc_key.get("data")

  if (isinstance(iterations, int) == False) or (isinstance(iterations, bool) == True):
    raise ValueError("iterations missing")

  if (iterations < 1) or (iterations > 0xffffffff):
    raise ValueError("iterations %d out of range" % iterations)

  if (isinstance(salt, bytes) == False) or (len(salt) != SALT_LEN):
    raise ValueError("salt is not %d bytes" % SALT_LEN)

  if (isinstance(mac, bytes) == False) or (len(mac) != HASH_LEN):
    raise ValueError("hash is not %d bytes" % HASH_LEN)

  if (isinstance(data, bytes) == False) or (len(data) < 1):
    raise ValueError("encrypted data missing")

  if len(data) > DATA_MAX:
    raise ValueError("encrypted data is %d bytes, mode 47400 accepts up to %d" % (len(data), DATA_MAX))

  return "$borg$*%d*%s*%s*%s" % (iterations, salt.hex(), mac.hex(), data.hex())


def main():
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s <keyfile | repository config | repository dir> [...]\n" % sys.argv[0])
    sys.exit(1)

  rc = 0

  for path in sys.argv[1:]:
    try:
      print(extract(path))
    except Exception as e:
      sys.stderr.write("%s: %s\n" % (path, e))
      rc = 1

  sys.exit(rc)


if __name__ == "__main__":
  main()
