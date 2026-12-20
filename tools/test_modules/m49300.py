#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import struct
import zlib

from argon2.low_level import Type, hash_secret_raw

from lib.test_helpers import random_bytes, random_number, split_hash_word, test_iteration_parameters

# Wire backup. key = Argon2id (password, salt, t = opslimit, m = memlimit / 1024 KiB, one lane, 32
# bytes), as libsodium crypto_pwhash gives it. The backup is a libsodium secretstream
# (XChaCha20-Poly1305) under that key.
#
#   $wire$*layout*ops*mem*salt_hex*hashed_user_id_hex*secretstream_header_hex*data_hex
#
# Layout 2 (Android legacy, AD "03") and 4 (cross-platform, AD the 1024 byte header) carry the
# first message whole and are checked by its Poly1305 tag. Layout 1 (web legacy, one message, no
# AD) carries the encrypted tag byte and the first 32 ZIP bytes, checked as known plaintext.
#
# Every writer uses ops 4 and mem 33554432.

SIGNATURE = "$wire$"

CHUNK = 4096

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
      'association_parameters': [{"m": 4096, "t": (1, 2)}],
    },
    'reduced': {'parameters': {'argon2_memory_max': 4096, 'argon2_passes_max': 2}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def rotl(v, c):
  return ((v << c) & MASK) | (v >> (32 - c))


def chacha_core(s):
  x = list(s)

  for _ in range(10):
    for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15), (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
      x[a] = (x[a] + x[b]) & MASK
      x[d] = rotl(x[d] ^ x[a], 16)
      x[c] = (x[c] + x[d]) & MASK
      x[b] = rotl(x[b] ^ x[c], 12)
      x[a] = (x[a] + x[b]) & MASK
      x[d] = rotl(x[d] ^ x[a],  8)
      x[c] = (x[c] + x[d]) & MASK
      x[b] = rotl(x[b] ^ x[c],  7)

  return x


def le_words(b):
  return list(struct.unpack("<%dI" % (len(b) // 4), b))


def hchacha20(key, inp):
  x = chacha_core(list(SIGMA) + le_words(key) + le_words(inp))

  out = struct.pack("<8I", *(x[0:4] + x[12:16]))

  return out


def chacha20_keystream(subkey, inonce, block, length):
  # IETF ChaCha20, nonce = secretstream counter 1 || the last 8 header bytes

  out = b""

  while len(out) < length:
    s = list(SIGMA) + le_words(subkey) + [block, 1] + le_words(inonce)

    x = chacha_core(s)

    out += struct.pack("<16I", *[(x[i] + s[i]) & MASK for i in range(16)])

    block += 1

  return out[0:length]


def xor(a, b):
  return bytes(x ^ y for x, y in zip(a, b))


def poly1305(key, msg):
  r = int.from_bytes(key[0:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
  s = int.from_bytes(key[16:32], "little")
  p = (1 << 130) - 5
  h = 0

  for i in range(0, len(msg), 16):
    h = ((h + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r) % p

  tag = ((h + s) & ((1 << 128) - 1)).to_bytes(16, "little")

  return tag


def stream_mac(subkey, inonce, ad, block1, c):
  # libsodium pads the AD to 16 bytes, but after the ciphertext it adds mlen % 16 zero bytes

  pk = chacha20_keystream(subkey, inonce, 0, 32)

  msg = ad + bytes((16 - (len(ad) % 16)) % 16) + block1 + c + bytes(len(c) % 16) + struct.pack("<QQ", len(ad), 64 + len(c))

  tag = poly1305(pk, msg)

  return tag


def push_first(key, header, ad, m, tag):
  subkey = hchacha20(key, header[0:16])
  inonce = header[16:24]

  block1 = xor(bytes([tag]) + bytes(63), chacha20_keystream(subkey, inonce, 1, 64))

  c = xor(m, chacha20_keystream(subkey, inonce, 2, len(m)))

  out = block1[0:1] + c + stream_mac(subkey, inonce, ad, block1, c)

  return out


def wire_key(word, salt_raw, ops, mem):
  key = hash_secret_raw(word, salt_raw, time_cost=ops, memory_cost=mem // 1024, parallelism=1, hash_len=32, type=Type.ID, version=19)

  return key


def header_ad(layout, ops, mem, salt_raw, user_hash):
  if layout == 1:
    return b""

  if layout == 2:
    return b"03"

  fields = b"WBUX\x00" + struct.pack(">H", 4) + salt_raw + user_hash + struct.pack(">IIB", ops, mem, 1)

  ad = fields + bytes(1024 - len(fields))

  return ad


def jszip_start():
  # a local file header as JSZip writes it for the first file of the web backup

  data = random_bytes(random_number(16, 64))
  name = b"conversations.json"
  comp = zlib.compressobj(6, zlib.DEFLATED, -15)
  body = comp.compress(data) + comp.flush()

  lfh = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 0x000a, 0, 8, random_number(0, 0xffff), random_number(0, 0xffff), zlib.crc32(data), len(body), len(data), len(name), 0)

  start = lfh + name + body

  return start


def hash_line(layout, ops, mem, salt_raw, user_hash, header, data):
  return "%s*%d*%d*%d*%s*%s*%s*%s" % (SIGNATURE, layout, ops, mem, salt_raw.hex(), user_hash.hex(), header.hex(), data.hex())


def check_data(key, layout, ops, mem, salt_raw, user_hash, header, data):
  subkey = hchacha20(key, header[0:16])
  inonce = header[16:24]

  ks1 = chacha20_keystream(subkey, inonce, 1, 64)

  if layout == 1:
    pt = xor(data[1:33], chacha20_keystream(subkey, inonce, 2, 32))

    if (data[0] ^ ks1[0]) != 0:
      return False

    if pt[0:10] != b"PK\x03\x04\x0a\x00\x00\x00\x08\x00":
      return False

    if pt[28:30] != b"\x00\x00":
      return False

    return True

  block1 = data[0:1] + ks1[1:64]

  c = data[1:-16]

  tag = stream_mac(subkey, inonce, header_ad(layout, ops, mem, salt_raw, user_hash), block1, c)

  return tag == data[-16:]


def module_generate_hash(word, salt, t=None, m=None, argon2_memory_max=None, argon2_passes_max=None, layout=None, mem=None, salt_raw=None, user_hash=None, header=None, data=None):
  if data is None:
    if t is None:
      t = random_number(1, 4)

      t = t if (argon2_passes_max is None) else min(t, int(argon2_passes_max))

    if m is None:
      m = 1 << random_number(12, 15)

      m = m if (argon2_memory_max is None) else min(m, int(argon2_memory_max))

    ops = int(t)
    mem = int(m) * 1024

    layout = (1, 2, 4)[random_number(0, 2)]

    salt_raw  = random_bytes(16)
    user_hash = random_bytes(32)
    header    = random_bytes(24)

    key = wire_key(word, salt_raw, ops, mem)

    ad = header_ad(layout, ops, mem, salt_raw, user_hash)

    if layout == 1:
      data = push_first(key, header, ad, jszip_start(), 0)[0:33]
    else:
      size = CHUNK if (random_number(0, 1) == 0) else random_number(1, CHUNK - 1)

      tag = 0 if (size == CHUNK) else 3

      data = push_first(key, header, ad, random_bytes(size), tag)

    return hash_line(layout, ops, mem, salt_raw, user_hash, header, data)

  ops = int(t)

  key = wire_key(word, salt_raw, ops, mem)

  if check_data(key, layout, ops, mem, salt_raw, user_hash, header, data) == False:
    return None

  return hash_line(layout, ops, mem, salt_raw, user_hash, header, data)


def module_verify_hash(line):
  res = split_hash_word(line)

  if res is None:
    return None

  hash_in, word = res

  fields = hash_in.split("*")

  if len(fields) != 8:
    return None

  if fields[0] != SIGNATURE:
    return None

  if all(f.isascii() and f.isdecimal() for f in fields[1:4]) == False:
    return None

  layout, ops, mem = (int(f) for f in fields[1:4])

  if (layout in (1, 2, 4)) == False:
    return None

  if (ops < 1) or (ops > 0xffff) or (mem < 8192) or (mem > 0xffffffff):
    return None

  try:
    salt_raw  = bytes.fromhex(fields[4])
    user_hash = bytes.fromhex(fields[5])
    header    = bytes.fromhex(fields[6])
    data      = bytes.fromhex(fields[7])
  except ValueError:
    return None

  if (len(salt_raw) != 16) or (len(user_hash) != 32) or (len(header) != 24):
    return None

  if layout == 1:
    if len(data) != 33:
      return None
  elif (len(data) < 18) or (len(data) > (CHUNK + 17)):
    return None

  new_hash = module_generate_hash(word, None, t=ops, layout=layout, mem=mem, salt_raw=salt_raw, user_hash=user_hash, header=header, data=data)

  if new_hash is None:
    return None

  return (new_hash, word)
