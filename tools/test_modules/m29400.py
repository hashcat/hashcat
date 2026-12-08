#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import struct
import zlib

from Crypto.Cipher import AES
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from lib.pyserpent import Serpent
from lib.pytwofish import Twofish
from lib.test_helpers import random_bytes, random_number, runtime_iteration_limit

# VeraCrypt 1.26.29 and later with the Argon2id header KDF. The header key is Argon2id over the
# password and the 64 byte salt, with p = 1, an output of 192 bytes, and t and m taken from the PIM
# (get_argon2_params () in Pkcs5.c). The 448 bytes after the salt are encrypted with XTS, data unit
# 0, by one cipher or a cascade of two or three. A cascade named A-B-C encrypts with C first, and
# the i-th cipher in that order takes data key i and tweak key n + i, 32 bytes each.
#
# Hash line: $veracrypt$<salt hex>$<encrypted header hex>[$<pim>]
#
# Kuznyechik has no Python implementation here, so the cascades that use it are not generated.

SALT_LEN = 64
DATA_LEN = 448

CASCADES = ["aes", "serpent", "twofish", "camellia", "serpent-aes", "twofish-serpent", "aes-twofish", "camellia-serpent", "aes-twofish-serpent", "serpent-twofish-aes"]

TEST_LIMIT = runtime_iteration_limit()

if TEST_LIMIT is not None:
  if TEST_LIMIT < 4 or TEST_LIMIT % 4 != 0:
    raise ValueError("VeraCrypt Argon2id runtime limits must be multiples of four")


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 128],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
    },
    'runtime': {'limit': 8},
  }


class _Aes:
  def __init__(self, key):
    self.cipher = AES.new(key, AES.MODE_ECB)

  def encrypt(self, block):
    return self.cipher.encrypt(block)

  def decrypt(self, block):
    return self.cipher.decrypt(block)


class _Camellia:
  def __init__(self, key):
    self.cipher = Cipher(algorithms.Camellia(key), modes.ECB())

  def encrypt(self, block):
    enc = self.cipher.encryptor()

    return enc.update(block) + enc.finalize()

  def decrypt(self, block):
    dec = self.cipher.decryptor()

    return dec.update(block) + dec.finalize()


CIPHERS = {"aes": _Aes, "serpent": Serpent, "twofish": Twofish, "camellia": _Camellia}


def argon2_cost(pim):
  # get_argon2_params () in VeraCrypt's Pkcs5.c

  if pim is None or pim <= 0:
    pim = 12

  m_mib = min(64 + (pim - 1) * 32, 1024)

  if pim <= 31:
    t = 3 + (pim - 1) // 3
  else:
    t = 13 + (pim - 31)

  m = m_mib * 1024

  if TEST_LIMIT is not None:
    t = min(t, TEST_LIMIT // 4)
    m = min(m, 4096)

  return (t, m)


def header_key(word, salt, pim):
  t, m = argon2_cost(pim)

  return hash_secret_raw(word, salt, time_cost=t, memory_cost=m, parallelism=1, hash_len=192, type=Type.ID, version=19)


def xts(cipher, key_data, key_tweak, data, decrypt):
  data_cipher  = CIPHERS[cipher](key_data)
  tweak_cipher = CIPHERS[cipher](key_tweak)

  tweak = tweak_cipher.encrypt(b"\x00" * 16)

  step = data_cipher.decrypt if decrypt is True else data_cipher.encrypt

  out = bytearray()

  for off in range(0, len(data), 16):
    block = bytes(a ^ b for a, b in zip(data[off:off + 16], tweak))
    block = bytes(a ^ b for a, b in zip(step(block), tweak))

    out += block

    value = int.from_bytes(tweak, "little") << 1

    if value >> 128:
      value = (value & ((1 << 128) - 1)) ^ 0x87

    tweak = value.to_bytes(16, "little")

  return bytes(out)


def run_cascade(cascade, key, data, decrypt):
  order = list(reversed(cascade.split("-")))

  n = len(order)

  steps = list(enumerate(order))

  if decrypt is True:
    steps.reverse()

  for i, cipher in steps:
    data = xts(cipher, key[i * 32:(i + 1) * 32], key[(n + i) * 32:(n + i + 1) * 32], data, decrypt)

  return data


def header_plain():
  master_keys = random_bytes(256)

  body = bytearray(DATA_LEN)

  body[0:4] = b"VERA"
  body[4:6] = struct.pack(">H", 5)
  body[6:8] = struct.pack(">H", 0x011a)
  body[8:12] = struct.pack(">I", zlib.crc32(master_keys))

  body[36:44] = struct.pack(">Q", 16 * 1024 * 1024)
  body[44:52] = struct.pack(">Q", 128 * 1024)
  body[52:60] = struct.pack(">Q", 16 * 1024 * 1024)
  body[64:68] = struct.pack(">I", 512)

  body[188:192] = struct.pack(">I", zlib.crc32(bytes(body[0:188])))
  body[192:448] = master_keys

  return bytes(body)


def header_valid(body):
  if body[0:4] != b"VERA":
    return False

  return struct.unpack(">I", body[8:12])[0] == zlib.crc32(body[192:448])


def hash_line(salt, data, pim):
  line = "$veracrypt$%s$%s" % (salt.hex(), data.hex())

  if pim is not None:
    line += "$%d" % pim

  return line


def module_generate_hash(word, salt, pim=None, salt_raw=None, data=None):
  if data is None:
    salt_raw = random_bytes(SALT_LEN)

    # a volume made without a PIM, or with a small one

    if random_number(0, 1) == 1:
      pim = random_number(1, 4)

    cascade = CASCADES[random_number(0, len(CASCADES) - 1)]

    key = header_key(word, salt_raw, pim)

    return hash_line(salt_raw, run_cascade(cascade, key, header_plain(), False), pim)

  key = header_key(word, salt_raw, pim)

  for cascade in CASCADES:
    if header_valid(run_cascade(cascade, key, data, True)) is True:
      return hash_line(salt_raw, data, pim)

  return None


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 0:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  fields = hash_in.split("$")

  if fields[0] != "" or fields[1] != "veracrypt":
    return None

  if len(fields) not in (4, 5):
    return None

  if len(fields[2]) != SALT_LEN * 2 or len(fields[3]) != DATA_LEN * 2:
    return None

  pim = None

  if len(fields) == 5:
    if fields[4].isdecimal() is False:
      return None

    pim = int(fields[4])

  try:
    salt_raw = bytes.fromhex(fields[2])
    data     = bytes.fromhex(fields[3])
  except ValueError:
    return None

  new_hash = module_generate_hash(word, None, pim, salt_raw, data)

  if new_hash is None:
    return None

  return (new_hash, word)
