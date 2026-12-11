#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac
import struct

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, random_number, split_hash_word, test_iteration_parameters

# BorgBackup 1.x key, as KeyfileKeyBase.encrypt_key_file () in src/borg/crypto/key.py writes it:
#
#   key  = PBKDF2-HMAC-SHA256(passphrase, salt, iterations, 32)
#   hash = HMAC-SHA256(key, plaintext)
#   data = AES-256-CTR(key, IV = 16 zero bytes)(plaintext)
#
# Hash line: $borg$*<iterations>*<salt_hex>*<hash_hex>*<data_hex>
#
# The plaintext is a msgpack Key map. Its size depends on the key type, which the generator draws:
# HMAC-SHA256 keys come to about 210 bytes and BLAKE2b keys to about 400. A third of the vectors
# carry arbitrary data of 1 to 512 bytes instead, so the kernel sees every tail length.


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
    'normal': {'parameters': {'iterations': 100000}},
    'reduced': {
      'parameters': {'iterations': 2},
    },
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def _pack_raw(b: bytes) -> bytes:
  # borg 1.x packs with use_bin_type=False, so bytes go out as the old raw type

  if len(b) < 32:
    return bytes([0xa0 | len(b)]) + b

  return b"\xda" + struct.pack(">H", len(b)) + b


def _pack_int(v: int) -> bytes:
  if (v >= 0) and (v < 128):
    return bytes([v])

  if (v >= -32) and (v < 0):
    return struct.pack(">b", v)

  if (v >= -128) and (v < 128):
    return b"\xd0" + struct.pack(">b", v)

  if (v >= -32768) and (v < 32768):
    return b"\xd1" + struct.pack(">h", v)

  return b"\xd2" + struct.pack(">i", v)


def _borg_key_plaintext(blake2: bool) -> bytes:
  mac_len = 128 if blake2 == True else 32

  # chunk_seed is a signed 32-bit value, so its encoding runs from one to five bytes

  seed = int.from_bytes(random_bytes(4), "big", signed=True) >> (8 * random_number(0, 3))

  fields = [
    (b"version",       _pack_int(1)),
    (b"repository_id", _pack_raw(random_bytes(32))),
    (b"enc_key",       _pack_raw(random_bytes(32))),
    (b"enc_hmac_key",  _pack_raw(random_bytes(mac_len))),
    (b"id_key",        _pack_raw(random_bytes(mac_len))),
    (b"chunk_seed",    _pack_int(seed)),
  ]

  if random_number(0, 1) == 1:
    fields.append((b"tam_required", b"\xc3"))

  out = bytes([0x80 | len(fields)])

  for name, value in fields:
    out += _pack_raw(name) + value

  return out


def _aes256_ctr(key: bytes, data: bytes) -> bytes:
  cipher = AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=0)

  return cipher.encrypt(data)


def module_generate_hash(word, salt=None, iterations=None):
  iterations = ITERATION_PARAMETERS['iterations'] if iterations is None else int(iterations)

  kdf_salt = random_bytes(32)

  shape = random_number(0, 2)

  if shape == 2:
    plaintext = random_bytes(random_number(1, 512))
  else:
    plaintext = _borg_key_plaintext(shape == 1)

  key = hashlib.pbkdf2_hmac("sha256", word, kdf_salt, iterations, 32)

  mac = hmac.new(key, plaintext, hashlib.sha256).digest()

  data = _aes256_ctr(key, plaintext)

  return "$borg$*%d*%s*%s*%s" % (iterations, kdf_salt.hex(), mac.hex(), data.hex())


def module_verify_hash(line):
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_in, word = parts

  if hash_in.startswith("$borg$*") == False:
    return None

  fields = hash_in.split("*")

  if len(fields) != 5:
    return None

  try:
    iterations = int(fields[1])
    kdf_salt   = bytes.fromhex(fields[2])
    mac        = bytes.fromhex(fields[3])
    data       = bytes.fromhex(fields[4])
  except ValueError:
    return None

  if (iterations < 1) or (iterations > 0xffffffff):
    return None

  if len(kdf_salt) != 32:
    return None

  if len(mac) != 32:
    return None

  if (len(data) < 1) or (len(data) > 512):
    return None

  key = hashlib.pbkdf2_hmac("sha256", word, kdf_salt, iterations, 32)

  plaintext = _aes256_ctr(key, data)

  if hmac.compare_digest(hmac.new(key, plaintext, hashlib.sha256).digest(), mac) == False:
    return None

  return (hash_in, word)
