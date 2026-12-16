#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac
import random
import string

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# Matrix Secret Storage key made from a passphrase (m.secret_storage.v1.aes-hmac-sha2 with an
# m.pbkdf2 passphrase). PBKDF2-HMAC-SHA512 over the passphrase and the salt string gives a 32 byte
# key. HKDF-SHA256 with a zero salt and the empty secret name expands it to an AES key and a MAC
# key. The key check is HMAC-SHA256 over the AES-256-CTR encryption of 32 zero bytes.
#
#   $matrix-ssss$*iterations*salt_hex*iv_hex*mac_hex

SIGNATURE = "$matrix-ssss$*"

# what Element and the rust sdk use

ITERATIONS = 500000

SALT_LEN = 32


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


def ctr_zero32(key: bytes, iv: bytes) -> bytes:
  # WebCrypto AES-CTR with length 64: the low 64 bits count and wrap without a carry

  ecb = AES.new(key, AES.MODE_ECB)

  hi = iv[:8]
  lo = int.from_bytes(iv[8:], "big")

  blk0 = ecb.encrypt(hi + lo.to_bytes(8, "big"))
  blk1 = ecb.encrypt(hi + ((lo + 1) & 0xffffffffffffffff).to_bytes(8, "big"))

  return blk0 + blk1


def key_check(word: bytes, salt: bytes, rounds: int, iv: bytes) -> bytes:
  key = hashlib.pbkdf2_hmac("sha512", word, salt, rounds, 32)

  prk = hmac.new(b"\x00" * 32, key, hashlib.sha256).digest()

  aes_key = hmac.new(prk, b"\x01", hashlib.sha256).digest()
  mac_key = hmac.new(prk, aes_key + b"\x02", hashlib.sha256).digest()

  ct = ctr_zero32(aes_key, iv)

  mac = hmac.new(mac_key, ct, hashlib.sha256).digest()

  return mac


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  salt_str = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(SALT_LEN)).encode()

  iv = bytearray(random_bytes(16))

  # js-sdk clears bit 63. Now and then take a counter whose low word wraps, to cover the carry.

  iv[8] &= 0x7f

  if random.randint(0, 3) == 0:
    iv[12:16] = b"\xff\xff\xff\xff"

  iv = bytes(iv)

  mac = key_check(word, salt_str, rounds, iv)

  hash_line = "%s%d*%s*%s*%s" % (SIGNATURE, rounds, salt_str.hex(), iv.hex(), mac.hex())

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

  if len(fields) != 4:
    return None

  try:
    rounds = int(fields[0], 10)
    salt   = bytes.fromhex(fields[1])
    iv     = bytes.fromhex(fields[2])
    mac    = bytes.fromhex(fields[3])
  except ValueError:
    return None

  if (rounds < 1) or (rounds > 0xffffffff):
    return None

  if (len(salt) < 1) or (len(salt) > 128) or (len(iv) != 16) or (len(mac) != 32):
    return None

  if hmac.compare_digest(key_check(word, salt, rounds, iv), mac) == False:
    return None

  return (hash_in, word)
