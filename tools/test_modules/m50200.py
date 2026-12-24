#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac
import random
import re

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# Arq 5 encryptionv3.dat (and encryptionv2.dat, encryptionv1.dat), and encrypted_master_keys.dat of
# Arq Cloud Backup: magic || salt (8) || HMAC (32) || IV (16) || ciphertext. The magic is
# "ENCRYPTIONV2" in all three Arq 5 files and "ARQ_ENCRYPTED_MASTER_KEYS" in Arq Cloud Backup.
# PBKDF2-HMAC-SHA1 over the UTF-8 password, 200000 iterations, gives 64 bytes: the AES-256 key, then
# the HMAC-SHA256 key. The master keys (three 32 byte keys, two in encryptionv2.dat) are encrypted
# with AES-256-CBC and PKCS#7 padding, and the HMAC covers IV || ciphertext.
#
#   $arq$*1*iterations*salt_hex*iv_hex*ciphertext_hex*hmac_hex

SIGNATURE = "$arq$*1*"

ITERATIONS = 200000

CT_LEN_MAX = 1024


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


def pkcs7(data: bytes) -> bytes:
  pad = 16 - (len(data) % 16)

  padded = data + bytes([pad]) * pad

  return padded


def key_file_mac(word: bytes, salt: bytes, iv: bytes, ct: bytes, rounds: int) -> bytes:
  dk = hashlib.pbkdf2_hmac("sha1", word, salt, rounds, 64)

  mac = hmac.new(dk[32:64], iv + ct, hashlib.sha256).digest()

  return mac


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  salt_bytes = random_bytes(8)
  iv         = random_bytes(16)

  # three master keys as encryptionv3.dat holds them, or two as in encryptionv2.dat

  keys = random_bytes(32 * random.choice([2, 3]))

  dk = hashlib.pbkdf2_hmac("sha1", word, salt_bytes, rounds, 64)

  ct = AES.new(dk[0:32], AES.MODE_CBC, iv=iv).encrypt(pkcs7(keys))

  mac = hmac.new(dk[32:64], iv + ct, hashlib.sha256).digest()

  hash_line = "%s%d*%s*%s*%s*%s" % (SIGNATURE, rounds, salt_bytes.hex(), iv.hex(), ct.hex(), mac.hex())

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

  # digits only, no leading zero, as module_hash_decode () takes them

  if re.fullmatch("[1-9][0-9]{0,9}", fields[0]) is None:
    return None

  try:
    rounds     = int(fields[0], 10)
    salt_bytes = bytes.fromhex(fields[1])
    iv         = bytes.fromhex(fields[2])
    ct         = bytes.fromhex(fields[3])
    mac        = bytes.fromhex(fields[4])
  except ValueError:
    return None

  if (rounds < 1) or (rounds > 0xffffffff):
    return None

  if (len(salt_bytes) != 8) or (len(iv) != 16) or (len(mac) != 32):
    return None

  if (len(ct) < 16) or (len(ct) > CT_LEN_MAX) or ((len(ct) % 16) != 0):
    return None

  want = key_file_mac(word, salt_bytes, iv, ct, rounds)

  if hmac.compare_digest(want, mac) == False:
    return None

  return (hash_in, word)
