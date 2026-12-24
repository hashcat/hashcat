#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, random_hex_string, test_iteration_parameters

# Huawei HiSuite / KoBackup v4 backup password, as kobackupdec reads the BackupFilesTypeInfo row
# of info.xml (type_attch 3):
#
#   K    = PBKDF2-HMAC-SHA256 (password, pwkey_salt[0:16], iter1, 32)
#   bkey = first 32 bytes of the AES-256-GCM decryption of e_perbackupkey under K, nonce
#          pwkey_salt[16:32], a 16 byte nonce
#   checkMsg[0:32] = PBKDF2-HMAC-SHA256 (bkey, checkMsg[32:64], iter2, 32)
#
#   $kobackup$*4*iter1*iter2*pwkey_salt_hex*e_perbackupkey_hex*checkMsg_hex
#
# kobackupdec uses 5000 for both counts. The GCM tag in e_perbackupkey[32:48] is not checked.

SIGNATURE = "$kobackup$*"

ITERATIONS = 5000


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
    'normal': {'parameters': {'iterations': 5000}},
    'reduced': {'parameters': {'iterations': 2}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def check_msg(word: bytes, pwkey_salt: bytes, e_perbackupkey: bytes, check_salt: bytes, iter1: int, iter2: int) -> bytes:
  k = hashlib.pbkdf2_hmac("sha256", word, pwkey_salt[0:16], iter1, 32)

  aead = AES.new(k, AES.MODE_GCM, nonce=pwkey_salt[16:32])

  bkey = aead.decrypt(e_perbackupkey)[0:32]

  out = hashlib.pbkdf2_hmac("sha256", bkey, check_salt, iter2, 32)

  return out


def module_generate_hash(word, salt=None, iterations=None, iterations2=None):
  iter1 = ITERATIONS if iterations is None else int(iterations)
  iter2 = iter1 if iterations2 is None else int(iterations2)

  pwkey_salt = random_bytes(32)
  check_salt = random_bytes(32)

  # later readers report the backup key as 32 hex characters, the check does not depend on it

  bkey = random_hex_string(32).encode()

  k = hashlib.pbkdf2_hmac("sha256", word, pwkey_salt[0:16], iter1, 32)

  aead = AES.new(k, AES.MODE_GCM, nonce=pwkey_salt[16:32])

  ct, tag = aead.encrypt_and_digest(bkey)

  e_perbackupkey = ct + tag

  check = hashlib.pbkdf2_hmac("sha256", bkey, check_salt, iter2, 32) + check_salt

  hash_line = "%s4*%d*%d*%s*%s*%s" % (SIGNATURE, iter1, iter2, pwkey_salt.hex(), e_perbackupkey.hex(), check.hex())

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

  if len(fields) != 6:
    return None

  if fields[0] != "4":
    return None

  if (fields[1].isdigit() == False) or (fields[2].isdigit() == False):
    return None

  if (len(fields[1]) > 7) or (len(fields[2]) > 7):
    return None

  try:
    iter1          = int(fields[1], 10)
    iter2          = int(fields[2], 10)
    pwkey_salt     = bytes.fromhex(fields[3])
    e_perbackupkey = bytes.fromhex(fields[4])
    check          = bytes.fromhex(fields[5])
  except ValueError:
    return None

  if (iter1 < 1) or (iter2 < 1):
    return None

  if (len(pwkey_salt) != 32) or (len(e_perbackupkey) != 48) or (len(check) != 64):
    return None

  if check_msg(word, pwkey_salt, e_perbackupkey, check[32:64], iter1, iter2) != check[0:32]:
    return None

  return (hash_in, word)
