#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes

# WinSCP master password verifier, MasterPasswordVerifier in [Configuration\Security]. PBKDF2-HMAC-
# SHA1 over the UTF-8 password and a 16 byte salt, 1000 iterations, gives the AES-256 key and the
# HMAC-SHA1 key (Gladman's fcrypt, mode 3). A random 16 byte dummy block is encrypted in CTR mode,
# where the first counter block is 01 followed by 15 zero bytes, and the verifier keeps the salt,
# the plaintext dummy and the first 10 bytes of the HMAC over the ciphertext.
#
#   $winscp$*salt_hex*dummy_hex*mac_hex

SIGNATURE = "$winscp$*"

ITERATIONS = 1000

SALT_LEN  = 16
DUMMY_LEN = 16
MAC_LEN   = 10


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


def verifier_mac(word: bytes, salt: bytes, dummy: bytes) -> bytes:
  kb = hashlib.pbkdf2_hmac("sha1", word, salt, ITERATIONS, 66)

  keystream = AES.new(kb[0:32], AES.MODE_ECB).encrypt(b"\x01" + (b"\x00" * 15))

  ct = bytes(a ^ b for a, b in zip(dummy, keystream))

  mac = hmac.new(kb[32:64], ct, hashlib.sha1).digest()[:MAC_LEN]

  return mac


# The iteration count is fixed by WinSCP and not part of the hash, so a pinned count is ignored.

def module_generate_hash(word, salt=None, iterations=None):
  salt_bytes = random_bytes(SALT_LEN)
  dummy      = random_bytes(DUMMY_LEN)

  mac = verifier_mac(word, salt_bytes, dummy)

  hash_line = "%s%s*%s*%s" % (SIGNATURE, salt_bytes.hex(), dummy.hex(), mac.hex())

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

  if len(fields) != 3:
    return None

  try:
    salt  = bytes.fromhex(fields[0])
    dummy = bytes.fromhex(fields[1])
    mac   = bytes.fromhex(fields[2])
  except ValueError:
    return None

  if (len(salt) != SALT_LEN) or (len(dummy) != DUMMY_LEN) or (len(mac) != MAC_LEN):
    return None

  if hmac.compare_digest(verifier_mac(word, salt, dummy), mac) == False:
    return None

  return (hash_in, word)
