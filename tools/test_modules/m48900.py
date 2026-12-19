#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac
import random

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# Evernote encrypted note text, the AES format (<en-crypt cipher="AES" length="128">). The element
# text is base64 of ENC0 || salt (16) || HMAC salt (16) || IV (16) || ciphertext || HMAC (32).
# PBKDF2-HMAC-SHA256 over the UTF-8 passphrase gives a 16 byte AES key from the salt and a 16 byte
# HMAC key from the HMAC salt. The selected text is encrypted with AES-128-CBC and PKCS#7 padding,
# and the HMAC is HMAC-SHA256 over every byte in front of it, ENC0 included.
#
#   $evernote$*0*iterations*salt_hex*hmac_salt_hex*iv_hex*ciphertext_hex*hmac_hex

SIGNATURE = "$evernote$*0*"

# what every Evernote client and Quentier use

ITERATIONS = 50000

CT_LEN_MAX = 262144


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


def selection_plaintext() -> bytes:
  words = ["<div>", "</div>", "account", "pin", "1234", "<br/>", "secret", " "]

  text = "".join(random.choice(words) for i in range(random.randint(1, 40)))

  return text.encode()


def pkcs7(data: bytes) -> bytes:
  pad = 16 - (len(data) % 16)

  padded = data + bytes([pad]) * pad

  return padded


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  aes_salt  = random_bytes(16)
  hmac_salt = random_bytes(16)
  iv        = random_bytes(16)

  key = hashlib.pbkdf2_hmac("sha256", word, aes_salt, rounds, 16)

  ct = AES.new(key, AES.MODE_CBC, iv=iv).encrypt(pkcs7(selection_plaintext()))

  hmac_key = hashlib.pbkdf2_hmac("sha256", word, hmac_salt, rounds, 16)

  mac = hmac.new(hmac_key, b"ENC0" + aes_salt + hmac_salt + iv + ct, hashlib.sha256).digest()

  hash_line = "%s%d*%s*%s*%s*%s*%s" % (SIGNATURE, rounds, aes_salt.hex(), hmac_salt.hex(), iv.hex(), ct.hex(), mac.hex())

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

  try:
    rounds    = int(fields[0], 10)
    aes_salt  = bytes.fromhex(fields[1])
    hmac_salt = bytes.fromhex(fields[2])
    iv        = bytes.fromhex(fields[3])
    ct        = bytes.fromhex(fields[4])
    mac       = bytes.fromhex(fields[5])
  except ValueError:
    return None

  if (rounds < 1) or (rounds > 0xffffffff):
    return None

  if (len(aes_salt) != 16) or (len(hmac_salt) != 16) or (len(iv) != 16) or (len(mac) != 32):
    return None

  if (len(ct) < 16) or (len(ct) > CT_LEN_MAX) or ((len(ct) % 16) != 0):
    return None

  hmac_key = hashlib.pbkdf2_hmac("sha256", word, hmac_salt, rounds, 16)

  want = hmac.new(hmac_key, b"ENC0" + aes_salt + hmac_salt + iv + ct, hashlib.sha256).digest()

  if hmac.compare_digest(want, mac) == False:
    return None

  return (hash_in, word)
