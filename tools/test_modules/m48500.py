#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import json
import random

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# andOTP encrypted backup, written by andOTP 0.6.3 and later. PBKDF2-HMAC-SHA1 over the UTF-8
# password and a 12 byte salt gives a 32 byte key. The backup's JSON array of entries is sealed
# with AES-256-GCM, a 12 byte nonce and no associated data. The file is the iteration count as a
# big-endian 32 bit integer, the salt, the nonce, the ciphertext and the tag.
#
#   $andotp$*iterations*salt_hex*nonce_hex*ciphertext_hex*tag_hex

SIGNATURE = "$andotp$*"

# andOTP 0.7.1 and later pick a random count from 140000 to 160000

ITERATIONS = 150000

CT_LEN_MAX = 262144

BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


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


def backup_plaintext() -> bytes:
  entries = []

  for i in range(random.randint(0, 5)):
    entry = {
      "secret": "".join(random.choice(BASE32) for _ in range(32)),
      "issuer": "Issuer%d" % i,
      "label": "user%d" % i,
      "digits": 6,
      "type": "TOTP",
      "algorithm": "SHA1",
      "thumbnail": "Default",
      "last_used": random.randint(1500000000000, 1800000000000),
      "used_frequency": random.randint(0, 100),
      "period": 30,
      "tags": [],
    }

    entries.append(entry)

  text = json.dumps(entries, separators=(",", ":"))

  return text.encode()


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  salt_bytes = random_bytes(12)
  nonce      = random_bytes(12)

  key = hashlib.pbkdf2_hmac("sha1", word, salt_bytes, rounds, 32)

  aead = AES.new(key, AES.MODE_GCM, nonce=nonce)

  ct, tag = aead.encrypt_and_digest(backup_plaintext())

  hash_line = "%s%d*%s*%s*%s*%s" % (SIGNATURE, rounds, salt_bytes.hex(), nonce.hex(), ct.hex(), tag.hex())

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

  try:
    rounds = int(fields[0], 10)
    salt   = bytes.fromhex(fields[1])
    nonce  = bytes.fromhex(fields[2])
    ct     = bytes.fromhex(fields[3])
    tag    = bytes.fromhex(fields[4])
  except ValueError:
    return None

  if rounds < 1:
    return None

  if (len(salt) != 12) or (len(nonce) != 12) or (len(tag) != 16):
    return None

  if (len(ct) < 2) or (len(ct) > CT_LEN_MAX):
    return None

  key = hashlib.pbkdf2_hmac("sha1", word, salt, rounds, 32)

  aead = AES.new(key, AES.MODE_GCM, nonce=nonce)

  try:
    aead.decrypt_and_verify(ct, tag)
  except ValueError:
    return None

  return (hash_in, word)
