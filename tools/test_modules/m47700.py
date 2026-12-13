#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import hashlib

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, random_number

# mRemoteNG confCons.xml. PBKDF2-HMAC-SHA1 turns the password and a 16 byte salt into an AES-256
# key. AES-GCM with a 16 byte nonce and the salt as associated data then seals the Protected marker.
# The attribute value is base64 of salt, nonce, ciphertext and the 16 byte tag.
#
#   $mremoteng$KdfIterations$Protected

SIGNATURE = "$mremoteng$"

ITERATIONS = 1000

CT_LEN_MAX = 256

MARKERS = (b"ThisIsProtected", b"ThisIsNotProtected")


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


def seal(word: bytes, iterations: int, salt: bytes, nonce: bytes, pt: bytes) -> str:
  key = hashlib.pbkdf2_hmac("sha1", word, salt, iterations, 32)

  aes = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)

  aes.update(salt)

  ct, tag = aes.encrypt_and_digest(pt)

  blob = base64.b64encode(salt + nonce + ct + tag).decode("ascii")

  hash_line = "%s%d$%s" % (SIGNATURE, iterations, blob)

  return hash_line


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS

  if (iterations is not None) and (int(iterations) > 0):
    rounds = int(iterations)

  # mostly the real marker, sometimes another length to cover partial GHASH blocks

  if random_number(0, 3) == 0:
    pt = random_bytes(random_number(1, CT_LEN_MAX))
  else:
    pt = MARKERS[random_number(0, 1)]

  hash_line = seal(word, rounds, random_bytes(16), random_bytes(16), pt)

  return hash_line


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False:
    return None

  fields = hash_in[len(SIGNATURE):].split("$")

  if len(fields) != 2:
    return None

  try:
    iterations = int(fields[0], 10)
    blob       = base64.b64decode(fields[1], validate=True)
  except ValueError:
    return None

  if iterations < 1:
    return None

  if (len(blob) < (16 + 16 + 1 + 16)) or (len(blob) > (16 + 16 + CT_LEN_MAX + 16)):
    return None

  salt  = blob[0:16]
  nonce = blob[16:32]
  ct    = blob[32:-16]
  tag   = blob[-16:]

  key = hashlib.pbkdf2_hmac("sha1", word, salt, iterations, 32)

  aes = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)

  aes.update(salt)

  try:
    aes.decrypt_and_verify(ct, tag)
  except ValueError:
    return None

  return (hash_in, word)
