#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import struct

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, random_number, random_string, split_hash_word, test_iteration_parameters


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [16, 16],
      },
      'optimized': None,
      'combined_length': None,
      'association_parameters': [{"iterations": (1000, 4095)}],
    },
    'reduced': {
      'parameters': {'iterations': 2},
    },
  }


# GNOME Keyring binary keyring. SHA-256 over the password and the 8 byte salt, then the digest alone
# hashed again until the iteration count is used up. The first half of the digest is the AES-128 key
# and the second half the CBC IV. The encrypted block opens with the MD5 of the rest of itself.


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())

# gnome-keyring draws a new count from this range on every save

ITERATIONS_MIN = 1000
ITERATIONS_MAX = 4095

CT_MAX = 65536

STR_NULL = 0xffffffff


def keyring_string(s):
  if s is None:
    return struct.pack(">I", STR_NULL)

  return struct.pack(">I", len(s)) + s


def keyring_random_item():
  # one item as gnome-keyring writes it into the encrypted block: display name, secret, two times, a
  # reserved NULL string and four reserved words, the attributes, then the access control list

  out = keyring_string(random_string(random_number(0, 24)).encode())
  out += keyring_string(random_bytes(random_number(0, 48)))
  out += struct.pack(">IIII", 0, random_number(0, 0x7fffffff), 0, random_number(0, 0x7fffffff))
  out += keyring_string(None)
  out += struct.pack(">IIII", 0, 0, 0, 0)

  attrs = random_number(0, 3)

  out += struct.pack(">I", attrs)

  for _ in range(attrs):
    out += keyring_string(random_string(random_number(1, 12)).encode())

    if random_number(0, 1) == 0:
      out += struct.pack(">I", 0) + keyring_string(random_string(random_number(0, 24)).encode())
    else:
      out += struct.pack(">II", 1, random_number(0, 0xffffffff))

  acls = random_number(0, 1)

  out += struct.pack(">I", acls)

  for _ in range(acls):
    out += struct.pack(">I", 7)
    out += keyring_string(random_string(random_number(1, 16)).encode())
    out += keyring_string(("/usr/bin/" + random_string(random_number(1, 12))).encode())
    out += keyring_string(None)
    out += struct.pack(">I", 0)

  return out


def keyring_random_plain():
  body = b"".join(keyring_random_item() for _ in range(random_number(0, 3)))

  if (len(body) % 16) != 0:
    body += b"\x00" * (16 - (len(body) % 16))

  return hashlib.md5(body).digest() + body


def keyring_key_iv(word, salt, iterations):
  digest = hashlib.sha256(word + salt).digest()

  for _ in range(iterations - 1):
    digest = hashlib.sha256(digest).digest()

  return (digest[0:16], digest[16:32])


def keyring_plain_valid(plain):
  # the same two tests the kernel makes: the first field after the checksum is the length of the
  # first item's display name, which has to fit, and the checksum has to match

  if len(plain) > 16:
    name_len = struct.unpack(">I", plain[16:20])[0]

    if (name_len != STR_NULL) and (name_len > (len(plain) - 20)):
      return False

  return hashlib.md5(plain[16:]).digest() == plain[0:16]


def module_generate_hash(word, salt, iterations=None, plain=None):
  if iterations is None:
    iterations = ITERATION_PARAMETERS.get('iterations')

  if iterations is None:
    iterations = random_number(ITERATIONS_MIN, ITERATIONS_MAX)

  iterations = int(iterations)

  if plain is None:
    plain = keyring_random_plain()

  b_salt = bytes.fromhex(salt)

  key, iv = keyring_key_iv(word, b_salt, iterations)

  ct = AES.new(key, AES.MODE_CBC, iv).encrypt(plain)

  return "$keyring$%s*%d*%d*0*%s" % (salt, iterations, len(ct), ct.hex())


def module_verify_hash(line):
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_in, word = parts

  if hash_in.startswith("$keyring$") is False:
    return None

  data = hash_in[9:].split("*")

  if len(data) != 5:
    return None

  salt, iterations, ct_len, inlined, ct = data

  if (len(salt) != 16) or (inlined != "0"):
    return None

  iterations = int(iterations)
  ct_len     = int(ct_len)

  if (iterations < 1) or (ct_len < 16) or (ct_len > CT_MAX) or ((ct_len % 16) != 0):
    return None

  if len(ct) != (ct_len * 2):
    return None

  key, iv = keyring_key_iv(word, bytes.fromhex(salt), iterations)

  plain = AES.new(key, AES.MODE_CBC, iv).decrypt(bytes.fromhex(ct))

  if keyring_plain_valid(plain) is False:
    return None

  new_hash = module_generate_hash(word, salt, iterations, plain)

  return (new_hash, word)
