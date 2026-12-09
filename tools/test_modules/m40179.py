#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import binascii
import hashlib
import re

from lib.test_helpers import random_bytes, random_number, split_hash_word, test_iteration_parameters


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [0, 64],
      },
      'optimized': None,
      'combined_length': None,
      'association_parameters': [{"iterations": (1, 5000)}],
    },
    'reduced': {
      'parameters': {'iterations': 2},
    },
  }


# Apache Shiro 1 SHA-256: SHA-256 of the salt and the password, then of the digest, iterations times
# in all. A random count from 1 to 5000 unless the reduced count applies.

LINE = re.compile(r"^\$shiro1\$SHA-256\$(\d+)\$([A-Za-z0-9+/=]*)\$([A-Za-z0-9+/=]+)$")


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def module_generate_hash(word, salt, iterations=None):
  if iterations is None:
    iterations = ITERATION_PARAMETERS.get('iterations', random_number(1, 5000))

  iterations = int(iterations)

  salt_bytes = random_bytes(16) if salt is None else salt.encode("latin-1")

  digest = hashlib.sha256(salt_bytes + word).digest()

  for _ in range(1, iterations):
    digest = hashlib.sha256(digest).digest()

  return "$shiro1$SHA-256$%d$%s$%s" % (iterations, base64.b64encode(salt_bytes).decode(), base64.b64encode(digest).decode())


def module_verify_hash(line):
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_in, word = parts

  m = LINE.match(hash_in)

  if m is None:
    return None

  try:
    salt = base64.b64decode(m.group(2)).decode("latin-1")
  except binascii.Error:
    return None

  return (module_generate_hash(word, salt, m.group(1)), word)
