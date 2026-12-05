#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from lib import openssl_enc

from lib.test_helpers import random_number, test_iteration_parameters

# Files written by "openssl enc -pbkdf2" with AES-CBC. The key and the IV are one PBKDF2-HMAC-SHA256
# output, key first, over the salt that follows "Salted__" in the file:
#
#   $openssl-pbkdf2$cipher$2$iter$saltlen$salt$last-chunks$1$kpa[$kpt]
#   $openssl-pbkdf2$cipher$2$iter$saltlen$salt$last-chunks$0$datalen$data$kpa[$kpt]
#
# cipher 0 is AES-256 and 1 is AES-128, md 2 is SHA256, the only one the mode takes. saltlen is 0 for
# -nosalt and up to 16 with -saltlen. The checks are those of lib/openssl_enc.py, shared with
# hash-mode 2300.

SIGNATURE = "$openssl-pbkdf2$"

MD_SHA256 = 2


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [0, 16],
      },
      'optimized': None,
      'combined_length': None,
      'association_parameters': [{"iterations": 1}, {"iterations": (2, 1000)}],
    },
    'reduced': {'parameters': {'iterations_max': 1000}},
  }


# openssl enc -pbkdf2 alone runs 10000 iterations and Samourai Wallet 15000

ITERATIONS_FULL = 20000

ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def _random_iterations(iterations_max):
  # A count of 1 leaves the loop kernel unlaunched, so it is drawn as often as the general case.
  # hashcat reads the count from the line, so a reduced run caps it to keep the suite fast without
  # testing anything less.

  if random_number(0, 1) == 0:
    return 1

  top = ITERATIONS_FULL if iterations_max is None else int(iterations_max)

  return random_number(2, max(top, 2))


def _key_iv(word, salt, iterations, cipher):
  key_len = 32 if cipher == 0 else 16

  dk = hashlib.pbkdf2_hmac("sha256", word, salt, iterations, key_len + 16)

  return dk[:key_len], dk[key_len:]


def _check(word, f):
  key, iv = _key_iv(word, f["salt"], f["iterations"], f["cipher"])

  ok = openssl_enc.check(key, iv, f)

  return ok


def _parse(hash_in):
  if hash_in.startswith(SIGNATURE) is False:
    return None

  parts = hash_in[len(SIGNATURE):].split("$")

  if len(parts) < 8:
    return None

  f = {}

  f["cipher"]     = int(parts[0])
  f["md"]         = int(parts[1])
  f["iterations"] = int(parts[2])
  f["salt"]       = bytes.fromhex(parts[4])

  if (f["md"] != MD_SHA256) or (len(f["salt"]) != int(parts[3])):
    return None

  return openssl_enc.parse_tail(parts[5:], f)


def _line(salt, cipher, iterations, ct, kpa, kpt):
  head = "%s%u$%u$%u$%u$%s" % (SIGNATURE, cipher, MD_SHA256, iterations, len(salt), salt.hex())

  line = "%s$%s" % (head, openssl_enc.line_tail(ct, kpa, kpt))

  return line


def module_generate_hash(word, salt=None, iterations=None, line=None, iterations_max=None):
  if line is not None:
    f = _parse(line)

    if _check(word, f) is True:
      return line

    # anything that is not the line itself tells the runner this password did not crack it

    return line + "$"

  salt_bytes = salt.encode("latin-1") if isinstance(salt, str) else salt

  if iterations is None:
    iterations = _random_iterations(iterations_max)

  cipher = random_number(0, 1)

  key, iv = _key_iv(word, salt_bytes, int(iterations), cipher)

  ct, kpa, kpt = openssl_enc.random_file(key, iv)

  return _line(salt_bytes, cipher, int(iterations), ct, kpa, kpt)


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 0:
    return None

  hash_in, word = line[:idx].decode("latin-1"), line[idx + 1:]

  try:
    f = _parse(hash_in)
  except (ValueError, IndexError):
    return None

  if f is None:
    return None

  new_hash = module_generate_hash(word, None, None, hash_in)

  return (new_hash, word)
