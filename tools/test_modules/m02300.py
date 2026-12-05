#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from lib import openssl_enc

from lib.test_helpers import random_number

# Files written by "openssl enc" with AES-CBC and the EVP_BytesToKey key derivation, in the line
# format of John the Ripper's openssl2john.py:
#
#   $openssl$cipher$md$8$salt$last-chunks$1$kpa[$kpt]                 one block of ciphertext
#   $openssl$cipher$md$8$salt$last-chunks$0$datalen$data$kpa[$kpt]    more than one block
#
# cipher 0 is AES-256 and 1 is AES-128, md 0 is MD5, 1 SHA1 and 2 SHA256. The checks are those of
# lib/openssl_enc.py, shared with hash-mode 2310.

MDS = [hashlib.md5, hashlib.sha1, hashlib.sha256]


def _bytes_to_key(word, salt, cipher, md):
  need = (32 if cipher == 0 else 16) + 16

  out = b""
  prev = b""

  while len(out) < need:
    prev = MDS[md](prev + word + salt).digest()

    out += prev

  key_len = need - 16

  return out[:key_len], out[key_len:need]


def _check(word, f):
  key, iv = _bytes_to_key(word, f["salt"], f["cipher"], f["md"])

  ok = openssl_enc.check(key, iv, f)

  return ok


def _parse(hash_in):
  if hash_in.startswith("$openssl$") is False:
    return None

  parts = hash_in[9:].split("$")

  if len(parts) < 7:
    return None

  f = {}

  f["cipher"]  = int(parts[0])
  f["md"]      = int(parts[1])
  f["salt"]    = bytes.fromhex(parts[3])

  return openssl_enc.parse_tail(parts[4:], f)


def _line(salt, cipher, md, ct, kpa, kpt):
  head = "$openssl$%u$%u$8$%s" % (cipher, md, salt.hex())

  line = "%s$%s" % (head, openssl_enc.line_tail(ct, kpa, kpt))

  return line


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [8, 8],
      },
      'optimized': None,
      'combined_length': None,
    },
  }


def module_generate_hash(word, salt=None, iterations=None, line=None):
  if line is not None:
    f = _parse(line)

    if _check(word, f) is True:
      return line

    # anything that is not the line itself tells the runner this password did not crack it

    return line + "$"

  salt_bytes = salt.encode("latin-1") if isinstance(salt, str) else salt

  cipher = random_number(0, 1)
  md     = random_number(0, 2)

  key, iv = _bytes_to_key(word, salt_bytes, cipher, md)

  ct, kpa, kpt = openssl_enc.random_file(key, iv)

  return _line(salt_bytes, cipher, md, ct, kpa, kpt)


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
