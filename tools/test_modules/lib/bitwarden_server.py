#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Bitwarden server and Vaultwarden master password verifiers, shared by m23410.py and m23411.py. The
# client derives the master key as PBKDF2-HMAC-SHA256 of the password salted with the e-mail, then
# the master password hash as one round of PBKDF2-HMAC-SHA256 of the master key salted with the
# password. The server stores PBKDF2 of the 44 base64 characters of that hash under its own salt
# and count, with HMAC-SHA256 (prf 1) or HMAC-SHA512 (prf 2).
#
# Line format: $bitwarden-server$<prf>*client_iter*server_iter*email_b64*server_salt_b64*hash_b64

import base64
import binascii
import hashlib
import re

from lib.test_helpers import random_bytes, random_number, split_hash_word

PRF_NAMES = {1: "sha256", 2: "sha512"}

SERVER_SALT_MIN = 1
SERVER_SALT_MAX = 64

ITER_MAX = 1000


def draw_iterations(iterations, iterations_max):
  # The two counts never match, so a module that mixed them up would fail.
  top = ITER_MAX if iterations_max is None else max(2, int(iterations_max))

  client_iter = random_number(1, top) if iterations is None else int(iterations)

  server_iter = client_iter

  while server_iter == client_iter:
    server_iter = random_number(1, max(top, client_iter + 1))

  return client_iter, server_iter


def generate_hash(prf, word, email, client_iter, server_iter, server_salt):
  mk  = hashlib.pbkdf2_hmac("sha256", word, email, client_iter, 32)
  mph = hashlib.pbkdf2_hmac("sha256", mk, word, 1, 32)

  digest = hashlib.pbkdf2_hmac(PRF_NAMES[prf], base64.b64encode(mph), server_salt, server_iter, 32)

  b64 = lambda data: base64.b64encode(data).decode()

  return "$bitwarden-server$%d*%d*%d*%s*%s*%s" % (prf, client_iter, server_iter, b64(email), b64(server_salt), b64(digest))


def module_generate_hash(prf, word, salt, iterations=None, iterations_max=None, client_iter=None, server_iter=None):
  email = salt.encode("latin-1") if isinstance(salt, str) else salt

  if (client_iter is None) or (server_iter is None):
    client_iter, server_iter = draw_iterations(iterations, iterations_max)

  server_salt = random_bytes(random_number(SERVER_SALT_MIN, SERVER_SALT_MAX))

  return generate_hash(prf, word, email, client_iter, server_iter, server_salt)


def module_verify_hash(prf, line):
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_in, word = parts

  data = hash_in.split("*")

  if (len(data) != 6) or (data[0] != "$bitwarden-server$%d" % prf):
    return None

  if (re.fullmatch(r"[0-9]{1,10}", data[1]) is None) or (re.fullmatch(r"[0-9]{1,10}", data[2]) is None):
    return None

  try:
    email       = base64.b64decode(data[3], validate=True)
    server_salt = base64.b64decode(data[4], validate=True)
  except binascii.Error:
    return None

  if (len(email) == 0) or (len(server_salt) < SERVER_SALT_MIN) or (len(server_salt) > SERVER_SALT_MAX):
    return None

  return (generate_hash(prf, word, email, int(data[1]), int(data[2]), server_salt), word)
