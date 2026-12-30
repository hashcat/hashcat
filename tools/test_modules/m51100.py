#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from typing import Optional, Tuple

from Crypto.Util.Padding import pad, unpad
from Crypto.Util.strxor import strxor

from lib.pytwofish import Twofish
from lib.test_helpers import random_bytes, random_number, test_iteration_parameters

# Bouncy Castle UBER keystore. The PKCS#12 KDF (RFC 7292 Appendix B) with SHA1 over the password as
# BMPString gives a Twofish key (ID 1, 32 bytes) and an IV (ID 2, 16 bytes). The encrypted store is
#
#   entries . 00 . SHA1 (entries . 00) . PKCS#7 padding
#
#   $bks$1$version$20$iterations$20$salt$encrypted_store$0000000000000000000000000000000000000000
#
# This is the line of bks2john.py, where 1 stands for UBER. The 20 behind the version and the zeros
# are the MAC key size and the MAC, which UBER does not have.

SIGNATURE = "$bks$1$"

NO_MAC = "0" * 40

CT_MIN   = 32
CT_MAX   = 262144
ITER_MAX = 65536

# an entry has at least 19 bytes and the end marker follows it

BODY_EMPTY = 1
BODY_MIN   = 20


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
    'normal': {
      'parameters': {'iterations': 1536},
    },
    'reduced': {
      'parameters': {'iterations': 100},
    },
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def repeat(data: bytes) -> bytes:
  if len(data) == 0:
    return b""

  size = ((len(data) + 63) // 64) * 64

  out = (data * ((size // len(data)) + 1))[0:size]

  return out


def pkcs12_kdf(password: bytes, salt: bytes, iterations: int, ident: int, size: int) -> bytes:
  state = repeat(salt) + repeat(password)

  out = b""

  while len(out) < size:
    digest = bytes([ident]) * 64 + state

    for _ in range(iterations): digest = hashlib.sha1(digest).digest()

    out += digest

    addend = int.from_bytes(repeat(digest), "big") + 1

    blocks = []

    for i in range(0, len(state), 64):
      value = (int.from_bytes(state[i:i + 64], "big") + addend) % (1 << 512)

      blocks.append(value.to_bytes(64, "big"))

    state = b"".join(blocks)

  return out[0:size]


def derive(word: bytes, salt: bytes, iterations: int) -> Optional[Tuple[bytes, bytes]]:
  # the password is text to the KDF, so a word that is not UTF-8 has no key

  try:
    password = word.decode("utf-8").encode("utf-16-be")
  except UnicodeDecodeError:
    return None

  # Bouncy Castle takes the empty password without the terminator

  if len(password) > 0: password += b"\x00\x00"

  key = pkcs12_kdf(password, salt, iterations, 1, 32)
  iv  = pkcs12_kdf(password, salt, iterations, 2, 16)

  out = (key, iv)

  return out


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
  cipher = Twofish(key)

  prev = iv
  out  = []

  for i in range(0, len(data), 16):
    prev = cipher.encrypt(strxor(data[i:i + 16], prev))

    out.append(prev)

  return b"".join(out)


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
  cipher = Twofish(key)

  prev = iv
  out  = []

  for i in range(0, len(data), 16):
    block = data[i:i + 16]

    out.append(strxor(cipher.decrypt(block), prev))

    prev = block

  return b"".join(out)


def module_generate_hash(word, salt=None, iterations=None):
  if iterations is None:
    iterations = ITERATION_PARAMETERS["iterations"]

  uber_salt = random_bytes(20)

  keys = derive(word, uber_salt, iterations)

  if keys is None:
    return None

  key, iv = keys

  # The kernel reads the entries as bytes only, so random bytes stand in for them. One store in eight
  # has no entry.

  body = b"\x00"

  if random_number(0, 7) != 0: body = random_bytes(random_number(BODY_MIN - 1, 500)) + body

  ct = cbc_encrypt(key, iv, pad(body + hashlib.sha1(body).digest(), 16))

  version = random_number(1, 2)

  hash_line = "%s%d$20$%d$20$%s$%s$%s" % (SIGNATURE, version, iterations, uber_salt.hex(), ct.hex(), NO_MAC)

  return hash_line


def is_hex(s: str) -> bool:
  out = all(c in "0123456789abcdefABCDEF" for c in s)

  return out


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  if hash_in.startswith(SIGNATURE) == False:
    return None

  fields = hash_in[len(SIGNATURE):].split("$")

  if len(fields) != 7:
    return None

  if (fields[0] in ("1", "2")) == False:
    return None

  if (fields[1] != "20") or (fields[3] != "20") or (fields[6] != NO_MAC):
    return None

  # the module takes digits only and no leading zero

  if (fields[2].isascii() == False) or (fields[2].isdigit() == False) or (fields[2][0] == "0"):
    return None

  iterations = int(fields[2])

  if iterations > ITER_MAX:
    return None

  if (is_hex(fields[4]) == False) or (is_hex(fields[5]) == False):
    return None

  if (len(fields[4]) != 40) or ((len(fields[5]) % 32) != 0):
    return None

  uber_salt = bytes.fromhex(fields[4])
  ct        = bytes.fromhex(fields[5])

  if (len(ct) < CT_MIN) or (len(ct) > CT_MAX):
    return None

  keys = derive(word, uber_salt, iterations)

  if keys is None:
    return None

  key, iv = keys

  try:
    store = unpad(cbc_decrypt(key, iv, ct), 16)
  except ValueError:
    return None

  body   = store[0:-20]
  digest = store[-20:]

  if (len(body) != BODY_EMPTY) and (len(body) < BODY_MIN):
    return None

  # the kernel rejects a store of one byte by its length and SHA1 only, any other by the end marker

  if (len(body) != BODY_EMPTY) and (body[-1] != 0):
    return None

  if hashlib.sha1(body).digest() != digest:
    return None

  return (hash_in, word)
