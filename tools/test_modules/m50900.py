#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from typing import Optional, Tuple

from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad

from lib.test_helpers import random_bytes, random_number, test_iteration_parameters

# SAP PSE file with a PIN. The PKCS#12 KDF (RFC 7292 Appendix B) with SHA1 over the PIN as BMPString
# gives a 3DES key (ID 1, 24 bytes) and an IV (ID 2, 8 bytes).
#
#   version 2:  $pse$1$iterations$salt_len$salt$0$$pin_len$encrypted_pin
#   version 4:  $pse$4$iterations$salt_len$salt$0$$20$sha1$content_len$encrypted_content
#
# Version 2 stores the PIN itself, encrypted under its own key. Version 4 stores the SHA1 of the
# decrypted content, a DER SEQUENCE. The version 2 line is the one pse2john.py writes.

SIGNATURE = "$pse$"

DATA_MAX = 262144
PW_MAX   = 128


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 128],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
    },
    'normal': {
      'parameters': {'iterations': 10000},
    },
    'reduced': {
      'parameters': {'iterations': 1000},
    },
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def repeat(data: bytes) -> bytes:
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
  # the PIN is text to the KDF, so a word that is not UTF-8 has no key

  if len(word) > PW_MAX:
    return None

  try:
    password = word.decode("utf-8").encode("utf-16-be") + b"\x00\x00"
  except UnicodeDecodeError:
    return None

  key = pkcs12_kdf(password, salt, iterations, 1, 24)
  iv  = pkcs12_kdf(password, salt, iterations, 2, 8)

  out = (key, iv)

  return out


# DES3 of pycryptodome refuses keys that degenerate to single DES, so the three steps are done here

def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
  k1, k2, k3 = [DES.new(key[i:i + 8], DES.MODE_ECB) for i in (0, 8, 16)]

  prev = iv
  out  = []

  for i in range(0, len(data), 8):
    block = bytes(a ^ b for a, b in zip(data[i:i + 8], prev))

    prev = k3.encrypt(k2.decrypt(k1.encrypt(block)))

    out.append(prev)

  return b"".join(out)


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
  k1, k2, k3 = [DES.new(key[i:i + 8], DES.MODE_ECB) for i in (0, 8, 16)]

  plain = k1.decrypt(k2.encrypt(k3.decrypt(data)))
  prev  = iv + data[0:-8]

  out = bytes(a ^ b for a, b in zip(plain, prev))

  return out


def module_generate_hash(word, salt=None, iterations=None):
  if iterations is None:
    iterations = ITERATION_PARAMETERS["iterations"]

  pse_salt = random_bytes(8)

  keys = derive(word, pse_salt, iterations)

  if keys is None:
    return None

  key, iv = keys

  if random_number(0, 1) == 0:
    pin = cbc_encrypt(key, iv, pad(word, 8))

    return "%s1$%d$%d$%s$0$$%d$%s" % (SIGNATURE, iterations, len(pse_salt), pse_salt.hex(), len(pin), pin.hex())

  body = random_bytes(random_number(256, 1024))

  content = b"\x30\x82" + len(body).to_bytes(2, "big") + body

  sha1 = hashlib.sha1(content).digest()

  ct = cbc_encrypt(key, iv, pad(content, 8))

  return "%s4$%d$%d$%s$0$$20$%s$%d$%s" % (SIGNATURE, iterations, len(pse_salt), pse_salt.hex(), sha1.hex(), len(ct), ct.hex())


def is_decimal(s: str) -> bool:
  # the module takes digits only and no leading zero

  if (s.isascii() == False) or (s.isdigit() == False):
    return False

  out = (len(s) == 1) or (s[0] != "0")

  return out


def field(length: str, data: str) -> Optional[bytes]:
  if is_decimal(length) == False:
    return None

  if all(c in "0123456789abcdefABCDEF" for c in data) == False:
    return None

  if len(data) != (int(length) * 2):
    return None

  out = bytes.fromhex(data)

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

  if (fields[0] in ("1", "4")) == False:
    return None

  if len(fields) != (8 if fields[0] == "1" else 10):
    return None

  if (is_decimal(fields[1]) == False) or (len(fields[1]) > 10):
    return None

  iterations = int(fields[1])

  if (iterations < 1) or (iterations > 0xffffffff):
    return None

  if (fields[4] != "0") or (fields[5] != ""):
    return None

  pse_salt = field(fields[2], fields[3])
  check    = field(fields[6], fields[7])

  if (pse_salt is None) or (check is None):
    return None

  if (len(pse_salt) < 1) or (len(pse_salt) > 32):
    return None

  ct = None

  if fields[0] == "1":
    if (len(check) < 8) or (len(check) > (PW_MAX + 8)) or ((len(check) % 8) != 0):
      return None
  else:
    ct = field(fields[8], fields[9])

    if (ct is None) or (len(check) != 20):
      return None

    if (len(ct) < 8) or (len(ct) > DATA_MAX) or ((len(ct) % 8) != 0):
      return None

  keys = derive(word, pse_salt, iterations)

  if keys is None:
    return None

  key, iv = keys

  if ct is None:
    if cbc_encrypt(key, iv, pad(word, 8)) != check:
      return None

    return (hash_in, word)

  try:
    content = unpad(cbc_decrypt(key, iv, ct), 8)
  except ValueError:
    return None

  if (content[0:1] != b"\x30") or (hashlib.sha1(content).digest() != check):
    return None

  return (hash_in, word)
