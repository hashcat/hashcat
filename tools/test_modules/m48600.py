#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import hashlib
import hmac
import json
import random
import struct

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# Matrix room key export (MEGOLM SESSION DATA), as Element and the other clients write it.
# PBKDF2-HMAC-SHA512 over the UTF-8 passphrase and a 16 byte salt gives 64 bytes: an AES-256 key
# and an HMAC-SHA256 key. The JSON list of room keys is encrypted with AES-256-CTR, the IV as the
# first counter block. The MAC is HMAC-SHA256 over everything in front of it: the version byte 1,
# the salt, the IV, the rounds as a big-endian 32 bit integer and the ciphertext.
#
#   $megolm$*rounds*salt_hex*iv_hex*ciphertext_hex*mac_hex

SIGNATURE = "$megolm$*"

# what Element and the rust sdk use

ITERATIONS = 500000

CT_LEN_MAX = 4194304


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


def b64(n: int) -> str:
  text = base64.b64encode(random_bytes(n)).decode().rstrip("=")

  return text


def export_plaintext() -> bytes:
  keys = []

  for i in range(random.randint(0, 3)):
    key = {
      "algorithm": "m.megolm.v1.aes-sha2",
      "room_id": "!room%d:example.org" % i,
      "sender_key": b64(32),
      "session_id": b64(32),
      "session_key": b64(165),
      "sender_claimed_keys": {"ed25519": b64(32)},
      "forwarding_curve25519_key_chain": [],
      "shared_history": False,
    }

    keys.append(key)

  text = json.dumps(keys, separators=(",", ":"))

  return text.encode()


def mac_input(salt: bytes, iv: bytes, rounds: int, ct: bytes) -> bytes:
  data = b"\x01" + salt + iv + struct.pack(">I", rounds) + ct

  return data


def module_generate_hash(word, salt=None, iterations=None):
  rounds = ITERATIONS if iterations is None else int(iterations)

  salt_bytes = random_bytes(16)

  # the writers clear bit 63 of the IV

  iv = bytearray(random_bytes(16))

  iv[8] &= 0x7f

  iv = bytes(iv)

  dk = hashlib.pbkdf2_hmac("sha512", word, salt_bytes, rounds, 64)

  cipher = AES.new(dk[:32], AES.MODE_CTR, nonce=iv[:8], initial_value=iv[8:])

  ct = cipher.encrypt(export_plaintext())

  mac = hmac.new(dk[32:], mac_input(salt_bytes, iv, rounds, ct), hashlib.sha256).digest()

  hash_line = "%s%d*%s*%s*%s*%s" % (SIGNATURE, rounds, salt_bytes.hex(), iv.hex(), ct.hex(), mac.hex())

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
    iv     = bytes.fromhex(fields[2])
    ct     = bytes.fromhex(fields[3])
    mac    = bytes.fromhex(fields[4])
  except ValueError:
    return None

  if (rounds < 1) or (rounds > 0xffffffff):
    return None

  if (len(salt) != 16) or (len(iv) != 16) or (len(mac) != 32):
    return None

  if (len(ct) < 2) or (len(ct) > CT_LEN_MAX):
    return None

  dk = hashlib.pbkdf2_hmac("sha512", word, salt, rounds, 64)

  want = hmac.new(dk[32:], mac_input(salt, iv, rounds, ct), hashlib.sha256).digest()

  if hmac.compare_digest(want, mac) == False:
    return None

  # the kernel only takes a plaintext that starts like a JSON array or object

  cipher = AES.new(dk[:32], AES.MODE_CTR, nonce=iv[:8], initial_value=iv[8:])

  pt = cipher.decrypt(ct[:2])

  if (pt[0:1] in (b"[", b"{")) == False:
    return None

  if (pt[1:2] in (b"{", b"\"", b"]", b"}", b" ", b"\t", b"\n", b"\r")) == False:
    return None

  return (hash_in, word)
