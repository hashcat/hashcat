#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import base64
import hashlib
import hmac
import random

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, test_iteration_parameters

# Kopia repository, kopia.repository. scrypt over the UTF-8 password with the repository unique ID
# as the salt gives the format key. HKDF-SHA256 with the unique ID as the salt expands it to an
# AES-256 key (info "AES") and 32 bytes of associated data (info "CHECKSUM"). The repository format
# JSON is sealed with AES-256-GCM and a 12 byte nonce.
#
#   $kopia$*N*r*p*unique_id_hex*nonce_hex*ct_hex*tag_hex

SIGNATURE = "$kopia$*"

# keyAlgo scrypt-65536-8-1, 64 MiB per candidate

SCRYPT_N = 65536
SCRYPT_R = 8
SCRYPT_P = 1

CT_LEN_MAX = 4096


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
    'reduced': {'parameters': {'scrypt_n': 1024}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def derive(word: bytes, unique_id: bytes, n: int, r: int, p: int) -> bytes:
  maxmem = (128 * r * (n + p + 2)) + (1 << 20)

  key = hashlib.scrypt(word, salt=unique_id, n=n, r=r, p=p, dklen=32, maxmem=maxmem)

  return key


def hkdf_sha256(key: bytes, salt: bytes, info: bytes) -> bytes:
  prk = hmac.new(salt, key, hashlib.sha256).digest()

  okm = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()

  return okm


def seal_keys(word: bytes, unique_id: bytes, n: int, r: int, p: int):
  key = derive(word, unique_id, n, r, p)

  aes_key = hkdf_sha256(key, unique_id, b"AES")
  aad     = hkdf_sha256(key, unique_id, b"CHECKSUM")

  return aes_key, aad


def format_plaintext() -> bytes:
  secret    = base64.b64encode(random_bytes(32)).decode()
  masterkey = base64.b64encode(random_bytes(32)).decode()

  text = '{"format":{"hash":"BLAKE2B-256-128","encryption":"AES256-GCM-HMAC-SHA256","secret":"%s","masterKey":"%s","version":%d}}' % (secret, masterkey, random.randint(1, 3))

  return text.encode()


def module_generate_hash(word, salt=None, iterations=None, scrypt_n=None):
  n = SCRYPT_N if scrypt_n is None else int(scrypt_n)

  unique_id = random_bytes(32)
  nonce     = random_bytes(12)

  aes_key, aad = seal_keys(word, unique_id, n, SCRYPT_R, SCRYPT_P)

  aead = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)

  aead.update(aad)

  ct, tag = aead.encrypt_and_digest(format_plaintext())

  hash_line = "%s%d*%d*%d*%s*%s*%s*%s" % (SIGNATURE, n, SCRYPT_R, SCRYPT_P, unique_id.hex(), nonce.hex(), ct.hex(), tag.hex())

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

  if len(fields) != 7:
    return None

  try:
    n         = int(fields[0], 10)
    r         = int(fields[1], 10)
    p         = int(fields[2], 10)
    unique_id = bytes.fromhex(fields[3])
    nonce     = bytes.fromhex(fields[4])
    ct        = bytes.fromhex(fields[5])
    tag       = bytes.fromhex(fields[6])
  except ValueError:
    return None

  if (n < 2) or ((n & (n - 1)) != 0):
    return None

  if (r < 1) or (p < 1):
    return None

  if (len(unique_id) < 16) or (len(unique_id) > 64):
    return None

  if (len(nonce) != 12) or (len(ct) < 1) or (len(ct) > CT_LEN_MAX) or (len(tag) != 16):
    return None

  try:
    aes_key, aad = seal_keys(word, unique_id, n, r, p)
  except (ValueError, MemoryError):
    return None

  aead = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)

  aead.update(aad)

  try:
    aead.decrypt_and_verify(ct, tag)
  except ValueError:
    return None

  return (hash_in, word)
