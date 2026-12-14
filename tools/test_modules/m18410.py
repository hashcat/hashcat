#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import io
import zipfile
import zlib

from Crypto.Cipher import AES
from argon2.low_level import Type, hash_secret_raw

from lib.test_helpers import random_bytes, random_number, runtime_iteration_limit

# ODF wholesome encryption, the default of LibreOffice 24.8 and later (24.2 with experimental
# features on). The whole ODF package is deflated and stored
# as encrypted-package: a 12-byte IV, AES-256-GCM ciphertext, a 16-byte tag. The key is Argon2id
# over the SHA-256 of the UTF-8 password, with the salt, t, m and p from META-INF/manifest.xml.
#
# Hash line: $odf$*2*t*m*p*<salt hex>*<iv hex>*<first 512 bytes of the ciphertext at most, hex>
#
# A guess is confirmed by decrypting that prefix in counter mode, inflating it, and finding the
# stored mimetype file an ODF package starts with.

CT_MAX = 512

MEDIA_TYPES = ["text", "spreadsheet", "presentation", "graphics", "formula", "chart", "text-master"]

TEST_LIMIT = runtime_iteration_limit()

if TEST_LIMIT is not None:
  if (TEST_LIMIT < 4) or ((TEST_LIMIT % 4) != 0):
    raise ValueError("ODF Argon2id runtime limits must be multiples of four")


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
      'association_parameters': [{"t": (1, 4)}],
    },
    'runtime': {'limit': 8},
  }


def argon2_cost(t, m, p):
  if TEST_LIMIT is not None:
    t = min(t, TEST_LIMIT // 4)
    m = min(m, max(4096, 8 * p))

  return (t, m, p)


def package_key(word, salt, t, m, p):
  t, m, p = argon2_cost(t, m, p)

  start_key = hashlib.sha256(word).digest()

  return hash_secret_raw(start_key, salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID, version=19)


def odf_package():
  media_type = "application/vnd.oasis.opendocument." + MEDIA_TYPES[random_number(0, len(MEDIA_TYPES) - 1)]

  content = "<office:document-content>%s</office:document-content>" % random_bytes(random_number(16, 2048)).hex()

  buf = io.BytesIO()

  with zipfile.ZipFile(buf, "w") as z:
    z.writestr(zipfile.ZipInfo("mimetype"), media_type, compress_type=zipfile.ZIP_STORED)
    z.writestr("content.xml", content, compress_type=zipfile.ZIP_DEFLATED)

  return buf.getvalue()


def ctr_decrypt(key, iv, ct):
  # GCM's counter mode starts at the block IV || 2

  return AES.new(key, AES.MODE_CTR, nonce=iv, initial_value=2).decrypt(ct)


def package_start(pt):
  try:
    out = zlib.decompressobj(-15).decompress(pt)
  except zlib.error:
    return False

  if len(out) < 73:
    return False

  if out[0:4] != b"PK\x03\x04":
    return False

  if out[26:30] != b"\x08\x00\x00\x00":
    return False

  return out[30:73] == b"mimetypeapplication/vnd.oasis.opendocument."


def hash_line(t, m, p, salt, iv, ct):
  return "$odf$*2*%d*%d*%d*%s*%s*%s" % (t, m, p, salt.hex(), iv.hex(), ct.hex())


def module_generate_hash(word, salt, t=None, m=None, p=None, salt_raw=None, iv=None, ct=None):
  if ct is None:
    # A cost that was passed in wins over the draw. An association group needs one iteration count
    # for all of its vectors, because hashcat refuses a list that mixes them. The memory and lane
    # counts stay free, so such a group still covers salts of unequal parallelism in one launch.

    if t is None:
      if random_number(0, 1) == 1:
        t = random_number(1, 4)
      else:
        t = 3
        m = 65536
        p = 4

    if p is None:
      p = random_number(1, 8)

    if m is None:
      m = 8192 * p

    salt_raw = random_bytes(16)
    iv       = random_bytes(12)

    key = package_key(word, salt_raw, t, m, p)

    deflater = zlib.compressobj(6, zlib.DEFLATED, -15)

    deflated = deflater.compress(odf_package()) + deflater.flush()

    ct, _ = AES.new(key, AES.MODE_GCM, nonce=iv).encrypt_and_digest(deflated)

    return hash_line(t, m, p, salt_raw, iv, ct[:CT_MAX])

  key = package_key(word, salt_raw, t, m, p)

  if package_start(ctr_decrypt(key, iv, ct)) is False:
    return None

  return hash_line(t, m, p, salt_raw, iv, ct)


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 0:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  fields = hash_in.split("*")

  if (len(fields) != 8) or (fields[0] != "$odf$") or (fields[1] != "2"):
    return None

  if all(f.isdecimal() for f in fields[2:5]) is False:
    return None

  t, m, p = (int(f) for f in fields[2:5])

  try:
    salt_raw = bytes.fromhex(fields[5])
    iv       = bytes.fromhex(fields[6])
    ct       = bytes.fromhex(fields[7])
  except ValueError:
    return None

  if (len(salt_raw) != 16) or (len(iv) != 12) or (len(ct) < 16) or (len(ct) > CT_MAX):
    return None

  new_hash = module_generate_hash(word, None, t, m, p, salt_raw, iv, ct)

  if new_hash is None:
    return None

  return (new_hash, word)
