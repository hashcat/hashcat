#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac
import struct

from lib.test_helpers import random_bytes, test_iteration_parameters

# Apple Encrypted Archive, password profile 5 (hkdf_sha256_aesctr_hmac__scrypt__none). All HKDF
# below are HKDF-SHA256.
#
#   ext salt  = HKDF (main salt, empty salt, "AEA_SCRYPT", 64)
#   main key  = HKDF (scrypt (password, ext salt[0:32], N, 8, 1, 32), ext salt[32:64],
#                     "AEA_AMK" || header bytes 4 to 7, 32)
#   root key  = HKDF (main key, empty salt, "AEA_RHEK", 80), the MAC key is bytes 0 to 31
#   root MAC  = HMAC-SHA256 (MAC key, s || encrypted root header || u64le (len (s))),
#               s = first cluster header MAC || auth data
#
#   $aea$*5*strength*auth_data*main_salt*root_header_mac*encrypted_root_header*first_cluster_mac
#
# N is 0x4000 << (2 * strength). Apple's aea tool writes strength 0.

SIGNATURE = "$aea$*"

PROFILE = 5

AUTH_DATA_MAX = 65536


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
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
  if len(salt) == 0:
    salt = bytes(32)

  prk = hmac.new(salt, ikm, hashlib.sha256).digest()

  out = b""
  t   = b""

  i = 1

  while len(out) < length:
    t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()

    out += t

    i += 1

  return out[0:length]


def root_header_mac(word: bytes, strength: int, auth: bytes, main_salt: bytes, root: bytes, cluster_mac: bytes) -> bytes:
  ext = hkdf(main_salt, b"", b"AEA_SCRYPT", 64)

  n = 0x4000 << (2 * strength)

  maxmem = (128 * 8 * (n + 3)) + (1 << 20)

  pw_key = hashlib.scrypt(word, salt=ext[0:32], n=n, r=8, p=1, dklen=32, maxmem=maxmem)

  header = struct.pack("<I", PROFILE | (strength << 24))

  main_key = hkdf(pw_key, ext[32:64], b"AEA_AMK" + header, 32)

  mac_key = hkdf(main_key, b"", b"AEA_RHEK", 80)[0:32]

  s = cluster_mac + auth

  result = hmac.new(mac_key, s + root + struct.pack("<Q", len(s)), hashlib.sha256).digest()

  return result


def module_generate_hash(word, salt=None, iterations=None, strength=0, auth=None):
  if auth is None:
    pick = random_bytes(1)[0]

    auth = b"" if pick < 128 else random_bytes(pick - 128)

  main_salt   = random_bytes(32)
  root        = random_bytes(48)
  cluster_mac = random_bytes(32)

  mac = root_header_mac(word, strength, auth, main_salt, root, cluster_mac)

  hash_line = "%s%d*%d*%s*%s*%s*%s*%s" % (SIGNATURE, PROFILE, strength, auth.hex(), main_salt.hex(), mac.hex(), root.hex(), cluster_mac.hex())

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

  if (fields[0] != "5") or ((fields[1] in ("0", "1", "2", "3")) == False):
    return None

  strength = int(fields[1])

  try:
    auth        = bytes.fromhex(fields[2])
    main_salt   = bytes.fromhex(fields[3])
    mac         = bytes.fromhex(fields[4])
    root        = bytes.fromhex(fields[5])
    cluster_mac = bytes.fromhex(fields[6])
  except ValueError:
    return None

  if len(auth) > AUTH_DATA_MAX:
    return None

  if (len(main_salt) != 32) or (len(mac) != 32) or (len(root) != 48) or (len(cluster_mac) != 32):
    return None

  try:
    computed = root_header_mac(word, strength, auth, main_salt, root, cluster_mac)
  except (ValueError, MemoryError):
    return None

  if computed != mac:
    return None

  return (hash_in, word)
