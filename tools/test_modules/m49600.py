#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac

from Crypto.Cipher import ChaCha20
from argon2.low_level import Type, hash_secret_raw

from lib.test_helpers import random_bytes, random_number, split_hash_word, test_iteration_parameters

# Picocrypt. key = Argon2id (UTF-8 password, 16 byte salt, t, m KiB, p lanes, 32 bytes). Picocrypt
# uses t 4, m 1048576, p 4, and t 8, p 8 in paranoid mode.
#
#   $picocrypt$1*version*t*m*p*salt_hex*key_hash_hex      key_hash = SHA3-512 (key)
#   $picocrypt$2*t*m*p*mac_hex*message_hex                Picocrypt-NG v2 header MAC
#   $picocrypt$d*t*m*p*salt_hex*nonce_hex*ct_hex          deniable volume
#
# The v2 message is version, the comment length as 5 digits, the comments, 5 flag bytes, the
# Argon2 salt, the HKDF salt, the Serpent IV, the nonce and the keyfile hash. The MAC is
# HMAC-SHA3-512 keyed by the first 64 bytes of HKDF-SHA3-256 (key, HKDF salt). For the version
# "v2.00" Picocrypt-NG 2.00 used HKDF-SHA3-512 instead, which is accepted as well. A deniable volume
# is XChaCha20 over a whole volume, whose first 15 bytes are the version string "vN.NN" Reed-Solomon
# encoded to 15 bytes.

SIGNATURE = "$picocrypt$"

COMMENTS_MAX = 99999


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
      'association_parameters': [{"m": 4096, "t": (1, 2), "p": 4}],
    },
    'reduced': {'parameters': {'argon2_memory_max': 4096, 'argon2_passes_max': 2}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())

# GF(2^8) with the polynomial 0x11d, the field of Picocrypt's Reed-Solomon code

GF_EXP = [0] * 512
GF_LOG = [0] * 256


def gf_tables():
  x = 1

  for i in range(255):
    GF_EXP[i] = x
    GF_LOG[x] = i

    x <<= 1

    if (x & 0x100) == 0x100:
      x ^= 0x11d

  for i in range(255, 512):
    GF_EXP[i] = GF_EXP[i - 255]


gf_tables()


def gf_mul(a, b):
  if (a == 0) or (b == 0):
    return 0

  return GF_EXP[GF_LOG[a] + GF_LOG[b]]


def gf_inv(a):
  return GF_EXP[255 - GF_LOG[a]]


# The systematic code has the data bytes at the points 0, a^1 .. a^(k-1) and parity byte r at
# a^(k+r), which is the polynomial through the data evaluated there.

def rs_encode(data):
  k = len(data)

  xs = [0] + [GF_EXP[i] for i in range(1, k)]

  out = bytearray(data)

  for r in range(k, 3 * k):
    xr = GF_EXP[r % 255]

    acc = 0

    for j in range(k):
      num = 1
      den = 1

      for i in range(k):
        if i == j:
          continue

        num = gf_mul(num, xr ^ xs[i])
        den = gf_mul(den, xs[j] ^ xs[i])

      acc ^= gf_mul(data[j], gf_mul(num, gf_inv(den)))

    out.append(acc)

  return bytes(out)


def argon2_key(word, salt_raw, t, m, p):
  return hash_secret_raw(word, salt_raw, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID, version=19)


def hkdf_first(key, salt_raw, hash_fn, n):
  prk = hmac.new(salt_raw, key, hash_fn).digest()

  out  = b""
  prev = b""
  i    = 1

  while len(out) < n:
    prev = hmac.new(prk, prev + bytes([i]), hash_fn).digest()
    out += prev
    i   += 1

  return out[:n]


def header_mac(key, msg, use_sha3_512):
  comments_len = int(msg[5:10])

  hkdf_salt = msg[31 + comments_len:63 + comments_len]

  hash_fn = hashlib.sha3_512 if use_sha3_512 == True else hashlib.sha3_256

  subkey = hkdf_first(key, hkdf_salt, hash_fn, 64)

  return hmac.new(subkey, msg, hashlib.sha3_512).digest()


def version_ok(v):
  if len(v) != 5:
    return False

  return (v[0:1] == b"v") and (v[1:2].isdigit() == True) and (v[2:3] == b".") and (v[3:5].isdigit() == True)


def module_generate_hash(word, salt, form=None, version=None, t=None, m=None, p=None, argon2_memory_max=None, argon2_passes_max=None, salt_raw=None, digest=None, msg=None, nonce=None, ct=None):
  if form is None:
    form = ("1", "2", "d")[random_number(0, 2)]

  if t is None:
    t = random_number(1, 4)

    t = t if (argon2_passes_max is None) else min(t, int(argon2_passes_max))

  if p is None:
    p = random_number(1, 8)

  if m is None:
    m = 1 << random_number(12, 16)

    m = m if (argon2_memory_max is None) else min(m, int(argon2_memory_max))

  t = int(t)
  m = int(m)
  p = int(p)

  m = max(m, 8 * p)

  if form == "1":
    if version is None:
      version = "v1.%02d" % random_number(14, 49)

    if salt_raw is None:
      salt_raw = random_bytes(16)

    key = argon2_key(word, salt_raw, t, m, p)

    key_hash = hashlib.sha3_512(key).digest()

    if (digest is None) == False:
      if digest != key_hash:
        return None

    return "%s1*%s*%d*%d*%d*%s*%s" % (SIGNATURE, version, t, m, p, salt_raw.hex(), key_hash.hex())

  if form == "2":
    if msg is None:
      comments = random_bytes(random_number(0, 64))

      flags = bytes([random_number(0, 1) for _ in range(5)])

      keyfile_hash = bytes(32) if (flags[1] == 0) else random_bytes(32)

      version = b"v2.%02d" % random_number(0, 19)

      msg = version + b"%05d" % len(comments) + comments + flags + random_bytes(16) + random_bytes(32) + random_bytes(16) + random_bytes(24) + keyfile_hash

    comments_len = int(msg[5:10])

    salt_raw = msg[15 + comments_len:31 + comments_len]

    key = argon2_key(word, salt_raw, t, m, p)

    mac = header_mac(key, msg, False)

    if (digest is None) == False:
      if (digest != mac) and (msg[0:5] == b"v2.00"):
        mac = header_mac(key, msg, True)

      if digest != mac:
        return None

    return "%s2*%d*%d*%d*%s*%s" % (SIGNATURE, t, m, p, mac.hex(), msg.hex())

  if salt_raw is None:
    salt_raw = random_bytes(16)

  key = argon2_key(word, salt_raw, t, m, p)

  if nonce is None:
    nonce = random_bytes(24)

    inner = rs_encode(b"v1.%02d" % random_number(32, 49))

    ct = ChaCha20.new(key=key, nonce=nonce).encrypt(inner)

    return "%sd*%d*%d*%d*%s*%s*%s" % (SIGNATURE, t, m, p, salt_raw.hex(), nonce.hex(), ct.hex())

  pt = ChaCha20.new(key=key, nonce=nonce).decrypt(ct)

  if version_ok(pt[0:5]) == False:
    return None

  if rs_encode(pt[0:5]) != pt:
    return None

  return "%sd*%d*%d*%d*%s*%s*%s" % (SIGNATURE, t, m, p, salt_raw.hex(), nonce.hex(), ct.hex())


def cost_ok(fields):
  if all(f.isascii() and f.isdecimal() for f in fields) == False:
    return None

  t, m, p = (int(f) for f in fields)

  if (t < 1) or (t > 0xffff) or (p < 1) or (p > 32) or (m < (8 * p)) or (m > 4194304):
    return None

  return (t, m, p)


def module_verify_hash(line):
  res = split_hash_word(line)

  if res is None:
    return None

  hash_in, word = res

  fields = hash_in.split("*")

  if len(fields[0]) != (len(SIGNATURE) + 1):
    return None

  if fields[0][:-1] != SIGNATURE:
    return None

  form = fields[0][-1]

  try:
    if form == "1":
      if len(fields) != 7:
        return None

      version = fields[1]

      if (version[0:2] != "v1") or (version_ok(version.encode()) == False):
        return None

      cost = cost_ok(fields[2:5])

      salt_raw = bytes.fromhex(fields[5])
      digest   = bytes.fromhex(fields[6])

      if (cost is None) or (len(salt_raw) != 16) or (len(digest) != 64):
        return None

      new_hash = module_generate_hash(word, None, "1", version, cost[0], cost[1], cost[2], None, None, salt_raw, digest)
    elif form == "2":
      if len(fields) != 6:
        return None

      cost = cost_ok(fields[1:4])

      digest = bytes.fromhex(fields[4])
      msg    = bytes.fromhex(fields[5])

      if (cost is None) or (len(digest) != 64) or (len(msg) < 135):
        return None

      if (msg[0:2] != b"v2") or (version_ok(msg[0:5]) == False) or (msg[5:10].isdigit() == False):
        return None

      comments_len = int(msg[5:10])

      if (comments_len > COMMENTS_MAX) or (len(msg) != (135 + comments_len)):
        return None

      new_hash = module_generate_hash(word, None, "2", None, cost[0], cost[1], cost[2], None, None, None, digest, msg)
    elif form == "d":
      if len(fields) != 7:
        return None

      cost = cost_ok(fields[1:4])

      salt_raw = bytes.fromhex(fields[4])
      nonce    = bytes.fromhex(fields[5])
      ct       = bytes.fromhex(fields[6])

      if (cost is None) or (len(salt_raw) != 16) or (len(nonce) != 24) or (len(ct) != 15):
        return None

      new_hash = module_generate_hash(word, None, "d", None, cost[0], cost[1], cost[2], None, None, salt_raw, None, None, nonce, ct)
    else:
      return None
  except ValueError:
    return None

  if new_hash is None:
    return None

  return (new_hash, word)
