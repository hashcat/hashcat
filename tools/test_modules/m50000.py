#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac
import struct

from lib.test_helpers import random_bytes, random_number

# WPA3-SAE hunting-and-pecking on group 19 (P-256), as hostap's sae_derive_pwe_ecc () does it. The AP
# turns the password and the two MAC addresses into its password element PWE. The hash line carries
# the x coordinate of PWE, so a candidate is checked without any curve arithmetic.
#
# Hash line: SAE*01*pwe_x*mac_ap*mac_sta*essid, all lowercase hex. The ESSID is not an input of
# hunting-and-pecking. It is carried for the user.

# P-256 prime p and curve coefficient b. The curve is y^2 = x^3 - 3x + b mod p.
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b

# The message of the KDF that turns a password seed into a candidate x: the KDF iteration 1, the
# label, p, and the output length in bits. Both numbers are 16 bit little endian.
KDF_MESSAGE = struct.pack("<H", 1) + b"SAE Hunting and Pecking" + P.to_bytes(32, "big") + struct.pack("<H", 256)


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [24, 24],
      },
      'optimized': None,
      'combined_length': None,
    },
  }


def _locally_administered(mac):
  mac = bytearray(mac)

  mac[0] = (mac[0] & 0xfc) | 0x02

  return bytes(mac)


def _pwe_x(word, mac_ap, mac_sta):
  mac_pair = max(mac_ap, mac_sta) + min(mac_ap, mac_sta)

  # hostap gives up after counter 200. The kernel only tries counters 1 to 40, the minimum hostap
  # always runs. A first valid counter above 40 has a probability of about 2^-40.
  for counter in range(1, 201):
    pwd_seed  = hmac.new(mac_pair, word + bytes([counter]), hashlib.sha256).digest()
    pwd_value = hmac.new(pwd_seed, KDF_MESSAGE, hashlib.sha256).digest()

    x = int.from_bytes(pwd_value, "big")

    if x >= P:
      continue

    y_squared = (x * x * x - 3 * x + B) % P

    if pow(y_squared, (P - 1) // 2, P) != 1:
      continue

    return x

  return None


def module_generate_hash(word, salt, iterations=None, mac_ap=None, mac_sta=None, essid=None):
  # The MAC pair and the ESSID are derived from the salt, so vectors given the same salt share a MAC
  # pair, which is what hashcat groups hashes by, and the same password gives the same line.
  if (mac_ap is None) and salt:
    mac_seed = hashlib.sha256(salt.encode()).digest()

    mac_ap  = _locally_administered(mac_seed[0:6])
    mac_sta = _locally_administered(mac_seed[6:12])

  if (essid is None) and salt:
    essid_seed = hashlib.sha512(salt.encode()).digest()

    essid = essid_seed[1:1 + (essid_seed[0] % 33)]

  if mac_ap is None:
    mac_ap = _locally_administered(random_bytes(6))

  if mac_sta is None:
    mac_sta = _locally_administered(random_bytes(6))

  if essid is None:
    essid = random_bytes(random_number(0, 32))

  x = _pwe_x(word, mac_ap, mac_sta)

  if x is None:
    return None

  return "SAE*01*%064x*%s*%s*%s" % (x, mac_ap.hex(), mac_sta.hex(), essid.hex())


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  fields = hash_in.split("*")

  if len(fields) != 6:
    return None

  signature, hash_type, pwe_x, mac_ap, mac_sta, essid = fields

  if signature != "SAE":
    return None

  if hash_type != "01":
    return None

  try:
    pwe_x   = bytes.fromhex(pwe_x)
    mac_ap  = bytes.fromhex(mac_ap)
    mac_sta = bytes.fromhex(mac_sta)
    essid   = bytes.fromhex(essid)
  except ValueError:
    return None

  if len(pwe_x) != 32:
    return None

  if (len(mac_ap) != 6) or (len(mac_sta) != 6):
    return None

  if len(essid) > 32:
    return None

  new_hash = module_generate_hash(word, None, mac_ap=mac_ap, mac_sta=mac_sta, essid=essid)

  if (new_hash is None) or (new_hash.lower() != hash_in.lower()):
    return None

  return (hash_in, word)
