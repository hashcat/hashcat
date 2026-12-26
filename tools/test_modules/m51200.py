#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib
import hmac

from lib.test_helpers import random_bytes, random_number

# WPA3-SAE hash-to-element on group 19 (P-256), as hostap's sae_derive_pt_ecc () does it. The password,
# the ESSID and the optional password identifier give the password element PT. The AP turns PT into its
# PWE with the two MAC addresses. The hash line carries the x coordinate of PT.
#
# Hash line: SAE*02*pt_x*mac_ap*mac_sta*essid*identifier, all lowercase hex. The identifier is empty
# when the Commit carries none. The MAC addresses are not inputs of PT. They are carried for the user.

# P-256 prime p and curve coefficients. The curve is y^2 = x^3 + ax + b mod p, with a = -3.
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b

# The simplified SWU constant hostap uses for group 19.
Z = P - 10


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


def _inverse_mod_p(value):
  return pow(value, P - 2, P)


def _hkdf_expand_48(prk, info):
  t1 = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
  t2 = hmac.new(prk, t1 + info + b"\x02", hashlib.sha256).digest()

  return t1 + t2[:16]


def _sswu(u):
  t = Z * u * u % P

  w = (t * t + t) % P

  if w == 0:
    x1 = B * _inverse_mod_p(Z * A) % P
  else:
    x1 = (P - B) * _inverse_mod_p(A) * (1 + _inverse_mod_p(w)) % P

  x2 = t * x1 % P

  gx1 = (x1 * x1 * x1 + A * x1 + B) % P
  gx2 = (x2 * x2 * x2 + A * x2 + B) % P

  if pow(gx1, (P - 1) // 2, P) in (0, 1):
    x = x1
    v = gx1
  else:
    x = x2
    v = gx2

  # p is 3 mod 4, so a square root is v^((p+1)/4). y takes the parity of u.
  y = pow(v, (P + 1) // 4, P)

  if (y & 1) != (u & 1):
    y = (P - y) % P

  return (x, y)


def _point_add(p1, p2):
  x1, y1 = p1
  x2, y2 = p2

  if x1 == x2:
    if (y1 + y2) % P == 0:
      return None

    slope = (3 * x1 * x1 + A) * _inverse_mod_p(2 * y1) % P
  else:
    slope = (y2 - y1) * _inverse_mod_p(x2 - x1) % P

  x3 = (slope * slope - x1 - x2) % P
  y3 = (slope * (x1 - x3) - y1) % P

  return (x3, y3)


def _pt_x(word, essid, identifier):
  pwd_seed = hmac.new(essid, word + identifier, hashlib.sha256).digest()

  u1 = int.from_bytes(_hkdf_expand_48(pwd_seed, b"SAE Hash to Element u1 P1"), "big") % P
  u2 = int.from_bytes(_hkdf_expand_48(pwd_seed, b"SAE Hash to Element u2 P2"), "big") % P

  pt = _point_add(_sswu(u1), _sswu(u2))

  if pt is None:
    return None

  return pt[0]


def module_generate_hash(word, salt, iterations=None, mac_ap=None, mac_sta=None, essid=None, identifier=None):
  # The MAC pair, the ESSID and the identifier are derived from the salt, so vectors given the same
  # salt share an ESSID and an identifier, which is what hashcat groups hashes by.
  if (mac_ap is None) and salt:
    mac_seed = hashlib.sha256(salt.encode()).digest()

    mac_ap  = _locally_administered(mac_seed[0:6])
    mac_sta = _locally_administered(mac_seed[6:12])

  if (essid is None) and salt:
    essid_seed = hashlib.sha512(salt.encode()).digest()

    essid = essid_seed[1:2 + (essid_seed[0] % 32)]

  # Half the lines carry no identifier, as most Commits do. The others take 1 to 254 bytes, the most
  # a Password Identifier element holds, with both ends drawn on purpose.
  if (identifier is None) and salt:
    identifier_seed = hashlib.shake_256(salt.encode()).digest(3 + 254)

    identifier_len = [1, 254, 1 + (identifier_seed[2] % 254), 1 + (identifier_seed[2] % 254)][identifier_seed[1] % 4]

    if identifier_seed[0] & 1:
      identifier = identifier_seed[3:3 + identifier_len]
    else:
      identifier = b""

  if mac_ap is None:
    mac_ap = _locally_administered(random_bytes(6))

  if mac_sta is None:
    mac_sta = _locally_administered(random_bytes(6))

  if essid is None:
    essid = random_bytes(random_number(1, 32))

  if identifier is None:
    identifier = b""

  x = _pt_x(word, essid, identifier)

  if x is None:
    return None

  return "SAE*02*%064x*%s*%s*%s*%s" % (x, mac_ap.hex(), mac_sta.hex(), essid.hex(), identifier.hex())


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 1:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  fields = hash_in.split("*")

  if len(fields) != 7:
    return None

  signature, hash_type, pt_x, mac_ap, mac_sta, essid, identifier = fields

  if signature != "SAE":
    return None

  if hash_type != "02":
    return None

  try:
    pt_x       = bytes.fromhex(pt_x)
    mac_ap     = bytes.fromhex(mac_ap)
    mac_sta    = bytes.fromhex(mac_sta)
    essid      = bytes.fromhex(essid)
    identifier = bytes.fromhex(identifier)
  except ValueError:
    return None

  if len(pt_x) != 32:
    return None

  if (len(mac_ap) != 6) or (len(mac_sta) != 6):
    return None

  if (len(essid) < 1) or (len(essid) > 32):
    return None

  if len(identifier) > 254:
    return None

  new_hash = module_generate_hash(word, None, mac_ap=mac_ap, mac_sta=mac_sta, essid=essid, identifier=identifier)

  if (new_hash is None) or (new_hash.lower() != hash_in.lower()):
    return None

  return (hash_in, word)
