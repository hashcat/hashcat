#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import hashlib

from Crypto.Cipher import AES

from lib.test_helpers import random_bytes, random_number, test_iteration_parameters, utf16le

# WD Security on My Passport and My Book drives with a JMicron JMS538S, Initio INIC-1607E or PLX
# OXUF943SE USB bridge. The KEK is SHA-256 run N times, starting from the salt followed by the
# password in UTF-16LE. The bridge keeps the DEK in a key sector, wrapped under the KEK with
# AES-256-ECB, and each bridge reorders the key and the blocks its own way. The magic at the start
# of the sector names the bridge.

WD_SALT = "WDC.".encode("utf-16-le")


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
    'normal': {'parameters': {'iterations': 1000}},
    'reduced': {'parameters': {'iterations': 10}},
  }


ITERATION_PARAMETERS = test_iteration_parameters(module_test_properties())


def swap_words(b):
  return b"".join(b[i:i + 4][::-1] for i in range(0, len(b), 4))


def word_order_reversed(b):
  return b"".join(b[i:i + 4] for i in range(len(b) - 4, -1, -4))


def wd_kek(word, salt, iterations):
  kek = salt + utf16le(word)

  for _ in range(iterations):
    kek = hashlib.sha256(kek).digest()

  return kek


def jms538s_cipher(kek):
  return AES.new(kek[::-1], AES.MODE_ECB)


def inic1607e_cipher(kek):
  return AES.new((kek[16:] + kek[:16])[::-1], AES.MODE_ECB)


def oxuf943se_cipher(kek):
  return AES.new(word_order_reversed(kek), AES.MODE_ECB)


def jms538s_check(sector, kek):
  aes = jms538s_cipher(kek)

  plain = b"".join(aes.decrypt(sector[i:i + 16][::-1])[::-1] for i in range(0, 512, 16))

  for i in range(0, 512 - 0x50, 16):
    if plain[i:i + 4] != b"DEK1":
      continue

    if plain[i + 0x58:i + 0x60] == b"\x20" + b"\x00" * 7:
      return True

  return False


def inic1607e_check(sector, kek):
  aes = inic1607e_cipher(kek)

  plain = aes.decrypt(swap_words(sector[0x190:0x1a0]))

  if plain[0:4] != bytes.fromhex("275dba35"):
    return False

  return plain[8:12] == bytes.fromhex("00000020")


def oxuf943se_check(sector, kek):
  aes = oxuf943se_cipher(kek)

  for i in range(0, 512 - 0x54 + 1, 4):
    if sector[i:i + 4] != b"SInE":
      continue

    if aes.decrypt(sector[i + 0x44:i + 0x54]) == b"\x00" * 16:
      return True

  return False


def jms538s_sector(kek):
  aes = jms538s_cipher(kek)

  plain = bytearray(random_bytes(512))

  pos = random_number(6, 26) * 16

  plain[pos:pos + 4] = b"DEK1"
  plain[pos + 0x58:pos + 0x60] = b"\x20" + b"\x00" * 7

  header = b"WDv1" + random_bytes(0x58) + b"WDv1"

  body = b"".join(aes.encrypt(bytes(plain[i:i + 16])[::-1])[::-1] for i in range(0x60, 512, 16))

  return header + body


def inic1607e_sector(kek):
  aes = inic1607e_cipher(kek)

  plain = bytearray(random_bytes(512))

  plain[0x190:0x194] = bytes.fromhex("275dba35")
  plain[0x198:0x19c] = bytes.fromhex("00000020")

  header = b"WD\x01\x14" + random_bytes(0x38) + b"WD\x01\x14"

  body = b"".join(swap_words(aes.encrypt(bytes(plain[i:i + 16]))) for i in range(0x40, 512, 16))

  return header + body


def oxuf943se_blob(aes, counter):
  plain = random_bytes(36) + b"\x00" * 28

  return b"SInE" + bytes([1, 0, 0, 0, counter, 0, 0x64, 1]) + random_bytes(8) + aes.encrypt(plain)


def oxuf943se_sector(kek):
  aes   = oxuf943se_cipher(kek)
  other = AES.new(random_bytes(32), AES.MODE_ECB)

  # The bridge keeps an older blob beside the current one, under a different KEK.

  blobs = [oxuf943se_blob(aes, 4), oxuf943se_blob(other, 3)]

  if random_number(0, 1) == 1:
    blobs.reverse()

  sector = blobs[0] + b"\xff" * (0xac - len(blobs[0])) + blobs[1]

  return sector + b"\xff" * (512 - len(sector))


SECTORS = {b"WDv1": jms538s_sector, b"WD\x01\x14": inic1607e_sector, b"SInE": oxuf943se_sector}
CHECKS  = {b"WDv1": jms538s_check,  b"WD\x01\x14": inic1607e_check,  b"SInE": oxuf943se_check}


def module_generate_hash(word, salt, iterations=None, wd_salt=None, sector=None):
  iterations = 1000 if iterations is None else int(iterations)

  if wd_salt is None:
    wd_salt = WD_SALT if random_number(0, 1) == 0 else random_bytes(random_number(0, 32))

  kek = wd_kek(word, wd_salt, iterations)

  if sector is None:
    magic = list(SECTORS)[random_number(0, 2)]

    sector = SECTORS[magic](kek)
  elif CHECKS[sector[0:4]](sector, kek) is False:
    return None

  return "$wdsec$%d$%s$%s" % (iterations, wd_salt.hex(), sector.hex())


def module_verify_hash(line):
  idx = line.find(b":")

  if idx < 0:
    return None

  hash_in = line[:idx].decode(errors="replace")
  word    = line[idx + 1:]

  data = hash_in.split("$")

  if len(data) != 5 or data[0] != "" or data[1] != "wdsec":
    return None

  iterations, wd_salt, sector = data[2:5]

  if iterations.isdecimal() is False or int(iterations) < 1:
    return None

  try:
    wd_salt = bytes.fromhex(wd_salt)
    sector  = bytes.fromhex(sector)
  except ValueError:
    return None

  if len(sector) != 512 or sector[0:4] not in CHECKS:
    return None

  new_hash = module_generate_hash(word, None, int(iterations), wd_salt, sector)

  if new_hash is None:
    return None

  return (new_hash, word)
