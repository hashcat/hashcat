#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import struct

import hashlib

from Crypto.Cipher import ARC4

from lib.test_helpers import random_number, random_mixedcase_string, split_hash_word, runtime_iterations

# PDF 1.1 - 1.6 with a 40-bit RC4 key and the owner (edit) password: m25400 with the key shortened
# from 16 bytes to 5, as m10510 does it for the user password. KEY_LEN drives the truncation in both
# 50 round hardenings, the RC4 keys and the width of the XOR in the 19 extra rounds.
#
# The 50 rounds of the owner key hash the first KEY_LEN bytes of the digest before, as Acrobat,
# Ghostscript, PDFBox and qpdf compute it, and not all 16 bytes as the spec text reads.
#
# Revision 2, 3 and 4. Revision 2 has no hardening rounds and one RC4 pass, and its U is the
# padding encrypted with the file key.

PDF_PADDING = bytes([
  0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41, 0x64, 0x00, 0x4e, 0x56,
  0xff, 0xfa, 0x01, 0x08, 0x2e, 0x2e, 0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80,
  0x2f, 0x0c, 0xa9, 0xfe, 0x64, 0x53, 0x69, 0x7a,
])

KEY_LEN = 5  # 40 bits


def module_test_properties():
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 15],
        'salt_length': [32, 32],
      },
      'optimized': None,
      'combined_length': None,
    },
    'runtime': {'limit': 2},
  }


def _md5(data):
  return hashlib.md5(data).digest()


def _as_bytes(word):
  return word if isinstance(word, bytes) else word.encode("latin-1")


def _pad(word):
  return word + PDF_PADDING[0:32 - len(word)]


def _rc4_rounds(key, data, R):
  # one pass with the key, then for revision 3 and up 19 more with every key byte xored with 1..19

  out = ARC4.new(key).encrypt(data)

  if R >= 3:
    for x in range(1, 20):
      s = bytes(key[i] ^ x for i in range(KEY_LEN))

      out = ARC4.new(s).encrypt(out)

  return out


def pdf_compute_encryption_key_user(word, id_hex, o, P, R, enc):
  data = _pad(word)
  data += o
  data += struct.pack("<I", P & 0xffffffff)
  data += bytes.fromhex(id_hex)

  if R >= 4:
    if enc == 0:
      data += struct.pack("<I", 0xffffffff)

  res = _md5(data)

  if R >= 3:
    for _ in range(50):
      res = _md5(res[0:KEY_LEN])

  return res[0:KEY_LEN]


def pdf_compute_encryption_key_owner(word, R):
  o_digest = _md5(_pad(word))

  if R >= 3:
    for _ in range(runtime_iterations(50)):
      o_digest = _md5(o_digest[0:KEY_LEN])

  return o_digest[0:KEY_LEN]


def pdf_compute_u(u_pass, id_hex, o, P, R, enc, u_tail):
  key = pdf_compute_encryption_key_user(u_pass, id_hex, o, P, R, enc)

  if R == 2:
    return ARC4.new(key).encrypt(PDF_PADDING)

  digest = _md5(PDF_PADDING + bytes.fromhex(id_hex))

  # only the first 16 bytes of U are defined, the rest is whatever the writer put there

  return _rc4_rounds(key, digest, R) + u_tail


def module_generate_hash(word, salt=None, iterations=None, u=None, o=None, P=None,
                         V=None, R=None, enc=None, u_pass=None, u_pass_in_line=None):
  word = _as_bytes(word)

  id_hex = salt

  if R is None:
    R = random_number(2, 4)

  if V is None:
    V = random_number(1, 2) if R <= 3 else 4

  if P is None:
    P = -4 if R <= 3 else -1028

  if enc is None:
    enc = 1 if R == 3 else random_number(0, 1)

  if u_pass is None:
    u_pass = random_mixedcase_string(random_number(1, 15)) if random_number(0, 1) == 1 else ""

  u_pass = _as_bytes(u_pass)

  if u_pass_in_line is None:
    u_pass_in_line = len(u_pass) > 0

  u_tail = bytes(16) if u is None else bytes.fromhex(u)[16:32]

  # OWNER PASSWORD
  # O is the padded user password encrypted with the owner key.

  o_key = pdf_compute_encryption_key_owner(word, R)

  o = _rc4_rounds(o_key, _pad(u_pass), R)

  # USER PASSWORD
  # U comes from the same user password and from O, as a PDF writer derives it.

  u = pdf_compute_u(u_pass, id_hex, o, P, R, enc, u_tail)

  line = "$pdf$%d*%d*40*%d*%d*%d*%s*32*%s*32*%s" % (V, R, P, enc, len(id_hex) // 2, id_hex, u.hex(), o.hex())

  if u_pass_in_line == True:
    line += "*" + u_pass.decode("latin-1")

  return line


def _decrypt_o(word, o, R):
  # the inverse of the O computation: the 19 extra passes run from 19 down to 1, then the plain key

  o_key = pdf_compute_encryption_key_owner(word, R)

  out = o

  if R >= 3:
    for x in range(19, 0, -1):
      s = bytes(o_key[i] ^ x for i in range(KEY_LEN))

      out = ARC4.new(s).encrypt(out)

  out = ARC4.new(o_key).encrypt(out)

  return out


def module_verify_hash(line):
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_in, word = parts

  data = hash_in.split("*")

  if (len(data) != 11) and (len(data) != 12):
    return None

  V = int(data[0][5:])
  R = int(data[1])

  if data[2] != "40":
    return None

  P = int(data[3])
  enc = int(data[4])

  id_hex = data[6]

  if data[7] != "32":
    return None

  u = data[8]

  if data[9] != "32":
    return None

  o = bytes.fromhex(data[10])

  # The owner password decrypts O to the padded user password. Rebuilding the line from that user
  # password reproduces O whatever the word, so it is U, computed afresh, that decides.

  padded = _decrypt_o(word, o, R)

  u_pass = None

  for i in range(33):
    if padded[i:] == PDF_PADDING[0:32 - i]:
      u_pass = padded[0:i]

      break

  if u_pass is None:
    return None

  u_pass_in_line = len(data) == 12

  return (module_generate_hash(word, id_hex, None, u, None, P, V, R, enc, u_pass, u_pass_in_line), word)
