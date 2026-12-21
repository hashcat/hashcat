#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Builds the hash for mode 49600 from a Picocrypt volume (.pcv).
#
# The volume header is a list of fields, each Reed-Solomon encoded to three times its size, with
# the field itself as the first third. Picocrypt 1.14 to 1.49 store SHA3-512 of the Argon2id key in
# the header. Picocrypt-NG volumes with a v2 header (headers v2.00 to v2.19, also written by the
# legacy writer of Picocrypt-NG 3.x) store HMAC-SHA3-512 over the header fields instead. Both
# are taken before any keyfile is mixed in, so a volume that also needs keyfiles is cracked by its
# password alone. The PCV3 format, which Picocrypt-NG 3.0 and later write by default, is not
# supported.
#
# A deniable volume has no header: a random salt, a random nonce and XChaCha20 over a whole volume.
# It cannot be told apart from random data, so it is only read with --deniable.
#
# A damaged header field is corrected with its Reed-Solomon code, as Picocrypt does, with a note on
# stderr. A field damaged beyond correction is taken as stored, as Picocrypt's force decrypt does.
#
# Only the header is read, so the size of the volume does not matter. A volume split into chunks
# keeps its header in the first chunk (.pcv.0).
#
# usage: picocrypt2hashcat.py [--deniable] FILE ...
#
# Hash formats:
#   $picocrypt$1*version*t*m*p*salt_hex*key_hash_hex
#   $picocrypt$2*t*m*p*mac_hex*message_hex
#   $picocrypt$d*t*m*p*salt_hex*nonce_hex*ct_hex
#

import sys

from typing import List, Optional, Tuple

SIGNATURE = "$picocrypt$"

COMMENTS_MAX_FILE = 99999

# the header after the comments, flags included, for the widest flags field

HEADER_TAIL_MAX = 18 + 48 + 96 + 48 + 72 + 192 + 96 + 192

READ_MAX = 30 + (3 * COMMENTS_MAX_FILE) + HEADER_TAIL_MAX

DENIABLE_CHECK_LEN = 15

ARGON2_NORMAL   = (4, 1048576, 4)
ARGON2_PARANOID = (8, 1048576, 8)
ARGON2_FAST     = (4,  131072, 4)
ARGON2_EARLY    = (8, 1048576, 8)

# GF(2^8) with the polynomial 0x11d, the field of the Reed-Solomon code Picocrypt uses

GF_EXP = [0] * 512
GF_LOG = [0] * 256


def gf_tables() -> None:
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


def gf_mul(a: int, b: int) -> int:
  if (a == 0) or (b == 0):
    return 0

  return GF_EXP[GF_LOG[a] + GF_LOG[b]]


def gf_inv(a: int) -> int:
  return GF_EXP[255 - GF_LOG[a]]


PARITY_ROWS = {}


# The code is systematic: data byte j sits at the point 0 for j = 0 and a^j otherwise, and parity
# byte r is the polynomial through the data evaluated at a^(k+r). The rows are the Lagrange weights.

def parity_rows(k: int) -> List[List[int]]:
  if k in PARITY_ROWS:
    return PARITY_ROWS[k]

  xs = [0] + [GF_EXP[i] for i in range(1, k)]

  rows = []

  for r in range(k, 3 * k):
    xr = GF_EXP[r % 255]

    row = []

    for j in range(k):
      num = 1
      den = 1

      for i in range(k):
        if i == j:
          continue

        num = gf_mul(num, xr ^ xs[i])
        den = gf_mul(den, xs[j] ^ xs[i])

      row.append(gf_mul(num, gf_inv(den)))

    rows.append(row)

  PARITY_ROWS[k] = rows

  return rows


def rs_intact(enc: bytes) -> bool:
  k = len(enc) // 3

  data = enc[:k]

  for r, row in enumerate(parity_rows(k)):
    acc = 0

    for j in range(k):
      acc ^= gf_mul(row[j], data[j])

    if acc != enc[k + r]:
      return False

  return True


def version_syntax(v: bytes) -> bool:
  if len(v) != 5:
    return False

  return (v[0:1] == b"v") and (v[1:2].isdigit() == True) and (v[2:3] == b".") and (v[3:5].isdigit() == True)


def rs_point(i: int) -> int:
  return 0 if (i == 0) else GF_EXP[i]


def poly_eval(poly: List[int], x: int) -> int:
  acc = 0

  for c in reversed(poly):
    acc = gf_mul(acc, x) ^ c

  return acc


# Berlekamp-Welch, as Picocrypt's decoder does it: find E of degree k (leading coefficient 1) and Q
# of degree below 2k with Q (x_i) = y_i E (x_i) at all 3k points. Then Q / E is the data
# polynomial, if no more than k bytes are wrong.

def rs_correct(enc: bytes) -> Optional[Tuple[bytes, int]]:
  k = len(enc) // 3
  n = 3 * k
  e = k

  cols = (k + e) + e

  rows = []

  for i in range(n):
    x = rs_point(i)
    y = enc[i]

    powers = [1]

    for j in range(k + e):
      powers.append(gf_mul(powers[-1], x))

    row = powers[0:k + e] + [gf_mul(y, powers[j]) for j in range(e)] + [gf_mul(y, powers[e])]

    rows.append(row)

  pivots = []

  r = 0

  for c in range(cols):
    sel = -1

    for i in range(r, n):
      if rows[i][c] != 0:
        sel = i

        break

    if sel == -1:
      continue

    rows[r], rows[sel] = rows[sel], rows[r]

    f = gf_inv(rows[r][c])

    rows[r] = [gf_mul(f, v) for v in rows[r]]

    for i in range(n):
      if (i == r) or (rows[i][c] == 0):
        continue

      g = rows[i][c]

      rows[i] = [a ^ gf_mul(g, b) for a, b in zip(rows[i], rows[r])]

    pivots.append(c)

    r += 1

  for i in range(r, n):
    if rows[i][cols] != 0:
      return None

  sol = [0] * cols

  for i, c in enumerate(pivots):
    sol[c] = rows[i][cols]

  q = sol[0:k + e]

  err = sol[k + e:] + [1]

  # Q / E by long division, E has leading coefficient 1

  rem = list(q)

  quo = [0] * k

  for d in range(len(rem) - 1, e - 1, -1):
    c = rem[d]

    if c == 0:
      continue

    if (d - e) >= k:
      return None

    quo[d - e] = c

    for j in range(e + 1):
      rem[d - e + j] ^= gf_mul(c, err[j])

  if any(v != 0 for v in rem) == True:
    return None

  wrong = 0

  for i in range(n):
    if poly_eval(quo, rs_point(i)) != enc[i]:
      wrong += 1

  if wrong > k:
    return None

  data = bytes(poly_eval(quo, rs_point(j)) for j in range(k))

  return (data, wrong)


class Header:
  def __init__(self, buf: bytes) -> None:
    self.buf = buf
    self.pos = 0
    self.notes = []

  def field(self, k: int, name: str, check: bool) -> Tuple[Optional[bytes], str]:
    enc = self.buf[self.pos:self.pos + (3 * k)]

    if len(enc) != (3 * k):
      return (None, "the header ends inside the %s field (truncated file)" % name)

    self.pos += 3 * k

    if (check == False) or (rs_intact(enc) == True):
      return (enc[:k], "")

    fixed = rs_correct(enc)

    # Beyond correction, Picocrypt's force decrypt uses the stored first third, and so does this.

    if fixed is None:
      self.notes.append("the %s field of the header is damaged beyond correction, its stored bytes are used and the hash cracks only if they are intact" % name)

      return (enc[:k], "")

    self.notes.append("corrected %d damaged bytes in the %s field of the header" % (fixed[1], name))

    return (fixed[0], "")


def kdf_params(major: int, minor: int, flags: bytes) -> Tuple[int, int, int]:
  if major == 2:
    return ARGON2_PARANOID if (flags[0] == 1) else ARGON2_NORMAL

  # 1.14 to 1.21 had a fast mode (flags[0]), 1.14 to 1.16 used 8 passes and 8 lanes otherwise,
  # 1.17 to 1.21 moved paranoid mode to flags[1]

  if minor <= 16:
    return ARGON2_FAST if (flags[0] == 1) else ARGON2_EARLY

  if minor <= 21:
    if flags[0] == 1:
      return ARGON2_FAST

    return ARGON2_PARANOID if (flags[1] == 1) else ARGON2_NORMAL

  return ARGON2_PARANOID if (flags[0] == 1) else ARGON2_NORMAL


# A version field that decodes, after correction if needed, to "vN.NN". Random data passes this
# with a chance far below 2^-40.

def has_header(buf: bytes) -> bool:
  if len(buf) < 15:
    return False

  enc = buf[0:15]

  if (version_syntax(enc[0:5]) == True) and (rs_intact(enc) == True):
    return True

  fixed = rs_correct(enc)

  if fixed is None:
    return False

  return version_syntax(fixed[0])


def normal_line(buf: bytes, notes: List[str]) -> Tuple[Optional[str], str]:
  if buf[0:4] == b"PCV\x00":
    return (None, "Picocrypt-NG PCV3 volume (Picocrypt-NG 3.0 and later), not supported")

  if buf[0:5] == b"v1.13":
    return (None, "Picocrypt 1.13 volume, whose header format is not supported")

  if len(buf) < 15:
    return (None, "file too short for a Picocrypt volume header")

  if has_header(buf) == False:
    return (None, "no Picocrypt volume header (no Reed-Solomon encoded version at the start). If it is a deniable volume, use --deniable")

  h = Header(buf)

  version = h.field(5, "version", True)[0]

  major = version[1] - 0x30
  minor = int(version[3:5].decode())

  if (major == 1) and ((minor < 14) or (minor > 49)):
    return (None, "unknown Picocrypt version %s" % version.decode())

  if (major == 2) and (minor > 19):
    return (None, "unknown Picocrypt-NG v2 version %s" % version.decode())

  if (major != 1) and (major != 2):
    return (None, "unknown Picocrypt version %s" % version.decode())

  clen, err = h.field(5, "comment length", True)

  if clen is None:
    return (None, err)

  if clen.isdigit() == False:
    return (None, "the comment length field is not 5 digits (damaged header)")

  comments_len = int(clen.decode())

  comments = bytearray()

  for i in range(comments_len):
    c, err = h.field(1, "comments", major == 2)

    if c is None:
      return (None, err)

    comments += c

  flags_len = 6 if ((major == 1) and (minor >= 17) and (minor <= 21)) else 5

  flags, err = h.field(flags_len, "flags", True)

  if flags is None:
    return (None, err)

  if any(f > 1 for f in flags) == True:
    return (None, "a flag byte is neither 0 nor 1 (damaged header)")

  values = {}

  for name, k in (("salt", 16), ("HKDF salt", 32), ("Serpent IV", 16), ("nonce", 24), ("key hash", 64), ("keyfile hash", 32)):
    needed = (major == 2) or (name == "salt") or (name == "key hash")

    v, err = h.field(k, name, needed)

    if v is None:
      return (None, err)

    values[name] = v

  if values["key hash"] == bytes(64):
    return (None, "the key hash field is empty, the volume was never finished")

  t, m, p = kdf_params(major, minor, flags)

  notes.extend(h.notes)

  if major == 1:
    line = "%s1*%s*%d*%d*%d*%s*%s" % (SIGNATURE, version.decode(), t, m, p, values["salt"].hex(), values["key hash"].hex())

    return (line, "")

  msg = version + clen + bytes(comments) + flags + values["salt"] + values["HKDF salt"] + values["Serpent IV"] + values["nonce"] + values["keyfile hash"]

  line = "%s2*%d*%d*%d*%s*%s" % (SIGNATURE, t, m, p, values["key hash"].hex(), msg.hex())

  return (line, "")


def deniable_line(buf: bytes) -> Tuple[Optional[str], str]:
  if buf[0:4] == b"PCV\x00":
    return (None, "Picocrypt-NG PCV3 volume (Picocrypt-NG 3.0 and later), not supported")

  if has_header(buf) == True:
    return (None, "this is a Picocrypt volume with a readable header, not a deniable one: run without --deniable")

  if len(buf) < (40 + DENIABLE_CHECK_LEN):
    return (None, "file too short for a deniable volume")

  salt  = buf[0:16]
  nonce = buf[16:40]
  ct    = buf[40:40 + DENIABLE_CHECK_LEN]

  # the deniable layer always uses the normal Argon2id cost, whatever the volume inside uses

  t, m, p = ARGON2_NORMAL

  line = "%sd*%d*%d*%d*%s*%s*%s" % (SIGNATURE, t, m, p, salt.hex(), nonce.hex(), ct.hex())

  return (line, "")


def main() -> int:
  args = sys.argv[1:]

  deniable = False

  if (len(args) > 0) and (args[0] == "--deniable"):
    deniable = True

    args = args[1:]

  if (len(args) == 0) or (args[0] in ("-h", "--help")):
    sys.stderr.write("usage: %s [--deniable] FILE ...\n" % sys.argv[0])

    return 1

  rc = 0

  for name in args:
    try:
      with open(name, "rb") as f:
        buf = f.read(READ_MAX)
    except OSError as e:
      sys.stderr.write("%s: cannot read: %s\n" % (name, e.strerror))

      rc = 1

      continue

    if len(buf) == 0:
      sys.stderr.write("%s: empty file\n" % name)

      rc = 1

      continue

    notes = []

    if deniable == True:
      line, err = deniable_line(buf)
    else:
      line, err = normal_line(buf, notes)

    for note in notes:
      sys.stderr.write("%s: %s\n" % (name, note))

    if line is None:
      sys.stderr.write("%s: %s\n" % (name, err))

      rc = 1

      continue

    sys.stdout.write(line + "\n")

  return rc


if __name__ == "__main__":
  sys.exit(main())
