#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the store password hash of a Bouncy Castle keystore (UBER or BKS).
#
# Both start with the version, the salt and the iteration count. The entries follow, ended by a zero
# byte. UBER appends their SHA1 and encrypts it all with Twofish. BKS leaves them in the clear and
# appends an HMAC-SHA1 over them.
#
#   UBER             hash-mode 51100
#     $bks$1$version$20$iterations$salt_len$salt$encrypted_store$0000000000000000000000000000000000000000
#
#   BKS version 2    hash-mode 24430, the MAC is computed as in a PKCS#12 file
#     $pkcs12$1$iterations$salt_len$salt$entries_len$entries$mac
#
#   BKS version 1    refused, see below
#
# The UBER line is the one bks2john.py prints. A cut UBER store cannot be told from a whole one if its
# length is still a multiple of 16. A BKS store damaged that way can look like an UBER store.
#
# The MAC key of BKS version 1 has only 16 bits (CVE-2018-5382), so one wrong password in 65536
# passes the check.
#
# Hash-mode 24430 widens each byte of a candidate to one UTF-16 unit. To find a non-ASCII password of
# a BKS store, use a wordlist in ISO-8859-1. Characters outside of it cannot be found. Hash-mode
# 51100 takes UTF-8 and has no such limit.
#

import hashlib
import hmac
import struct
import sys

from typing import Optional, Tuple

SALT_LEN = 20
MAC_LEN  = 20

# limits of hash-mode 51100

UBER_CT_MIN   = 32
UBER_CT_MAX   = 262144
UBER_ITER_MAX = 65536

# limits of hash-mode 24430

BKS_DATA_MIN = 32
BKS_DATA_MAX = 65536
BKS_SALT_MIN = 8
BKS_SALT_MAX = 40
BKS_ITER_MAX = 99999999

# the empty password is only tested up to this iteration count, the default limit of Bouncy Castle

EMPTY_ITER_MAX = 1048576

# no more of a file than this is read into memory

FILE_MAX = 64 * 1024 * 1024

ENTRY_CERTIFICATE = 1
ENTRY_KEY         = 2
ENTRY_SECRET      = 3
ENTRY_SEALED      = 4


class Refused(Exception):
  pass


class Damaged(Exception):
  pass


class Reader:
  def __init__(self, data: bytes, pos: int) -> None:
    self.data = data
    self.pos  = pos

  def skip(self, n: int) -> None:
    if (self.pos + n) > len(self.data):
      raise Damaged()

    self.pos += n

  def number(self, n: int) -> int:
    pos = self.pos

    self.skip(n)

    out = int.from_bytes(self.data[pos:pos + n], "big")

    return out

  def text(self) -> None:
    self.skip(self.number(2))

  def block(self) -> None:
    self.skip(self.number(4))

  def certificate(self) -> None:
    self.text()
    self.block()


def read_entries(data: bytes, pos: int) -> Tuple[int, int]:
  # returns the position behind the end marker and the number of entries

  r = Reader(data, pos)

  count = 0

  while True:
    tag = r.number(1)

    if tag == 0: break

    if tag > ENTRY_SEALED:
      raise Damaged()

    # alias, creation date, certificate chain

    r.text()
    r.skip(8)

    chain_len = r.number(4)

    for _ in range(chain_len): r.certificate()

    if tag == ENTRY_CERTIFICATE:
      r.certificate()
    elif tag == ENTRY_KEY:
      r.skip(1)
      r.text()
      r.text()
      r.block()
    else:
      r.block()

    count += 1

  return (r.pos, count)


def starts_with_entry(data: bytes, pos: int) -> bool:
  # A plain entry has a type, an alias and a date in milliseconds, whose upper two bytes are zero.
  # One encrypted store in millions looks like this.

  if (pos + 3) > len(data): return False

  tag = data[pos]

  if (tag < ENTRY_CERTIFICATE) or (tag > ENTRY_SEALED): return False

  date_pos = pos + 3 + int.from_bytes(data[pos + 1:pos + 3], "big")

  out = (data[date_pos:date_pos + 2] == b"\x00\x00")

  return out


def bks_end(data: bytes, pos: int) -> Optional[int]:
  # The position of the MAC if the store is BKS, None if it is UBER. Nothing in the header tells the
  # two apart, and Bouncy Castle wrote UBER with version 1 and with version 2.

  is_blocks = ((len(data) - pos) >= UBER_CT_MIN) and (((len(data) - pos) % 16) == 0)

  try:
    end, count = read_entries(data, pos)
  except Damaged:
    if starts_with_entry(data, pos) == True:
      raise Refused("this looks like a BKS keystore, but its entries cannot be read. The store is cut short or damaged")

    return None

  # one encrypted store in 256 starts with a zero byte, which reads as a store without entries

  if (count == 0) and (is_blocks == True): return None

  if (end + MAC_LEN) > len(data):
    raise Refused("the MAC is missing or incomplete, the store is cut short")

  return end


def is_pkcs12(data: bytes) -> bool:
  # SEQUENCE { INTEGER 3, ... with the length in short, long or indefinite form

  if (len(data) < 2) or (data[0] != 0x30): return False

  len_bytes = (data[1] & 0x7f) if data[1] >= 0x80 else 0

  pos = 2 + len_bytes

  out = (data[pos:pos + 3] == b"\x02\x01\x03")

  return out


def empty_password_mac(salt: bytes, iterations: int, entries: bytes) -> bytes:
  # PKCS#12 KDF with ID 3. Bouncy Castle takes the empty password without the terminator, so the
  # password part is missing.

  size = ((len(salt) + 63) // 64) * 64

  digest = b"\x03" * 64 + (salt * 64)[0:size]

  for _ in range(iterations): digest = hashlib.sha1(digest).digest()

  out = hmac.new(digest, entries, hashlib.sha1).digest()

  return out


def bks_line(version: int, salt: bytes, iterations: int, entries: bytes, mac: bytes) -> str:
  if version == 1:
    raise Refused("this is a BKS keystore of version 1. Its MAC key has only 16 bits, so one wrong password in 65536 passes the check. No hash-mode supports it")

  if (len(salt) < BKS_SALT_MIN) or (len(salt) > BKS_SALT_MAX):
    raise Refused("the salt has %d bytes, hash-mode 24430 supports %d to %d" % (len(salt), BKS_SALT_MIN, BKS_SALT_MAX))

  if iterations > BKS_ITER_MAX:
    raise Refused("%d iterations, hash-mode 24430 supports up to %d" % (iterations, BKS_ITER_MAX))

  # hash-mode 24430 hashes the terminator for an empty candidate, so it cannot find this password

  if iterations <= EMPTY_ITER_MAX:
    if empty_password_mac(salt, iterations, entries) == mac:
      raise Refused("the password of this BKS keystore is empty, there is nothing to crack")

  if len(entries) < BKS_DATA_MIN:
    raise Refused("hash-mode 24430 needs at least %d bytes of entries, the store has %d" % (BKS_DATA_MIN, len(entries)))

  if len(entries) > BKS_DATA_MAX:
    raise Refused("the store has %d bytes of entries, hash-mode 24430 supports up to %d" % (len(entries), BKS_DATA_MAX))

  line = "$pkcs12$1$%d$%d$%s$%d$%s$%s" % (iterations, len(salt), salt.hex(), len(entries), entries.hex(), mac.hex())

  return line


def uber_line(version: int, salt: bytes, iterations: int, ct: bytes) -> str:
  if (len(ct) < UBER_CT_MIN) or ((len(ct) % 16) != 0):
    raise Refused("not a BKS keystore, and %d bytes behind the header cannot be an UBER store, which has a multiple of 16. The store is cut short or damaged" % len(ct))

  if len(salt) != SALT_LEN:
    raise Refused("the salt has %d bytes, Bouncy Castle reads an UBER keystore with %d only" % (len(salt), SALT_LEN))

  if iterations > UBER_ITER_MAX:
    raise Refused("%d iterations, Bouncy Castle and hash-mode 51100 support up to %d in an UBER keystore" % (iterations, UBER_ITER_MAX))

  if len(ct) > UBER_CT_MAX:
    raise Refused("the encrypted store has %d bytes, hash-mode 51100 supports up to %d" % (len(ct), UBER_CT_MAX))

  line = "$bks$1$%d$20$%d$%d$%s$%s$%s" % (version, iterations, len(salt), salt.hex(), ct.hex(), "00" * MAC_LEN)

  return line


def extract(path: str) -> Tuple[str, str]:
  # returns the line and a note for stderr

  with open(path, "rb") as f:
    data = f.read(FILE_MAX + 1)

  if len(data) == 0:
    raise Refused("the file is empty")

  if data[0:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
    raise Refused("this is a JKS or JCEKS keystore, use tools/jksstore2hashcat.py with hash-mode 51000")

  if is_pkcs12(data) == True:
    raise Refused("this is a PKCS#12 keystore, use tools/pkcs12_to_hashcat.py with hash-mode 24430 (SHA-1 MAC) or 24440 (SHA-256 MAC)")

  if len(data) > FILE_MAX:
    raise Refused("the file is larger than the %d bytes this tool reads" % FILE_MAX)

  if len(data) < 8:
    raise Refused("%d bytes, too short for a keystore" % len(data))

  version, salt_len = struct.unpack(">II", data[0:8])

  if (version > 2) or (salt_len == 0) or (salt_len > 1024):
    raise Refused("not a Bouncy Castle BKS or UBER keystore")

  # version 0 derives the keys with an early, faulty KDF

  if version == 0:
    raise Refused("Bouncy Castle keystore of version 0, no hash-mode supports it")

  pos = 8 + salt_len

  if (pos + 4) > len(data):
    raise Refused("the file ends within the header, the store is cut short")

  salt       = data[8:pos]
  iterations = int.from_bytes(data[pos:pos + 4], "big")

  if iterations == 0:
    raise Refused("the iteration count is 0")

  pos += 4

  end = bks_end(data, pos)

  if end is None:
    line = uber_line(version, salt, iterations, data[pos:])

    return (line, "UBER keystore, use hash-mode 51100")

  line = bks_line(version, salt, iterations, data[pos:end], data[end:end + MAC_LEN])

  note = "BKS keystore, use hash-mode 24430"

  extra = len(data) - (end + MAC_LEN)

  if extra > 0: note += ". %d bytes after the MAC are ignored, as Bouncy Castle does" % extra

  return (line, note)


def usage() -> None:
  sys.stderr.write("usage: %s [--] keystore ...\n" % sys.argv[0])
  sys.stderr.write("\n")
  sys.stderr.write("Prints one line per Bouncy Castle keystore, for hash-mode 51100 (UBER) or 24430 (BKS version 2).\n")
  sys.stderr.write("The mode is named on stderr. Names after -- are files even if they start with -.\n")


def main() -> int:
  argv = sys.argv[1:]

  args = []

  for i, arg in enumerate(argv):
    if arg == "--":
      args += argv[i + 1:]

      break

    if arg.startswith("-"):
      usage()

      return 1

    args.append(arg)

  if len(args) == 0:
    usage()

    return 1

  rc = 0

  for name in args:
    try:
      line, note = extract(name)
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (name, e))

      rc = 1

      continue
    except (OSError, ValueError) as e:
      sys.stderr.write("%s: cannot read the file: %s\n" % (name, e))

      rc = 1

      continue

    sys.stderr.write("%s: %s\n" % (name, note))

    sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
