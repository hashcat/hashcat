#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the store password hash of a Java KeyStore (JKS or JCEKS), hash-mode 51000.
#
# The store ends with a digest that Java checks when it opens the store with a password:
#
#   SHA-1 (UTF-16BE password . "Mighty Aphrodite" . every byte before the digest)
#
# Hash format:
#
#   $jksstore$*body_len*body_hex*digest_hex
#
# This is the password of the store itself, which a truststore has too. The password of a private
# key entry can differ from it. For a JKS store that one is hash-mode 15500.
#
# Java finds the digest by reading the entries, and ignores bytes after it. The entries are read
# the same way here, so that a cut store is refused and padding after the digest does no harm.
#
# A secret key entry of a JCEKS store is a serialized Java object without a length, so the entries
# cannot be read past it. The digest is then taken from the end of the file, which is wrong for a cut
# store and for one with bytes after the digest. Only padding with one repeated byte is refused.
#

import struct
import sys

from typing import Optional, Tuple

SIGNATURE = "$jksstore$*"

MAGIC_JKS   = 0xfeedfeed
MAGIC_JCEKS = 0xcececece

HEADER_LEN = 12
DIGEST_LEN = 20

# the longest body mode 51000 takes

BODY_MAX = 262144

# no more of a file than this is read into memory

FILE_MAX = 64 * 1024 * 1024


class Refused(Exception):
  pass


class Reader:
  def __init__(self, data: bytes, pos: int) -> None:
    self.data = data
    self.pos  = pos

  def skip(self, n: int) -> None:
    if (self.pos + n) > len(self.data):
      raise Refused("an entry runs past the end of the file, the store is cut short or damaged")

    self.pos += n

  def number(self, n: int) -> int:
    pos = self.pos

    self.skip(n)

    out = int.from_bytes(self.data[pos:pos + n], "big")

    return out

  def certificate(self, version: int) -> None:
    # version 2 names the certificate type in front of the certificate

    if version == 2: self.skip(self.number(2))

    self.skip(self.number(4))


def body_end(data: bytes, magic: int, version: int, count: int) -> Optional[int]:
  # Returns where the digest starts, or None behind a secret key entry of a JCEKS store. That one is
  # a serialized Java object, which carries no length.

  r = Reader(data, HEADER_LEN)

  for i in range(count):
    tag = r.number(4)

    if (tag == 3) and (magic == MAGIC_JCEKS):
      # what is left has to hold the digest at least

      r.skip(DIGEST_LEN)

      return None

    if (tag in (1, 2)) == False:
      raise Refused("entry %d has the unknown type %d, the store is damaged" % (i + 1, tag))

    # alias and creation date

    r.skip(r.number(2))
    r.skip(8)

    if tag == 2:
      r.certificate(version)

      continue

    # the protected private key and its certificate chain

    r.skip(r.number(4))

    chain_len = r.number(4)

    for _ in range(chain_len): r.certificate(version)

  return r.pos


def is_pkcs12(data: bytes) -> bool:
  # SEQUENCE { INTEGER 3, ... with the length in short, long or indefinite form

  if (len(data) < 2) or (data[0] != 0x30): return False

  len_bytes = (data[1] & 0x7f) if data[1] >= 0x80 else 0

  pos = 2 + len_bytes

  out = (data[pos:pos + 3] == b"\x02\x01\x03")

  return out


def is_bouncycastle(data: bytes) -> bool:
  # BKS and UBER start with the version, the salt length and the salt

  if len(data) < 8: return False

  version, salt_len = struct.unpack(">II", data[0:8])

  out = (version <= 2) and (salt_len >= 8) and (salt_len <= 64)

  return out


def extract(path: str) -> Tuple[str, str]:
  # returns the line and a note for stderr, which may be empty

  with open(path, "rb") as f:
    data = f.read(FILE_MAX + 1)

  if len(data) == 0:
    raise Refused("the file is empty")

  magic = int.from_bytes(data[0:4], "big") if len(data) >= 4 else 0

  if (magic in (MAGIC_JKS, MAGIC_JCEKS)) == False:
    if is_pkcs12(data) == True:
      raise Refused("this is a PKCS#12 keystore, use tools/pkcs12_to_hashcat.py with hash-mode 24430 (SHA-1 MAC) or 24440 (SHA-256 MAC)")

    if is_bouncycastle(data) == True:
      raise Refused("this looks like a Bouncy Castle BKS or UBER keystore, which hash-mode 51000 does not support")

    raise Refused("not a JKS or JCEKS keystore")

  if len(data) > FILE_MAX:
    raise Refused("the file is larger than the %d bytes this tool reads" % FILE_MAX)

  if len(data) < (HEADER_LEN + DIGEST_LEN):
    raise Refused("%d bytes, too short for a keystore, the store is cut short" % len(data))

  version, count = struct.unpack(">II", data[4:HEADER_LEN])

  if (version in (1, 2)) == False:
    raise Refused("keystore format version %d, Java reads versions 1 and 2" % version)

  end = body_end(data, magic, version, count)

  note = ""

  if end is None:
    end = len(data) - DIGEST_LEN

    # no digest looks like this, so these bytes were added after it

    if len(set(data[end:])) == 1:
      raise Refused("the store holds a secret key entry and ends in padding, so the digest cannot be found. Remove the padding first")

    note = "the store holds a secret key entry, so its last %d bytes are taken as the digest. It was not checked for a cut file or for bytes after the digest" % DIGEST_LEN

  if (end + DIGEST_LEN) > len(data):
    raise Refused("the digest is missing or incomplete, the store is cut short")

  extra = len(data) - (end + DIGEST_LEN)

  if extra > 0:
    note = "%d bytes after the digest are ignored, as Java does" % extra

  if end > BODY_MAX:
    raise Refused("the store has %d bytes before the digest, hash-mode 51000 supports up to %d" % (end, BODY_MAX))

  body   = data[0:end]
  digest = data[end:end + DIGEST_LEN]

  line = "%s%d*%s*%s" % (SIGNATURE, len(body), body.hex(), digest.hex())

  return (line, note)


def usage() -> None:
  sys.stderr.write("usage: %s [--] keystore.jks ...\n" % sys.argv[0])
  sys.stderr.write("\n")
  sys.stderr.write("Prints one line for hash-mode 51000 per JKS or JCEKS keystore. Names after -- are files even if\n")
  sys.stderr.write("they start with -.\n")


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

    if len(note) > 0: sys.stderr.write("%s: %s\n" % (name, note))

    sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
