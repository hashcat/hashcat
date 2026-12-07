#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 47200 from a WD My Passport or My Book drive whose USB bridge is a
# JMicron JMS538S, Initio INIC-1607E or PLX OXUF943SE, the bridges WD used from about 2012 to 2015.
#
# The bridge keeps the disk key in a key sector near the end of the disk. Image the bare disk taken
# out of its enclosure, or the whole of a smaller dump, and pass the image. A file of 512 bytes is
# the key sector itself. A PLX bridge also keeps its key block in its EEPROM, at 0x7d000 and
# 0x7e000, so a dump of the EEPROM works as well. A PLX disk holds a primary and a backup key
# sector, and one hash line is printed for each distinct key sector found.
#
# WD Security hashes the salt and the password N times with SHA-256. The salt and N are in Handy
# Store block 1, which the drive returns while locked. They default to "WDC." and 1000. Pass the
# block with --handy-store, or the values with --salt and --iterations, when a third-party tool
# has set different ones.
#
# Hash format: $wdsec$iterations$salt$sector
#
#   iterations  the SHA-256 count
#   salt        the salt bytes as hashed, hex encoded, "WDC." in UTF-16LE by default
#   sector      the 512 byte key sector, hex encoded
#

import argparse
import struct
import sys

SECTOR_LEN = 512
SCAN_LEN   = 8 * 1024 * 1024
SALT_MAX   = 32
ITER_MAX   = 0xffffffff

BRIDGES = {
  b"WDv1":         "JMicron JMS538S",
  b"WD\x01\x14":   "Initio INIC-1607E",
  b"SInE":         "PLX OXUF943SE",
}

# A key sector of the Symwave SW6316 wraps the disk key under a constant, so the data opens
# without the password and there is nothing to crack.

SYMWAVE = b"WMYS"

# The KEK a bridge uses while no password is set.

DEFAULT_KEK = bytes.fromhex("03141592653589793238462643383279fcebea6d9aca7686cdc7b9d9bcc7cd86")


def find_sectors(path):
  with open(path, "rb") as f:
    f.seek(0, 2)

    size = f.tell()

    # The key sector is in the last few MiB of the disk. Search from the end, on sector
    # boundaries counted from the start of the file.

    start = max(0, size - SCAN_LEN)

    start -= start % SECTOR_LEN

    f.seek(start)

    data = f.read(size - start)

  last = ((len(data) // SECTOR_LEN) - 1) * SECTOR_LEN

  sectors = []

  for off in range(last, -1, -SECTOR_LEN):
    magic = data[off:off + 4]

    if magic == SYMWAVE:
      sys.stderr.write("%s: Symwave SW6316 key sector, the data opens without the password\n" % path)

      return []

    if magic not in BRIDGES:
      continue

    sector = data[off:off + SECTOR_LEN]

    if sector in sectors:
      continue

    sectors.append(sector)

  if len(sectors) == 0:
    sys.stderr.write("%s: no JMS538S, INIC-1607E or OXUF943SE key sector found\n" % path)

  return sectors


def read_handy_store(path):
  with open(path, "rb") as f:
    block = f.read(SECTOR_LEN + 1)

  if len(block) != SECTOR_LEN: return None

  # wdpassport-utils reads real drives with "DW" here, while the WD API text spells it "WD"

  if block[0:4] not in (b"\x00\x01\x44\x57", b"\x00\x01\x57\x44"):
    return None

  # All 512 bytes, the checksum in the last one included, sum to zero

  if (sum(block) & 0xff) != 0:
    return None

  iterations = struct.unpack_from("<I", block, 8)[0]

  # Eight salt bytes, UTF-16LE, ending at the first NUL character

  salt = block[12:20]

  for i in range(0, len(salt), 2):
    if salt[i:i + 2] == b"\x00\x00":
      salt = salt[:i]

      break

  return (iterations, salt)


def default_kek_opens(sector):
  # Only an answer when pycryptodome is installed, None otherwise

  try:
    from Crypto.Cipher import AES
  except ImportError:
    return None

  kek = DEFAULT_KEK

  if sector[0:4] == b"WDv1":
    aes = AES.new(kek[::-1], AES.MODE_ECB)

    plain = b"".join(aes.decrypt(sector[i:i + 16][::-1])[::-1] for i in range(0, SECTOR_LEN, 16))

    for i in range(0, SECTOR_LEN - 0x50, 16):
      if (plain[i:i + 4] == b"DEK1") and (plain[i + 0x58:i + 0x60] == b"\x20" + b"\x00" * 7):
        return [True]

    return [False]

  if sector[0:4] == b"WD\x01\x14":
    aes = AES.new((kek[16:] + kek[:16])[::-1], AES.MODE_ECB)

    block = b"".join(sector[i:i + 4][::-1] for i in range(0x190, 0x1a0, 4))

    plain = aes.decrypt(block)

    return [(plain[0:4] == bytes.fromhex("275dba35")) and (plain[8:12] == bytes.fromhex("00000020"))]

  # One answer per blob

  aes = AES.new(b"".join(kek[i:i + 4] for i in range(28, -1, -4)), AES.MODE_ECB)

  opens = []

  for off in range(0, SECTOR_LEN - 0x54 + 1, 4):
    if sector[off:off + 4] != b"SInE":
      continue

    opens.append(aes.decrypt(sector[off + 0x44:off + 0x54]) == b"\x00" * 16)

  return opens


def main():
  parser = argparse.ArgumentParser(description="Extract a hashcat mode 47200 hash from a WD My Passport or My Book disk image")

  parser.add_argument("image", help="disk image, EEPROM dump or 512 byte key sector")
  parser.add_argument("--handy-store", help="512 byte dump of Handy Store block 1, read with SCSI command D8")
  parser.add_argument("--salt", default="WDC.", help="salt as text (default: WDC.)")
  parser.add_argument("--iterations", type=int, default=1000, help="SHA-256 count (default: 1000)")

  args = parser.parse_args()

  iterations = args.iterations

  salt = args.salt.encode("utf-16-le")

  if args.handy_store is not None:
    handy = read_handy_store(args.handy_store)

    if handy is None:
      sys.stderr.write("%s: not a valid Handy Store block 1\n" % args.handy_store)

      return 1

    iterations, salt = handy

  if (iterations < 1) or (iterations > ITER_MAX):
    sys.stderr.write("the iteration count must be from 1 to %d\n" % ITER_MAX)

    return 1

  if len(salt) > SALT_MAX:
    sys.stderr.write("the salt must be at most %d bytes in UTF-16LE\n" % SALT_MAX)

    return 1

  printed = 0

  for sector in find_sectors(args.image):
    sys.stderr.write("%s: %s key sector\n" % (args.image, BRIDGES[sector[0:4]]))

    opens = default_kek_opens(sector)

    if opens is not None:
      if all(opens) is True:
        sys.stderr.write("no password is set, the default KEK opens the key sector\n")

        continue

      if any(opens) is True:
        sys.stderr.write("an older key blob opens with the default KEK, the data is reachable without the password\n")

    print("$wdsec$%d$%s$%s" % (iterations, salt.hex(), sector.hex()))

    printed += 1

  if printed == 0: return 1

  return 0


if __name__ == "__main__":
  sys.exit(main())
