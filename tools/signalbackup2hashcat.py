#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 49400 from a Signal Android .backup file.
#
# The file starts with a 4 byte big-endian length and a plaintext BackupFrame protobuf that holds
# the header: the AES-CTR IV (field 1), the 32 byte salt (field 2) and the version (field 3, 0 when
# missing). Every following frame is a 4 byte length, the AES-256-CTR ciphertext and the first 10
# bytes of HMAC-SHA256 over the ciphertext. Version 0 stores the length in plaintext. Version 1
# encrypts it and puts it under the MAC.
#
# Only the start of the file is read, so the size of the backup does not matter.
#
# Hash format: $signalbackup$*version*250000*salt*mac_input*mac, the last three in hex.
#

import struct
import sys

from typing import List, Optional, Tuple

SIGNATURE = "$signalbackup$*"

ITERATIONS = 250000

IV_LEN   = 16
SALT_LEN = 32
MAC_LEN  = 10

# Signal writes a header frame of 54 or 56 bytes

HEADER_MAX = 4096

# the most MAC input the hash-mode takes

DATA_MAX = 128

# In version 1 the frame length is encrypted, so it cannot be read without the key. The first frame
# Signal writes is the database version, BackupFrame { version: DatabaseVersion { version } }. The
# database version has been between 128 and 16383 in every release that writes version 1, so the
# frame is 5 bytes and the MAC covers 4 + 5 bytes.

V1_FIRST_FRAME = 5


class Refused(Exception):
  pass


def read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
  value = 0
  shift = 0

  while True:
    if pos >= len(buf):
      raise Refused("protobuf varint runs past the end of the header frame")

    b = buf[pos]

    pos += 1

    value |= (b & 0x7f) << shift

    if (b & 0x80) == 0:
      break

    shift += 7

    if shift >= 64:
      raise Refused("protobuf varint longer than 10 bytes in the header frame")

  return value, pos


def fields(buf: bytes) -> List[Tuple[int, int, object]]:
  # (field number, wire type, value) of one protobuf message, unknown fields included

  out = []

  pos = 0

  while pos < len(buf):
    key, pos = read_varint(buf, pos)

    num  = key >> 3
    wire = key & 7

    if num == 0:
      raise Refused("protobuf field number 0 in the header frame")

    if wire == 0:
      value, pos = read_varint(buf, pos)
    elif wire == 1:
      if pos + 8 > len(buf):
        raise Refused("protobuf field runs past the end of the header frame")

      value = buf[pos:pos + 8]

      pos += 8
    elif wire == 2:
      size, pos = read_varint(buf, pos)

      if pos + size > len(buf):
        raise Refused("protobuf field runs past the end of the header frame")

      value = buf[pos:pos + size]

      pos += size
    elif wire == 5:
      if pos + 4 > len(buf):
        raise Refused("protobuf field runs past the end of the header frame")

      value = buf[pos:pos + 4]

      pos += 4
    else:
      raise Refused("protobuf wire type %d in the header frame, not a Signal backup" % wire)

    out.append((num, wire, value))

  return out


def parse_header(frame: bytes) -> Tuple[bytes, Optional[bytes], int]:
  # a repeated field is decoded as the last one, as Signal's protobuf runtime does

  header = None

  for num, wire, value in fields(frame):
    if (num == 1) and (wire == 2):
      header = value

  if header is None:
    raise Refused("the first frame is not a header frame, not a Signal backup or not its start")

  iv      = None
  salt    = None
  version = 0

  for num, wire, value in fields(header):
    if (num == 1) and (wire == 2):
      iv = value

    if (num == 2) and (wire == 2):
      salt = value

    if (num == 3) and (wire == 0):
      version = value & 0xffffffff

  if iv is None:
    raise Refused("the header has no IV, Signal refuses such a backup")

  if len(iv) != IV_LEN:
    raise Refused("the header IV is %d bytes, Signal requires %d" % (len(iv), IV_LEN))

  return iv, salt, version


def extract(f) -> str:
  head = f.read(4)

  if len(head) == 0:
    raise Refused("empty file")

  if len(head) < 4:
    raise Refused("file too short for a Signal backup")

  header_len = struct.unpack(">I", head)[0]

  if header_len == 0:
    raise Refused("header frame length 0, not a Signal backup")

  if header_len > HEADER_MAX:
    raise Refused("header frame length %d, larger than any Signal backup header, not a Signal backup" % header_len)

  frame = f.read(header_len)

  if len(frame) < header_len:
    raise Refused("file ends inside the header frame")

  iv, salt, version = parse_header(frame)

  if version > 1:
    raise Refused("backup version %d, mode 49400 supports versions 0 and 1" % version)

  if salt is None:
    raise Refused("the header has no salt, Signal always writes one")

  if len(salt) != SALT_LEN:
    raise Refused("the header salt is %d bytes, Signal writes %d" % (len(salt), SALT_LEN))

  length = f.read(4)

  if len(length) < 4:
    raise Refused("file ends before the first frame")

  if version == 1:
    data = length + f.read(V1_FIRST_FRAME)

    if len(data) < 4 + V1_FIRST_FRAME:
      raise Refused("file ends inside the first frame")
  else:
    frame_len = struct.unpack(">I", length)[0]

    # the length counts the MAC

    if (frame_len <= MAC_LEN) or (frame_len > 0x7fffffff):
      raise Refused("first frame length %d is invalid" % frame_len)

    if frame_len - MAC_LEN > DATA_MAX:
      raise Refused("first frame of %d bytes, mode 49400 supports up to %d" % (frame_len - MAC_LEN, DATA_MAX))

    data = f.read(frame_len - MAC_LEN)

    if len(data) < frame_len - MAC_LEN:
      raise Refused("file ends inside the first frame")

  mac = f.read(MAC_LEN)

  if len(mac) < MAC_LEN:
    raise Refused("file ends inside the MAC of the first frame")

  line = "%s%d*%d*%s*%s*%s" % (SIGNATURE, version, ITERATIONS, salt.hex(), data.hex(), mac.hex())

  return line


def main() -> int:
  args = sys.argv[1:]

  if (len(args) == 0) or (args[0] in ("-h", "--help")):
    sys.stderr.write("usage: %s signal-YYYY-MM-DD-HH-MM-SS.backup ...\n" % sys.argv[0])
    sys.stderr.write("\n")
    sys.stderr.write("A version 1 line assumes the first frame is the database version frame of 5 bytes, as Signal\n")
    sys.stderr.write("writes it for database versions 128 to 16383. A backup outside that gives a line that never\n")
    sys.stderr.write("cracks, and the extractor cannot tell without the key.\n")

    return 1

  rc = 0

  for name in args:
    try:
      with open(name, "rb") as f:
        line = extract(f)
    except OSError as e:
      sys.stderr.write("%s: cannot read: %s\n" % (name, e.strerror))

      rc = 1

      continue
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (name, e))

      rc = 1

      continue

    sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
