#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash of each passphrase user of a PGP Virtual Disk (.pgd file), for hash-mode 51800.
#
# The file starts with the main header, which has the cipher and the salt. It leads to a chain of
# user headers. Each user has an iteration count of its own and the check bytes for the passphrase.
# Any of these passphrases opens the disk, so a disk with several users gives several lines.
#
# A user can also open the disk with a PGP key pair. Such a user has no passphrase in the file and
# gives no line. PGP Whole Disk Encryption is another format and not supported here.
#
# Hash format, the line pgpdisk2john.py prints behind the user name:
#
#   $pgpdisk$0*algorithm*iterations*salt*check
#
# The algorithm is 3 for CAST5, 4 for Twofish, 5 for AES-256, 6 for AES-256 in EME mode and 7 for
# AES-256 in EME2 mode.
#

import struct
import sys

from typing import BinaryIO, List, Tuple

SIGNATURE = "$pgpdisk$"

ALG_OLD_CAST5 = 2
ALG_CAST5     = 3
ALG_EME2      = 7

MAJOR_VERSIONS = (6, 7)

# magic, type, header size, checksum, offset of the next header, reserved

HEADER = struct.Struct("<4s4sIIQ8s")

# the start of the main header, up to the salt: major and minor version, reserved, number of blocks in
# the file, the headers and the data, algorithm, salt

MAIN     = struct.Struct("<BBHQQQI16s")
MAIN_POS = HEADER.size

# magic, type, size, flags, reserved, user name, encrypted disk key, check bytes, iterations, reserved

USER     = struct.Struct("<4s4sII16s128s128s16sH6s")
USER_POS = 60

# a limit for damaged files, not one of the format

USERS_MAX = 4096


class Refused(Exception):
  pass


def read_at(f: BinaryIO, pos: int, size: int, file_size: int) -> bytes:
  if (pos + size) > file_size:
    raise Refused("the header at offset %d is outside of the file, which is cut short or damaged" % pos)

  f.seek(pos)

  data = f.read(size)

  if len(data) != size:
    raise Refused("the header at offset %d cannot be read" % pos)

  return data


def read_main(f: BinaryIO, file_size: int) -> Tuple[int, bytes, int]:
  # returns the algorithm, the salt and the offset of the first user header

  if file_size == 0:
    raise Refused("the file is empty")

  f.seek(0)

  if f.read(4) != b"PGPd":
    raise Refused("not a PGP Virtual Disk, it does not start with PGPd")

  data = read_at(f, 0, MAIN_POS + MAIN.size, file_size)

  _, kind, _, _, next_pos, _ = HEADER.unpack_from(data, 0)

  if kind != b"MAIN":
    raise Refused("the first header is of type %s, only MAIN is supported" % ascii(kind))

  major, minor, _, _, _, _, algorithm, salt = MAIN.unpack_from(data, MAIN_POS)

  if (major in MAJOR_VERSIONS) == False:
    raise Refused("disk format version %d.%d is not supported, only 6 and 7 are" % (major, minor))

  if algorithm == ALG_OLD_CAST5:
    raise Refused("the disk uses the old CAST5 algorithm (2), which is not supported")

  if (algorithm < ALG_CAST5) or (algorithm > ALG_EME2):
    raise Refused("unknown algorithm %d" % algorithm)

  return (algorithm, salt, next_pos)


def user_line(algorithm: int, salt: bytes, check: bytes, iterations: int) -> str:
  if iterations == 0:
    raise Refused("the iteration count is zero, the header is damaged")

  if check == bytes(16):
    raise Refused("the check bytes are all zero, so no passphrase can be tested")

  if (algorithm == ALG_CAST5) and (check[8:16] != bytes(8)):
    raise Refused("the check of a CAST5 disk has 8 bytes, but there are more. The header is damaged")

  line = "%s0*%d*%d*%s*%s" % (SIGNATURE, algorithm, iterations, salt.hex(), check.hex())

  return line


def extract(f: BinaryIO) -> Tuple[List[Tuple[str, str]], List[str], List[str]]:
  # returns the user names with their lines, the notes and the errors

  file_size = f.seek(0, 2)

  algorithm, salt, pos = read_main(f, file_size)

  found  = []
  notes  = []
  errors = []
  seen   = set()

  while pos != 0:
    if (pos in seen) or (len(seen) >= USERS_MAX):
      errors.append("the chain of user headers does not end, the file is damaged")

      break

    seen.add(pos)

    try:
      data = read_at(f, pos, USER_POS + USER.size, file_size)
    except Refused as e:
      errors.append(str(e))

      break

    magic, kind, _, _, next_pos, _ = HEADER.unpack_from(data, 0)

    if (magic != b"PGPd") or (kind != b"USER"):
      errors.append("there is no user header at offset %d, the file is damaged" % pos)

      break

    pos = next_pos

    user_magic, user_kind, _, _, _, raw_name, _, check, iterations, _ = USER.unpack_from(data, USER_POS)

    name = ascii(raw_name.split(b"\x00")[0].decode("utf-8", "replace"))

    if user_magic != b"USER":
      errors.append("a user header has no user record, the file is damaged")
    elif user_kind == b"PKEY":
      notes.append("user %s opens the disk with a key pair and has no passphrase here" % name)
    elif user_kind != b"SYMM":
      errors.append("user %s has the unknown type %s" % (name, ascii(user_kind)))
    else:
      try:
        found.append((name, user_line(algorithm, salt, check, iterations)))
      except Refused as e:
        errors.append("user %s: %s" % (name, e))

  if (len(found) == 0) and (len(errors) == 0):
    errors.append("no user with a passphrase")

  return (found, notes, errors)


def usage() -> None:
  sys.stderr.write("usage: %s [--] disk.pgd ...\n" % sys.argv[0])


def main() -> int:
  args = []

  argv = sys.argv[1:]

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

  for path in args:
    shown = ascii(path)[1:-1]

    try:
      with open(path, "rb") as f:
        found, notes, errors = extract(f)
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (shown, e))

      rc = 1

      continue
    except (OSError, ValueError) as e:
      sys.stderr.write("%s: cannot read the file: %s\n" % (shown, ascii(str(e))[1:-1]))

      rc = 1

      continue

    for i, (name, line) in enumerate(found):
      sys.stdout.write("%s\n" % line)

      if len(found) > 1: notes.append("line %d is user %s" % (i + 1, name))

    for note in notes: sys.stderr.write("%s: note: %s\n" % (shown, note))

    for error in errors: sys.stderr.write("%s: %s\n" % (shown, error))

    if len(errors) > 0: rc = 1

  return rc


if __name__ == "__main__":
  sys.exit(main())
