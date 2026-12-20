#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 49300 from a password protected Wire backup.
#
# key = libsodium crypto_pwhash (Argon2id, opslimit and memlimit from the header, one lane) over the
# password and the header salt. The backup is a libsodium secretstream (XChaCha20-Poly1305) under
# that key. Three layouts:
#
#   .wbu          cross-platform backup (Android, iOS, web and desktop): a 1024 byte header,
#                 version 4, then 4096 byte messages with the header as AD
#   .desktop_wbu  web and desktop legacy backup: a 63 byte header, version "03", then one message
#                 over the whole ZIP, no AD
#   .zip          Android legacy backup: a ZIP holding user-backup.cc20, which has the 63 byte header,
#                 then 4096 byte messages with the AD "03"
#
# Only the header and the first message are read, so the size of the backup does not matter. A
# .cc20 file taken out of its ZIP is read as the Android legacy layout. When the stream ends inside
# its first 4096 byte chunk, that message is taken as the whole backup. A file cut short there
# gives a line that cannot crack, so a note goes to stderr.
#
# Hash format: $wire$*layout*ops*mem*salt*hashed_user_id*secretstream_header*data, the last four in
# hex. data is the first message of layout 2 and 4, and the first 33 bytes of the message of
# layout 1.
#

import struct
import sys
import zipfile
import zlib

from typing import Optional, Tuple

# A Python built without lzma has no LZMA support in zipfile either

try:
  import lzma

  ZIP_ERRORS = (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, EOFError, OSError, zlib.error, ValueError, lzma.LZMAError)
except ImportError:
  ZIP_ERRORS = (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, EOFError, OSError, zlib.error, ValueError)

SIGNATURE = "$wire$"

LAYOUT_WEB_LEGACY     = 1
LAYOUT_ANDROID_LEGACY = 2
LAYOUT_CROSS_PLATFORM = 4

LEGACY_HEADER_LEN = 63
HEADER_LEN        = 1024
HEADER_FIELDS_LEN = 64
SS_HEADER_LEN     = 24
CHUNK             = 4096
ABYTES            = 17
LEGACY_DATA_LEN   = 33

OPS_MAX = 0xffff
MEM_MIN = 8192

READ_LEN = HEADER_LEN + SS_HEADER_LEN + CHUNK + ABYTES


def read_start(path: str) -> Tuple[Optional[bytes], bool, str]:
  # The first READ_LEN bytes of the backup stream, whether they came from a .cc20 entry or file,
  # and a reason when there is nothing to read.

  try:
    with open(path, "rb") as f:
      data = f.read(READ_LEN)
  except OSError as e:
    return (None, False, "cannot read: %s" % e.strerror)

  if len(data) == 0:
    return (None, False, "empty file")

  if data[0:4] != b"PK\x03\x04":
    return (data, path.lower().endswith(".cc20"), "")

  try:
    with zipfile.ZipFile(path) as z:
      names = z.namelist()

      cc20 = [n for n in names if n.lower().endswith(".cc20")]

      if len(cc20) == 0:
        if ("export.json" in names) and ("user-backup-database.db" in names):
          return (None, False, "unencrypted Android backup, there is no password to recover")

        if ("events.json" in names) or ("conversations.json" in names):
          return (None, False, "unencrypted web or desktop backup, there is no password to recover")

        return (None, False, "ZIP archive without user-backup.cc20, not a Wire backup")

      with z.open(cc20[0]) as f:
        data = f.read(READ_LEN)
  except ZIP_ERRORS as e:
    return (None, False, "cannot read the ZIP archive: %s" % e)

  return (data, True, "")


def check_cost(ops: int, mem: int) -> str:
  if (ops < 1) or (ops > OPS_MAX):
    return "opslimit %d is outside 1 to %d" % (ops, OPS_MAX)

  if mem < MEM_MIN:
    return "memlimit %d is below libsodium's minimum of %d bytes" % (mem, MEM_MIN)

  return ""


def hash_line(layout: int, ops: int, mem: int, header: bytes, ss: bytes, body: bytes) -> str:
  line = "%s*%d*%d*%d*%s*%s*%s*%s" % (SIGNATURE, layout, ops, mem, header[7:23].hex(), header[23:55].hex(), ss.hex(), body.hex())

  return line


def short_note(body: bytes) -> str:
  if len(body) >= (CHUNK + ABYTES): return ""

  note = "note, the stream ends inside its first chunk and is taken as complete, a copy cut short there will not crack"

  return note


def parse(data: bytes, cc20: bool) -> Tuple[Optional[str], str]:
  # The line and a note, or None and the reason
  if data[0:4] == b"WBUI":
    return (None, "iOS legacy backup (WBUI, Argon2i), not covered by this mode")

  if data[0:4] != b"WBUX":
    return (None, "no WBUX header, not an encrypted Wire backup")

  if len(data) < LEGACY_HEADER_LEN:
    return (None, "header truncated at %d bytes" % len(data))

  if data[4] != 0:
    return (None, "unknown header, byte 4 is 0x%02x and not 0" % data[4])

  ops, mem = struct.unpack(">II", data[55:63])

  if data[5:7] == b"03":
    layout = LAYOUT_ANDROID_LEGACY if (cc20 == True) else LAYOUT_WEB_LEGACY

    reason = check_cost(ops, mem)

    if reason != "":
      return (None, reason)

    rest = data[LEGACY_HEADER_LEN:]

    need = SS_HEADER_LEN + (LEGACY_DATA_LEN if (layout == LAYOUT_WEB_LEGACY) else (ABYTES + 1))

    if len(rest) < need:
      return (None, "encrypted data truncated at %d bytes" % len(rest))

    if layout == LAYOUT_WEB_LEGACY:
      body = rest[SS_HEADER_LEN:SS_HEADER_LEN + LEGACY_DATA_LEN]
    else:
      body = rest[SS_HEADER_LEN:SS_HEADER_LEN + CHUNK + ABYTES]

    note = short_note(body) if (layout == LAYOUT_ANDROID_LEGACY) else ""

    return (hash_line(layout, ops, mem, data, rest[0:SS_HEADER_LEN], body), note)

  if data[5:7].isdigit() == True:
    return (None, "legacy header version \"%s\", only \"03\" and 4 are covered" % data[5:7].decode())

  version = struct.unpack(">H", data[5:7])[0]

  if version != LAYOUT_CROSS_PLATFORM:
    return (None, "header version %d, only 4 and the legacy \"03\" are covered" % version)

  if cc20 == True:
    return (None, "a version 4 header inside a .cc20 file, not a layout any Wire client writes")

  if len(data) < HEADER_LEN:
    return (None, "header truncated at %d bytes" % len(data))

  if data[63] == 0:
    return (None, "unencrypted backup (isEncrypted 0), there is no password to recover")

  if data[63] != 1:
    return (None, "isEncrypted is %d, Wire only writes 0 or 1" % data[63])

  # Wire's importer rebuilds the AD from the header fields with zero padding, and so does the mode

  if data[HEADER_FIELDS_LEN:HEADER_LEN] != bytes(HEADER_LEN - HEADER_FIELDS_LEN):
    return (None, "the reserved header bytes 64 to 1023 are not zero, Wire cannot import this backup either")

  reason = check_cost(ops, mem)

  if reason != "":
    return (None, reason)

  rest = data[HEADER_LEN:]

  if len(rest) < (SS_HEADER_LEN + ABYTES + 1):
    return (None, "encrypted data truncated at %d bytes" % len(rest))

  body = rest[SS_HEADER_LEN:SS_HEADER_LEN + CHUNK + ABYTES]

  line = hash_line(LAYOUT_CROSS_PLATFORM, ops, mem, data, rest[0:SS_HEADER_LEN], body)

  return (line, short_note(body))


def main() -> int:
  args = sys.argv[1:]

  if (len(args) == 0) or (args[0] in ("-h", "--help")):
    sys.stderr.write("usage: %s backup.wbu|backup.desktop_wbu|backup.zip|user-backup.cc20 ...\n" % sys.argv[0])

    return 1

  rc = 0

  for path in args:
    data, cc20, reason = read_start(path)

    if data is None:
      line = None
    else:
      line, reason = parse(data, cc20)

    if line is None:
      sys.stderr.write("%s: %s\n" % (path, reason))

      rc = 1

      continue

    if reason != "":
      sys.stderr.write("%s: %s\n" % (path, reason))

    sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
