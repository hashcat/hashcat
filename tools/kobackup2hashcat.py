#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 50100 from the info.xml of a Huawei HiSuite or KoBackup backup that
# is encrypted with a password.
#
# info.xml holds a row per table, each column as <column name="..."><value String="..."/></column>.
# The BackupFilesTypeInfo row carries the password check: type_attch (3 for a password),
# pwkey_salt (32 bytes), e_perbackupkey (48 bytes) and checkMsg (64 bytes), all in hex. kobackupdec
# by RealityNet reads them as follows:
#
#   v4, with e_perbackupkey and pwkey_salt:
#     K    = PBKDF2-HMAC-SHA256 (password, pwkey_salt[0:16], 5000, 32)
#     bkey = first 32 bytes of AES-256-GCM decrypt (e_perbackupkey, K, nonce pwkey_salt[16:32])
#     checkMsg[0:32] == PBKDF2-HMAC-SHA256 (bkey, checkMsg[32:64], 5000, 32)
#
#   v3, without them:
#     checkMsg[0:32] == PBKDF2-HMAC-SHA256 (password, checkMsg[32:64], 5000, 32)
#
# A v4 row gives a mode 50100 line:
#
#   $kobackup$*4*5000*5000*pwkey_salt*e_perbackupkey*checkMsg
#
# The extractor writes 5000 for the first count, as kobackupdec does. A reader of KoBackup 12
# backups (backupVersion 29 and up) reports 10000 there. For such a backup the extractor warns on
# stderr. If the line does not crack, the same line with 10000 as the first count is worth a try.
#
# A v3 row is plain PBKDF2-HMAC-SHA256 and gives a line for mode 40024 (formerly 10900),
# sha256:5000:salt:hash in base64.
#
# The argument is info.xml itself or a backup folder, which is searched for info.xml files. A
# backup with an empty checkMsg has nothing to check a password against and is refused.
#

import base64
import os
import sys
import xml.etree.ElementTree as ET

from typing import List, Optional, Tuple

SIGNATURE = "$kobackup$*"

ITERATIONS = 5000

INFO_XML = "info.xml"

INFO_XML_MAX = 64 * 1024 * 1024

TYPE_ATTCH_PASSWORD = 3

BACKUP_VERSION_10000 = 29


class Refused(Exception):
  pass


def decode_text(data: bytes) -> str:
  try:
    if (data[0:2] == b"\xff\xfe") or (data[0:2] == b"\xfe\xff"):
      text = data.decode("utf-16")
    elif data[0:3] == b"\xef\xbb\xbf":
      text = data[3:].decode("utf-8")
    elif (len(data) >= 2) and (data[0:1] == b"<") and (data[1:2] == b"\x00"):
      text = data.decode("utf-16-le")
    elif (len(data) >= 2) and (data[0:1] == b"\x00") and (data[1:2] == b"<"):
      text = data.decode("utf-16-be")
    else:
      text = data.decode("utf-8")
  except UnicodeDecodeError:
    raise Refused("not UTF-8 or UTF-16 text")

  return text


def column_value(column: ET.Element) -> Optional[str]:
  value = column.find("value")

  if value is None: return None

  for kind in ("String", "Integer", "Boolean"):
    if kind in value.attrib: return value.attrib[kind].strip()

  return None


def hex_field(columns: dict, name: str, size: int) -> Optional[bytes]:
  text = columns.get(name)

  if (text is None) or (text == ""): return None

  if len(text.split()) != 1:
    raise Refused("%s contains whitespace" % name)

  try:
    out = bytes.fromhex(text)
  except ValueError:
    raise Refused("%s is not hex" % name)

  if len(out) != size:
    raise Refused("%s is %d bytes, expected %d" % (name, len(out), size))

  return out


def row_line(columns: dict) -> Tuple[str, bool]:
  type_attch = columns.get("type_attch")

  if (type_attch is None) or (type_attch == ""):
    raise Refused("BackupFilesTypeInfo has no type_attch")

  if (type_attch.isascii() == False) or (type_attch.isdigit() == False) or (len(type_attch) > 9) or (int(type_attch) != TYPE_ATTCH_PASSWORD):
    raise Refused("type_attch is %s, only %d (a user password) is supported" % (ascii(type_attch[0:32]), TYPE_ATTCH_PASSWORD))

  check = hex_field(columns, "checkMsg", 64)

  if check is None:
    raise Refused("checkMsg is empty, so the backup carries no password check (newer KoBackup versions leave it empty)")

  pwkey_salt     = hex_field(columns, "pwkey_salt", 32)
  e_perbackupkey = hex_field(columns, "e_perbackupkey", 48)

  if (pwkey_salt is None) and (e_perbackupkey is None):
    line = "sha256:%d:%s:%s" % (ITERATIONS, base64.b64encode(check[32:64]).decode(), base64.b64encode(check[0:32]).decode())

    return (line, True)

  if (pwkey_salt is None) or (e_perbackupkey is None):
    raise Refused("pwkey_salt and e_perbackupkey must both be set or both be empty")

  line = "%s4*%d*%d*%s*%s*%s" % (SIGNATURE, ITERATIONS, ITERATIONS, pwkey_salt.hex(), e_perbackupkey.hex(), check.hex())

  return (line, False)


def parse_info_xml(path: str) -> Tuple[List[dict], Optional[int]]:
  with open(path, "rb") as f:
    data = f.read(INFO_XML_MAX + 1)

  if len(data) == 0:
    raise Refused("empty file")

  if len(data) > INFO_XML_MAX:
    raise Refused("larger than %d bytes, not an info.xml" % INFO_XML_MAX)

  text = decode_text(data)

  # no DTD, so no entity can expand

  upper = text.upper()

  if ("<!DOCTYPE" in upper) or ("<!ENTITY" in upper):
    raise Refused("contains a DOCTYPE or ENTITY declaration, refused")

  try:
    root = ET.fromstring(text)
  except (ET.ParseError, ValueError) as e:
    raise Refused("not well-formed XML: %s" % e)

  if root.tag != INFO_XML:
    raise Refused("root element is <%s>, not <info.xml>" % root.tag[0:64])

  rows = []

  backup_version = None

  for row in root.iter("row"):
    table = row.attrib.get("table")

    if (table != "BackupFilesTypeInfo") and (table != "BackupFileVersionInfo"): continue

    columns = {}

    for column in row.iter("column"):
      name = column.attrib.get("name")

      if name is None: continue

      columns[name] = column_value(column)

    if table == "BackupFileVersionInfo":
      version = columns.get("backupVersion")

      if (version is not None) and (version.isascii() == True) and (version.isdigit() == True) and (len(version) <= 9): backup_version = int(version)

      continue

    rows.append(columns)

  return (rows, backup_version)


def find_info_xml(folder: str) -> List[str]:
  found = []

  for top, dirs, files in os.walk(folder):
    dirs.sort()

    for name in sorted(files):
      if name == INFO_XML: found.append(os.path.join(top, name))

  return found


def main() -> int:
  args = sys.argv[1:]

  if (len(args) == 0) or (args[0] in ("-h", "--help")):
    sys.stderr.write("usage: %s <backup folder or info.xml> ...\n" % sys.argv[0])

    return 1

  rc = 0

  seen = set()

  for arg in args:
    walked = os.path.isdir(arg)

    paths = find_info_xml(arg) if walked == True else [arg]

    if len(paths) == 0:
      sys.stderr.write("%s: no info.xml found\n" % arg)

      rc = 1

      continue

    lines = 0

    for path in paths:
      try:
        rows, backup_version = parse_info_xml(path)
      except OSError as e:
        sys.stderr.write("%s: cannot read: %s\n" % (path, e.strerror))

        rc = 1

        continue
      except Refused as e:
        sys.stderr.write("%s: %s\n" % (path, e))

        rc = 1

        continue

      if len(rows) == 0:
        sys.stderr.write("%s: no BackupFilesTypeInfo row, not the info.xml of an encrypted backup\n" % path)

        if walked == False: rc = 1

        continue

      for columns in rows:
        hint = columns.get("promptMsg")

        if hint is None: hint = ""

        if hint != "":
          sys.stderr.write("%s: password hint (promptMsg): %s\n" % (path, ascii(hint)))

        try:
          line, v3 = row_line(columns)
        except Refused as e:
          sys.stderr.write("%s: %s\n" % (path, e))

          rc = 1

          continue

        if v3 == True:
          sys.stderr.write("%s: v3 backup (no e_perbackupkey), the line is plain PBKDF2-HMAC-SHA256 for -m 40024 (formerly 10900)\n" % path)
        elif (backup_version is not None) and (backup_version >= BACKUP_VERSION_10000):
          sys.stderr.write("%s: backupVersion %d, KoBackup 12 backups are reported with 10000 for the first count, try that if the 5000 line does not crack\n" % (path, backup_version))

        lines += 1

        if line in seen:
          sys.stderr.write("%s: same hash as an earlier row, printed once\n" % path)

          continue

        seen.add(line)

        sys.stdout.write("%s\n" % line)

    if lines == 0: rc = 1

  return rc


if __name__ == "__main__":
  sys.exit(main())
