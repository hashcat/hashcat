#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Builds the hash for mode 49200 from a Threema ID and the ID of its Threema Safe backup.
#
# Threema Safe derives a 64 byte master key with scrypt (password, Threema ID, 65536, 8, 1). The
# first 32 bytes are the backup ID, the last 32 the key the backup is encrypted with. The backup is
# stored on the server as backups/<backup ID in hex>, on Threema's servers at
# https://safe-<first byte>.threema.ch/backups/<backup ID>, or on a WebDAV server the user chose.
# So the name of the backup is enough to check a password, and the encrypted backup is not needed.
#
# The backup ID can be given as 64 hex characters, as a URL, or as a path whose last part is the
# backup ID. A backup file whose name is not its backup ID cannot be used: the name is not inside
# the file.
#
# usage: threemasafe2hashcat.py THREEMA_ID BACKUP
#        threemasafe2hashcat.py [FILE | -] ...
#
# A FILE holds one backup per line, the Threema ID and the backup ID, URL or path, separated by
# whitespace. Empty lines and lines starting with '#' are skipped.
#
# Hash format: $threemasafe$*65536*8*1*THREEMA_ID*backup_id_hex
#

import os
import re
import sys
import urllib.parse

from typing import List, Optional, Tuple

SIGNATURE = "$threemasafe$*"

SCRYPT_N = 65536
SCRYPT_R = 8
SCRYPT_P = 1

READ_MAX = 1024 * 1024

# nonce (24 bytes) and Poly1305 tag (16 bytes) of the secretbox

BLOB_MIN = 40

ID_RE = re.compile(r"[0-9A-Z]{8}")

HEX_RE = re.compile(r"[0-9a-fA-F]+")

SHARD_RE = re.compile(r"safe-([0-9a-z]{2})\.threema\.ch")

# the user and password of a WebDAV URL, everything up to the last '@' of the authority

AUTH_RE = re.compile(r"^([^:/?#]*://)[^/?#]*@")


def parse_id(text: str) -> Tuple[Optional[str], List[str]]:
  notes = []

  if len(text) != 8:
    return None, ["Threema ID must be 8 characters, got %d" % len(text)]

  if text[0] == "*":
    return None, ["%s is a Gateway ID, which has no Threema Safe" % text]

  if text.isascii() == False:
    return None, ["Threema ID may only hold the letters A to Z and digits"]

  threema_id = text.upper()

  if ID_RE.fullmatch(threema_id) is None:
    return None, ["Threema ID may only hold the letters A to Z and digits"]

  if threema_id != text:
    notes.append("note: Threema IDs are upper case, used %s" % threema_id)

  return threema_id, notes


def last_part(text: str) -> Tuple[str, Optional[str]]:
  # returns the last path element and the shard of a default Threema server, if the text is a URL

  shard = None

  if "://" in text:
    try:
      url = urllib.parse.urlsplit(text)

      host = url.hostname
    except ValueError:
      return "", None

    m = SHARD_RE.fullmatch("" if host is None else host)

    shard = None if m is None else m.group(1)

    path = url.path
  else:
    path = text.replace("\\", "/")

  part = path.rstrip("/").rsplit("/", 1)[-1]

  return part, shard


def parse_backup(text: str) -> Tuple[Optional[str], List[str]]:
  notes = []

  part, shard = last_part(text)

  # a bare backup ID is used as text, even if a file of that name happens to be in the current directory

  is_path = (part != text) and (("://" in text) == False)

  if HEX_RE.fullmatch(part) is None:
    if os.path.isdir(text) == True:
      return None, ["a directory, give the backup ID, URL or file of one backup"]

    if os.path.isfile(text) == True:
      return None, ["the name of this file is not a backup ID. A Threema Safe backup is stored under its backup ID (64 hex characters), and the backup ID is not inside the file, so give it as well"]

    return None, ["no backup ID, expected 64 hex characters, or a URL or path whose last part is the 64 hex character backup ID"]

  if (is_path == True) and (os.path.isdir(text) == True):
    return None, ["a directory, give the backup ID, URL or file of one backup"]

  if len(part) != 64:
    return None, ["a backup ID is 64 hex characters, got %d" % len(part)]

  backup_id = part.lower()

  if ((shard is None) == False) and (shard != backup_id[0:2]):
    notes.append("note: the server name safe-%s.threema.ch does not match the backup ID, which Threema stores on safe-%s.threema.ch" % (shard, backup_id[0:2]))

  if (is_path == True) and (os.path.isfile(text) == True):
    try:
      size = os.path.getsize(text)
    except OSError:
      size = BLOB_MIN

    if size < BLOB_MIN:
      return None, ["the file is %d bytes, too short for a Threema Safe backup (nonce and tag alone are %d)" % (size, BLOB_MIN)]

  return backup_id, notes


def hash_line(id_text: str, backup_text: str) -> Tuple[Optional[str], List[str]]:
  threema_id, notes = parse_id(id_text)

  if threema_id is None:
    return None, notes

  backup_id, more = parse_backup(backup_text)

  notes = notes + more

  if backup_id is None:
    return None, notes

  line = "%s%d*%d*%d*%s*%s" % (SIGNATURE, SCRYPT_N, SCRYPT_R, SCRYPT_P, threema_id, backup_id)

  return line, notes


def read_list(name: str) -> Tuple[Optional[str], str]:
  try:
    if name == "-":
      data = sys.stdin.buffer.read(READ_MAX + 1)
    else:
      with open(name, "rb") as f:
        data = f.read(READ_MAX + 1)
  except OSError as e:
    if "://" in name:
      return None, "a URL, not a list file. A backup is given as two arguments: THREEMA_ID BACKUP"

    return None, "cannot read: %s" % e.strerror

  if len(data) > READ_MAX:
    return None, "larger than %d bytes, not a list of backups" % READ_MAX

  if b"\x00" in data:
    return None, "binary data. If this is an encrypted Threema Safe backup, give the Threema ID and the backup ID, URL or path instead"

  if data.startswith(b"\xef\xbb\xbf"):
    data = data[3:]

  try:
    text = data.decode("utf-8")
  except UnicodeDecodeError:
    return None, "not UTF-8 text. If this is an encrypted Threema Safe backup, give the Threema ID and the backup ID, URL or path instead"

  return text, ""


def from_list(text: str) -> Tuple[List[str], List[str]]:
  lines = []
  notes = []

  for num, raw in enumerate(text.splitlines(), 1):
    row = raw.strip()

    if len(row) == 0:
      continue

    if row.startswith("#"):
      continue

    fields = row.split()

    if len(fields) != 2:
      notes.append("line %d: expected a Threema ID and a backup ID, URL or path" % num)

      continue

    line, n = hash_line(fields[0], fields[1])

    for x in n:
      notes.append("line %d: %s" % (num, x))

    if line is None:
      continue

    lines.append(line)

  return lines, notes


def redact(text: str) -> str:
  result = AUTH_RE.sub(r"\1", text)

  return result


def is_swapped(args: List[str]) -> bool:
  # a backup ID or URL first and a Threema ID second

  if len(args) != 2:
    return False

  if os.path.exists(args[0]) == True:
    return False

  if len(args[1]) != 8:
    return False

  if ("://" in args[0]) == True:
    return True

  if (len(args[0]) == 64) and ((HEX_RE.fullmatch(args[0]) is None) == False):
    return True

  return False


def is_pair(args: List[str]) -> bool:
  # two arguments whose first is shaped like a Threema ID and is not a file

  if len(args) != 2:
    return False

  if os.path.exists(args[0]) == True:
    return False

  if len(args[0]) > 16:
    return False

  if ("/" in args[0]) or ("\\" in args[0]):
    return False

  return True


def main() -> int:
  args = sys.argv[1:]

  if len(args) == 0:
    args = ["-"]

  if args[0] in ("-h", "--help"):
    sys.stderr.write("usage: %s THREEMA_ID BACKUP\n       %s [FILE | -] ...\n" % (sys.argv[0], sys.argv[0]))

    return 1

  if is_swapped(args) == True:
    sys.stderr.write("argument: the Threema ID comes first: THREEMA_ID BACKUP\n")

    return 1

  rc = 0

  if is_pair(args) == True:
    jobs = [("argument", None)]
  else:
    jobs = [("stdin" if a == "-" else redact(a), a) for a in args]

  for label, name in jobs:
    if name is None:
      line, notes = hash_line(args[0], args[1])

      lines = [] if line is None else [line]
    else:
      text, err = read_list(name)

      if text is None:
        sys.stderr.write("%s: %s\n" % (label, err))

        rc = 1

        continue

      lines, notes = from_list(text)

    for n in notes:
      sys.stderr.write("%s: %s\n" % (label, n))

      if (": note: " in n) or n.startswith("note: "):
        continue

      rc = 1

    for line in lines:
      sys.stdout.write("%s\n" % line)

    if len(lines) == 0:
      if len(notes) == 0:
        sys.stderr.write("%s: no backup found\n" % label)

      rc = 1

  return rc


if __name__ == "__main__":
  sys.exit(main())
