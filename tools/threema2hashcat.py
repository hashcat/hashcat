#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 49000 from a Threema ID backup.
#
# Threema shows an ID backup as 80 base32 characters in groups of four joined by '-', as text and
# as a QR code of the same text. The iOS app also opens threema://restore?backup=... links. The
# 50 decoded bytes are an 8 byte salt and 42 bytes encrypted with XSalsa20 under
# PBKDF2-HMAC-SHA256 (password, salt, 100000): the identity, the private key and two bytes of
# SHA-256 over both.
#
# The backup is taken from the command line, from files or from stdin. A command line argument
# that is not an existing file is read as the backup itself. Case, dashes and whitespace do not
# matter. In a file every backup found is extracted.
#
# Hash format: $threema$*100000*salt*ciphertext, the last two in hex.
#

import base64
import os
import re
import sys
import urllib.parse

from typing import List, Optional, Tuple

SIGNATURE = "$threema$*"

ITERATIONS = 100000

BACKUP_CHARS = 80

# the Argon2id and ChaCha20-Poly1305 format: version byte 0x01, salt, ciphertext and tag, 65 bytes

ARGON_CHARS = 104

BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

# the shortest run of base32 characters in a file that is reported when it is not a backup. A
# contiguous run is reported only at 80 or 104 characters, a run in groups at any length from here.

CANDIDATE_MIN = 32

READ_MAX = 16 * 1024 * 1024

# the scheme differs between the app flavours. It starts where a run of scheme characters starts and
# is at most 32 characters long, and the query runs to the end of the link, so no position of a long
# line is scanned more than a few times.

URI_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}://restore\?([^\s#]*)")

URI_MARK = "://restore?"

DASHED_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]{4}(?:[ \t]*-[ \t]*[A-Za-z0-9]{1,4})+(?![A-Za-z0-9])")

PLAIN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]{4}(?:[ \t]?[A-Za-z0-9]{4})*[A-Za-z0-9]{0,3}(?![A-Za-z0-9])")


def decode(text: str) -> Tuple[Optional[str], List[str]]:
  # one backup, already stripped to letters and digits. Returns the hash line or None, and the
  # messages for stderr.

  notes = []

  s = text.upper()

  # 0 and 1 are not base32. Read from a printout they are O and I.

  if ("0" in s) or ("1" in s):
    s = s.replace("0", "O").replace("1", "I")

    notes.append("note: read 0 as O and 1 as I, they are not base32 characters")

  bad = sorted(set(c for c in s if (c in BASE32) == False))

  if len(bad) > 0:
    notes.append("not a Threema ID backup: '%s' is not a base32 character" % bad[0])

    return None, notes

  if len(s) == ARGON_CHARS:
    data = base64.b32decode(s)

    if data[0] == 1:
      notes.append("Argon2id and ChaCha20-Poly1305 ID backup (version 1, 104 characters), mode 49000 supports only the 80 character PBKDF2 and XSalsa20 format")
    else:
      notes.append("104 base32 characters with unknown version byte 0x%02x, mode 49000 supports only the 80 character format" % data[0])

    return None, notes

  if len(s) != BACKUP_CHARS:
    notes.append("not a Threema ID backup: %d base32 characters, a backup has %d" % (len(s), BACKUP_CHARS))

    return None, notes

  data = base64.b32decode(s)

  line = "%s%d*%s*%s" % (SIGNATURE, ITERATIONS, data[0:8].hex(), data[8:50].hex())

  return line, notes


def link_backup(query: str) -> Optional[str]:
  # the backup parameter of a restore link, percent-decoded

  for part in query.split("&"):
    if part.startswith("backup=") == False: continue

    value = urllib.parse.unquote(part[7:])

    return value

  return None


def argument_link(text: str) -> Optional[str]:
  # the backup in an argument that is one restore link and nothing else

  t = text.strip()

  if (URI_MARK in t) == False: return None

  m = URI_RE.fullmatch(t)

  if m is None: return None

  value = link_backup(m.group(1))

  return value


def from_argument(arg: str) -> Tuple[List[str], List[str]]:
  # the whole argument is one backup, or one restore link

  text = argument_link(arg)

  if text is None:
    text = arg

  s = re.sub(r"[\s-]", "", text)

  if len(s) == 0:
    return [], ["empty argument"]

  if re.fullmatch(r"[A-Za-z0-9]+", s) is None:
    return [], ["neither a readable file nor a Threema ID backup (only letters, digits, dashes and whitespace can appear in one)"]

  line, notes = decode(s)

  if line is None:
    return [], notes

  return [line], notes


def stripped(text: str) -> str:
  s = re.sub(r"[\s-]", "", text)

  return s


def candidates(text: str) -> List[Tuple[str, bool]]:
  # every run that can be a backup, stripped, and whether it is shaped like one: from a restore
  # link, or in groups joined by dashes or spaces. A contiguous run is only shaped like one at the
  # length of a backup.

  found = []

  # a backup wrapped after a dash continues on the next line

  text = re.sub(r"-[ \t]*\r?\n[ \t]*", "-", text)

  if (URI_MARK in text) == True:
    for m in URI_RE.finditer(text):
      value = link_backup(m.group(1))

      if value is None: continue

      found.append((value, True))

    text = URI_RE.sub(" ", text)

  for row in text.splitlines():
    rest = row

    for h in DASHED_RE.findall(row):
      if len(stripped(h)) < CANDIDATE_MIN: continue

      found.append((h, True))

      rest = rest.replace(h, " ")

    # what is left of the line, so a date or a short dashed word does not hide a backup in groups
    # separated by spaces

    for h in PLAIN_RE.findall(rest):
      grouped = ((" " in h) or ("\t" in h))

      found.append((h, grouped))

  out = []

  for f, shaped in found:
    s = stripped(f)

    if len(s) < CANDIDATE_MIN: continue

    if (len(s) == BACKUP_CHARS) or (len(s) == ARGON_CHARS): shaped = True

    out.append((s, shaped))

  return out


def from_text(text: str) -> Tuple[List[str], List[str]]:
  lines = []
  notes = []

  # a long run that is not shaped like a backup, such as a hex digest or a token, is skipped
  # without a message, as shorter runs are

  found = [s for s, shaped in candidates(text) if shaped == True]

  if len(found) == 0:
    return [], ["no Threema ID backup found (80 base32 characters, usually in groups of four joined by '-')"]

  for s in found:
    line, n = decode(s)

    notes.extend(n)

    if line is None:
      continue

    lines.append(line)

  return lines, notes


def read_source(name: str) -> Tuple[Optional[str], str]:
  if name == "-":
    data = sys.stdin.buffer.read(READ_MAX + 1)
  else:
    try:
      with open(name, "rb") as f:
        data = f.read(READ_MAX + 1)
    except OSError as e:
      return None, "cannot read: %s" % e.strerror

  if len(data) > READ_MAX:
    return None, "larger than %d bytes, not an ID backup" % READ_MAX

  # Notepad's "Unicode" is UTF-16 with a byte order mark

  if (data[0:2] == b"\xff\xfe") or (data[0:2] == b"\xfe\xff"):
    try:
      text = data.decode("utf-16")

      return text, ""
    except UnicodeDecodeError:
      pass

  # the backup is ASCII, so a file in a legacy code page is read as Latin-1

  try:
    text = data.decode("utf-8-sig")
  except UnicodeDecodeError:
    text = data.decode("latin-1")

  return text, ""


def is_file(name: str) -> bool:
  # a restore link is a backup, anything else that names a path is read as a file

  if name == "-":
    return True

  if argument_link(name) is None:
    if os.path.exists(name) == True: return True

    if ("/" in name) or ("\\" in name): return True

  return False


def main() -> int:
  args = sys.argv[1:]

  if len(args) == 0:
    args = ["-"]

  if args[0] in ("-h", "--help"):
    sys.stderr.write("usage: %s [backup | file | -] ...\n" % sys.argv[0])

    return 1

  rc = 0

  for arg in args:
    if is_file(arg) == True:
      label = "stdin" if arg == "-" else arg

      text, err = read_source(arg)

      if text is None:
        sys.stderr.write("%s: %s\n" % (label, err))

        rc = 1

        continue

      lines, notes = from_text(text)
    else:
      label = "argument"

      lines, notes = from_argument(arg)

    for n in notes:
      sys.stderr.write("%s: %s\n" % (label, n))

      if n.startswith("note: ") == False:
        rc = 1

    for line in lines:
      sys.stdout.write("%s\n" % line)

    if len(lines) == 0:
      rc = 1

  return rc


if __name__ == "__main__":
  sys.exit(main())
