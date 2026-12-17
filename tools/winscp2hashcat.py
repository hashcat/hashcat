#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 48400 from a WinSCP configuration: a WinSCP.ini file, or a .reg export
# of HKEY_CURRENT_USER\Software\Martin Prikryl\WinSCP 2 (an export of HKEY_USERS works as well).
#
# When a master password is set, WinSCP stores MasterPasswordVerifier under Configuration\Security.
# It is the hex of a 16 byte salt, a 16 byte random block and the first 10 bytes of an HMAC-SHA1
# over that block encrypted with AES-256-CTR. PBKDF2-HMAC-SHA1 with 1000 iterations derives both
# keys from the password.
#
# Hash format: $winscp$*salt*dummy*mac, all three in hex.
#

import re
import sys

from typing import List, Optional, Tuple

SIGNATURE = "$winscp$*"

# a WinSCP.ini with many sites stays far below this

READ_LEN = 64 << 20

VERIFIER_LEN = (16 + 16 + 10) * 2

INI_SECTION = "configuration\\security"

REG_SECTION_SUFFIX = "\\software\\martin prikryl\\winscp 2\\configuration\\security"

FALSE_WORDS = ("0", "false", "no", "off")

HEX_RE = re.compile(r"\A[0-9A-Fa-f]*\Z")

PERCENT_RE = re.compile(r"%([0-9A-Fa-f]{2})")


def decode_text(data: bytes) -> str:
  if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
    text = data.decode("utf-16", errors="replace")
  elif data.startswith(b"\xef\xbb\xbf"):
    text = data[3:].decode("utf-8", errors="replace")
  elif (len(data) >= 4) and (data[1] == 0) and (data[3] == 0):
    text = data.decode("utf-16-le", errors="replace")
  else:
    try:
      text = data.decode("utf-8")
    except UnicodeDecodeError:
      text = data.decode("latin-1")

  return text


# WinSCP escapes stored values the way PuTTY escapes registry key names, with %XX

def unmunge(value: str) -> str:
  result = PERCENT_RE.sub(lambda m: chr(int(m.group(1), 16)), value)

  return result


def reg_string(value: str) -> Optional[str]:
  if (len(value) < 2) or (value.startswith('"') == False) or (value.endswith('"') == False):
    return None

  result = value[1:-1].replace('\\"', '"').replace("\\\\", "\\")

  return result


def reg_dword(value: str) -> Optional[str]:
  if value.lower().startswith("dword:") == False:
    return None

  try:
    number = int(value[6:], 16)
  except ValueError:
    return None

  return str(number)


# returns a list of (section name, {lower-case value name: value})

def parse_ini(text: str) -> List[Tuple[str, dict]]:
  sections = []

  current = None

  for raw in text.splitlines():
    line = raw.strip()

    if line.startswith("[") and line.endswith("]"):
      current = (line[1:-1], {})

      sections.append(current)

      continue

    if current is None:
      continue

    idx = line.find("=")

    if idx < 1:
      continue

    current[1][line[:idx].strip().lower()] = unmunge(line[idx + 1:].strip())

  return sections


def parse_reg(text: str) -> List[Tuple[str, dict]]:
  sections = []

  current = None

  for raw in text.splitlines():
    line = raw.strip()

    if line.startswith("[") and line.endswith("]"):
      current = (line[1:-1], {})

      sections.append(current)

      continue

    if (current is None) or (line.startswith('"') == False):
      continue

    idx = line.find('"=')

    if idx < 1:
      continue

    name  = reg_string(line[:idx + 1])
    value = line[idx + 2:].strip()

    if name is None:
      continue

    text_value = reg_string(value)

    if text_value is None:
      text_value = reg_dword(value)

    if text_value is None:
      continue

    current[1][name.lower()] = unmunge(text_value)

  return sections


def hash_line(values: dict) -> Tuple[Optional[str], Optional[str], Optional[str]]:
  verifier = values.get("masterpasswordverifier", "").strip()

  if verifier == "":
    return None, "no master password is set, MasterPasswordVerifier is empty or missing", None

  if HEX_RE.match(verifier) is None:
    return None, "MasterPasswordVerifier is not hex", None

  if len(verifier) != VERIFIER_LEN:
    return None, "MasterPasswordVerifier has %d hex characters, WinSCP writes %d" % (len(verifier), VERIFIER_LEN), None

  verifier = verifier.lower()

  line = "%s%s*%s*%s" % (SIGNATURE, verifier[0:32], verifier[32:64], verifier[64:84])

  note = None

  if values.get("usemasterpassword", "1").strip().lower() in FALSE_WORDS:
    note = "UseMasterPassword is off, the verifier may be left from an earlier master password"

  return line, None, note


def extract(path: str) -> Tuple[List[str], List[str]]:
  try:
    with open(path, "rb") as f:
      data = f.read(READ_LEN + 1)
  except OSError as e:
    return [], ["cannot read: %s" % e.strerror]

  if len(data) > READ_LEN:
    return [], ["larger than any WinSCP configuration"]

  text = decode_text(data).lstrip("\ufeff")

  head = text.lstrip()[:40].lower()

  if head.startswith("windows registry editor") or head.startswith("regedit4"):
    sections = [s for s in parse_reg(text) if s[0].lower().endswith(REG_SECTION_SUFFIX)]

    where = "registry key ...\\Martin Prikryl\\WinSCP 2\\Configuration\\Security"
  else:
    sections = [s for s in parse_ini(text) if s[0].lower() == INI_SECTION]

    where = "[Configuration\\Security] section"

  if len(sections) == 0:
    return [], ["no %s, so no master password is set or this is not a WinSCP configuration" % where]

  lines = []
  notes = []

  for name, values in sections:
    line, err, note = hash_line(values)

    if line is None:
      notes.append("%s: %s" % (name, err))

      continue

    lines.append(line)

    if note is None: continue

    notes.append("%s: %s" % (name, note))

  return lines, notes


def main() -> int:
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s WinSCP.ini|export.reg [...]\n" % sys.argv[0])

    return 1

  rc = 0

  for path in sys.argv[1:]:
    lines, notes = extract(path)

    for note in notes:
      sys.stderr.write("%s: %s\n" % (path, note))

    if len(lines) == 0:
      rc = 1

      continue

    for line in lines:
      sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
