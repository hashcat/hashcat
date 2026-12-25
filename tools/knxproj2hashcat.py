#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash of a password-protected KNX ETS6 project (.knxproj), hash-mode 50500.
#
# A .knxproj is a zip. A protected project P-XXXX keeps its files in the inner archive P-XXXX.zip,
# whose entries ETS6 encrypts with WinZip AES. The zip password is derived from the project
# password:
#
#   zippw = base64 (PBKDF2-HMAC-SHA256 (UTF-16LE password, "21.project.ets.knx.org", 65536, 32))
#
# Every entry of the inner zip is checked with the same zippw, so one entry is enough. The line is
# taken from the entry with the least compressed data, which keeps the line short. hashcat checks
# the 2 byte verifier first and computes the HMAC-SHA1 over the whole ciphertext only for a
# candidate that passes it.
#
# Hash format, in hex:
#
#   $knxproj$*strength*salt*verifier*ciphertext_len*ciphertext*auth
#
# The project format version is read from the namespace of knx_master.xml. ETS4 and ETS5 projects
# (format versions up to 20) use the project password as the zip password directly, so they are
# refused with a pointer to the existing zip modes. The files are never extracted to disk and no XML
# is parsed.
#

import io
import re
import struct
import sys
import zipfile
import zlib

from typing import List, Optional, Tuple

SIGNATURE = "$knxproj$*"

ETS6_SCHEMA = 21

# the most ciphertext mode 50500 takes

CT_MAX = 262144

# the inner zip is read into memory, up to this size

INNER_MAX = 256 * 1024 * 1024

MASTER_READ = 4096

AES_SALT_LEN = {1: 8, 2: 12, 3: 16}

AES_VERIFIER_LEN = 2
AES_AUTH_LEN     = 10

NAMESPACE_RE = re.compile(rb'xmlns="http://knx\.org/xml/project/([0-9]{1,4})"')

PROJECT_RE = re.compile(r"^(P-[^/\\]+)\.(signature|zip)$")


class Refused(Exception):
  pass


def zip_errors() -> tuple:
  out = (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, NotImplementedError, RuntimeError, EOFError, OSError, ValueError, KeyError, IndexError, OverflowError, struct.error, UnicodeDecodeError)

  return out


def parse_extra(extra: bytes) -> Optional[Tuple[int, int, int]]:
  # the WinZip AES extra field 0x9901: vendor version (1 for AE-1, 2 for AE-2), "AE", strength,
  # the real compression method

  pos = 0

  while (pos + 4) <= len(extra):
    hid, hlen = struct.unpack("<HH", extra[pos:pos + 4])

    pos += 4

    if (pos + hlen) > len(extra): return None

    if hid == 0x9901:
      if hlen < 7: return None

      version, vendor, strength, method = struct.unpack("<H2sBH", extra[pos:pos + 7])

      if vendor != b"AE": return None

      out = (version, strength, method)

      return out

    pos += hlen

  return None


def schema_version(outer: zipfile.ZipFile) -> int:
  # 0 when knx_master.xml or its namespace is missing

  try:
    info = outer.getinfo("knx_master.xml")
  except KeyError:
    return 0

  with outer.open(info) as f:
    head = f.read(MASTER_READ)

  m = NAMESPACE_RE.search(head)

  if m is None: return 0

  out = int(m.group(1))

  return out


def project_ids(outer: zipfile.ZipFile) -> List[str]:
  ids = {}

  for name in outer.namelist():
    m = PROJECT_RE.match(name)

    if m is None: continue

    ids[m.group(1)] = True

  out = sorted(ids)

  return out


def entry_line(inner: bytes, info: zipfile.ZipInfo, strength: int) -> str:
  off = info.header_offset

  if (off < 0) or ((off + 30) > len(inner)):
    raise Refused("%s: local header outside the inner zip" % info.filename)

  sig, name_len, extra_len = struct.unpack("<I22xHH", inner[off:off + 30])

  if sig != 0x04034b50:
    raise Refused("%s: no local header at the offset the central directory gives" % info.filename)

  local_extra = inner[off + 30 + name_len:off + 30 + name_len + extra_len]

  local_aes = parse_extra(local_extra)

  local_strength = strength if local_aes is None else local_aes[1]

  if local_strength != strength:
    raise Refused("%s: the AES strength of the local header (%d) differs from the central directory (%d)" % (info.filename, local_strength, strength))

  data_pos = off + 30 + name_len + extra_len
  data_len = info.compress_size

  if (data_pos + data_len) > len(inner):
    raise Refused("%s: entry data runs past the end of the inner zip, the file is cut or damaged" % info.filename)

  salt_len = AES_SALT_LEN[strength]

  ct_len = data_len - salt_len - AES_VERIFIER_LEN - AES_AUTH_LEN

  if ct_len < 0:
    raise Refused("%s: %d bytes of entry data, too short for WinZip AES" % (info.filename, data_len))

  if ct_len > CT_MAX:
    raise Refused("%s: %d bytes of ciphertext in the smallest encrypted entry, mode 50500 supports up to %d" % (info.filename, ct_len, CT_MAX))

  data = inner[data_pos:data_pos + data_len]

  salt     = data[0:salt_len]
  verifier = data[salt_len:salt_len + AES_VERIFIER_LEN]
  ct       = data[salt_len + AES_VERIFIER_LEN:salt_len + AES_VERIFIER_LEN + ct_len]
  auth     = data[data_len - AES_AUTH_LEN:]

  line = "%s%d*%s*%s*%d*%s*%s" % (SIGNATURE, strength, salt.hex(), verifier.hex(), ct_len, ct.hex(), auth.hex())

  return line


def project_line(outer: zipfile.ZipFile, pid: str, schema: int) -> Tuple[str, str]:
  # returns the line and a note for stderr, which may be empty

  try:
    zinfo = outer.getinfo(pid + ".zip")
  except KeyError:
    raise Refused("project %s is not password protected (no %s.zip), there is nothing to crack" % (pid, pid))

  if zinfo.file_size > INNER_MAX:
    raise Refused("%s.zip is %d bytes, more than the %d this tool reads" % (pid, zinfo.file_size, INNER_MAX))

  with outer.open(zinfo) as f:
    inner = f.read(INNER_MAX + 1)

  if len(inner) > INNER_MAX:
    raise Refused("%s.zip is more than the %d bytes this tool reads" % (pid, INNER_MAX))

  try:
    iz = zipfile.ZipFile(io.BytesIO(inner))
  except zip_errors():
    raise Refused("%s.zip is not a zip archive" % pid)

  method99 = []

  zipcrypto = 0

  for info in iz.infolist():
    if (info.flag_bits & 1) == 0: continue

    if info.compress_type != 99:
      zipcrypto += 1

      continue

    method99.append(info)

  if (len(method99) == 0) and (zipcrypto == 0):
    raise Refused("%s.zip has no encrypted entry" % pid)

  # ETS4 and ETS5 are told apart before the WinZip AES fields are checked, so that a damaged field
  # still gets the pointer to the zip modes

  if (schema > 0) and (schema < ETS6_SCHEMA):
    if len(method99) > 0:
      raise Refused("ETS4 or ETS5 project (format version %d): %s.zip is WinZip AES with the project password itself. Take %s.zip out of the .knxproj and use zip2john with mode 13600" % (schema, pid, pid))

    raise Refused("ETS4 or ETS5 project (format version %d): %s.zip is encrypted with the project password itself (ZipCrypto). Take %s.zip out of the .knxproj and use zip2john with the PKZIP modes 17200 to 17230" % (schema, pid, pid))

  aes = []

  for info in method99:
    ext = parse_extra(info.extra)

    if ext is None:
      raise Refused("%s.zip: %s is method 99 without a valid WinZip AES extra field" % (pid, info.filename))

    strength = ext[1]

    if (strength in AES_SALT_LEN) == False:
      raise Refused("%s.zip: %s has AES strength %d, WinZip AES knows 1 to 3" % (pid, info.filename, strength))

    aes.append((info.compress_size, info, strength))

  if len(aes) == 0:
    raise Refused("%s.zip is encrypted with ZipCrypto, not WinZip AES, which ETS6 does not write. Take %s.zip out of the .knxproj and use zip2john with the PKZIP modes 17200 to 17230" % (pid, pid))

  # the smallest entry, the first in the central directory on a tie

  best = min(aes, key=lambda e: e[0])

  line = entry_line(inner, best[1], best[2])

  note = ""

  if schema == 0:
    note = "%s: no format version in knx_master.xml, taken as ETS6 because %s.zip is WinZip AES" % (pid, pid)

  out = (line, note)

  return out


def extract(path: str) -> Tuple[List[str], List[str]]:
  # returns the lines and the reasons for projects that gave none

  lines   = []
  refused = []

  with zipfile.ZipFile(path) as outer:
    ids = project_ids(outer)

    if len(ids) == 0:
      raise Refused("not a KNX project: no P-XXXX.signature or P-XXXX.zip in the archive")

    schema = schema_version(outer)

    for pid in ids:
      try:
        line, note = project_line(outer, pid, schema)
      except Refused as e:
        refused.append(str(e))

        continue
      except zip_errors() as e:
        refused.append("%s.zip: cannot read it: %s" % (pid, e))

        continue

      if len(note) > 0: sys.stderr.write("%s: %s\n" % (path, note))

      lines.append(line)

  out = (lines, refused)

  return out


def usage() -> None:
  sys.stderr.write("usage: %s [--] project.knxproj ...\n" % sys.argv[0])
  sys.stderr.write("\n")
  sys.stderr.write("Prints one line for hash-mode 50500 per password-protected ETS6 project in the file. ETS4 and\n")
  sys.stderr.write("ETS5 projects are refused with a pointer to the zip modes. Names after -- are files even if\n")
  sys.stderr.write("they start with -.\n")


def main() -> int:
  argv = sys.argv[1:]

  args = []

  i = 0

  while i < len(argv):
    arg = argv[i]

    i += 1

    if arg == "--":
      args += argv[i:]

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
      lines, refused = extract(name)
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (name, e))

      rc = 1

      continue
    except zip_errors() as e:
      sys.stderr.write("%s: cannot read the project archive: %s\n" % (name, e))

      rc = 1

      continue
    except Exception as e:
      sys.stderr.write("%s: cannot parse the file (%s: %s)\n" % (name, type(e).__name__, e))

      rc = 1

      continue

    for reason in refused:
      sys.stderr.write("%s: %s\n" % (name, reason))

    for line in lines:
      sys.stdout.write("%s\n" % line)

    if len(refused) > 0: rc = 1

  return rc


if __name__ == "__main__":
  sys.exit(main())
