#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 49500 from Dashlane data encrypted under the master password.
#
# Dashlane writes a flexible payload, the base64 of "$1$argon2d$16$3$32768$2$aes256$cbchmac$16$"
# followed by the salt, the IV, the HMAC-SHA256 and the AES-256-CBC ciphertext. key = Argon2d v1.3
# over the UTF-8 master password, the salt, t, m KiB and p from the header, 32 bytes. SHA-512 of
# the key gives the AES key and the HMAC key. The HMAC covers the IV and the ciphertext.
#
# Inputs, any number of them:
#
#   text          anything holding payloads in base64, one per line, a JSON vault or a log: every
#                 "$1$argon2d$" payload is taken, and the smallest of each salt is printed
#   userdata.db   the dashlane-cli database (~/.local/share/dashlane-cli on Linux,
#                 ~/Library/Application Support/dashlane-cli on macOS, %APPDATA%\dashlane-cli on
#                 Windows, or a copy from "dcli backup"). Its device table holds localKeyEncrypted,
#                 the local key encrypted under Argon2d (t 3, m 32768, p 2) of the master password
#                 with the first 16 bytes of SHA-512 (login) as the salt. An SSO account is
#                 refused: its authenticationMode is "sso" before dashlane-cli 6.2633.0 and "none"
#                 from 6.2636.0 on. An SSO row written by 6.2633.x, if that release wrote one,
#                 would hold a remote type and give a line that never cracks.
#   a directory   the browser extension storage, "Local Extension Settings/<extension id>" in the
#                 browser profile. The LevelDB entry "<login>.localKey.v1" holds the local key as a
#                 flexible payload under the master password.
#
# Hash format: $dashlane-argon2d$*t*m*p*salt*iv*hmac*ct, the last four in hex.
#
# Payloads under a random key (noderivation, KWC5), PBKDF2 and Argon2i payloads are refused. The
# legacy KWC3 files belong to tools/dashlane2hashcat.py and mode 34900.
#

import base64
import binascii
import hashlib
import json
import os
import re
import sqlite3
import struct
import sys
import urllib.parse

from typing import Dict, List, Optional, Tuple

SIGNATURE = "$dashlane-argon2d$"

SALT_MIN = 8
SALT_MAX = 64
IV_LEN   = 16
MAC_LEN  = 32
CT_MAX   = 16384
T_MAX    = 99999
P_MAX    = 32

# dashlane-cli derives the key for its local key with fixed parameters

CLI_T        = 3
CLI_M        = 32768
CLI_P        = 2
CLI_SALT_LEN = 16

FILE_MAX = 1 << 30

SQLITE_MAGIC = b"SQLite format 3\x00"

LDB_MAGIC = struct.pack("<Q", 0xdb4775248b80fb57)

LOCAL_KEY_SUFFIX = b".localKey.v1"

PAYLOAD_RE = re.compile(rb"JDEk[A-Za-z0-9+/]*={0,2}")

Payload = Tuple[int, int, int, bytes, bytes, bytes, bytes]


class Refused(Exception):
  pass


def hash_line(pl: Payload) -> str:
  t, m, p, salt, iv, mac, ct = pl

  line = "%s*%d*%d*%d*%s*%s*%s*%s" % (SIGNATURE, t, m, p, salt.hex(), iv.hex(), mac.hex(), ct.hex())

  return line


# flexible payloads ----------------------------------------------------------------------------------

def components(raw: bytes, count: int) -> List[bytes]:
  # count '$' separated fields after the leading '$', each at most 16 bytes as Dashlane reads them

  out = []

  pos = 1

  for _ in range(count):
    end = raw.find(b"$", pos, pos + 17)

    if end == -1: raise Refused("the header of the payload is malformed")

    out.append(raw[pos:end])

    pos = end + 1

  out.append(raw[pos:])

  return out


def number(field: bytes, what: str) -> int:
  if (len(field) == 0) or (len(field) > 10) or (field.isdigit() == False):
    raise Refused("the %s in the payload header is not a number" % what)

  value = int(field)

  return value


def kdf_of(raw: bytes) -> str:
  if raw.startswith(b"$1$") == False: return ""

  end = raw.find(b"$", 3, 3 + 17)

  if end == -1: return ""

  kdf = raw[3:end].decode("latin-1")

  return kdf


def parse_payload(raw: bytes) -> Payload:
  if (len(raw) >= 36) and (raw[32:36] == b"KWC3"):
    raise Refused("this is a legacy KWC3 blob, use tools/dashlane2hashcat.py and mode 34900")

  if (len(raw) >= 36) and (raw[32:36] == b"KWC5"):
    raise Refused("this is a KWC5 blob, encrypted under a random key and not under the master password")

  if raw.startswith(b"$1$") == False:
    raise Refused("this is not a Dashlane flexible payload")

  kdf = kdf_of(raw)

  if kdf == "noderivation":
    raise Refused("the payload is encrypted under a random key (noderivation), not under the master password")

  if kdf == "pbkdf2":
    raise Refused("PBKDF2 payloads are not covered by any hashcat mode")

  if kdf == "argon2i":
    raise Refused("Argon2i payloads are not covered, only Argon2d")

  if kdf != "argon2d":
    raise Refused("unknown key derivation in the payload header")

  f = components(raw, 9)

  salt_len = number(f[2], "salt length")
  t        = number(f[3], "time cost")
  m        = number(f[4], "memory cost")
  p        = number(f[5], "parallelism")

  if f[6] != b"aes256": raise Refused("the cipher is not aes256")

  if f[7] == b"cbchmac64": raise Refused("cbchmac64 takes a raw 64 byte key, it is not used with Argon2d")

  if f[7] != b"cbchmac": raise Refused("the cipher mode is not cbchmac")

  iv_len = number(f[8], "IV length")

  if (salt_len < SALT_MIN) or (salt_len > SALT_MAX): raise Refused("a salt of %d bytes is not supported" % salt_len)

  if iv_len != IV_LEN: raise Refused("an IV of %d bytes is not supported" % iv_len)

  if t < 1: raise Refused("the time cost is 0")

  if t > T_MAX: raise Refused("a time cost of %d is not supported" % t)

  if (p < 1) or (p > P_MAX): raise Refused("a parallelism of %d is not supported" % p)

  if (m < (8 * p)) or (m > 0xffffffff): raise Refused("a memory cost of %d KiB is not valid for %d lanes" % (m, p))

  body = f[9]

  salt = body[0:salt_len]
  iv   = body[salt_len:salt_len + IV_LEN]
  mac  = body[salt_len + IV_LEN:salt_len + IV_LEN + MAC_LEN]
  ct   = body[salt_len + IV_LEN + MAC_LEN:]

  if (len(ct) == 0) or ((len(ct) % 16) != 0):
    raise Refused("the ciphertext is %d bytes, not whole AES blocks (truncated?)" % len(ct))

  return (t, m, p, salt, iv, mac, ct)


def b64(token: bytes) -> Optional[bytes]:
  try:
    raw = base64.b64decode(token, validate=True)
  except (binascii.Error, ValueError):
    return None

  return raw


def b64_prefix(token: bytes) -> bytes:
  # the decodable start of a cut token, to tell what it was

  n = len(token) - (len(token) % 4)

  raw = b64(token[0:n])

  if raw is None: return b""

  return raw


class Collector:
  # the smallest payload of each salt and cost, and what was refused

  def __init__(self) -> None:
    self.best    = {}  # type: Dict[Tuple[bytes, int, int, int], Payload]
    self.order   = []  # type: List[Tuple[bytes, int, int, int]]
    self.errors  = []  # type: List[str]
    self.skipped = []  # type: List[str]

  def add(self, pl: Payload) -> None:
    key = (pl[3], pl[0], pl[1], pl[2])

    if (key in self.best) == False:
      self.best[key] = pl

      self.order.append(key)
    elif len(pl[6]) < len(self.best[key][6]):
      self.best[key] = pl

  def token(self, token: bytes) -> None:
    raw = b64(token)

    if raw is None:
      if kdf_of(b64_prefix(token)) == "argon2d":
        self.errors.append("an Argon2d payload is not valid base64 (truncated?)")
      else:
        self.skipped.append("a payload is not valid base64")

      return

    try:
      self.add(parse_payload(raw))
    except Refused as e:
      if kdf_of(raw) == "argon2d":
        self.errors.append(str(e))
      else:
        self.skipped.append(str(e))

  def lines(self) -> List[str]:
    out = []

    for key in self.order:
      pl = self.best[key]

      if len(pl[6]) > CT_MAX:
        self.errors.append("the smallest payload of a salt has %d bytes of ciphertext, more than %d" % (len(pl[6]), CT_MAX))

        continue

      out.append(hash_line(pl))

    return out


def scan_text(data: bytes, col: Collector) -> None:
  texts = [data.replace(b"\\/", b"/")]

  # a payload in a URL encoded request body

  if re.search(rb"%2[BbFf]|%3[Dd]", data):
    texts.append(urllib.parse.unquote_to_bytes(data))

  seen = set()

  for text in texts:
    for m in PAYLOAD_RE.finditer(text):
      token = m.group()

      # cut short by a URL escape, the decoded copy of the text has it whole

      if text[m.end():m.end() + 1] == b"%": continue

      if token in seen: continue

      seen.add(token)

      col.token(token)


# dashlane-cli database ------------------------------------------------------------------------------

def cli_db(path: str, col: Collector) -> List[str]:
  notes = []

  uri = "file:%s?mode=ro&immutable=1" % urllib.parse.quote(os.path.abspath(path))

  con = sqlite3.connect(uri, uri=True)

  try:
    con.row_factory = sqlite3.Row

    rows = con.execute("SELECT * FROM device").fetchall()
  finally:
    con.close()

  if len(rows) == 0:
    col.errors.append("the device table is empty")

  for row in rows:
    cols = row.keys()

    if (("login" in cols) == False) or (("localKeyEncrypted" in cols) == False):
      col.errors.append("the device table has no login or localKeyEncrypted column")

      continue

    login = row["login"]
    blob  = row["localKeyEncrypted"]
    auth  = row["authenticationMode"] if ("authenticationMode" in cols) else None

    if isinstance(login, bytes): login = login.decode("utf-8", "replace")
    if isinstance(blob, str):    blob  = blob.encode("latin-1", "replace")

    if (isinstance(login, str) == False) or (isinstance(blob, bytes) == False):
      col.errors.append("a device row has no login or local key")

      continue

    # SSO is "sso" before dashlane-cli 6.2633.0 and "none" from 6.2636.0 on, no other row has "none"

    if (auth == "sso") or (auth == "none"):
      col.errors.append("%s: an SSO account, its master key is random" % login)

      continue

    raw = b64(blob.strip())

    if raw is None:
      col.errors.append("%s: localKeyEncrypted is not valid base64" % login)

      continue

    if raw.startswith(b"$1$noderivation$aes256$cbchmac$16$") == False:
      col.errors.append("%s: localKeyEncrypted is not a noderivation cbchmac payload" % login)

      continue

    body = raw[len(b"$1$noderivation$aes256$cbchmac$16$"):]

    iv  = body[0:IV_LEN]
    mac = body[IV_LEN:IV_LEN + MAC_LEN]
    ct  = body[IV_LEN + MAC_LEN:]

    if (len(mac) != MAC_LEN) or (len(ct) == 0) or ((len(ct) % 16) != 0):
      col.errors.append("%s: localKeyEncrypted is truncated" % login)

      continue

    salt = hashlib.sha512(login.encode("utf-8")).digest()[0:CLI_SALT_LEN]

    col.add((CLI_T, CLI_M, CLI_P, salt, iv, mac, ct))

    if auth == "totp_login":
      notes.append("%s: two-factor authentication at every login (OTP2), a candidate is the server key followed by the master password" % login)

  return notes


# LevelDB, as Chromium keeps chrome.storage.local ----------------------------------------------------

def varint(buf: bytes, pos: int) -> Tuple[int, int]:
  value = 0

  for shift in range(0, 64, 7):
    if pos >= len(buf): raise ValueError("varint past the end")

    b = buf[pos]

    pos += 1

    value |= (b & 0x7f) << shift

    if (b & 0x80) == 0: return (value, pos)

  raise ValueError("varint too long")


def snappy(buf: bytes) -> bytes:
  n, pos = varint(buf, 0)

  if n > (64 << 20): raise ValueError("snappy block too large")

  out = bytearray()

  while pos < len(buf):
    tag = buf[pos]

    pos += 1

    kind = tag & 3

    if kind == 0:
      ln = tag >> 2

      if ln >= 60:
        nb = ln - 59

        ln = int.from_bytes(buf[pos:pos + nb], "little")

        pos += nb

      ln += 1

      if (pos + ln) > len(buf): raise ValueError("snappy literal past the end")

      out += buf[pos:pos + ln]

      pos += ln

      continue

    if kind == 1:
      ln  = ((tag >> 2) & 7) + 4
      off = ((tag >> 5) << 8) | buf[pos]

      pos += 1
    elif kind == 2:
      ln  = (tag >> 2) + 1
      off = int.from_bytes(buf[pos:pos + 2], "little")

      pos += 2
    else:
      ln  = (tag >> 2) + 1
      off = int.from_bytes(buf[pos:pos + 4], "little")

      pos += 4

    if (pos > len(buf)) or (off == 0) or (off > len(out)): raise ValueError("snappy copy out of range")

    for _ in range(ln): out.append(out[-off])

    if len(out) > n: raise ValueError("snappy block longer than its header")

  if len(out) != n: raise ValueError("snappy block shorter than its header")

  return bytes(out)


def ldb_block(data: bytes, offset: int, size: int) -> bytes:
  if (offset + size + 5) > len(data): raise ValueError("block past the end")

  block = data[offset:offset + size]

  kind = data[offset + size]

  if kind == 0: return block
  if kind == 1: return snappy(block)

  raise ValueError("unknown block compression %d" % kind)


def ldb_entries(block: bytes) -> List[Tuple[bytes, bytes]]:
  if len(block) < 4: raise ValueError("block too short")

  restarts = struct.unpack("<I", block[-4:])[0]

  end = len(block) - 4 - (4 * restarts)

  if (end < 0) or (restarts == 0): raise ValueError("bad restart array")

  out = []

  key = b""

  pos = 0

  while pos < end:
    shared,    pos = varint(block, pos)
    nonshared, pos = varint(block, pos)
    vlen,      pos = varint(block, pos)

    if (shared > len(key)) or ((pos + nonshared + vlen) > end): raise ValueError("bad block entry")

    key = key[0:shared] + block[pos:pos + nonshared]

    pos += nonshared

    out.append((key, block[pos:pos + vlen]))

    pos += vlen

  return out


def ldb_table(data: bytes) -> List[Tuple[bytes, int, int, bytes]]:
  if (len(data) < 48) or (data[-8:] != LDB_MAGIC): raise ValueError("not a LevelDB table")

  footer = data[-48:]

  _,        pos = varint(footer, 0)
  _,        pos = varint(footer, pos)
  i_offset, pos = varint(footer, pos)
  i_size,   pos = varint(footer, pos)

  out = []

  for _, handle in ldb_entries(ldb_block(data, i_offset, i_size)):
    offset, hp = varint(handle, 0)
    size,   _  = varint(handle, hp)

    for ikey, value in ldb_entries(ldb_block(data, offset, size)):
      if len(ikey) < 8: continue

      tag = struct.unpack("<Q", ikey[-8:])[0]

      out.append((ikey[:-8], tag >> 8, tag & 0xff, value))

  return out


def ldb_log(data: bytes) -> List[Tuple[bytes, int, int, bytes]]:
  # 32 KiB blocks of records, fragments joined into write batches. A record whose length runs past
  # its block ends the file: nothing after a torn write is trusted.

  batches = []

  frag = b""

  for start in range(0, len(data), 32768):
    block = data[start:start + 32768]

    pos = 0

    while (pos + 7) <= len(block):
      length = struct.unpack("<H", block[pos + 4:pos + 6])[0]
      kind   = block[pos + 6]

      if (kind == 0) and (length == 0): break

      if (pos + 7 + length) > len(block): break

      payload = block[pos + 7:pos + 7 + length]

      pos += 7 + length

      if kind == 1:
        batches.append(payload)

        frag = b""
      elif kind == 2:
        frag = payload
      elif kind == 3:
        frag += payload
      elif kind == 4:
        batches.append(frag + payload)

        frag = b""

  out = []

  for batch in batches:
    if len(batch) < 12: continue

    seq, count = struct.unpack("<QI", batch[0:12])

    pos = 12

    try:
      for i in range(count):
        kind = batch[pos]

        pos += 1

        klen, pos = varint(batch, pos)

        key = batch[pos:pos + klen]

        pos += klen

        value = b""

        if kind == 1:
          vlen, pos = varint(batch, pos)

          value = batch[pos:pos + vlen]

          pos += vlen

        out.append((key, seq + i, kind, value))
    except (ValueError, IndexError):
      continue

  return out


def leveldb_files(path: str) -> List[str]:
  names = []

  for name in sorted(os.listdir(path)):
    if re.match(r"^[0-9]+\.(log|ldb|sst)$", name) is None: continue

    names.append(os.path.join(path, name))

  return names


def local_key_values(records: List[Tuple[bytes, int, int, bytes]]) -> Dict[bytes, bytes]:
  # the newest value written under each "<login>.localKey.v1", a later deletion left aside

  latest = {}  # type: Dict[bytes, Tuple[int, bytes]]

  for key, seq, kind, value in records:
    if kind != 1: continue

    if key.endswith(LOCAL_KEY_SUFFIX) == False: continue

    if (key in latest) and (latest[key][0] > seq): continue

    latest[key] = (seq, value)

  out = {}

  for key in latest:
    out[key] = latest[key][1]

  return out


def raw_local_keys(data: bytes) -> List[bytes]:
  # a damaged log still holds the JSON string after the key

  out = []

  for m in re.finditer(re.escape(LOCAL_KEY_SUFFIX), data):
    tm = re.search(rb"\"(JDEk[A-Za-z0-9+/]*={0,2})\"", data[m.end():m.end() + 16 + 8192])

    if tm is None: continue

    if tm.start() > 16: continue

    out.append(tm.group(1))

  return out


def leveldb(paths: List[str], col: Collector) -> None:
  records = []

  for p in paths:
    data = read_file(p)

    try:
      if data[-8:] == LDB_MAGIC:
        records += ldb_table(data)
      else:
        records += ldb_log(data)
    except (ValueError, IndexError, struct.error):
      continue

  values = local_key_values(records)

  tokens = []

  for key in sorted(values):
    try:
      value = json.loads(values[key].decode("utf-8"))
    except (ValueError, UnicodeError):
      col.errors.append("the value of %s is not a JSON string" % key.decode("utf-8", "replace"))

      continue

    if isinstance(value, str) == False:
      col.errors.append("the value of %s is not a JSON string" % key.decode("utf-8", "replace"))

      continue

    tokens.append(value.encode("latin-1", "replace"))

  if len(tokens) == 0:
    for p in paths:
      tokens += raw_local_keys(read_file(p))

  if len(tokens) == 0:
    col.errors.append("no <login>.localKey.v1 entry found")

  for token in tokens:
    raw = b64(token)

    if raw is None:
      col.errors.append("a localKey.v1 value is not valid base64")

      continue

    try:
      col.add(parse_payload(raw))
    except Refused as e:
      col.errors.append(str(e))


# inputs ---------------------------------------------------------------------------------------------

def read_file(path: str) -> bytes:
  with open(path, "rb") as f:
    data = f.read(FILE_MAX + 1)

  if len(data) > FILE_MAX: raise Refused("the file is larger than 1 GiB")

  return data


def process(arg: str) -> Tuple[List[str], List[str], bool]:
  col = Collector()

  notes = []

  if os.path.isdir(arg):
    files = leveldb_files(arg)

    if len(files) == 0: raise Refused("the directory holds no LevelDB .log or .ldb file")

    leveldb(files, col)
  elif os.path.exists(arg):
    data = read_file(arg)

    if len(data) == 0: raise Refused("the file is empty")

    name = os.path.basename(arg)

    log_name = re.match(r"^[0-9]{6}\.log$", name)

    if data.startswith(SQLITE_MAGIC):
      notes = cli_db(arg, col)
    elif (data[-8:] == LDB_MAGIC) or log_name:
      leveldb([arg], col)
    elif data.startswith(b"$1$") or (data[32:36] in (b"KWC3", b"KWC5")):
      col.add(parse_payload(data))
    else:
      scan_text(data, col)
  elif PAYLOAD_RE.fullmatch(arg.encode("latin-1", "replace")):
    scan_text(arg.encode("latin-1"), col)
  else:
    raise Refused("no such file or directory")

  lines = col.lines()

  if len(lines) == 0:
    reasons = list(dict.fromkeys(col.errors + col.skipped))

    if len(reasons) == 0: reasons = ["no Dashlane payload found"]

    raise Refused("; ".join(reasons))

  for e in dict.fromkeys(col.errors): notes.append(e)

  return (lines, notes, len(col.errors) > 0)


def main() -> int:
  args = sys.argv[1:]

  if (len(args) == 0) or (args[0] in ("-h", "--help")):
    sys.stderr.write("usage: %s payloads.txt|vault.json|userdata.db|<extension LevelDB directory>|<base64 payload> ...\n" % sys.argv[0])

    return 1

  rc = 0

  # hashcat takes one line per salt and cost, so a second file of the same account adds nothing

  printed = set()

  for arg in args:
    shown = arg if (os.path.exists(arg) or (len(arg) <= 64)) else (arg[0:61] + "...")

    try:
      lines, notes, partial = process(arg)
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (shown, e))

      rc = 1

      continue
    except (OSError, sqlite3.Error, ValueError, IndexError, struct.error, MemoryError) as e:
      sys.stderr.write("%s: cannot be read (%s)\n" % (shown, e))

      rc = 1

      continue

    for note in notes: sys.stderr.write("%s: %s\n" % (shown, note))

    for line in lines:
      key = "*".join(line.split("*")[1:5])

      if key in printed:
        sys.stderr.write("%s: a line with the same salt was printed for an earlier input, skipped\n" % shown)

        continue

      printed.add(key)

      sys.stdout.write("%s\n" % line)

    if partial == True: rc = 1

  return rc


if __name__ == "__main__":
  sys.exit(main())
