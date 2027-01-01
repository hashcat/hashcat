#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the password hashes of a Keplr wallet, hash-modes 51600 and 51700.
#
# Give it the folder in which the browser keeps the storage of the extension, or a copy of it. In
# Chrome that is this folder of the profile:
#
#   Local Extension Settings/dmkamcknogkgcdfhhbddcghachkejeap
#
# A JSON file works as well. It can hold one entry of keyring/key-store, the list of
# keyring/key-multi-store, or an object with the storage keys and their values.
#
# Hash formats:
#
#   $keplr$scrypt*N*r*p*salt_hex*ciphertext_hex*mac_hex   (51600)
#   $keplr$pbkdf2*iterations*salt_hex*data_hex*mac_hex    (51700)
#
# Newer releases protect all accounts with one vault, which gives a 51700 line. Older releases
# encrypt each account on its own, but all under one password, so one account is enough. The one that
# is fastest to attack is taken, or with -m the fastest one for that hash-mode.
#
# LevelDB keeps replaced values until it compacts its files. The password of a wallet that was removed
# or changed can still be there. Such lines come after the current ones, and stderr names them.
#
# The files are read directly, without a LevelDB library and without writing to the folder. The
# checksums of LevelDB are not verified, so a damaged file can give a line that never cracks.
#

import json
import os
import re
import struct
import sys

from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

KEY_STORE       = b"keyring/key-store"
KEY_MULTI_STORE = b"keyring/key-multi-store"

VAULT_SALT   = b"vault/userPasswordSalt"
VAULT_CIPHER = b"vault/passwordCipher"
VAULT_MAC    = b"vault/userPasswordMac"

KEYS = (KEY_STORE, KEY_MULTI_STORE, VAULT_SALT, VAULT_CIPHER, VAULT_MAC)

# the count is a constant in the extension and not part of the record

PBKDF2_ITERATIONS = 4000

# the limits of the hash-modes

DATA_MAX     = 4096
SCRYPT_N_MAX = 0x80000000
SCRYPT_X_MAX = 999999

# Bounds against hostile files. The browser starts a new LevelDB file every few MiB, and an account
# takes less than 1 KiB of the keyring.

FILE_MAX  = 256 * 1024 * 1024
JSON_MAX  = 16 * 1024 * 1024
VALUE_MAX = 4 * 1024 * 1024
INDEX_MAX = 16 * 1024 * 1024
BLOCK_MAX = 32 * 1024 * 1024
TABLE_MAX = 64 * 1024 * 1024

LOG_BLOCK    = 32768
LOG_HEADER   = 7
TABLE_FOOTER = 48
TABLE_MAGIC  = b"\x57\xfb\x80\x8b\x24\x75\x47\xdb"

HEX = re.compile(r"([0-9a-fA-F]{2})+")

# sequence number, key, value or None for a deleted key

Event = Tuple[int, bytes, Optional[bytes]]


class Refused(Exception):
  pass


class RefusedSha256(Refused):
  pass


class Damaged(Exception):
  pass


# LevelDB

def varint(data: bytes, pos: int) -> Tuple[int, int]:
  value = 0

  for shift in range(0, 70, 7):
    if pos >= len(data): raise Damaged("cut varint")

    byte = data[pos]

    pos += 1

    value |= (byte & 0x7f) << shift

    if byte < 0x80: return value, pos

  raise Damaged("varint too long")


def take(data: bytes, pos: int, size: int) -> Tuple[bytes, int]:
  end = pos + size

  if end > len(data): raise Damaged("cut data")

  return data[pos:end], end


def snappy(data: bytes) -> bytes:
  size, pos = varint(data, 0)

  if size > BLOCK_MAX: raise Damaged("block too large")

  out = bytearray()

  while pos < len(data):
    tag = data[pos]

    pos += 1

    if (tag & 3) == 0:
      length = tag >> 2

      if length >= 60:
        raw, pos = take(data, pos, length - 59)

        length = int.from_bytes(raw, "little")

      chunk, pos = take(data, pos, length + 1)

      out += chunk

    else:
      if (tag & 3) == 1:
        length = ((tag >> 2) & 7) + 4

        raw, pos = take(data, pos, 1)

        offset = ((tag >> 5) << 8) | raw[0]
      else:
        length = (tag >> 2) + 1

        raw, pos = take(data, pos, 2 if ((tag & 3) == 2) else 4)

        offset = int.from_bytes(raw, "little")

      if (offset == 0) or (offset > len(out)): raise Damaged("bad copy")

      start = len(out) - offset

      # a copy may overlap its own output, which repeats the last offset bytes

      chunk = bytes(out[start:start + length])

      while len(chunk) < length: chunk += chunk

      out += chunk[:length]

    if len(out) > size: raise Damaged("block longer than declared")

  if len(out) != size: raise Damaged("block shorter than declared")

  return bytes(out)


def block_data(table: bytes, offset: int, size: int) -> bytes:
  raw, pos = take(table, offset, size + 1)

  kind = raw[size]
  data = raw[:size]

  if kind == 1:
    data = snappy(data)
  elif kind != 0:
    raise Damaged("unknown compression %d" % kind)

  return data


def block_entries(data: bytes) -> Iterator[Tuple[bytes, bytes]]:
  if len(data) < 4: raise Damaged("cut block")

  restarts = struct.unpack("<I", data[-4:])[0]

  end = len(data) - 4 - (restarts * 4)

  if end < 0: raise Damaged("bad restart count")

  data = data[:end]

  key = b""
  pos = 0

  while pos < end:
    shared, pos    = varint(data, pos)
    unshared, pos  = varint(data, pos)
    value_len, pos = varint(data, pos)

    if shared > len(key): raise Damaged("bad key prefix")

    tail, pos  = take(data, pos, unshared)
    value, pos = take(data, pos, value_len)

    key = key[:shared] + tail

    yield key, value


def table_events(table: bytes) -> Iterator[Event]:
  if (len(table) < TABLE_FOOTER) or (table.endswith(TABLE_MAGIC) == False): raise Damaged("no table footer")

  footer = table[-TABLE_FOOTER:]

  # the first handle is the metaindex

  pos = varint(footer, 0)[1]
  pos = varint(footer, pos)[1]

  index_offset, pos = varint(footer, pos)
  index_size, pos   = varint(footer, pos)

  damaged = None

  seen  = set()
  total = 0

  index = block_data(table, index_offset, index_size)

  if len(index) > INDEX_MAX: raise Damaged("index too large")

  for _, handle in block_entries(index):
    offset, pos = varint(handle, 0)
    size, pos   = varint(handle, pos)

    if offset in seen: continue

    seen.add(offset)

    # one damaged block does not cost the others

    try:
      data = block_data(table, offset, size)
    except Damaged as e:
      damaged = e

      continue

    # blocks of a real table do not overlap, so uncompressed ones never add up to more than the file

    total += len(data)

    if total > max(TABLE_MAX, len(table)): raise Damaged("too much data in one file")

    try:
      for key, value in block_entries(data):
        if len(key) < 8: raise Damaged("short key")

        trailer = struct.unpack("<Q", key[-8:])[0]

        yield trailer >> 8, key[:-8], value if ((trailer & 0xff) == 1) else None
    except Damaged as e:
      damaged = e

  if (damaged is None) == False: raise damaged


def log_records(log: bytes) -> Iterator[bytes]:
  parts = None

  for start in range(0, len(log), LOG_BLOCK):
    block = log[start:start + LOG_BLOCK]

    pos = 0

    while (pos + LOG_HEADER) <= len(block):
      length, kind = struct.unpack("<HB", block[pos + 4:pos + LOG_HEADER])

      pos += LOG_HEADER

      chunk = block[pos:pos + length]

      pos += length

      # a cut or damaged chunk ends the block, the next one starts at a known place

      if (len(chunk) != length) or (kind < 1) or (kind > 4):
        parts = None

        break

      if kind == 1:
        parts = None

        yield chunk
      elif kind == 2:
        parts = [chunk]
      elif parts is None:
        continue
      else:
        parts.append(chunk)

        if kind == 4:
          yield b"".join(parts)

          parts = None


def log_events(log: bytes) -> Iterator[Event]:
  damaged = None

  for batch in log_records(log):
    if len(batch) < 12: continue

    seq, count = struct.unpack("<QI", batch[:12])

    pos = 12

    try:
      for i in range(count):
        kind, pos    = take(batch, pos, 1)
        key_len, pos = varint(batch, pos)
        key, pos     = take(batch, pos, key_len)

        value = None

        if kind == b"\x01":
          value_len, pos = varint(batch, pos)
          value, pos     = take(batch, pos, value_len)
        elif kind != b"\x00":
          raise Damaged("unknown record type")

        yield seq + i, key, value
    except Damaged as e:
      damaged = e

  if (damaged is None) == False: raise damaged


def read_file(path: str, limit: int) -> bytes:
  with open(path, "rb") as f:
    data = f.read(limit + 1)

  if len(data) > limit: raise Refused("the file is too large, the limit is %d MiB" % (limit // (1024 * 1024)))

  return data


def read_folder(path: str, notes: List[str]) -> List[Event]:
  names = [name for name in sorted(os.listdir(path)) if name.lower().endswith((".log", ".ldb", ".sst"))]

  if len(names) == 0: raise Refused("no LevelDB files in this folder. Give the folder named after the extension ID")

  events = []

  for name in names:
    reader = log_events if name.lower().endswith(".log") else table_events

    try:
      for event in reader(read_file(os.path.join(path, name), FILE_MAX)):
        if (event[1] in KEYS) == False: continue

        if len(event[2] or b"") > VALUE_MAX:
          notes.append("%s has a value that is too large, skipped" % name)

          continue

        events.append(event)
    except Damaged as e:
      notes.append("%s is damaged, read as far as possible: %s" % (name, e))
    except (OSError, Refused) as e:
      notes.append("%s cannot be read: %s" % (name, e))

  return events


# Keplr

def parse_json(data: bytes) -> Any:
  try:
    value = json.loads(data.decode("utf-8-sig"))
  except (ValueError, RecursionError):
    return None

  return value


def is_hex(value: Any, size: int = 0) -> bool:
  if isinstance(value, str) == False: return False

  if HEX.fullmatch(value) is None: return False

  ok = (size == 0) or (len(value) == (size * 2))

  return ok


def is_number(value: Any, limit: int) -> bool:
  # a bool is an int to Python

  if type(value) != int: return False

  ok = (value >= 1) and (value <= limit)

  return ok


def member(value: Dict[str, Any], key: str) -> Dict[str, Any]:
  inner = value.get(key)

  if isinstance(inner, dict) == False: raise Refused("a keyring entry has no %s" % key)

  return inner


# returns a sort key, the cheapest record first, with the hash-mode and the line

def keyring_line(entry: Dict[str, Any]) -> Tuple[Tuple[int, int, int], int, str]:
  crypto = member(entry, "crypto")
  params = member(crypto, "kdfparams")

  kdf    = crypto.get("kdf")
  cipher = crypto.get("cipher")
  data   = crypto.get("ciphertext")
  mac    = crypto.get("mac")
  salt   = params.get("salt")

  if kdf == "sha256": raise RefusedSha256("a keyring entry with kdf sha256, a single SHA-256 of the salt and the password. No hash-mode covers it")

  if (kdf in ("scrypt", "pbkdf2")) == False: raise Refused("a keyring entry with an unknown kdf")

  if cipher != "aes-128-ctr": raise Refused("a keyring entry with an unknown cipher")

  if is_hex(mac, 32) == False: raise Refused("a keyring entry with a damaged MAC")
  if is_hex(salt, 32) == False: raise Refused("a keyring entry with a damaged salt")
  if is_hex(data) == False: raise Refused("a keyring entry with a damaged ciphertext")

  size = len(data) // 2

  if size > DATA_MAX: raise Refused("a keyring entry with %d bytes of ciphertext, the limit is %d" % (size, DATA_MAX))

  if kdf == "pbkdf2":
    # the extension passes the hex digits of the salt to PBKDF2 as they are

    line = "$keplr$pbkdf2*%d*%s*%s*%s" % (PBKDF2_ITERATIONS, salt.encode().hex(), data.lower(), mac.lower())

    return (0, 0, size), 51700, line

  n = params.get("n")
  r = params.get("r")
  p = params.get("p")

  if params.get("dklen") != 32: raise Refused("a keyring entry with a scrypt key length other than 32")

  if (is_number(n, SCRYPT_N_MAX) == False) or (is_number(r, SCRYPT_X_MAX) == False) or (is_number(p, SCRYPT_X_MAX) == False): raise Refused("a keyring entry with scrypt settings out of range")

  if (n < 2) or ((n & (n - 1)) != 0): raise Refused("a keyring entry with a scrypt N that is not a power of two")

  line = "$keplr$scrypt*%d*%d*%d*%s*%s*%s" % (n, r, p, salt.lower(), data.lower(), mac.lower())

  return (1, n * r * p, size), 51600, line


def vault_line(salt: Any, cipher: Any, mac: Any) -> str:
  if is_hex(salt, 16) == False: raise Refused("the vault has no usable userPasswordSalt")
  if is_hex(cipher, 32) == False: raise Refused("the vault has no usable passwordCipher")
  if is_hex(mac, 32) == False: raise Refused("the vault has no usable userPasswordMac")

  # the MAC covers the second half of the ciphertext only

  line = "$keplr$pbkdf2*%d*%s*%s*%s" % (PBKDF2_ITERATIONS, salt.lower(), cipher[32:].lower(), mac.lower())

  return line


# both return lists of (current, hash-mode, line)

def vault_lines(events: List[Event], problems: List[str]) -> List[Tuple[bool, int, str]]:
  out = []

  # The cipher is written right before the MAC. The salt is written once, on the first start.

  salt   = b""
  cipher = b""

  last = max([event[0] for event in events if event[1] == VAULT_MAC], default=0)

  for seq, key, value in events:
    if value is None: continue

    if key == VAULT_SALT: salt = value
    if key == VAULT_CIPHER: cipher = value

    if key != VAULT_MAC: continue

    mac = parse_json(value)

    # the extension writes null when the wallet is removed

    if mac is None: continue

    try:
      line = vault_line(parse_json(salt), parse_json(cipher), mac)
    except Refused as e:
      problems.append(str(e))

      continue

    out.append((seq == last, 51700, line))

  return out


class Group:
  def __init__(self) -> None:
    self.seq     = 0
    self.current = False
    self.ids     = set()  # type: Set[Any]
    self.lines   = set()  # type: Set[Tuple[Tuple[int, int, int], int, str]]
    self.reasons = {}     # type: Dict[str, bool]
    self.sha256  = False
    self.merged  = False


def read_group(entries: List[Any]) -> Group:
  group = Group()

  for entry in entries:
    if isinstance(entry, dict) == False: continue

    try:
      line = keyring_line(entry)
    except Refused as e:
      group.reasons[str(e)] = True

      if isinstance(e, RefusedSha256) == False: continue

      group.sha256 = True

      # still an account of this list, which can link it to another one

      mac = entry["crypto"].get("mac")

      if isinstance(mac, str): group.ids.add(mac)

      continue

    group.lines.add(line)
    group.ids.add(line[2])

  return group


def keyring_lines(events: List[Event], problems: List[str], want: Optional[int]) -> List[Tuple[bool, int, str]]:
  last = {event[1]: event[0] for event in events}

  # Entries that were in one list at one time have one password. The extension encrypts every added
  # account with the password that unlocked the others.

  groups = []
  owner  = {}

  for seq, key, value in events:
    if (key in (KEY_STORE, KEY_MULTI_STORE)) == False: continue

    entries = None if (value is None) else parse_json(value)

    if isinstance(entries, dict): entries = [entries]

    if (isinstance(entries, list) == False) or (len(entries) == 0): continue

    group = read_group(entries)

    group.seq     = seq
    group.current = seq == last[key]

    for other in {id(owner[i]): owner[i] for i in group.ids if i in owner}.values():
      # the larger one takes in the smaller one

      if len(other.ids) > len(group.ids): group, other = other, group

      group.seq     = max(group.seq, other.seq)
      group.current = group.current or other.current
      group.sha256  = group.sha256 or other.sha256

      group.ids     |= other.ids
      group.lines   |= other.lines
      group.reasons.update(other.reasons)

      for i in other.ids: owner[i] = group

      other.merged = True

    for i in group.ids: owner[i] = group

    groups.append(group)

  # a group that took in a newer one is in the list more than once

  groups = {id(group): group for group in groups if group.merged == False}.values()

  out = []

  for group in sorted(groups, key=lambda group: group.seq):
    # one usable entry is enough, so the others matter only without it

    if len(group.lines) == 0:
      problems += list(group.reasons)

      continue

    if group.sha256 == True: problems.append("the keyring also has an entry with kdf sha256, which no hash-mode covers. It has the same password")

    lines = [line for line in group.lines if (want is None) or (line[1] == want)]

    if len(lines) == 0: continue

    _, mode, line = min(lines)

    out.append((group.current, mode, line))

  return out


def json_events(value: Any) -> List[Event]:
  if isinstance(value, list): value = {KEY_MULTI_STORE.decode(): value}

  if isinstance(value, dict) == False: raise Refused("the JSON holds no Keplr record")

  if "crypto" in value: value = {KEY_STORE.decode(): value}

  events = []

  # the MAC has to come after the cipher and the salt, as in KEYS

  for seq, key in enumerate(KEYS):
    name = key.decode()

    # a JSON export of the vault may leave out the prefix

    found = value.get(name, value.get(name.split("/")[1]))

    if found is None: continue

    events.append((seq, key, json.dumps(found).encode()))

  return events


def extract(path: str, want: Optional[int]) -> Tuple[List[Tuple[bool, int, str]], List[str]]:
  notes = []

  if os.path.isdir(path):
    events = read_folder(path, notes)
  else:
    data = read_file(path, JSON_MAX)

    value = parse_json(data)

    if value is None: raise Refused("not a folder and not a JSON file. Give the whole folder of the extension, not one of its files")

    events = json_events(value)

  if len(events) == 0: raise Refused("\n".join(["no Keplr record found"] + notes))

  # a value can be in a log and in a table

  events = sorted(dict.fromkeys(events), key=lambda event: event[0])

  problems = []

  vault = vault_lines(events, problems)
  lines = vault + keyring_lines(events, problems, want)

  # current ones first, then the newest, and 51700 before 51600

  lines = sorted(reversed(lines), key=lambda line: (line[0] == False, line[1] != 51700))

  out  = []
  seen = set()

  for line in lines:
    if line[2] in seen: continue

    seen.add(line[2])

    if (want is None) or (line[1] == want): out.append(line)

  notes += list(dict.fromkeys(problems))

  if len(out) == 0:
    if (want is None) == False: lines = vault + keyring_lines(events, [], None)

    if len(lines) > 0: notes.append("no record for hash-mode %d, but one for the other hash-mode" % want)

    if len(notes) == 0: notes.append("no wallet is set up, or it was removed")

    raise Refused("\n".join(notes))

  return out, notes


def usage() -> None:
  sys.stderr.write("usage: %s [-m 51600|51700] [--] <extension storage folder or JSON file> ...\n" % sys.argv[0])
  sys.stderr.write("\n")
  sys.stderr.write("-m prints only the lines for this hash-mode.\n")


def main() -> int:
  argv = sys.argv[1:]

  args = []
  want = None

  while len(argv) > 0:
    arg = argv.pop(0)

    if arg == "--":
      args += argv

      break

    if (arg == "-m") and (len(argv) > 0) and (argv[0] in ("51600", "51700")):
      want = int(argv.pop(0))

      continue

    if arg.startswith("-"):
      usage()

      return 1

    args.append(arg)

  if len(args) == 0:
    usage()

    return 1

  rc = 0

  for path in args:
    try:
      lines, notes = extract(path, want)
    except Refused as e:
      for text in str(e).split("\n"): sys.stderr.write("%s: %s\n" % (path, text))

      rc = 1

      continue
    except (OSError, ValueError, RecursionError, MemoryError) as e:
      sys.stderr.write("%s: cannot be read: %s\n" % (path, str(e) or "not enough memory"))

      rc = 1

      continue

    for text in notes: sys.stderr.write("%s: %s\n" % (path, text))

    for current, mode, line in lines:
      sys.stderr.write("%s: hash-mode %d%s\n" % (path, mode, "" if (current == True) else ", from a record that was replaced or removed, so the password can be an earlier one"))

      # stdout and stderr may be the same terminal, keep the order

      sys.stderr.flush()

      sys.stdout.write("%s\n" % line)
      sys.stdout.flush()

    if len(set(mode for current, mode, line in lines if current == True)) > 1:
      sys.stderr.write("%s: the wallet has a vault and an older keyring. The vault started with the password of the keyring, and hash-mode 51700 is much faster\n" % path)

  return rc


if __name__ == "__main__":
  sys.exit(main())
