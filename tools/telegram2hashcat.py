#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash of the local passcode from a file of Telegram Desktop.
#
#   key_datas since version 7.3.0         mode 51900  $telegram$3*t*m_kib*p*salt_hex*key_hex
#   key_datas from 2.1.14 to before that  mode 24500  $telegram$2*100000*salt_hex*key_hex
#   map0, map1 or maps before 2.1.14      mode 22600  $telegram$1*4000*salt_hex*key_hex
#
# A file is "TDF$", the version of Telegram Desktop that wrote it as a little-endian number, the data,
# and the MD5 of the data, its length, the version and "TDF$". The data is a row of byte arrays, each
# after its length as a big-endian number, which is 0xffffffff for a null array:
#
#   salt (32 bytes), encrypted local key (288 bytes), encrypted accounts info or map, trailer
#
# Only 7.3.0 and later write the trailer. The key in front of it is then encrypted without a passcode,
# or null if the app lock is on. The trailer is the magic 0x4b443200, the format version, the committed
# generation, the number of wraps and the wraps. A wrap is the KDF (1 Argon2id, 2 scrypt), the
# generation, memory, time, parallelism, the salt, and the local key encrypted with the passcode. The
# wrap of the committed generation is in use. A second one is there after an interrupted change of the
# passcode.
#

import hashlib
import os
import struct
import sys

from typing import List, NamedTuple, Tuple

# pycryptodome is only needed to see that no passcode is set in a file from before 7.3.0. Debian and
# Ubuntu install it under the name Cryptodome.

try:
  from Crypto.Cipher import AES
except ImportError:
  try:
    from Cryptodome.Cipher import AES
  except ImportError:
    AES = None

SIGNATURE = "$telegram$"

MAGIC = b"TDF$"

# no more of a file than this is read into memory

FILE_MAX = 16 * 1024 * 1024

MD5_LEN  = 16
SALT_LEN = 32
KEY_LEN  = 288

# 2.1.14, the first public version with key_datas

VERSION_KEY_DATAS = 2001014

NULL_LEN = 0xffffffff

TRAILER_MAGIC  = 0x4b443200
TRAILER_FORMAT = 2
WRAPS_MAX      = 2

KDF_ARGON2ID = 1
KDF_SCRYPT   = 2

# the limits of hash-mode 51900

ARGON2_T_MAX = 0xffff
ARGON2_M_MAX = 4194304
ARGON2_P_MAX = 32


class Refused(Exception):
  pass


class Wrap(NamedTuple):
  kdf: int
  generation: int
  memory: int
  time: int
  parallelism: int
  salt: bytes
  key: bytes


class Reader:
  def __init__(self, data: bytes, short: str) -> None:
    self.data = data
    self.pos  = 0

    # what a read past the end means

    self.short = short

  def left(self) -> int:
    left = len(self.data) - self.pos

    return left

  def take(self, length: int) -> bytes:
    if self.left() < length:
      raise Refused(self.short)

    out = self.data[self.pos:self.pos + length]

    self.pos += length

    return out

  def u32(self) -> int:
    value = struct.unpack(">I", self.take(4))[0]

    return value

  def array(self) -> bytes:
    length = self.u32()

    if length == NULL_LEN: return b""

    out = self.take(length)

    return out


def xor(a: bytes, b: bytes) -> bytes:
  out = bytes(x ^ y for x, y in zip(a, b))

  return out


def opens(auth_key: bytes, key: bytes) -> bool:
  # The key starts with the first 16 bytes of the SHA1 of its plaintext. The rest is the plaintext in
  # AES-256-IGE.

  msg_key = key[0:16]

  a = hashlib.sha1(msg_key + auth_key[8:40]).digest()
  b = hashlib.sha1(auth_key[40:56] + msg_key + auth_key[56:72]).digest()
  c = hashlib.sha1(auth_key[72:104] + msg_key).digest()
  d = hashlib.sha1(msg_key + auth_key[104:136]).digest()

  ecb = AES.new(a[0:8] + b[8:20] + c[4:16], AES.MODE_ECB)

  ct_prev = a[8:20] + b[0:4]
  pt_prev = b[4:8] + c[16:20] + d[0:8]

  pt = b""

  for i in range(16, len(key), 16):
    ct = key[i:i + 16]

    pt_prev = xor(ecb.decrypt(xor(ct, pt_prev)), ct_prev)
    ct_prev = ct

    pt += pt_prev

  out = (hashlib.sha1(pt).digest()[0:16] == msg_key)

  return out


def old_line(is_key_datas: bool, salt: bytes, key: bytes, notes: List[str]) -> str:
  if len(key) != KEY_LEN:
    raise Refused("a key of %d bytes, expected %d" % (len(key), KEY_LEN))

  # If no passcode is set, the auth key is made of the empty one, with 1 iteration instead of 100000
  # or with 4 instead of 4000

  if is_key_datas == True:
    mode = 24500

    line = "%s2*100000*%s*%s" % (SIGNATURE, salt.hex(), key.hex())

    auth_key = hashlib.pbkdf2_hmac("sha512", hashlib.sha512(salt + salt).digest(), salt, 1, 136)
  else:
    mode = 22600

    line = "%s1*4000*%s*%s" % (SIGNATURE, salt.hex(), key.hex())

    auth_key = hashlib.pbkdf2_hmac("sha1", b"", salt, 4, 136)

  if AES is None:
    notes.append("not checked if a passcode is set at all, this needs pycryptodome (pip package pycryptodome, or python3-pycryptodome of Debian and Ubuntu)")
  elif opens(auth_key, key) == True:
    raise Refused("no passcode is set")

  notes.append("use -m %d" % mode)

  return line


def read_wraps(trailer: Reader) -> Tuple[int, List[Wrap]]:
  if trailer.u32() != TRAILER_MAGIC:
    raise Refused("unknown data after the accounts info, not a key_datas format this tool can read")

  version = trailer.u32()

  if version > TRAILER_FORMAT:
    raise Refused("key_datas format %d, this tool can only read up to format %d" % (version, TRAILER_FORMAT))

  committed = trailer.u32()

  count = trailer.u32()

  if count > WRAPS_MAX:
    raise Refused("%d passcode entries, at most %d are possible, the file is damaged" % (count, WRAPS_MAX))

  wraps = []

  for _ in range(count):
    kdf, generation, memory, time, parallelism = (trailer.u32() for _ in range(5))

    salt = trailer.array()
    key  = trailer.array()

    wraps.append(Wrap(kdf, generation, memory, time, parallelism, salt, key))

  return committed, wraps


def wrap_line(wrap: Wrap) -> str:
  if wrap.kdf == KDF_SCRYPT:
    raise Refused("the passcode is protected with scrypt (N %d, r %d, p %d) instead of Argon2id, no hash-mode supports that" % (wrap.memory, wrap.time, wrap.parallelism))

  if wrap.kdf != KDF_ARGON2ID:
    raise Refused("the passcode is protected with an unknown KDF (%d)" % wrap.kdf)

  if (len(wrap.salt) != SALT_LEN) or (len(wrap.key) != KEY_LEN):
    raise Refused("a salt of %d and a key of %d bytes, expected %d and %d" % (len(wrap.salt), len(wrap.key), SALT_LEN, KEY_LEN))

  t = wrap.time
  m = wrap.memory
  p = wrap.parallelism

  if (t < 1) or (t > ARGON2_T_MAX) or (p < 1) or (p > ARGON2_P_MAX) or (m < (8 * p)) or (m > ARGON2_M_MAX):
    raise Refused("Argon2id with t %d, m %d and p %d is outside of the limits of hash-mode 51900" % (t, m, p))

  line = "%s3*%d*%d*%d*%s*%s" % (SIGNATURE, t, m, p, wrap.salt.hex(), wrap.key.hex())

  return line


def new_lines(open_key: bytes, trailer: Reader, notes: List[str]) -> List[str]:
  committed, wraps = read_wraps(trailer)

  if len(wraps) == 0:
    raise Refused("no passcode is set")

  used = [w for w in wraps if w.generation == committed]
  left = [w for w in wraps if w.generation != committed]

  # the key in front of the trailer opens without a passcode

  if len(open_key) > 0:
    if len(used) > 0:
      notes.append("the app lock is off, Telegram Desktop starts without the passcode")
    else:
      notes.append("no passcode is set")

  lines = []

  for wrap in used + left:
    try:
      lines.append(wrap_line(wrap))
    except Refused as e:
      what = "" if wrap.generation == committed else "an entry is left over from an interrupted change of the passcode: "

      notes.append(what + str(e))

      continue

    if wrap.generation != committed:
      notes.append("hash %d is left over from an interrupted change of the passcode. Telegram Desktop does not accept that passcode, but it opens the same local key" % len(lines))

  if len(lines) > 0: notes.append("use -m 51900")

  return lines


def extract(name: str, notes: List[str]) -> List[str]:
  with open(name, "rb") as f:
    data = f.read(FILE_MAX + 1)

  if data[0:4] != MAGIC:
    raise Refused("neither key_datas nor a map file of Telegram Desktop, those start with TDF$")

  if len(data) > FILE_MAX:
    raise Refused("too large for key_datas or a map file")

  damaged = "the data ends too early"

  if len(data) < (8 + MD5_LEN):
    raise Refused(damaged)

  version = struct.unpack("<I", data[4:8])[0]

  body = data[8:-MD5_LEN]

  short = "a file of Telegram Desktop, but neither key_datas nor a map file"

  if hashlib.md5(body + struct.pack("<I", len(body)) + data[4:8] + MAGIC).digest() != data[-MD5_LEN:]:
    notes.append("the MD5 does not match, the file is damaged and a hash from it may be wrong")

    short = damaged

  reader = Reader(body, short)

  salt = reader.array()
  key  = reader.array()

  if (len(salt) == 0) and (len(key) == 0):
    raise Refused("a map file of Telegram Desktop 2.1.14 or later has no hash of the passcode, use the file key_datas in the folder tdata")

  if len(salt) != SALT_LEN:
    raise Refused(short)

  # the accounts info of key_datas or the map, both are encrypted with the local key

  reader.array()

  if reader.left() > 0:
    lines = new_lines(key, Reader(reader.array(), damaged), notes)
  else:
    # the closed alpha 2.1.13.1 already wrote key_datas, but with the version number of 2.1.13

    is_key_datas = (version >= VERSION_KEY_DATAS) or (os.path.basename(name).startswith("key_") == True)

    lines = [old_line(is_key_datas, salt, key, notes)]

  return lines


def usage() -> None:
  sys.stderr.write("usage: %s [--help] [--] FILE ...\n" % sys.argv[0])
  sys.stderr.write("\n")
  sys.stderr.write("FILE is the file key_datas in the folder tdata of Telegram Desktop. Versions before 2.1.14 have\n")
  sys.stderr.write("map0, map1 or maps in the folder tdata/D877F783D5D3EF8C instead.\n")
  sys.stderr.write("\n")
  sys.stderr.write("The folder tdata is in\n")
  sys.stderr.write("\n")
  sys.stderr.write("  Windows  %APPDATA%\\Telegram Desktop, or next to Telegram.exe\n")
  sys.stderr.write("  Linux    ~/.local/share/TelegramDesktop, or ~/.TelegramDesktop of an old installation\n")
  sys.stderr.write("  macOS    ~/Library/Application Support/Telegram Desktop\n")


def main() -> int:
  argv = sys.argv[1:]

  args = []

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

  for name in args:
    lines = []
    notes = []

    try:
      lines = extract(name, notes)
    except OSError as e:
      notes.append("cannot read: %s" % e.strerror)
    except Refused as e:
      notes.append(str(e))

    for note in notes: sys.stderr.write("%s: %s\n" % (name, note))

    for line in lines: sys.stdout.write("%s\n" % line)

    if len(lines) == 0: rc = 1

  return rc


if __name__ == "__main__":
  sys.exit(main())
