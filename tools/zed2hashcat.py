#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the password check of every password user of a Prim'X Zed! container (.zed), for modes
# 50700 (SHA1) and 50800 (SHA256).
#
# The format is described at https://www.beuc.net/zed/. A container is an OLE compound file. Its
# metadata stream, whose name starts with byte 5, holds the property _ctlfile:
#
#   delimiter (16), version (2), IV (16), ciphertext, length (4), delimiter (16), "ZoneCentral (R)\0"
#
# The ciphertext is AES-128-CBC under a fixed key that is the same for every container. It hides a
# list of type, length, value items, among them one entry per user. The entry of a password user
# has the salt, the iteration count and the 8 byte check of the PKCS#12 KDF (RFC 7292 Appendix B).
#
# Hash format, the same as the one of JtR:
#
#   $zed$version$hash_function$iterations$salt_hex$check_hex
#
# Hash function 21 is SHA1 and 22 is SHA256. Other values are refused. 43 is not a PKCS#12 KDF at
# all but PBKDF2-HMAC-SHA512.
#
# Needs pycryptodome.
#

import struct
import sys

from typing import BinaryIO, Dict, List, Optional, Tuple

# Debian and Ubuntu install pycryptodome under the name Cryptodome

try:
  from Crypto.Cipher import AES
except ImportError:
  try:
    from Cryptodome.Cipher import AES
  except ImportError:
    sys.stderr.write("%s needs pycryptodome: the pip package pycryptodome, or the package python3-pycryptodome of Debian and Ubuntu\n" % sys.argv[0])
    sys.exit(1)

SIGNATURE = "$zed$"

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

# sector numbers from here on are markers, not sectors

OLE_MAXREGSECT = 0xfffffffa

# STREAM_MAX also bounds all property streams of one file together

STREAM_MAX = 64 * 1024 * 1024
DIR_MAX    = 256 * 1024 * 1024

MINI_CUTOFF = 4096

DELIMITER  = bytes.fromhex("0765921a2a0774534752073361719300")
TRAILER    = DELIMITER + b"ZoneCentral (R)\x00"
STATIC_KEY = bytes.fromhex("37f13cf81c780af26b6a52654f794aef")

VERSIONS = {b"\x01\x00": 1, b"\x02\x00": 2}

TAG_ACCESSLIST   = 0x80140600
TAG_PASSWORDUSER = 0x80610600
TAG_RSAUSER      = 0x80620600
TAG_LOGIN        = 0x80710400
TAG_HASHFUNC     = 0x80780200
TAG_PBA_CHECK    = 0x80790500
TAG_PBA_SALT     = 0x807a0500
TAG_PBA_ITER     = 0x807b0200

MODES = {21: 50700, 22: 50800}

ITER_MAX = 999999999


class Refused(Exception):
  pass


def printable(text: str) -> str:
  out = "".join(c if c.isprintable() else "?" for c in text)

  return out


def warn(name: str, text: str) -> None:
  sys.stderr.write("%s: %s\n" % (printable(name), text))


class CompoundFile:
  # the few parts of MS-CFB that reading a stream by its name needs

  def __init__(self, f: BinaryIO) -> None:
    if f.seekable() == False: raise Refused("cannot read from a pipe or another input without seek, save it to a file first")

    self.f = f

    head = f.read(512)

    if head[0:8] != OLE_MAGIC:
      raise Refused("not an OLE compound file, so not a Zed! container")

    if len(head) < 512:
      raise Refused("the OLE header is cut short")

    self.size = f.seek(0, 2)

    shift, mini_shift = struct.unpack_from("<HH", head, 30)

    mini_cutoff, self.minifat_start = struct.unpack_from("<II", head, 56)

    if ((shift in (9, 12)) == False) or (mini_shift != 6) or (mini_cutoff != MINI_CUTOFF):
      raise Refused("damaged OLE header, impossible sector size")

    self.ssize = 1 << shift

    self.dir_start, = struct.unpack_from("<I", head, 48)

    self.fat_sectors = self.read_difat(head)

    self.fat_cache = {}  # type: Dict[int, Tuple[int, ...]]

    self.root = None  # type: Optional[Tuple[int, int]]

    self.mini_chain = []  # type: List[int]
    self.minifat    = b""

    # bytes of all sectors visited, streams that share a chain count again

    self.visited = 0

  def sector(self, n: int) -> bytes:
    off = (n + 1) * self.ssize

    if (n >= OLE_MAXREGSECT) or (off >= self.size):
      raise Refused("the OLE file is cut short or damaged")

    self.f.seek(off)

    return self.f.read(self.ssize).ljust(self.ssize, b"\x00")

  def read_difat(self, head: bytes) -> List[int]:
    out = list(struct.unpack_from("<109I", head, 76))

    nxt, = struct.unpack_from("<I", head, 68)

    seen = set()

    while nxt < OLE_MAXREGSECT:
      if nxt in seen: raise Refused("damaged OLE file, the sector table runs in a circle")

      seen.add(nxt)

      words = struct.unpack("<%dI" % (self.ssize // 4), self.sector(nxt))

      out += words[0:-1]

      nxt = words[-1]

    return out

  def next_sector(self, n: int) -> int:
    per = self.ssize // 4

    idx = n // per

    if idx >= len(self.fat_sectors): raise Refused("the OLE file is cut short or damaged")

    if (idx in self.fat_cache) == False:
      self.fat_cache[idx] = struct.unpack("<%dI" % per, self.sector(self.fat_sectors[idx]))

    return self.fat_cache[idx][n % per]

  def chain(self, start: int, limit: int) -> List[int]:
    # the sectors of a chain, no more than limit bytes need

    out  = []
    seen = set()

    n = start

    while (n < OLE_MAXREGSECT) and ((len(out) * self.ssize) < limit):
      if n in seen: raise Refused("damaged OLE file, a stream runs in a circle")

      seen.add(n)
      out.append(n)

      self.visited += self.ssize

      n = self.next_sector(n)

    return out

  def read_chain(self, start: int, limit: int) -> bytes:
    data = b"".join(self.sector(n) for n in self.chain(start, limit))

    return data[0:limit]

  def load_mini(self) -> None:
    # small streams sit in 64 byte pieces inside the stream of the root entry

    if self.root is None: return

    try:
      self.mini_chain = self.chain(self.root[0], self.root[1])
      self.minifat    = self.read_chain(self.minifat_start, STREAM_MAX)
    except Refused:
      # read_mini () refuses every small stream then, a large one may still be fine

      self.minifat = b""

  def read_mini(self, start: int, size: int) -> bytes:
    out  = []
    seen = set()

    n = start

    while (n < OLE_MAXREGSECT) and ((len(out) * 64) < size):
      if n in seen: raise Refused("damaged OLE file, a stream runs in a circle")

      seen.add(n)

      self.visited += self.ssize

      idx = (n * 64) // self.ssize
      off = (n * 64) % self.ssize

      if (idx >= len(self.mini_chain)) or (((n * 4) + 4) > len(self.minifat)):
        raise Refused("the OLE file is cut short or damaged")

      out.append(self.sector(self.mini_chain[idx])[off:off + 64])

      n, = struct.unpack_from("<I", self.minifat, n * 4)

    return b"".join(out)[0:size]

  def property_streams(self) -> List[Tuple[int, int]]:
    # start and size of every stream whose name starts with byte 5, the mark of a property set

    data = self.read_chain(self.dir_start, DIR_MAX)

    out = []

    for off in range(0, len(data) - 127, 128):
      kind = data[off + 66]

      start, size = struct.unpack_from("<IQ", data, off + 116)

      # the upper half is not defined for 512 byte sectors

      if self.ssize == 512: size &= 0xffffffff

      if (kind == 5) and (self.root is None): self.root = (start, size)

      if (kind == 2) and (data[off:off + 2] == b"\x05\x00"): out.append((start, size))

    # several entries can name the same stream

    out = list(dict.fromkeys(out))

    if any(size < MINI_CUTOFF for _, size in out): self.load_mini()

    self.visited = 0

    return out

  def read_stream(self, start: int, size: int) -> bytes:
    if size > STREAM_MAX: raise Refused("the metadata stream is larger than %d bytes" % STREAM_MAX)

    if size < MINI_CUTOFF:
      data = self.read_mini(start, size)
    else:
      data = self.read_chain(start, size)

    return data


def find_ctlfile(stream: bytes) -> Optional[bytes]:
  pos = stream.find(DELIMITER)

  if pos == -1: return None

  end = stream.find(TRAILER, pos + 16)

  if end == -1: raise Refused("the _ctlfile property is cut short")

  return stream[pos:end]


def deobfuscate(iv: bytes, ct: bytes) -> bytes:
  full = len(ct) - (len(ct) % 16)

  plain = AES.new(STATIC_KEY, AES.MODE_CBC, iv).decrypt(ct[0:full])

  # a partial last block is XORed with the encryption of the ciphertext block in front of it

  last = ct[full:]

  if len(last) > 0:
    prev = (iv + ct[0:full])[-16:]

    pad = AES.new(STATIC_KEY, AES.MODE_ECB).encrypt(prev)

    plain += bytes(a ^ b for a, b in zip(last, pad))

  return plain


def parse_tlv(data: bytes) -> Tuple[List[Tuple[int, bytes]], str]:
  # returns the items in front of any damage, and what the damage is

  out = []

  pos = 0

  while pos < len(data):
    if (len(data) - pos) < 8: return (out, "an item header is cut short")

    tag, size = struct.unpack_from(">II", data, pos)

    pos += 8

    if size > (len(data) - pos):
      # the users in front of the cut are still whole

      if tag == TAG_ACCESSLIST: out.append((tag, data[pos:]))

      return (out, "item %08x is longer than its container" % tag)

    out.append((tag, data[pos:pos + size]))

    pos += size

  return (out, "")


def find_item(items: List[Tuple[int, bytes]], tag: int, size: int, what: str) -> bytes:
  for t, value in items:
    if t != tag: continue

    if len(value) != size: raise Refused("its %s is %d bytes, not %d" % (what, len(value), size))

    return value

  raise Refused("it has no %s" % what)


def login_name(items: List[Tuple[int, bytes]]) -> str:
  for t, value in items:
    if t != TAG_LOGIN: continue

    name = value.decode("utf-16-le", errors="replace").rstrip("\x00")

    return printable(name)

  return ""


def user_line(items: List[Tuple[int, bytes]], version: int) -> Tuple[str, int]:
  func, = struct.unpack(">I", find_item(items, TAG_HASHFUNC, 4, "hash function"))

  if func == 43:
    raise Refused("hash function 43 is PBKDF2-HMAC-SHA512 and not the PKCS#12 KDF of modes 50700 and 50800")

  if (func in MODES) == False:
    raise Refused("hash function %d is not supported, only 21 (SHA1) and 22 (SHA256)" % func)

  iterations, = struct.unpack(">I", find_item(items, TAG_PBA_ITER, 4, "iteration count"))

  if (iterations < 1) or (iterations > ITER_MAX):
    raise Refused("an iteration count of %d is out of range" % iterations)

  salt  = find_item(items, TAG_PBA_SALT, 8, "salt")
  check = find_item(items, TAG_PBA_CHECK, 8, "password check")

  line = "%s%d$%d$%d$%s$%s" % (SIGNATURE, version, func, iterations, salt.hex(), check.hex())

  return (line, MODES[func])


def extract_ctlfile(blob: bytes, name: str) -> Tuple[List[str], bool]:
  # blob: delimiter, version, IV, ciphertext and the length of all that. Returns the lines, and
  # whether every item could be read.

  if len(blob) < (16 + 2 + 16 + 8 + 4): raise Refused("the _ctlfile property is too short")

  version = VERSIONS.get(blob[16:18])

  if version is None: raise Refused("_ctlfile version %s is not supported, only 0100 and 0200" % blob[16:18].hex())

  items, damage = parse_tlv(deobfuscate(blob[18:34], blob[34:-4]))

  users = []

  for tag, value in items:
    if tag != TAG_ACCESSLIST: continue

    entries, bad = parse_tlv(value)

    users += entries

    if bad != "": damage = bad

  if damage != "":
    if len(users) == 0: raise Refused("damaged _ctlfile, %s" % damage)

    warn(name, "damaged _ctlfile, %s. Users may be missing" % damage)

  complete = (damage == "")

  # a dict, because it keeps the order and drops equal lines

  lines = {}  # type: Dict[str, int]

  for tag, value in users:
    if (tag in (TAG_PASSWORDUSER, TAG_RSAUSER)) == False: continue

    fields, bad = parse_tlv(value)

    user = login_name(fields)

    try:
      if bad != "":
        complete = False

        raise Refused("damaged entry, %s" % bad)

      if tag == TAG_RSAUSER: raise Refused("opens with an RSA key (certificate, smartcard or .zaf access file), and this tool does not read access files")

      line, mode = user_line(fields, version)
    except Refused as e:
      warn(name, "user \"%s\" skipped: %s" % (user, e))

      continue

    warn(name, "user \"%s\", mode %d" % (user, mode))

    lines[line] = mode

  if len(users) == 0: raise Refused("the container lists no users")

  if len(lines) == 0: raise Refused("no user with a password check that mode 50700 or 50800 can attack")

  return (list(lines), complete)


def extract(name: str) -> Tuple[List[str], bool]:
  with open(name, "rb") as f:
    ole = CompoundFile(f)

    damage = None

    for start, size in ole.property_streams():
      if ole.visited > STREAM_MAX: raise Refused("no _ctlfile property in the first %d bytes of its property streams" % STREAM_MAX)

      try:
        blob = find_ctlfile(ole.read_stream(start, size))
      except Refused as e:
        damage = e

        continue

      if blob is None: continue

      return extract_ctlfile(blob, name)

    if damage is not None: raise damage

  raise Refused("an OLE compound file without a _ctlfile property, so not a Zed! container")


def usage() -> None:
  sys.stderr.write("usage: %s [--help] [--] container.zed ...\n" % sys.argv[0])
  sys.stderr.write("\n")
  sys.stderr.write("Prints one hash per password user of a Prim'X Zed! container. The name of each user and\n")
  sys.stderr.write("the hash-mode go to stderr: 50700 for SHA1, 50800 for SHA256. Any one user's password\n")
  sys.stderr.write("opens the container.\n")
  sys.stderr.write("\n")
  sys.stderr.write("Only the hash functions 21 (SHA1) and 22 (SHA256) are supported. A user who opens with an\n")
  sys.stderr.write("RSA key (certificate, smartcard or .zaf access file) is skipped, because this tool does\n")
  sys.stderr.write("not read access files.\n")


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

    if arg.startswith("-") and (arg != "-"):
      usage()

      return 1

    args.append(arg)

  if len(args) == 0:
    usage()

    return 1

  rc = 0

  for name in args:
    try:
      lines, complete = extract(name)
    except OSError as e:
      warn(name, "cannot read: %s" % (e.strerror if e.strerror is not None else e))

      rc = 1

      continue
    except Refused as e:
      warn(name, str(e))

      rc = 1

      continue

    if complete == False: rc = 1

    for line in lines:
      sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
