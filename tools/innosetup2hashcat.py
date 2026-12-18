#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 48800 from a password-protected installer built with Inno Setup
# 6.4 or later.
#
# Setup.exe carries a SetupLdr offset table in its resources, which gives the offset of the
# setup-0 data. setup-0 starts with a 64 byte ID such as "Inno Setup Setup Data (6.5.0)".
# From 6.5.0 on the ID is followed by a CRC32 and a plain TSetupEncryptionHeader: the
# EncryptionUse byte, the 16 byte PBKDF2 salt, the iteration count, the 24 byte base nonce and
# the 32 bit PasswordTest. In 6.4.x the same fields sit inside the LZMA compressed TSetupHeader,
# after its strings. A setup-0.bin file, as UseSetupLdr=no writes it, is read as well.
#
# Hash format: $innosetup$*iterations*salt*nonce*passwordtest, the last three in hex.
#

import lzma
import struct
import sys
import zlib

from typing import BinaryIO, Optional, Tuple

SIGNATURE = "$innosetup$*"

SETUP_ID_PREFIX = b"Inno Setup Setup Data ("

TABLE_ID     = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a"
TABLE_PREFIX = b"rDlPtS"

# the offset table is a resource of the SetupLdr stub at the start of the file

SCAN_LEN = 16 * 1024 * 1024

ENC_HEADER_LEN = 49

# 6.4.x: TSetupHeader strings (String, then 4 AnsiString), by SetupID version

HEADER_STRINGS_64 = {(6, 4, 0, 1): 32, (6, 4, 2): 33, (6, 4, 3): 33}

# 7.0.0-preview-2 and preview-3 both write this ID. Preview-3 has a PBKDF2 whose result is the
# standard one XORed with the first HMAC block U1, so its PasswordTest never matches this mode.
# Preview-2 and 7.0.1 on derive the standard key.

PREVIEW_ID_70 = (7, 0, 0, 1)

PREVIEW_HELP_70 = ("note: setup ID 7.0.0.1 is written by Inno Setup 7.0.0-preview-2 and preview-3. A preview-3 "
                   "installer uses a non-standard PBKDF2 (the standard result XORed with U1) that this mode does not "
                   "crack. The line is printed because preview-2 installers derive the standard key.")

# the strings hold the license and info texts and the compiled [Code], which can be large

DECOMP_MAX = 256 * 1024 * 1024

PRE64_HELP = ("Inno Setup before 6.4 checks the password with SHA1('PasswordCheckHash' || salt || password), "
              "with an 8 byte salt from the compressed setup header. The password is UTF-16LE in Unicode builds "
              "(all of 6.x and 5.x with '(u)' in the setup ID), which is hash-mode 140, sha1($salt.utf16le($pass)), "
              "and in the ANSI code page in the older ANSI builds, which is hash-mode 120. Give the salt "
              "'PasswordCheckHash' followed by the 8 salt bytes in hex and use --hex-salt. Versions before 5.3.9 "
              "use MD5 or CRC32 instead. This tool does not read those headers.")


def u32(data: bytes, pos: int) -> int:
  return struct.unpack_from("<I", data, pos)[0]


def find_setup0(f: BinaryIO) -> Tuple[Optional[int], Optional[str]]:
  f.seek(0)

  head = f.read(SCAN_LEN)

  if head.startswith(SETUP_ID_PREFIX):
    return 0, None

  # SetupLdr compares the ID against a copy in its code, so only the copy with a valid CRC counts

  pos = 0

  while True:
    i = head.find(TABLE_ID, pos)

    if i < 0:
      break

    t = head[i:i + 64]

    pos = i + 1

    if len(t) < 44:
      continue

    version = u32(t, 12)

    if (version == 1) and (zlib.crc32(t[:40]) == u32(t, 40)):
      return u32(t, 32), None

    if (version == 2) and (len(t) == 64) and (zlib.crc32(t[:60]) == u32(t, 60)):
      return struct.unpack_from("<q", t, 40)[0], None

  if head.find(TABLE_PREFIX) >= 0:
    return None, "no SetupLdr offset table with a valid CRC, a damaged file or an installer older than Inno Setup 5"

  return None, "not an Inno Setup installer (no SetupLdr offset table and no setup-0 data)"


def parse_version(setup_id: bytes) -> Optional[Tuple[int, ...]]:
  end = setup_id.find(b")", len(SETUP_ID_PREFIX))

  if end < 0:
    return None

  parts = setup_id[len(SETUP_ID_PREFIX):end].split(b".")

  version = []

  for p in parts:
    if p.isdigit() == False:
      return None

    version.append(int(p))

  return tuple(version)


def make_line(iterations: int, salt: bytes, nonce: bytes, test: bytes) -> str:
  line = "%s%d*%s*%s*%s" % (SIGNATURE, iterations, salt.hex(), nonce.hex(), test.hex())

  return line


class BlockReader:
  # TCompressedBlockReader of 6.4.x: a CRC, the stored size as a LongWord and a Compressed
  # Boolean, then chunks of a CRC and up to 4096 bytes. The stream inside is LZMA1 with a 5 byte
  # properties header.

  def __init__(self, f: BinaryIO):
    self.f   = f
    self.out = bytearray()
    self.err = None

    self.dec = None

    self.compressed = False
    self.started    = False

    hdr = f.read(9)

    if len(hdr) < 9:
      self.err = "setup-0 is cut short"

      self.left = 0

      return

    if zlib.crc32(hdr[4:9]) != u32(hdr, 0):
      self.err = "the compressed setup header has a bad CRC"

      self.left = 0

      return

    self.left = u32(hdr, 4)

    self.compressed = (hdr[8] != 0)

  def chunk(self) -> bytes:
    if self.left < 5:
      self.left = 0

      return b""

    n = min(4096, self.left - 4)

    data = self.f.read(4 + n)

    if len(data) < (4 + n):
      self.err = "setup-0 is cut short"

      self.left = 0

      return b""

    if zlib.crc32(data[4:]) != u32(data, 0):
      self.err = "a chunk of the compressed setup header has a bad CRC"

      self.left = 0

      return b""

    self.left -= 4 + n

    return data[4:]

  def more(self) -> bool:
    if (self.err is None) == False:
      return False

    if self.left == 0:
      return False

    if len(self.out) > DECOMP_MAX:
      self.err = "the setup header is larger than this tool reads"

      return False

    data = self.chunk()

    if len(data) == 0:
      return False

    if self.compressed == False:
      self.out += data

      return True

    if self.started == False:
      if len(data) < 5:
        self.err = "the compressed setup header is too short"

        return False

      props = data[0]

      if props >= 225:
        self.err = "the setup header is not LZMA compressed as expected"

        return False

      lc = (props // 1) % 9
      lp = (props // 9) % 5

      # the compiler writes lc=3, lp=0 and pb=2. liblzma takes lc + lp up to 4

      if (lc + lp) > 4:
        self.err = "the setup header is not LZMA compressed as expected"

        return False

      dict_size = max(u32(data, 1), 4096)

      filters = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": lc, "lp": lp, "pb": props // 45}]

      try:
        self.dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters)
      except lzma.LZMAError:
        self.err = "the setup header is not LZMA compressed as expected"

        return False

      self.started = True

      data = data[5:]

    # an end marker before the header strings are complete leaves more chunks than data

    if self.dec.eof == True:
      self.err = "the setup header ends early"

      return False

    try:
      self.out += self.dec.decompress(data, DECOMP_MAX + 1 - len(self.out))
    except (lzma.LZMAError, EOFError):
      self.err = "the compressed setup header does not decompress"

      return False

    return True

  def need(self, n: int) -> bool:
    while len(self.out) < n:
      if self.more() == False:
        return False

    return True


def extract64(f: BinaryIO, version: Tuple[int, ...]) -> Tuple[Optional[str], Optional[str]]:
  if (version in HEADER_STRINGS_64) == False:
    return None, "Inno Setup %s, a 6.4 setup header layout this tool does not know" % ".".join(str(v) for v in version)

  r = BlockReader(f)

  if (r.err is None) == False:
    return None, r.err

  pos = 0

  for _ in range(HEADER_STRINGS_64[version] + 4):
    if r.need(pos + 4) == False:
      return None, "the setup header ends early" if (r.err is None) else r.err

    pos += 4 + u32(r.out, pos)

  # entry counts, MinVersion, OnlyBelowVersion, WizardStyle, WizardSizePercentX and Y,
  # WizardImageAlphaFormat, then PasswordTest, the salt, the iterations and the nonce. Options
  # is 77 bytes after PasswordTest.

  pos += 64 + 20 + 1 + 8 + 1

  if r.need(pos + 77 + 6) == False:
    return None, "the setup header ends early" if (r.err is None) else r.err

  data = r.out

  test       = data[pos + 0:pos + 4]
  salt       = data[pos + 4:pos + 20]
  iterations = struct.unpack_from("<i", data, pos + 20)[0]
  nonce      = data[pos + 24:pos + 48]

  options = data[pos + 77:pos + 83]

  # shPassword is option 6

  if ((options[0] >> 6) & 1) == 0:
    return None, "the installer has no password"

  if iterations < 1:
    return None, "the setup header holds %d PBKDF2 iterations, it is damaged or not the expected layout" % iterations

  return make_line(iterations, salt, nonce, test), None


def extract65(f: BinaryIO) -> Tuple[Optional[str], Optional[str]]:
  data = f.read(4 + ENC_HEADER_LEN)

  if len(data) < (4 + ENC_HEADER_LEN):
    return None, "setup-0 is cut short"

  hdr = data[4:]

  if zlib.crc32(hdr) != u32(data, 0):
    return None, "the encryption header has a bad CRC, the file is damaged or uses a layout this tool does not know"

  use = hdr[0]

  if use > 2:
    return None, "unknown EncryptionUse value %d" % use

  salt       = hdr[1:17]
  iterations = struct.unpack_from("<i", hdr, 17)[0]
  nonce      = hdr[21:45]
  test       = hdr[45:49]

  # the compiler fills salt and nonce with random bytes only when a password is set

  if (salt == bytes(16)) and (nonce == bytes(24)):
    return None, "the installer has no password"

  if iterations < 1:
    return None, "the encryption header holds %d PBKDF2 iterations" % iterations

  return make_line(iterations, salt, nonce, test), None


def extract(path: str) -> Tuple[Optional[str], Optional[str]]:
  try:
    with open(path, "rb") as f:
      offset, err = find_setup0(f)

      if offset is None:
        return None, err

      f.seek(offset)

      setup_id = f.read(64)

      if setup_id.startswith(SETUP_ID_PREFIX) == False:
        return None, "no setup-0 data where the offset table points"

      version = parse_version(setup_id)

      if version is None:
        return None, "cannot read the version in the setup ID"

      if version >= (6, 5, 0):
        line, err = extract65(f)

        if ((line is None) == False) and (version == PREVIEW_ID_70):
          sys.stderr.write("%s: %s\n" % (path, PREVIEW_HELP_70))

        return line, err

      if version >= (6, 4, 0):
        return extract64(f, version)

      return None, "Inno Setup %s, older than 6.4, which this mode does not cover. %s" % (".".join(str(v) for v in version), PRE64_HELP)
  except OSError as e:
    return None, "cannot read: %s" % e.strerror
  except ValueError:
    return None, "the offset table points outside the file"


def main() -> int:
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s setup.exe [setup.exe ...]\n" % sys.argv[0])

    return 1

  rc = 0

  for path in sys.argv[1:]:
    line, err = extract(path)

    if line is None:
      sys.stderr.write("%s: %s\n" % (path, err))

      rc = 1

      continue

    sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
