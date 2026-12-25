#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash of a Home Assistant backup password from a backup written with SecureTar v3,
# for mode 50600.
#
# A backup is an uncompressed tar with backup.json and one inner tar per part (homeassistant.tar.gz,
# an archive per app or folder). In a protected backup every inner tar is a SecureTar file. A v3
# file starts with a 136 byte header:
#
#   "SecureTar", version byte 3, 6 zero bytes, plaintext size (8), 8 reserved bytes,
#   root salt (16), validation salt (16), validation key (32), derivation salt (16),
#   secretstream header (24)
#
# root key = Argon2id (password, root salt, t 8, 16384 KiB, 1 lane, 32 bytes), the libsodium
# crypto_pwhash limits securetar uses. The validation key is BLAKE2b-256 keyed with the root key,
# with the validation salt and the personalization "SecureTarv3". All inner tars of one backup share
# the root salt, the validation salt and the validation key, so a backup gives one line.
#
# Hash format, in hex:
#
#   $securetar$*3*t*m_kib*p*root_salt*validation_salt*validation_key
#
# SecureTar v1 and v2 are refused. They encrypt with AES-128-CBC under a key of 100 rounds of
# SHA-256 over the password, and store nothing to check a password against.
#

import json
import struct
import sys
import tarfile

from typing import List, Optional, Tuple

SIGNATURE = "$securetar$"

MAGIC    = b"SecureTar"
GZIP     = b"\x1f\x8b\x08"
USTAR    = b"ustar"
RESERVED = b"\x00" * 6

HEADER_V3_LEN = 136

# libsodium crypto_pwhash: opslimit 8, memlimit 16 MiB, Argon2id always with one lane

ARGON2_T = 8
ARGON2_M = 16384
ARGON2_P = 1

# Enough for a tar header at offset 257 in an unencrypted inner tar. backup.json is a few KiB.

HEAD_READ  = 512
JSON_MAX   = 1024 * 1024
MEMBER_MAX = 100000

INNER_SUFFIXES = (".tar", ".tar.gz", ".tgz")

KIND_V3      = "v3"
KIND_V2      = "v2"
KIND_V1      = "v1"
KIND_PLAIN   = "plain"
KIND_CUT     = "cut"
KIND_UNKNOWN = "unknown"
KIND_BADRES  = "reserved"


class Refused(Exception):
  pass


def is_tar_header(head: bytes) -> bool:
  # an empty tar (a zero block) or a pre-POSIX tar without "ustar", told apart from ciphertext by
  # the header checksum

  if len(head) < 512: return False

  block = head[0:512]

  if block == bytes(512): return True

  field = block[148:156].replace(b"\x00", b" ").strip()

  if (len(field) == 0) or (len(field.strip(b"01234567")) > 0): return False

  want = int(field, 8)
  got  = sum(block[0:148]) + (8 * 32) + sum(block[156:512])

  out = (want == got)

  return out


def classify(head: bytes) -> Tuple[str, Optional[str]]:
  # returns the kind and, for v3, the hash line

  if head.startswith(GZIP):
    return (KIND_PLAIN, None)

  if (len(head) >= 262) and (head[257:262] == USTAR):
    return (KIND_PLAIN, None)

  # Below 16 bytes only a cut SecureTar header starts like the magic. Anything else that short is
  # too small to be encrypted, a SecureTar v1 file holds at least a 16 byte salt and one AES block.

  if len(head) < 16:
    if (len(head) > 0) and MAGIC.startswith(head[0:9]):
      return (KIND_CUT, None)

    return (KIND_PLAIN, None)

  if head[0:9] == MAGIC:
    if head[10:16] != RESERVED:
      return (KIND_BADRES, None)

    version = head[9]

    if version == 2:
      return (KIND_V2, None)

    if version != 3:
      return (KIND_UNKNOWN, None)

    if len(head) < HEADER_V3_LEN:
      return (KIND_CUT, None)

    root_salt = head[32:48]
    val_salt  = head[48:64]
    val_key   = head[64:96]

    line = "%s*3*%d*%d*%d*%s*%s*%s" % (SIGNATURE, ARGON2_T, ARGON2_M, ARGON2_P, root_salt.hex(), val_salt.hex(), val_key.hex())

    return (KIND_V3, line)

  if is_tar_header(head) == True:
    return (KIND_PLAIN, None)

  # SecureTar v1 has no header, the AES-CBC ciphertext starts at once after a 16 byte salt

  return (KIND_V1, None)


def refusal(kinds: List[str], protected: Optional[bool]) -> str:
  if KIND_V2 in kinds:
    return "SecureTar v2 (AES-128-CBC, key from 100 rounds of SHA-256), which has no password verifier. Mode 50600 needs SecureTar v3, see --help"

  if KIND_V1 in kinds:
    if protected == False:
      return "backup.json says the backup is not protected, and the inner tars are neither gzip nor tar"

    return "SecureTar v1 (no header, AES-128-CBC), which has no password verifier. Mode 50600 needs SecureTar v3, see --help"

  if KIND_UNKNOWN in kinds:
    return "a SecureTar version other than 2 or 3"

  if KIND_BADRES in kinds:
    return "the SecureTar header has nonzero reserved bytes, securetar refuses it as damaged"

  if KIND_CUT in kinds:
    return "the SecureTar header is cut short (a v3 header is %d bytes)" % HEADER_V3_LEN

  if KIND_PLAIN in kinds:
    if protected == True:
      return "backup.json says the backup is protected, but no inner tar is encrypted"

    return "the backup is not encrypted"

  return "no inner tar archive found, not a Home Assistant backup"


def tar_ends_cleanly(f, tf) -> bool:
  # tarfile stops without an error at a cut or invalid header past the first member. A complete
  # archive has a zero block where the iteration stopped.

  try:
    f.seek(tf.offset)

    block = f.read(512)
  except (OSError, ValueError, OverflowError):
    return False

  if len(block) < 512: return False

  if block != b"\x00" * 512: return False

  return True


def extract_bare(head: bytes) -> List[str]:
  # only called for a file that starts with the SecureTar magic

  kind, line = classify(head)

  if kind == KIND_V3:
    return [line]

  raise Refused(refusal([kind], None))


def extract_backup(f, name: str) -> List[str]:
  try:
    tf = tarfile.open(fileobj=f, mode="r:")
  except (tarfile.TarError, EOFError, OSError, ValueError, OverflowError, struct.error, UnicodeError):
    raise Refused("neither a tar archive nor a SecureTar file with a header (a SecureTar v1 file has none and cannot be checked)")

  lines = []
  kinds = []

  protected = None

  count = 0

  damaged = False

  try:
    for m in tf:
      count += 1

      if count > MEMBER_MAX:
        sys.stderr.write("%s: stopped after %d tar members\n" % (name, MEMBER_MAX))
        break

      if m.isreg() == False: continue

      base = m.name.rsplit("/", 1)[-1]

      if base in ("backup.json", "snapshot.json"):
        if m.size > JSON_MAX: continue

        try:
          meta = json.loads(tf.extractfile(m).read(JSON_MAX).decode("utf-8"))
        except (ValueError, RecursionError):
          continue

        if isinstance(meta, dict) == False: continue

        if isinstance(meta.get("protected"), bool): protected = meta["protected"]

        continue

      if base.endswith(INNER_SUFFIXES) == False: continue

      kind, line = classify(tf.extractfile(m).read(HEAD_READ))

      kinds.append(kind)

      if kind != KIND_V3: continue

      if line in lines: continue

      lines.append(line)
    else:
      if tar_ends_cleanly(f, tf) == False: damaged = True
  except (tarfile.TarError, EOFError, OSError, ValueError, OverflowError, struct.error, UnicodeError):
    damaged = True

  if damaged == True:
    sys.stderr.write("%s: the tar archive is cut short or damaged after %d members\n" % (name, count))

  if len(lines) == 0:
    if (damaged == True) and (len(kinds) == 0):
      raise Refused("no inner tar archive before the archive is cut short or damaged")

    raise Refused(refusal(kinds, protected))

  others = len([k for k in kinds if k != KIND_V3])

  if others > 0:
    sys.stderr.write("%s: %d inner tars are not SecureTar v3 or are damaged, skipped\n" % (name, others))

  if len(lines) > 1:
    sys.stderr.write("%s: %d different SecureTar v3 headers, one line each. All lines of one backup share the password\n" % (name, len(lines)))

  return lines


def extract(name: str) -> List[str]:
  with open(name, "rb") as f:
    head = f.read(HEAD_READ)

    if len(head) == 0:
      raise Refused("empty file")

    if head.startswith(MAGIC):
      return extract_bare(head)

    if head.startswith(GZIP):
      raise Refused("a gzip file. An outer Home Assistant backup is an uncompressed tar, and an inner one that is gzip is not encrypted")

    f.seek(0)

    lines = extract_backup(f, name)

  return lines


def usage() -> None:
  sys.stderr.write("usage: %s [--help] [--] backup.tar ...\n" % sys.argv[0])
  sys.stderr.write("\n")
  sys.stderr.write("backup.tar: a Home Assistant backup protected with a password, or one of its inner tars\n")
  sys.stderr.write("(homeassistant.tar.gz and the like) on its own. Only SecureTar v3 has a password verifier.\n")
  sys.stderr.write("The Supervisor writes it from its version 2026.03.1 on, for Home Assistant 2026.3 and later.\n")
  sys.stderr.write("Home Assistant Core on its own writes it since 2026.4.\n")
  sys.stderr.write("Older backups are SecureTar v1 or v2 and are refused.\n")
  sys.stderr.write("\n")
  sys.stderr.write("Since Home Assistant 2025.1 the encryption key is by default a random key of 28 letters and\n")
  sys.stderr.write("digits (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX), which no attack recovers. Only a backup with a\n")
  sys.stderr.write("password the user chose is worth attacking.\n")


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
      lines = extract(name)
    except OSError as e:
      sys.stderr.write("%s: cannot read: %s\n" % (name, e.strerror))

      rc = 1

      continue
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (name, e))

      rc = 1

      continue

    for line in lines:
      sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
