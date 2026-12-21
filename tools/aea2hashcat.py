#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 49700 from an Apple Encrypted Archive (.aea) encrypted with a
# password, profile 5 (hkdf_sha256_aesctr_hmac__scrypt__none), as "aea encrypt -profile 5" and the
# AppleArchive framework write it.
#
# The file starts with "AEA1", the profile (u24), the scrypt strength (u8), the auth data size
# (u32) and the auth data. Profile 5 has no signature and no public key, so the main salt (32
# bytes), the root header MAC (32), the encrypted root header (48) and the first cluster header MAC
# (32) follow. All values are little-endian.
#
# Only this prologue is read, so the size of the archive does not matter.
#
# Hash format:
#
#   $aea$*5*strength*auth_data*main_salt*root_header_mac*encrypted_root_header*first_cluster_mac
#
# in hex, the auth data empty when the archive has none.
#

import struct
import sys

SIGNATURE = "$aea$*"

MAGIC = b"AEA1"

PROFILE_SCRYPT = 5

PROFILE_NAMES = {
  0: "hkdf_sha256_hmac__none__ecdsa_p256, signed and not encrypted",
  1: "hkdf_sha256_aesctr_hmac__symmetric__none, encrypted with a 256-bit key, not a password",
  2: "hkdf_sha256_aesctr_hmac__symmetric__ecdsa_p256, encrypted with a 256-bit key, not a password",
  3: "hkdf_sha256_aesctr_hmac__ecdhe_p256__none, encrypted to a public key, not a password",
  4: "hkdf_sha256_aesctr_hmac__ecdhe_p256__ecdsa_p256, encrypted to a public key, not a password",
}

STRENGTH_MAX = 3

# the most auth data mode 49700 takes

AUTH_DATA_MAX = 65536

HEADER_LEN   = 12
PROLOGUE_LEN = 32 + 32 + 48 + 32


class Refused(Exception):
  pass


def extract(f) -> str:
  header = f.read(HEADER_LEN)

  if len(header) == 0:
    raise Refused("empty file")

  if header[0:4] != MAGIC[0:len(header[0:4])]:
    raise Refused("not an Apple Encrypted Archive, no AEA1 magic")

  if len(header) < HEADER_LEN:
    raise Refused("file ends inside the %d byte header" % HEADER_LEN)

  profile  = header[4] | (header[5] << 8) | (header[6] << 16)
  strength = header[7]
  auth_len = struct.unpack("<I", header[8:12])[0]

  if profile != PROFILE_SCRYPT:
    if profile in PROFILE_NAMES:
      raise Refused("profile %d (%s), mode 49700 takes only the password profile 5" % (profile, PROFILE_NAMES[profile]))

    raise Refused("unknown profile %d, mode 49700 takes only the password profile 5" % profile)

  if strength > STRENGTH_MAX:
    raise Refused("scrypt strength %d, the format defines 0 to %d" % (strength, STRENGTH_MAX))

  if auth_len > AUTH_DATA_MAX:
    raise Refused("%d bytes of auth data, mode 49700 supports up to %d" % (auth_len, AUTH_DATA_MAX))

  auth = f.read(auth_len)

  if len(auth) < auth_len:
    raise Refused("file ends inside the auth data")

  prologue = f.read(PROLOGUE_LEN)

  if len(prologue) < PROLOGUE_LEN:
    raise Refused("file ends inside the %d byte prologue (main salt, root header MAC, root header, first cluster header MAC)" % PROLOGUE_LEN)

  main_salt   = prologue[  0: 32]
  root_mac    = prologue[ 32: 64]
  root        = prologue[ 64:112]
  cluster_mac = prologue[112:144]

  line = "%s%d*%d*%s*%s*%s*%s*%s" % (SIGNATURE, profile, strength, auth.hex(), main_salt.hex(), root_mac.hex(), root.hex(), cluster_mac.hex())

  return line


def main() -> int:
  args = sys.argv[1:]

  if (len(args) == 0) or (args[0] in ("-h", "--help")):
    sys.stderr.write("usage: %s archive.aea ...\n" % sys.argv[0])

    return 1

  rc = 0

  for name in args:
    try:
      with open(name, "rb") as f:
        line = extract(f)
    except OSError as e:
      sys.stderr.write("%s: cannot read: %s\n" % (name, e.strerror))

      rc = 1

      continue
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (name, e))

      rc = 1

      continue

    sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
