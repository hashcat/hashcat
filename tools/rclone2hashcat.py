#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 47500 from an rclone configuration file encrypted with a password
# (rclone config, "Set configuration password"). The default location is
# ~/.config/rclone/rclone.conf, or %APPDATA%\rclone\rclone.conf on Windows.
#
# An encrypted file starts with comment lines, then a RCLONE_ENCRYPT_V0: line, then the base64 of
# the 24-byte nonce and the NaCl secretbox of the whole config. The hash line carries that base64
# unchanged:
#
#   $rclone$0$<base64>
#
# rclone normalises the password to NFKC before it hashes it. That changes only passwords with
# non-ASCII characters, and a wordlist for those has to hold them in NFKC.
#
# A config without a password is plain text. The crypt remote passwords in it are only obscured
# with a fixed key, so they need no cracking.
#

import base64
import binascii
import sys

SIGNATURE = "$rclone$0$"

HEADER = b"RCLONE_ENCRYPT_V0:"

CT_LEN_MAX = 65536


def extract(path):
  try:
    with open(path, "rb") as f:
      data = f.read()
  except OSError as e:
    sys.stderr.write("%s: %s\n" % (path, e))
    return None

  # rclone reads lines up to LF and drops one CR before it, so a comment line may hold any other
  # byte. It skips empty and comment lines, and the first other line has to be the header.

  lines = data.split(b"\n")

  for i in range(len(lines)):
    line = lines[i].strip()

    if len(line) == 0:
      continue

    if line.startswith(b";") or line.startswith(b"#"):
      continue

    if line == HEADER:
      break

    if line.startswith(b"RCLONE_ENCRYPT_V"):
      sys.stderr.write("%s: unsupported encryption version %s\n" % (path, line.decode("latin-1")))
      return None

    sys.stderr.write("%s: not encrypted, the config is plain text\n" % path)
    return None
  else:
    sys.stderr.write("%s: no %s line, not an encrypted rclone config\n" % (path, HEADER.decode()))
    return None

  # Go's base64 decoder in rclone drops CR and LF, and nothing else

  b64 = b"\n".join(lines[i + 1:]).replace(b"\r", b"").replace(b"\n", b"")

  try:
    blob = base64.b64decode(b64, validate=True)
  except (binascii.Error, ValueError) as e:
    sys.stderr.write("%s: bad base64: %s\n" % (path, e))
    return None

  if len(blob) < (24 + 16):
    sys.stderr.write("%s: the encrypted data is too short\n" % path)
    return None

  if len(blob) > (24 + 16 + CT_LEN_MAX):
    sys.stderr.write("%s: the config is larger than the %d bytes mode 47500 takes\n" % (path, CT_LEN_MAX))
    return None

  line = SIGNATURE + base64.b64encode(blob).decode()

  return line


def main():
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s <rclone.conf> [rclone.conf ...]\n" % sys.argv[0])
    return 1

  rc = 0

  for path in sys.argv[1:]:
    line = extract(path)

    if line is None:
      rc = 1
      continue

    print(line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
