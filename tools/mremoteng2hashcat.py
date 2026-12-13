#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 47700 from an mRemoteNG connections file (confCons.xml).
#
# The root Connections element carries a Protected attribute. mRemoteNG encrypts a fixed marker
# into it with the master password, or with the built-in password mR3m when the file has none.
# Files of format 2.6 and later use PBKDF2-HMAC-SHA1 with KdfIterations rounds and AES-256-GCM,
# which is what the mode cracks.
#
# Hash format: $mremoteng$KdfIterations$Protected
#
# Older formats (AES-128-CBC keyed with MD5), other ciphers chosen in the settings and files whose
# key is protected with Windows DPAPI are not covered, and the script says so.
#

import base64
import binascii
import re
import sys
import xml.etree.ElementTree as ET

SIGNATURE = "$mremoteng$"

CT_LEN_MAX = 256

BLOB_LEN_MIN = 16 + 16 + 1 + 16
BLOB_LEN_MAX = 16 + 16 + CT_LEN_MAX + 16


def root_attributes(path):
  # only the root element is needed, so stop at its start tag

  for event, element in ET.iterparse(path, events=("start",)):
    attributes = dict(element.attrib)

    return element.tag, attributes

  return None, None


def looks_like_base64(path):
  try:
    with open(path, "rb") as f:
      head = f.read(4096).strip()
  except OSError:
    return False

  if len(head) == 0:
    return False

  match = re.fullmatch(rb"[A-Za-z0-9+/=\r\n]+", head) is not None

  return match


def extract(path):
  try:
    tag, attributes = root_attributes(path)
  except OSError as e:
    sys.stderr.write("%s: %s\n" % (path, e))
    return None
  except (ET.ParseError, UnicodeDecodeError, RecursionError, LookupError, ValueError) as e:
    sys.stderr.write("%s: not XML: %s\n" % (path, e))

    # older mRemoteNG versions could encrypt the whole file into one base64 string

    if looks_like_base64(path) == True:
      sys.stderr.write("%s: this looks like an older fully encrypted file, which mode 47700 does not cover\n" % path)

    return None

  # mRemoteNG writes the root as mrng:Connections in its own namespace, its test files leave it out

  if tag.rsplit("}", 1)[-1] != "Connections":
    sys.stderr.write("%s: no Connections element, not an mRemoteNG connections file\n" % path)
    return None

  if attributes.get("KeyProtection") == "Dpapi":
    sys.stderr.write("%s: the key is protected with Windows DPAPI, there is no password to crack\n" % path)
    return None

  try:
    conf_version = float(attributes.get("ConfVersion", "0").replace(",", "."))
  except ValueError:
    sys.stderr.write("%s: unreadable ConfVersion\n" % path)
    return None

  if conf_version < 2.6:
    sys.stderr.write("%s: file format %s uses the old AES-128-CBC scheme, which mode 47700 does not cover\n" % (path, attributes.get("ConfVersion", "(none)")))
    return None

  engine = attributes.get("EncryptionEngine")
  mode   = attributes.get("BlockCipherMode")

  if (engine != "AES") or (mode != "GCM"):
    sys.stderr.write("%s: encrypted with %s in %s mode, mode 47700 covers only AES in GCM mode\n" % (path, engine, mode))
    return None

  try:
    iterations = int(attributes.get("KdfIterations", ""), 10)
  except ValueError:
    sys.stderr.write("%s: no usable KdfIterations attribute\n" % path)
    return None

  if (iterations < 1) or (iterations > 0x7fffffff):
    sys.stderr.write("%s: KdfIterations %d is out of range\n" % (path, iterations))
    return None

  protected = attributes.get("Protected")

  if protected is None:
    sys.stderr.write("%s: no Protected attribute\n" % path)
    return None

  try:
    blob = base64.b64decode(protected, validate=True)
  except (binascii.Error, ValueError) as e:
    sys.stderr.write("%s: bad base64 in Protected: %s\n" % (path, e))
    return None

  if (len(blob) < BLOB_LEN_MIN) or (len(blob) > BLOB_LEN_MAX):
    sys.stderr.write("%s: Protected holds %d bytes, mode 47700 takes %d to %d\n" % (path, len(blob), BLOB_LEN_MIN, BLOB_LEN_MAX))
    return None

  line = "%s%d$%s" % (SIGNATURE, iterations, base64.b64encode(blob).decode("ascii"))

  return line


def main():
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s <confCons.xml> [...]\n" % sys.argv[0])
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
