#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash of the local passphrase of Signal Android, TextSecure and Silence (SMSSecure),
# for mode 51300. This is not the passphrase of a .backup file, see signalbackup2hashcat.py.
#
# All of these apps keep the master secret in the same file, below the data folder of the app:
#
#   Signal, TextSecure:  org.thoughtcrime.securesms/shared_prefs/SecureSMS-Preferences.xml
#   Silence, SMSSecure:  org.smssecure.smssecure/shared_prefs/SecureSMS-Preferences.xml
#
# The master secret is encrypted and ends with an HMAC-SHA1. The PKCS#12 KDF gives the MAC key from
# the passphrase, mac_salt and passphrase_iterations. TextSecure up to 2.0.8 always used 100
# iterations and wrote no count.
#
# Without a passphrase the apps use the fixed text "unencrypted" in its place. The extractor tries
# that text and gives no line when it is right, because then there is nothing to crack.
#
# Hash format, the line signal2john.py writes:
#
#   $signal$1$iterations$encryption_salt$mac_salt$master_secret$mac
#

import base64
import binascii
import hashlib
import hmac
import sys

import xml.etree.ElementTree as ET

from typing import Dict

SIGNATURE = "$signal$"

UNENCRYPTED_PASSPHRASE = "unencrypted"

# what the app assumes when the file has no count

ITERATIONS_DEFAULT = 100

ITERATIONS_MAX = 0x7fffffff

# the test for the fixed text takes about a second at this count

ITERATIONS_TEST_MAX = 3000000

SECRET_LEN = 48
MAC_LEN    = 20
SALT_LENS  = (8, 16)

FILE_MAX = 4 * 1024 * 1024


class Refused(Exception):
  pass


def read_preferences(data: bytes) -> Dict[str, str]:
  # Android writes UTF-8 without a DOCTYPE. Refusing anything else keeps entity expansion out, and
  # the search for the DOCTYPE would miss it in a UTF-16 file.

  if b"\x00" in data:
    raise Refused("not an Android preferences file, it has NUL bytes")

  if b"<!DOCTYPE" in data:
    raise Refused("not an Android preferences file, it has a DOCTYPE")

  try:
    root = ET.fromstring(data)
  except (ET.ParseError, ValueError, LookupError) as e:
    raise Refused("not an XML file, or a damaged one (%s)" % e)

  if root.tag != "map":
    raise Refused("not an Android preferences file, the outer element is not <map>")

  prefs = {}

  for item in root:
    name = item.get("name")

    if name is None:
      continue

    value = item.text if item.tag == "string" else item.get("value")

    prefs[name] = "" if value is None else value

  return prefs


def read_blob(prefs: Dict[str, str], name: str) -> bytes:
  if (name in prefs) == False:
    raise Refused("%s is missing" % name)

  text = "".join(prefs[name].split())

  try:
    out = base64.b64decode(text, validate=True)
  except (binascii.Error, ValueError):
    raise Refused("%s is not valid base64" % name)

  return out


def read_iterations(prefs: Dict[str, str]) -> int:
  if ("passphrase_iterations" in prefs) == False:
    return ITERATIONS_DEFAULT

  text = prefs["passphrase_iterations"]

  if (text.isascii() == False) or (text.isdigit() == False) or (len(text) > 10):
    raise Refused("passphrase_iterations is not a number the app can write")

  iterations = int(text)

  if (iterations < 1) or (iterations > ITERATIONS_MAX):
    raise Refused("passphrase_iterations is %d, outside 1 to %d" % (iterations, ITERATIONS_MAX))

  return iterations


def is_unencrypted(mac_salt: bytes, iterations: int, secret: bytes, mac: bytes) -> bool:
  password = (UNENCRYPTED_PASSPHRASE + "\x00").encode("utf-16-be")

  digest = b"\x01" * 64 + (mac_salt * 64)[0:64] + (password * 64)[0:64]

  for _ in range(iterations): digest = hashlib.sha1(digest).digest()

  match = hmac.compare_digest(hmac.new(digest[0:16], secret, hashlib.sha1).digest(), mac)

  return match


def extract(name: str) -> str:
  with open(name, "rb") as f:
    data = f.read(FILE_MAX + 1)

  if len(data) == 0:
    raise Refused("the file is empty")

  if len(data) > FILE_MAX:
    raise Refused("larger than %d bytes, not a preferences file of the app" % FILE_MAX)

  prefs = read_preferences(data)

  if ("master_secret" in prefs) and ("encryption_iv" in prefs):
    raise Refused("written by Molly, which derives the key with Argon2, not with the scheme of mode 51300")

  if ("master_secret" in prefs) == False:
    raise Refused("no master_secret in this file, the right one is shared_prefs/SecureSMS-Preferences.xml")

  blob = read_blob(prefs, "master_secret")

  if len(blob) != (SECRET_LEN + MAC_LEN):
    raise Refused("master_secret has %d bytes, the app writes %d" % (len(blob), SECRET_LEN + MAC_LEN))

  encryption_salt = read_blob(prefs, "encryption_salt")
  mac_salt        = read_blob(prefs, "mac_salt")

  if ((len(mac_salt) in SALT_LENS) == False) or (len(encryption_salt) != len(mac_salt)):
    raise Refused("salts of %d and %d bytes, the app writes two of 8 or two of 16" % (len(encryption_salt), len(mac_salt)))

  iterations = read_iterations(prefs)

  secret = blob[0:SECRET_LEN]
  mac    = blob[SECRET_LEN:]

  if iterations > ITERATIONS_TEST_MAX:
    sys.stderr.write("%s: note: %d iterations, so it was not tested whether a passphrase is set\n" % (name, iterations))
  elif is_unencrypted(mac_salt, iterations, secret, mac) == True:
    raise Refused("no passphrase is set, so there is nothing to crack. The app's fixed text \"%s\" opens the master secret" % UNENCRYPTED_PASSPHRASE)

  line = "%s1$%d$%s$%s$%s$%s" % (SIGNATURE, iterations, encryption_salt.hex(), mac_salt.hex(), blob.hex(), mac.hex())

  return line


def usage() -> None:
  sys.stderr.write("usage: %s [--] SecureSMS-Preferences.xml ...\n" % sys.argv[0])


def main() -> int:
  args = []

  argv = sys.argv[1:]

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
    try:
      line = extract(name)
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (name, e))

      rc = 1

      continue
    except (OSError, ValueError) as e:
      sys.stderr.write("%s: cannot read the file: %s\n" % (name, e))

      rc = 1

      continue

    sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
