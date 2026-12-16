#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 48300 from the FileZilla client's sitemanager.xml, recentservers.xml
# or filezilla.xml, once the passwords in them are protected by a master password (FileZilla 3.26
# and later).
#
# PBKDF2-HMAC-SHA256 over the master password and a 32 byte salt gives an X25519 private key.
# FileZilla stores the matching public key and the salt as base64 in the pubkey attribute of every
# <Pass encoding="crypt"> element, and in the "Master password encryptor" setting of filezilla.xml.
# All of them hold the same key while the master password stays the same, so each key is printed
# once.
#
# Hash format: $filezilla$*iterations*salt*pubkey, the last two in hex.
#

import base64
import binascii
import re
import sys
import xml.etree.ElementTree as ET

from typing import List, Optional, Set, Tuple

SIGNATURE = "$filezilla$*"

# libfilezilla's private_key::min_iterations. FileZilla never passes another count.

ITERATIONS = 100000

KEY_LEN  = 32
SALT_LEN = 32

READ_LEN = 64 << 20

ENCRYPTOR_SETTING = "Master password encryptor"

B64_CHARS = re.compile(r"[A-Za-z0-9+/]*")


# libfilezilla's base64 decoder skips whitespace and accepts both alphabets. FileZilla writes the
# pubkey attribute without padding and the setting with it.

def decode_key(value: Optional[str]) -> Optional[bytes]:
  if value is None:
    return None

  text = "".join(value.split())

  text = text.replace("-", "+").replace("_", "/").rstrip("=")

  if B64_CHARS.fullmatch(text) is None:
    return None

  if (len(text) % 4) == 1:
    return None

  text += "=" * ((4 - (len(text) % 4)) % 4)

  try:
    raw = base64.b64decode(text, validate=True)
  except (binascii.Error, ValueError):
    return None

  if len(raw) != (KEY_LEN + SALT_LEN):
    return None

  return raw


def local_name(tag) -> str:
  if isinstance(tag, str) == False:
    return ""

  name = tag.rsplit("}", 1)[-1]

  return name


def extract(path: str) -> Tuple[List[bytes], Optional[str]]:
  try:
    with open(path, "rb") as f:
      data = f.read(READ_LEN + 1)
  except OSError as e:
    return [], "cannot read: %s" % e.strerror

  if len(data) > READ_LEN:
    return [], "larger than any FileZilla settings file"

  # FileZilla writes UTF-8 and never a DTD. Refusing both keeps entity expansion out of the parser.

  try:
    data.decode("utf-8")
  except UnicodeDecodeError:
    return [], "not UTF-8, which FileZilla always writes"

  if (b"<!DOCTYPE" in data) or (b"<!ENTITY" in data):
    return [], "carries a DTD, which FileZilla never writes"

  try:
    root = ET.fromstring(data)
  except (ET.ParseError, ValueError, RecursionError) as e:
    return [], "not XML: %s" % e

  if local_name(root.tag) != "FileZilla3":
    return [], "not a FileZilla file, the root element is <%s>" % local_name(root.tag)

  keys = []

  crypt_cnt = 0
  plain_cnt = 0

  for node in root.iter():
    name = local_name(node.tag)

    if name == "Pass":
      if node.get("encoding", "") != "crypt":
        plain_cnt += 1

        continue

      crypt_cnt += 1

      raw = decode_key(node.get("pubkey"))

      if raw is None:
        sys.stderr.write("%s: skipped a crypt password whose pubkey is not %d bytes of base64\n" % (path, KEY_LEN + SALT_LEN))

        continue

      keys.append(raw)

    elif name == "Setting":
      if node.get("name", "") != ENCRYPTOR_SETTING:
        continue

      value = node.text

      if value is None:
        continue

      if value.strip() == "":
        continue

      crypt_cnt += 1

      raw = decode_key(value)

      if raw is None:
        sys.stderr.write("%s: skipped a master password setting that is not %d bytes of base64\n" % (path, KEY_LEN + SALT_LEN))

        continue

      keys.append(raw)

  if len(keys) > 0:
    return keys, None

  if crypt_cnt > 0:
    return [], "no master password key in it could be decoded"

  if plain_cnt > 0:
    return [], "the passwords are stored without a master password, there is nothing to crack"

  return [], "no password protected by a master password"


def main() -> int:
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s sitemanager.xml|recentservers.xml|filezilla.xml [...]\n" % sys.argv[0])

    return 1

  rc = 0

  seen: Set[bytes] = set()

  for path in sys.argv[1:]:
    keys, err = extract(path)

    if len(keys) == 0:
      sys.stderr.write("%s: %s\n" % (path, err))

      rc = 1

      continue

    for raw in keys:
      if raw in seen:
        continue

      seen.add(raw)

      pub  = raw[:KEY_LEN]
      salt = raw[KEY_LEN:]

      sys.stdout.write("%s%d*%s*%s\n" % (SIGNATURE, ITERATIONS, salt.hex(), pub.hex()))

  return rc


if __name__ == "__main__":
  sys.exit(main())
