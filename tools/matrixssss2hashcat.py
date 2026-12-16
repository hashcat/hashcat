#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hashes for mode 48200 from Matrix Secret Storage key descriptions, the
# m.secret_storage.key.<id> account data. The input is JSON: one key description, an account data
# event, or any larger dump that contains them, such as a list of account data events or a database
# export with the content stored as a JSON string.
#
# Only a key made from a passphrase has a hash. PBKDF2-HMAC-SHA512 derives it, and the description
# keeps an IV and a MAC that check it. A key that the client generated at random has no passphrase
# entry and is skipped.
#
# Hash format: $matrix-ssss$*iterations*salt*iv*mac, the last three in hex.
#

import base64
import binascii
import json
import sys

from typing import List, Optional, Tuple

SIGNATURE = "$matrix-ssss$*"

KEY_ALGORITHM        = "m.secret_storage.v1.aes-hmac-sha2"
PASSPHRASE_ALGORITHM = "m.pbkdf2"

READ_LEN = 256 << 20

# what the module takes

SALT_LEN_MAX = 128
ITER_MAX     = 0xffffffff
KEY_BITS     = 256

IV_LEN  = 16
MAC_LEN = 32


def b64_field(value) -> Optional[bytes]:
  if isinstance(value, str) == False:
    return None

  value = value.strip().rstrip("=")

  try:
    data = base64.b64decode(value + ("=" * (-len(value) % 4)), validate=True)
  except (binascii.Error, ValueError):
    return None

  return data


def int_field(value) -> Optional[int]:
  # a JSON boolean is an int in Python and is not one here

  if isinstance(value, bool) == True:
    return None

  if isinstance(value, int) == False:
    return None

  return value


def key_line(desc: dict) -> Tuple[Optional[str], Optional[str]]:
  algorithm = desc.get("algorithm", KEY_ALGORITHM)

  if algorithm != KEY_ALGORITHM:
    return None, "key algorithm %s is not %s" % (algorithm, KEY_ALGORITHM)

  passphrase = desc.get("passphrase")

  if passphrase.get("algorithm") != PASSPHRASE_ALGORITHM:
    return None, "passphrase algorithm %s is not %s" % (passphrase.get("algorithm"), PASSPHRASE_ALGORITHM)

  salt = passphrase.get("salt")

  if isinstance(salt, str) == False:
    return None, "the passphrase salt is not a string"

  # a JSON escape can hold a lone surrogate, which has no UTF-8 form

  try:
    salt_bytes = salt.encode("utf-8")
  except UnicodeEncodeError:
    return None, "the passphrase salt is not valid Unicode"

  if (len(salt_bytes) < 1) or (len(salt_bytes) > SALT_LEN_MAX):
    return None, "the salt has %d bytes, the mode takes 1 to %d" % (len(salt_bytes), SALT_LEN_MAX)

  iterations = int_field(passphrase.get("iterations"))

  if (iterations is None) or (iterations < 1) or (iterations > ITER_MAX):
    return None, "the iteration count is not an integer from 1 to %d" % ITER_MAX

  bits = passphrase.get("bits", KEY_BITS)

  if int_field(bits) != KEY_BITS:
    return None, "the key has %s bits, the mode takes %d" % (bits, KEY_BITS)

  if (desc.get("iv") is None) or (desc.get("mac") is None):
    return None, "the key has no iv and mac, so nothing checks the passphrase"

  iv  = b64_field(desc.get("iv"))
  mac = b64_field(desc.get("mac"))

  if (iv is None) or (mac is None):
    return None, "iv or mac is not base64"

  if (len(iv) != IV_LEN) or (len(mac) != MAC_LEN):
    return None, "iv or mac has the wrong length"

  line = "%s%d*%s*%s*%s" % (SIGNATURE, iterations, salt_bytes.hex(), iv.hex(), mac.hex())

  return line, None


def walk(node, found: list, depth: int) -> None:
  if depth > 64:
    return

  # a database export may keep the account data content as a JSON string

  if isinstance(node, str) == True:
    text = node.strip()

    if text.startswith("{") == False:
      return

    if ("passphrase" in text) == False:
      return

    try:
      walk(json.loads(text), found, depth + 1)
    except (ValueError, RecursionError):
      pass

    return

  if isinstance(node, list) == True:
    for item in node:
      walk(item, found, depth + 1)

    return

  if isinstance(node, dict) == False:
    return

  if isinstance(node.get("passphrase"), dict) == True:
    found.append(node)

    return

  for value in node.values():
    walk(value, found, depth + 1)


def extract(path: str) -> Tuple[List[str], Optional[str]]:
  try:
    with open(path, "rb") as f:
      data = f.read(READ_LEN + 1)
  except OSError as e:
    return [], "cannot read: %s" % e.strerror

  if len(data) > READ_LEN:
    return [], "larger than this tool reads"

  try:
    root = json.loads(data.decode("utf-8-sig"))
  except (UnicodeDecodeError, ValueError, RecursionError) as e:
    return [], "not JSON: %s" % e

  found = []

  walk(root, found, 0)

  if len(found) == 0:
    return [], "no secret storage key made from a passphrase"

  lines = []
  notes = []

  for desc in found:
    line, err = key_line(desc)

    if line is None:
      notes.append(err)

      continue

    if (line in lines) == False:
      lines.append(line)

  if len(notes) == 0:
    return lines, None

  return lines, "; ".join(notes)


def main() -> int:
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s account_data.json [...]\n" % sys.argv[0])

    return 1

  rc = 0

  for path in sys.argv[1:]:
    lines, note = extract(path)

    if isinstance(note, str) == True:
      sys.stderr.write("%s: %s\n" % (path, note))

    if len(lines) == 0:
      rc = 1

      continue

    for line in lines:
      sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
