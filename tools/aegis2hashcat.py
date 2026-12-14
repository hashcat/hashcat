#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hashes for mode 47900 from an encrypted Aegis Authenticator vault (aegis.json) or
# an encrypted export (aegis-export-*.json, aegis-backup-*.json).
#
# Every password slot holds the vault's master key wrapped with AES-256-GCM under a key that scrypt
# derives from the password. A vault can carry a second, backup password slot. Both are printed.
# Biometric slots are wrapped by a key in the Android KeyStore and have no password.
#
# Hash format: $aegis$*N*r*p*salt*nonce*key*tag, the last four in hex.
#

import json
import re
import sys

SIGNATURE = "$aegis$*"

SLOT_TYPE_PASSWORD = 1

# a vault is a small JSON file, so this is far more than any real one

READ_LEN = 64 << 20

SCRYPT_N_MAX = 1 << 31

# the module reads r and p with six digits each

SCRYPT_RP_MAX = 999999


def hex_field(value, length):
  if isinstance(value, str) == False:
    return None

  if re.fullmatch(r"[0-9a-fA-F]*", value) is None:
    return None

  if len(value) != (length * 2):
    return None

  return value.lower()


def int_field(value):
  # org.json writes these as plain integers. A JSON boolean is an int in Python and is not one.

  if isinstance(value, bool) == True:
    return None

  if isinstance(value, int) == False:
    return None

  return value


def slot_line(slot):
  n = int_field(slot.get("n"))
  r = int_field(slot.get("r"))
  p = int_field(slot.get("p"))

  if (n is None) or (r is None) or (p is None):
    return None, "the scrypt parameters n, r and p are not integers"

  if (n < 2) or (n > SCRYPT_N_MAX) or ((n & (n - 1)) != 0):
    return None, "scrypt n %d is not a power of two from 2 to 2^31" % n

  if (r < 1) or (r > SCRYPT_RP_MAX) or (p < 1) or (p > SCRYPT_RP_MAX):
    return None, "scrypt r %d or p %d is out of range" % (r, p)

  key_params = slot.get("key_params")

  if isinstance(key_params, dict) == False:
    return None, "the slot has no key_params"

  salt  = hex_field(slot.get("salt"), 32)
  key   = hex_field(slot.get("key"), 32)
  nonce = hex_field(key_params.get("nonce"), 12)
  tag   = hex_field(key_params.get("tag"), 16)

  if (salt is None) or (key is None) or (nonce is None) or (tag is None):
    return None, "salt, key, nonce or tag is not hex of the expected length"

  line = "%s%d*%d*%d*%s*%s*%s*%s" % (SIGNATURE, n, r, p, salt, nonce, key, tag)

  return line, None


def extract(path):
  try:
    with open(path, "rb") as f:
      data = f.read(READ_LEN + 1)
  except OSError as e:
    return [], "cannot read: %s" % e.strerror

  if len(data) > READ_LEN:
    return [], "larger than any Aegis vault"

  # an old OTPClient export pads the JSON with NUL bytes, which Aegis reads past

  data = data.rstrip(b"\x00")

  try:
    vault = json.loads(data.decode("utf-8-sig"))
  except (UnicodeDecodeError, ValueError, RecursionError) as e:
    return [], "not JSON: %s" % e

  if isinstance(vault, dict) == False:
    return [], "not an Aegis vault, the top level is not an object"

  header = vault.get("header")

  if isinstance(header, dict) == False:
    return [], "not an Aegis vault, no header"

  slots = header.get("slots")

  if slots is None:
    return [], "the vault is not encrypted"

  if isinstance(slots, list) == False:
    return [], "the header slots are not a list"

  lines = []
  notes = []

  for idx, slot in enumerate(slots):
    if isinstance(slot, dict) == False:
      continue

    if int_field(slot.get("type")) != SLOT_TYPE_PASSWORD:
      continue

    line, err = slot_line(slot)

    if line is None:
      notes.append("slot %d: %s" % (idx, err))

      continue

    # Aegis reads a missing flag as false. Such a slot may still be keyed from the zero-padded
    # encoder buffer of the password, which this mode does not reproduce.

    if (slot.get("repaired") is True) == False:
      notes.append("slot %d: not repaired, a long password may have been keyed with zero padding and will not crack" % idx)

    lines.append(line)

  if len(lines) == 0:
    if len(notes) > 0:
      return [], "; ".join(notes)

    return [], "no password slot, the vault is unlocked by biometrics only"

  if len(notes) == 0:
    return lines, None

  return lines, "; ".join(notes)


def main():
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s aegis.json [aegis-export.json ...]\n" % sys.argv[0])

    return 1

  rc = 0

  for path in sys.argv[1:]:
    lines, note = extract(path)

    if note is not None:
      sys.stderr.write("%s: %s\n" % (path, note))

    if len(lines) == 0:
      rc = 1

      continue

    for line in lines:
      sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
