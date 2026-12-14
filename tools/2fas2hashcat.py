#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 48000 from an encrypted 2FAS Authenticator backup (.2fas), as the
# Android and iOS apps export it.
#
# An encrypted backup carries the services and a fixed reference string, each sealed with
# AES-256-GCM under a key that PBKDF2-HMAC-SHA256 derives from the password and the backup's salt.
# Both fields are "ciphertext+tag:salt:nonce" in base64. The reference is short, so its tag is the
# hash. Some other tools write backups without the reference. For those the services are the
# sealed field, as long as they fit the module.
#
# Hash format: $2fas$*iterations*salt*nonce*ciphertext*tag, the last four in hex.
#

import base64
import binascii
import json
import sys

SIGNATURE = "$2fas$*"

# both apps derive the key with this many iterations

ITERATIONS = 10000

# a backup holds a few hundred services at most, so this is far more than any real one

READ_LEN = 64 << 20

# what the module takes

SALT_LEN_MAX = 256
NONCE_LEN    = 12
TAG_LEN      = 16
CT_LEN_MAX   = 4096


def b64(value):
  try:
    raw = base64.b64decode(value, validate=True)
  except (binascii.Error, ValueError):
    return None

  return raw


def split_field(value):
  if isinstance(value, str) == False:
    return None, "is not a string"

  parts = value.split(":")

  if len(parts) != 3:
    return None, "is not ciphertext:salt:nonce"

  ct_tag = b64(parts[0])
  salt   = b64(parts[1])
  nonce  = b64(parts[2])

  if (ct_tag is None) or (salt is None) or (nonce is None):
    return None, "is not base64"

  if len(nonce) != NONCE_LEN:
    return None, "has a %d byte nonce, not %d" % (len(nonce), NONCE_LEN)

  if (len(salt) < 1) or (len(salt) > SALT_LEN_MAX):
    return None, "has a %d byte salt" % len(salt)

  if (len(ct_tag) <= TAG_LEN) or ((len(ct_tag) - TAG_LEN) > CT_LEN_MAX):
    return None, "has %d bytes of ciphertext and tag, more than the %d the mode takes" % (len(ct_tag), CT_LEN_MAX + TAG_LEN)

  return (ct_tag[:-TAG_LEN], ct_tag[-TAG_LEN:], salt, nonce), None


def extract(path):
  try:
    with open(path, "rb") as f:
      data = f.read(READ_LEN + 1)
  except OSError as e:
    return None, "cannot read: %s" % e.strerror

  if len(data) > READ_LEN:
    return None, "larger than any 2FAS backup"

  try:
    backup = json.loads(data.decode("utf-8-sig"))
  except (UnicodeDecodeError, ValueError, RecursionError) as e:
    return None, "not JSON: %s" % e

  if isinstance(backup, dict) == False:
    return None, "not a 2FAS backup, the top level is not an object"

  services_encrypted = backup.get("servicesEncrypted")

  if (services_encrypted is None) or (services_encrypted == ""):
    return None, "the backup is not encrypted"

  name  = "reference"
  field = backup.get("reference")

  if (field is None) or (field == ""):
    name  = "servicesEncrypted"
    field = services_encrypted

  fields, err = split_field(field)

  if fields is None:
    return None, "the %s field %s" % (name, err)

  ct, tag, salt, nonce = fields

  line = "%s%d*%s*%s*%s*%s" % (SIGNATURE, ITERATIONS, salt.hex(), nonce.hex(), ct.hex(), tag.hex())

  return line, None


def main():
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s backup.2fas [backup.2fas ...]\n" % sys.argv[0])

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
