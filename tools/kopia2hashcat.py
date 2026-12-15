#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 48100 from a Kopia repository format blob. It is named
# kopia.repository in the repository root, or kopia.repository.f on filesystem storage.
#
# scrypt derives a key from the password and the repository unique ID. HKDF-SHA256 turns it into
# an AES-256 key and associated data, which seal the repository format with AES-256-GCM.
#
# Hash format: $kopia$*N*r*p*unique_id*nonce*ciphertext*tag, the last four in hex.
#

import base64
import binascii
import json
import sys

from typing import Optional, Tuple

SIGNATURE = "$kopia$*"

# a format blob is a small JSON file, and kopia refuses one over 65000 bytes

READ_LEN = 1 << 20

# what the module takes

UNIQUE_ID_LEN_MIN = 16
UNIQUE_ID_LEN_MAX = 64
CT_LEN_MAX        = 4096

NONCE_LEN = 12
TAG_LEN   = 16

# keyAlgo values and their scrypt settings. Kopia reads a missing keyAlgo as its scrypt default.

KEY_ALGOS = {
  "scrypt-65536-8-1": (65536, 8, 1),
}

KEY_ALGO_DEFAULT = "scrypt-65536-8-1"

ENCRYPTION_DEFAULT = "AES256_GCM"


def b64_field(value) -> Optional[bytes]:
  if isinstance(value, str) == False:
    return None

  try:
    data = base64.b64decode(value, validate=True)
  except (binascii.Error, ValueError):
    return None

  return data


def extract(path: str) -> Tuple[Optional[str], Optional[str]]:
  try:
    with open(path, "rb") as f:
      data = f.read(READ_LEN + 1)
  except OSError as e:
    return None, "cannot read: %s" % e.strerror

  if len(data) > READ_LEN:
    return None, "larger than any kopia.repository file"

  try:
    blob = json.loads(data.decode("utf-8-sig"))
  except (UnicodeDecodeError, ValueError, RecursionError) as e:
    return None, "not JSON: %s" % e

  if isinstance(blob, dict) == False:
    return None, "not a kopia.repository file, the top level is not an object"

  if ("uniqueID" in blob) == False:
    return None, "not a kopia.repository file, no uniqueID"

  key_algo = blob.get("keyAlgo", "")

  if isinstance(key_algo, str) == False:
    return None, "keyAlgo is not a string"

  if key_algo == "":
    key_algo = KEY_ALGO_DEFAULT

  if (key_algo in KEY_ALGOS) == False:
    return None, "key derivation %s is not supported by this mode" % key_algo

  encryption = blob.get("encryption", "")

  if encryption == "":
    encryption = ENCRYPTION_DEFAULT

  if encryption != ENCRYPTION_DEFAULT:
    return None, "format encryption %s is not supported by this mode" % encryption

  if blob.get("encryptedBlockFormat") is None:
    return None, "the repository format is stored unencrypted, so this file holds nothing to check a password against"

  unique_id = b64_field(blob.get("uniqueID"))
  sealed    = b64_field(blob.get("encryptedBlockFormat"))

  if (unique_id is None) or (sealed is None):
    return None, "uniqueID or encryptedBlockFormat is not base64"

  if (len(unique_id) < UNIQUE_ID_LEN_MIN) or (len(unique_id) > UNIQUE_ID_LEN_MAX):
    return None, "the unique ID has %d bytes, the mode takes %d to %d" % (len(unique_id), UNIQUE_ID_LEN_MIN, UNIQUE_ID_LEN_MAX)

  ct_len = len(sealed) - NONCE_LEN - TAG_LEN

  if ct_len < 1:
    return None, "the sealed format is too short"

  if ct_len > CT_LEN_MAX:
    return None, "the sealed format has %d bytes of ciphertext, more than the %d the mode takes" % (ct_len, CT_LEN_MAX)

  nonce = sealed[:NONCE_LEN]
  ct    = sealed[NONCE_LEN:-TAG_LEN]
  tag   = sealed[-TAG_LEN:]

  n, r, p = KEY_ALGOS[key_algo]

  line = "%s%d*%d*%d*%s*%s*%s*%s" % (SIGNATURE, n, r, p, unique_id.hex(), nonce.hex(), ct.hex(), tag.hex())

  return line, None


def main() -> int:
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s kopia.repository [kopia.repository ...]\n" % sys.argv[0])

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
