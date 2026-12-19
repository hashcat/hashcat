#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hashes for mode 49100 from an encrypted Standard Notes backup file.
#
# An encrypted backup (the .txt or .json file of Preferences > Backups, and the automatic backups of
# the desktop app) holds the root key params and every item. The items keys (SN|ItemsKey) in it are
# sealed with the root key, which is Argon2id over the account password, or over the local passcode
# when there is no account. Each such payload carries the key params in its authenticated data.
#
# Protocol 004 is Argon2id (t 5, 64 MiB, one lane) and XChaCha20-Poly1305, which this mode covers.
# Protocol 003 and older use PBKDF2-HMAC-SHA512 with AES-256-CBC and HMAC-SHA256 and are refused.
#
# All items keys of one root key crack with the same password, and hashcat takes only one hash per
# salt in this mode, so one line is printed per root key across all files of one run.
#
# Hash format: $standardnotes$*004*t*m_kib*p*salt*nonce*authenticated_data*ciphertext*tag. The
# authenticated data stays base64 as stored, the other fields are hex.
#

import base64
import binascii
import hashlib
import json
import sys

from typing import Any, Dict, List, Optional, Tuple

SIGNATURE = "$standardnotes$"

# fixed in the 004 operator, not stored with the key params

ARGON2_T     = 5
ARGON2_M_KIB = 65536
ARGON2_P     = 1

NONCE_LEN = 24
TAG_LEN   = 16

# the sealed value is the content key of the items key payload, 64 hex characters
# (generateRandomKey (256))

PT_LEN = 64

# what the module takes

AD_MAX = 2048

READ_MAX = 256 * 1024 * 1024

ITEMS_KEY = "SN|ItemsKey"

LEGACY_VERSIONS = ("001", "002", "003")

B64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")

HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def short(value: Any) -> str:
  text = repr(value)

  if len(text) > 40: text = text[:37] + "..."

  return text


def js_utf8(text: str) -> bytes:
  # TextEncoder turns a lone surrogate into U+FFFD, json.loads keeps it

  fixed = "".join("\ufffd" if (0xd800 <= ord(c) <= 0xdfff) else c for c in text)

  return fixed.encode("utf-8")


def b64_strict(text: str) -> Optional[bytes]:
  if (len(text) == 0) or ((len(text) % 4) != 0): return None

  if all(c in B64_CHARS for c in text) == False: return None

  try:
    data = base64.b64decode(text, validate=True)
  except (binascii.Error, ValueError):
    return None

  return data


def read_backup(path: str) -> Tuple[Optional[Any], str]:
  try:
    with open(path, "rb") as f:
      data = f.read(READ_MAX + 1)
  except OSError as e:
    return (None, "cannot read the file: %s" % e.strerror)

  if len(data) > READ_MAX: return (None, "file larger than %d bytes, the limit of this tool" % READ_MAX)

  if len(data) == 0: return (None, "empty file")

  try:
    text = data.decode("utf-8-sig")
  except UnicodeDecodeError:
    return (None, "not UTF-8 text, not a Standard Notes backup")

  try:
    doc = json.loads(text)
  except (ValueError, RecursionError):
    return (None, "not valid JSON, not a Standard Notes backup")

  return (doc, "")


def key_params_of(doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
  for name in ("keyParams", "auth_params"):
    kp = doc.get(name)

    if isinstance(kp, dict): return kp

  return None


def seal_line(eik: str, file_kp: Optional[Dict[str, Any]]) -> Tuple[Optional[str], str, Optional[bytes]]:
  # returns the hash line, a reason when there is none, and the salt

  parts = eik.split(":")

  version = parts[0]

  if version in LEGACY_VERSIONS: return (None, "protocol %s (PBKDF2-HMAC-SHA512, AES-256-CBC), not covered by this mode" % version, None)

  if version != "004": return (None, "unknown protocol version %s" % short(version), None)

  if (len(parts) < 4) or (len(parts) > 5): return (None, "enc_item_key has %d fields, 004 has 4 or 5" % len(parts), None)

  nonce_hex = parts[1]
  ct_b64    = parts[2]
  ad        = parts[3]

  if (len(nonce_hex) != (NONCE_LEN * 2)) or (all(c in HEX_CHARS for c in nonce_hex) == False): return (None, "nonce is not %d hex characters" % (NONCE_LEN * 2), None)

  sealed = b64_strict(ct_b64)

  if sealed is None: return (None, "ciphertext is not valid base64", None)

  if len(sealed) != (PT_LEN + TAG_LEN): return (None, "sealed key of %d bytes, a content key seals to %d" % (len(sealed), PT_LEN + TAG_LEN), None)

  if len(ad) > AD_MAX: return (None, "authenticated data of %d bytes, the module takes up to %d" % (len(ad), AD_MAX), None)

  ad_raw = b64_strict(ad)

  if ad_raw is None: return (None, "authenticated data is not valid base64", None)

  try:
    ad_doc = json.loads(ad_raw.decode("utf-8"))
  except (UnicodeDecodeError, ValueError, RecursionError):
    return (None, "authenticated data is not JSON", None)

  if isinstance(ad_doc, dict) == False: return (None, "authenticated data is not a JSON object", None)

  kp = ad_doc.get("kp")

  if isinstance(kp, dict) == False:
    if file_kp is None: return (None, "no key params in the authenticated data or the file, not sealed with a root key", None)

    kp = file_kp

  identifier = kp.get("identifier")
  seed       = kp.get("pw_nonce")
  kp_version = kp.get("version")

  if (isinstance(identifier, str) == False) or (isinstance(seed, str) == False): return (None, "key params without identifier or pw_nonce", None)

  if kp_version in LEGACY_VERSIONS: return (None, "root key of protocol %s, not covered by this mode" % kp_version, None)

  if (kp_version in (None, "004")) == False: return (None, "root key of unknown protocol version %s" % short(kp_version), None)

  salt = hashlib.sha256(js_utf8(identifier) + b":" + js_utf8(seed)).digest()[:16]

  ct  = sealed[:PT_LEN]
  tag = sealed[PT_LEN:]

  line = "%s*004*%d*%d*%d*%s*%s*%s*%s*%s" % (SIGNATURE, ARGON2_T, ARGON2_M_KIB, ARGON2_P, salt.hex(), nonce_hex.lower(), ad, ct.hex(), tag.hex())

  return (line, "", salt)


def extract(path: str, seen: Dict[bytes, str]) -> Tuple[List[str], List[str], int]:
  # seen maps each salt already printed in this run to the items key that gave it

  lines: List[str] = []
  notes: List[str] = []

  dups = 0

  doc, reason = read_backup(path)

  if doc is None: return (lines, [reason], dups)

  if isinstance(doc, dict) == False: return (lines, ["not a Standard Notes backup, the top level is not an object"], dups)

  items = doc.get("items")

  if isinstance(items, list) == False: return (lines, ["not a Standard Notes backup, no items list"], dups)

  file_kp = key_params_of(doc)

  file_version = None if (file_kp is None) else file_kp.get("version")

  if file_version in LEGACY_VERSIONS: notes.append("the backup key params are protocol %s" % file_version)

  # a decrypted backup leaves the items keys out and stores every item's content as an object

  plain_items  = 0
  sealed_items = 0

  for item in items:
    if isinstance(item, dict) == False: continue

    if isinstance(item.get("enc_item_key"), str) == True: sealed_items += 1
    elif isinstance(item.get("content"), dict) == True:  plain_items  += 1

    content_type = item.get("content_type")

    uuid = short(item.get("uuid"))

    if content_type == "SN|KeySystemItemsKey":
      notes.append("vault items key %s skipped, it is sealed with a vault key, not the account root key" % uuid)

      continue

    if content_type != ITEMS_KEY: continue

    eik = item.get("enc_item_key")

    if isinstance(eik, str) == False:
      if isinstance(item.get("content"), dict): notes.append("items key %s is not encrypted, there is no password to recover for it" % uuid)
      elif item.get("deleted") == True:         notes.append("items key %s is deleted" % uuid)
      else:                                     notes.append("items key %s has no enc_item_key" % uuid)

      continue

    line, why, salt = seal_line(eik, file_kp)

    if line is None:
      notes.append("items key %s skipped: %s" % (uuid, why))

      continue

    if salt in seen:
      notes.append("items key %s has the same root key as %s, one line covers both" % (uuid, seen[salt]))

      dups += 1

      continue

    seen[salt] = "%s in %s" % (uuid, path)

    lines.append(line)

  if (len(lines) == 0) and (dups == 0) and (plain_items > 0) and (sealed_items == 0):
    notes.append("a decrypted backup (no encrypted item, plain content in %d), there is no password to recover" % plain_items)

  if (len(lines) == 0) and (dups == 0) and (len(notes) == 0):
    notes.append("no items key in the backup")

  return (lines, notes, dups)


def main() -> int:
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s backup.txt [...]\n" % sys.argv[0])

    return 1

  rc = 0

  # hashcat refuses the whole list when two lines of this mode share a salt, so a root key seen in
  # an earlier file, such as an older backup of the same account, is skipped

  seen: Dict[bytes, str] = {}

  for path in sys.argv[1:]:
    lines, notes, dups = extract(path, seen)

    for note in notes:
      sys.stderr.write("%s: %s\n" % (path, note))

    if (len(lines) == 0) and (dups == 0):
      rc = 1

    for line in lines:
      sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
