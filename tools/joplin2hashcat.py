#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hashes for mode 48700 from the end-to-end encryption master keys of Joplin.
#
# It reads:
#
#   - info.json at the root of a sync target (sync target version 3, Joplin 2.x and later)
#   - a master key item <id>.md of an older sync target (version 1 and 2)
#   - database.sqlite of a Joplin profile (the master_keys table and the syncInfoCache setting)
#   - a single master key or a list of them as JSON
#
# Each master key has an encryption method. Method 8 (KeyV1) is PBKDF2-HMAC-SHA512 with 220000
# iterations and AES-256-GCM, which this mode covers. Joplin writes it by default from 3.4 on, and
# from 3.2 on when Use beta encryption is enabled. Keys of other methods are named on stderr and
# skipped. The SJCL methods of older versions need a separate mode.
#
# Hash format: $joplin$*8*iterations*salt*nonce*ciphertext*tag, the last four in hex.
#

import base64
import binascii
import json
import os
import sqlite3
import sys
import urllib.parse

from typing import Any, List, Optional, Tuple

SIGNATURE = "$joplin$*"

METHOD_KEYV1 = 8

# fixed in EncryptionService.ts, not stored with the key

ITERATIONS = 220000

SALT_LEN = 32
IV_LEN   = 12
TAG_LEN  = 16

# what the module takes. A Joplin master key is 256 bytes.

CT_LEN_MAX = 1024

READ_MAX = 64 * 1024 * 1024

SQLITE_MAGIC = b"SQLite format 3\x00"

OTHER_METHODS = {
  1:  "SJCL, AES-128-OCB2",
  2:  "SJCL2, AES-256-OCB2 with a checksum",
  3:  "SJCL3, AES-128-CCM",
  4:  "SJCL4, PBKDF2-HMAC-SHA256 with 10000 iterations and AES-256-CCM",
  5:  "SJCL1a, AES-128-CCM",
  7:  "SJCL1b, AES-256-CCM",
}


def method_problem(method: Any) -> Optional[str]:
  if (isinstance(method, int) == False) or isinstance(method, bool):
    return "unknown encryption method %.40r" % (method,)

  if method == METHOD_KEYV1:
    return None

  if method in OTHER_METHODS:
    return "encryption method %d (%s) is a legacy SJCL master key, which needs a separate mode" % (method, OTHER_METHODS[method])

  if method == 6:
    return "encryption method 6 (Custom) is a master key shared through a public key, it is encrypted to an RSA key and not with a password"

  if method in (9, 10):
    return "encryption method %d is for notes and attachments, not for a master key" % method

  if method == 11:
    return "encryption method 11 (StringKeyV1) is not a master key format any Joplin version writes, this mode covers method 8"

  return "unknown encryption method %r" % (method,)


def b64(s: Any) -> Optional[bytes]:
  if isinstance(s, str) == False:
    return None

  try:
    data = base64.b64decode(s, validate=True)
  except (binascii.Error, ValueError):
    return None

  return data


def key_line(mk: dict) -> Tuple[Optional[str], Optional[str]]:
  method = mk.get("encryption_method")

  # int() refuses more than 4300 digits, and no method needs more than 9

  if isinstance(method, str) and method.isascii() and method.isdigit() and (len(method) <= 9):
    method = int(method)

  problem = method_problem(method)

  if isinstance(problem, str):
    return None, problem

  content = mk.get("content")

  if isinstance(content, str) == False:
    return None, "no content"

  try:
    c = json.loads(content)
  except (ValueError, RecursionError):
    return None, "the content is not JSON"

  if isinstance(c, dict) == False:
    return None, "the content is not a JSON object"

  salt = b64(c.get("salt"))
  iv   = b64(c.get("iv"))
  ct   = b64(c.get("ct"))

  if (salt is None) or (iv is None) or (ct is None):
    return None, "salt, iv or ct missing or not base64"

  if len(salt) != SALT_LEN:
    return None, "a salt of %d bytes, KeyV1 uses %d" % (len(salt), SALT_LEN)

  if len(iv) != IV_LEN:
    return None, "an iv of %d bytes, KeyV1 uses %d" % (len(iv), IV_LEN)

  if len(ct) <= TAG_LEN:
    return None, "the ciphertext is too short to hold a key and the GCM tag"

  if (len(ct) - TAG_LEN) > CT_LEN_MAX:
    return None, "a key of %d bytes, the mode takes up to %d" % (len(ct) - TAG_LEN, CT_LEN_MAX)

  line = "%s%d*%d*%s*%s*%s*%s" % (SIGNATURE, METHOD_KEYV1, ITERATIONS, salt.hex(), iv.hex(), ct[:-TAG_LEN].hex(), ct[-TAG_LEN:].hex())

  return line, None


def is_master_key(o: Any) -> bool:
  if isinstance(o, dict) == False:
    return False

  if "encryption_method" in o:
    if "content" in o:
      return True

  return False


def collect(o: Any, out: List[dict], depth: int = 0) -> None:
  if depth > 4:
    return

  if is_master_key(o):
    out.append(o)

    return

  if isinstance(o, list):
    for e in o:
      if is_master_key(e):
        out.append(e)

    return

  if isinstance(o, dict) == False:
    return

  keys = o.get("masterKeys")

  if isinstance(keys, list):
    for e in keys:
      if is_master_key(e):
        out.append(e)

  # the key that locks single notes, a KeyV1 master key of its own

  if is_master_key(o.get("noteLockKey")):
    out.append(o["noteLockKey"])

  # a settings.json, or a sync info nested as a string

  cache = o.get("syncInfoCache")

  if isinstance(cache, str):
    try:
      inner = json.loads(cache)
    except (ValueError, RecursionError):
      return

    collect(inner, out, depth + 1)


def from_item(text: str) -> List[dict]:
  # a serialized item ends with "name: value" lines, type_ 9 is a master key

  fields = {}

  for line in text.split("\n"):
    name, sep, value = line.rstrip("\r").partition(": ")

    if sep == "":
      continue

    fields[name] = value

  if fields.get("type_") != "9":
    return []

  if "encryption_method" in fields:
    if "content" in fields:
      return [fields]

  return []


def from_sqlite(path: str) -> Tuple[List[dict], Optional[str]]:
  out: List[dict] = []

  try:
    db = sqlite3.connect("file:%s?mode=ro" % urllib.parse.quote(os.path.abspath(path)), uri=True)
  except sqlite3.Error as e:
    return out, "cannot open the database: %s" % e

  try:
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]

    if "master_keys" in tables:
      for row in db.execute("SELECT id, encryption_method, content FROM master_keys"):
        out.append({"id": row[0], "encryption_method": row[1], "content": row[2]})

    if "settings" in tables:
      for row in db.execute("SELECT value FROM settings WHERE key = 'syncInfoCache'"):
        collect({"syncInfoCache": row[0]}, out)
  except sqlite3.Error as e:
    return out, "cannot read the database: %s" % e
  finally:
    db.close()

  return out, None


def extract(path: str) -> Tuple[List[str], List[str]]:
  lines: List[str] = []
  notes: List[str] = []

  try:
    with open(path, "rb") as f:
      data = f.read(READ_MAX + 1)
  except OSError as e:
    notes.append("cannot read: %s" % e.strerror)

    return lines, notes

  if len(data) > READ_MAX:
    notes.append("larger than %d bytes, not an info.json or a master key" % READ_MAX)

    return lines, notes

  keys: List[dict] = []

  if data.startswith(SQLITE_MAGIC):
    keys, err = from_sqlite(path)

    if isinstance(err, str):
      notes.append(err)
  else:
    if data.startswith(b"\xef\xbb\xbf"):
      data = data[3:]

    try:
      text = data.decode("utf-8")
    except UnicodeDecodeError:
      notes.append("neither UTF-8 text nor a SQLite database")

      return lines, notes

    stripped = text.lstrip()

    if stripped.startswith("{") or stripped.startswith("["):
      try:
        o = json.loads(stripped)
      except (ValueError, RecursionError):
        notes.append("not valid JSON")

        return lines, notes

      collect(o, keys)
    else:
      keys = from_item(text)

  if len(keys) == 0:
    if len(notes) == 0:
      notes.append("no Joplin master key found")

    return lines, notes

  seen = set()

  for mk in keys:
    ident = mk.get("id")

    name = ident if isinstance(ident, str) else "?"

    line, err = key_line(mk)

    if line is None:
      notes.append("master key %s: %s" % (name, err))

      continue

    if line in seen:
      continue

    seen.add(line)

    lines.append(line)

  return lines, notes


def main() -> int:
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s info.json|<id>.md|database.sqlite [...]\n" % sys.argv[0])

    return 1

  rc = 0

  for path in sys.argv[1:]:
    lines, notes = extract(path)

    for note in notes:
      sys.stderr.write("%s: %s\n" % (path, note))

    if len(lines) == 0:
      rc = 1

    for line in lines:
      sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
