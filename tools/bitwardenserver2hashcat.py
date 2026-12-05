#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the master password verifiers that a self-hosted Bitwarden server or a Vaultwarden server
# stores for its users, for hash-modes 23410 and 23411.
#
# Hash format: $bitwarden-server$<prf>*<client_iter>*<server_iter>*<email b64>*<server salt b64>*<hash b64>
#
# prf 1 is PBKDF2-HMAC-SHA256 (mode 23410: Vaultwarden, and Bitwarden servers on .NET 6 and older).
# prf 2 is PBKDF2-HMAC-SHA512 (mode 23411: Bitwarden servers on .NET 8, from 2024.2.x on). Such a
# server rewrites a prf 1 record as prf 2 at the user's next login, so one database can hold both.
#
# Vaultwarden, SQLite backend: give the database file, usually data/db.sqlite3. Vaultwarden runs it
# in WAL mode, so recent changes can sit in db.sqlite3-wal. Copy that file along with the database,
# into the same directory, or stop the server first so that it checkpoints.
#
#   bitwardenserver2hashcat.py vaultwarden db.sqlite3
#
# Bitwarden server: give the output of this query against its database, as CSV or tab separated
# text, one user per line. MasterPasswordSalt exists from 2026.3.0 on, leave it out before that.
#
#   SELECT Email, MasterPassword, Kdf, KdfIterations, MasterPasswordSalt FROM [User]
#
# With the MSSQL container of a standard install, for example:
#
#   sqlcmd -S localhost -U sa -d vault -h -1 -W -s "," -Q "SET NOCOUNT ON; SELECT Email, MasterPassword, Kdf, KdfIterations, MasterPasswordSalt FROM [User]" > users.csv
#   bitwardenserver2hashcat.py bitwarden users.csv
#
# From 2023.2.0 on, the server keeps the MasterPassword column encrypted with ASP.NET Core
# DataProtection, as "P|" followed by the protected value. To read those rows, give --keyring the
# directory of the server's key-*.xml files, bwdata/core/aspnet-dataprotection on a standard install.
# This needs the Python 'cryptography' package, and nothing else here does.
#
#   bitwardenserver2hashcat.py bitwarden users.csv --keyring bwdata/core/aspnet-dataprotection
#
# Rows that cannot give a hash (no master password, a client KDF other than PBKDF2, a wrapped value
# without --keyring) are reported on stderr and skipped.
#

import argparse
import base64
import csv
import glob
import hashlib
import hmac
import os
import pathlib
import sqlite3
import struct
import sys
import uuid
import xml.etree.ElementTree as ElementTree

SIGNATURE = "$bitwarden-server$"

KDF_PBKDF2   = 0
KDF_ARGON2ID = 1

PROTECTED_PREFIX = "P|"

# ASP.NET Core DataProtection: the application name Bitwarden sets with SetApplicationName, then the
# purpose of the database field protector.

DP_PURPOSES = ["Bitwarden", "DatabaseFieldProtection"]

DP_MAGIC = 0x09F0C9F0

DP_KEY_MODIFIER_LEN = 16
DP_BLOCK_LEN = 16

DP_ENCRYPTION = {"AES_128_CBC": 16, "AES_192_CBC": 24, "AES_256_CBC": 32}

DP_VALIDATION = {"HMACSHA256": hashlib.sha256, "HMACSHA512": hashlib.sha512}


def warn(msg):
  print(msg, file=sys.stderr)


def normalise_email(email):
  # The client salts with the trimmed, lowercased e-mail.
  return email.strip().lower()


def kdf_name(kdf):
  if kdf == KDF_ARGON2ID: return "Argon2id"

  return "an unknown KDF"


def b64(data):
  return base64.b64encode(data).decode("ascii")


def hash_line(prf, client_iter, server_iter, salt_c, server_salt, subkey):
  return "%s%d*%d*%d*%s*%s*%s" % (SIGNATURE, prf, client_iter, server_iter, b64(salt_c), b64(server_salt), b64(subkey))


# ASP.NET Core DataProtection unprotect, CBC and HMAC.
#
# A protected value is base64url without padding. Its bytes are the magic 0x09F0C9F0, the key id
# (a GUID in .NET byte order), the key modifier, the IV, the AES-CBC ciphertext and the MAC over IV
# and ciphertext. The AES and HMAC subkeys come from the key's master key through SP800-108 in
# counter mode with HMAC-SHA512, labelled with the AAD and with the context header and the key
# modifier as context. The AAD is the magic, the key id, the purpose count and the purposes.

def sp800_108_ctr_hmac_sha512(kdk, label, context, out_len):
  out = b""

  tail = struct.pack(">I", out_len * 8)

  i = 1

  while len(out) < out_len:
    out += hmac.new(kdk, struct.pack(">I", i) + label + b"\x00" + context + tail, hashlib.sha512).digest()

    i += 1

  return out[:out_len]


def dp_7bit_length(n):
  out = b""

  while n >= 0x80:
    out += bytes([(n & 0x7f) | 0x80])

    n >>= 7

  return out + bytes([n])


def dp_aad(key_id, purposes):
  aad = struct.pack(">I", DP_MAGIC) + key_id + struct.pack(">I", len(purposes))

  for purpose in purposes:
    raw = purpose.encode("utf-8")

    aad += dp_7bit_length(len(raw)) + raw

  return aad


def dp_cipher(key, iv):
  from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

  return Cipher(algorithms.AES(key), modes.CBC(iv))


def dp_context_header(enc_len, mac_hash):
  mac_len = mac_hash().digest_size

  keys = sp800_108_ctr_hmac_sha512(b"", b"", b"", enc_len + mac_len)

  k_e = keys[:enc_len]
  k_h = keys[enc_len:]

  # The encryption of the empty string is one block of PKCS#7 padding.
  encryptor = dp_cipher(k_e, bytes(DP_BLOCK_LEN)).encryptor()

  empty_ct = encryptor.update(bytes([DP_BLOCK_LEN] * DP_BLOCK_LEN)) + encryptor.finalize()

  empty_mac = hmac.new(k_h, b"", mac_hash).digest()

  return bytes([0, 0]) + struct.pack(">IIII", enc_len, DP_BLOCK_LEN, mac_len, mac_len) + empty_ct + empty_mac


def dp_decrypt(kdk, enc_len, mac_hash, aad, blob):
  # The authenticated encryptor itself: blob is key modifier, IV, ciphertext and MAC.
  mac_len = mac_hash().digest_size

  if len(blob) < (DP_KEY_MODIFIER_LEN + DP_BLOCK_LEN + mac_len):
    raise ValueError("protected value too short")

  key_modifier = blob[:DP_KEY_MODIFIER_LEN]

  iv  = blob[DP_KEY_MODIFIER_LEN:DP_KEY_MODIFIER_LEN + DP_BLOCK_LEN]
  ct  = blob[DP_KEY_MODIFIER_LEN + DP_BLOCK_LEN:len(blob) - mac_len]
  mac = blob[len(blob) - mac_len:]

  if (len(ct) == 0) or ((len(ct) % DP_BLOCK_LEN) != 0):
    raise ValueError("protected value has a bad ciphertext length")

  context = dp_context_header(enc_len, mac_hash) + key_modifier

  subkeys = sp800_108_ctr_hmac_sha512(kdk, aad, context, enc_len + mac_len)

  k_enc = subkeys[:enc_len]
  k_mac = subkeys[enc_len:]

  if hmac.compare_digest(hmac.new(k_mac, iv + ct, mac_hash).digest(), mac) == False:
    raise ValueError("MAC mismatch (wrong key or purpose)")

  decryptor = dp_cipher(k_enc, iv).decryptor()

  padded = decryptor.update(ct) + decryptor.finalize()

  pad = padded[-1]

  if (pad < 1) or (pad > DP_BLOCK_LEN) or (padded[-pad:] != bytes([pad] * pad)):
    raise ValueError("bad padding")

  return padded[:-pad]


def b64url_decode(text):
  return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class KeyRing:
  def __init__(self, directory):
    self.keys = {}

    paths = sorted(glob.glob(os.path.join(directory, "key-*.xml")))

    if len(paths) == 0:
      raise ValueError("%s: no key-*.xml files" % directory)

    for path in paths:
      root = ElementTree.parse(path).getroot()

      key_id = root.get("id")

      if key_id is None:
        continue

      self.keys[uuid.UUID(key_id)] = (path, root)

  def lookup(self, key_id):
    if (key_id in self.keys) == False:
      raise ValueError("key %s is not in the key ring" % key_id)

    path, root = self.keys[key_id]

    encryption = root.find("./descriptor/descriptor/encryption")
    validation = root.find("./descriptor/descriptor/validation")

    value = root.find("./descriptor/descriptor/masterKey/value")

    if (encryption is None) or (validation is None):
      raise ValueError("%s: no CBC and HMAC descriptor (only those are supported)" % path)

    if (value is None) or (value.text is None):
      raise ValueError("%s: the master key is not stored in plain form" % path)

    enc_name = encryption.get("algorithm")
    mac_name = validation.get("algorithm")

    if ((enc_name in DP_ENCRYPTION) == False) or ((mac_name in DP_VALIDATION) == False):
      raise ValueError("%s: unsupported algorithms %s and %s" % (path, enc_name, mac_name))

    return (base64.b64decode(value.text.strip()), DP_ENCRYPTION[enc_name], DP_VALIDATION[mac_name])


def unprotect(keyring, text):
  blob = b64url_decode(text)

  if (len(blob) < 20) or (struct.unpack(">I", blob[:4])[0] != DP_MAGIC):
    raise ValueError("not a DataProtection payload")

  key_id = uuid.UUID(bytes_le=blob[4:20])

  kdk, enc_len, mac_hash = keyring.lookup(key_id)

  plain = dp_decrypt(kdk, enc_len, mac_hash, dp_aad(blob[4:20], DP_PURPOSES), blob[20:])

  return plain.decode("utf-8")


# Bitwarden server rows

def identity_v3(text):
  # 0x01 | prf u32 BE | iter u32 BE | salt length u32 BE | salt | subkey
  raw = base64.b64decode(text, validate=True)

  if (len(raw) < 13) or (raw[0] != 0x01):
    raise ValueError("not an ASP.NET Core Identity V3 hash")

  prf, server_iter, salt_len = struct.unpack(">III", raw[1:13])

  salt   = raw[13:13 + salt_len]
  subkey = raw[13 + salt_len:]

  if (prf in (1, 2)) == False:
    raise ValueError("Identity V3 PRF %d is not supported (1 is HMAC-SHA256, 2 is HMAC-SHA512)" % prf)

  if (salt_len < 1) or (salt_len > 64) or (len(salt) != salt_len):
    raise ValueError("bad salt length %d" % salt_len)

  if len(subkey) != 32:
    raise ValueError("subkey is %d bytes, expected 32" % len(subkey))

  return (prf, server_iter, salt, subkey)


def is_null(value):
  return (value is None) or (value.strip() == "") or (value.strip().upper() == "NULL")


def open_keyring(directory):
  try:
    import cryptography.hazmat.primitives.ciphers
  except ImportError:
    warn("--keyring needs the Python 'cryptography' package")

    return None

  try:
    keyring = KeyRing(directory)
  except (OSError, ValueError, ElementTree.ParseError) as e:
    warn("--keyring: %s" % e)

    return None

  return keyring


def process_bitwarden(path, keyring):
  try:
    with open(path, newline="", encoding="utf-8-sig") as f:
      text = f.read()
  except (OSError, UnicodeDecodeError) as e:
    warn("%s: %s" % (path, e))

    return 1

  delimiter = "\t" if "\t" in text else ","

  rows = csv.reader(text.splitlines(), delimiter=delimiter)

  for number, row in enumerate(rows, start=1):
    if len(row) == 0: continue

    if (len(row) == 1) and (row[0].strip() == ""): continue

    if row[0].strip().lower() == "email": continue

    if len(row) < 4:
      warn("line %d: expected Email, MasterPassword, Kdf, KdfIterations[, MasterPasswordSalt]" % number)

      continue

    email, master_password, kdf, kdf_iterations = [field.strip() for field in row[:4]]

    # The salt itself is used as stored, only the padding of the text export is removed.
    master_password_salt = row[4].strip() if (len(row) > 4) and (is_null(row[4]) == False) else None

    if is_null(master_password) == True:
      warn("%s: no master password (key connector, SSO or invited), skipped" % email)

      continue

    if (kdf.isdigit() == False) or (kdf_iterations.isdigit() == False):
      warn("line %d: Kdf and KdfIterations must be numbers" % number)

      continue

    if int(kdf) != KDF_PBKDF2:
      warn("%s: Kdf %s is %s, which these modes do not cover, skipped" % (email, kdf, kdf_name(int(kdf))))

      continue

    if master_password.startswith(PROTECTED_PREFIX) == True:
      if keyring is None:
        warn("%s: MasterPassword is DataProtection wrapped, give --keyring to unwrap it, skipped" % email)

        continue

      try:
        master_password = unprotect(keyring, master_password[len(PROTECTED_PREFIX):])
      except ValueError as e:
        warn("%s: cannot unwrap MasterPassword: %s, skipped" % (email, e))

        continue

    try:
      prf, server_iter, server_salt, subkey = identity_v3(master_password)
    except ValueError as e:
      warn("%s: %s, skipped" % (email, e))

      continue

    salt_c = normalise_email(email) if master_password_salt is None else master_password_salt

    print(hash_line(prf, int(kdf_iterations), server_iter, salt_c.encode("utf-8"), server_salt, subkey))

  return 0


# Vaultwarden

def process_vaultwarden(path):
  if os.path.isfile(path) == False:
    warn("%s: no such file" % path)

    return 1

  uri = pathlib.Path(path).resolve().as_uri() + "?mode=ro"

  try:
    db = sqlite3.connect(uri, uri=True)

    columns = [row[1] for row in db.execute("PRAGMA table_info(users)")]
  except sqlite3.Error as e:
    warn("%s: %s" % (path, e))

    return 1

  for name in ("email", "salt", "password_hash", "password_iterations", "client_kdf_type", "client_kdf_iter"):
    if (name in columns) == False:
      warn("%s: table users has no column %s, is this a Vaultwarden database?" % (path, name))

      return 1

  query = "SELECT email, salt, password_hash, password_iterations, client_kdf_type, client_kdf_iter FROM users"

  try:
    users = db.execute(query).fetchall()
  except sqlite3.Error as e:
    warn("%s: %s" % (path, e))

    return 1

  for email, salt, password_hash, password_iterations, client_kdf_type, client_kdf_iter in users:
    if (password_hash is None) or (len(password_hash) == 0):
      warn("%s: no master password (SSO or invited), skipped" % email)

      continue

    if client_kdf_type != KDF_PBKDF2:
      warn("%s: client_kdf_type %s is %s, which these modes do not cover, skipped" % (email, client_kdf_type, kdf_name(client_kdf_type)))

      continue

    if (salt is None) or (len(password_hash) != 32) or (len(salt) < 1) or (len(salt) > 64):
      warn("%s: unexpected salt or hash length, skipped" % email)

      continue

    print(hash_line(1, client_kdf_iter, password_iterations, normalise_email(email).encode("utf-8"), bytes(salt), bytes(password_hash)))

  db.close()

  return 0


def main():
  parser = argparse.ArgumentParser(description="Bitwarden server and Vaultwarden master password hashes for hashcat modes 23410 and 23411")

  sub = parser.add_subparsers(dest="source", required=True)

  p_vw = sub.add_parser("vaultwarden", help="read the users table of a Vaultwarden SQLite database")
  p_vw.add_argument("database", help="path to db.sqlite3")

  p_bw = sub.add_parser("bitwarden", help="read Bitwarden server [User] rows given as CSV or tab separated text")
  p_bw.add_argument("rows", help="output of SELECT Email, MasterPassword, Kdf, KdfIterations[, MasterPasswordSalt] FROM [User]")
  p_bw.add_argument("--keyring", metavar="DIR", help="the aspnet-dataprotection directory, to unwrap P| values")

  args = parser.parse_args()

  if args.source == "vaultwarden":
    return process_vaultwarden(args.database)

  if args.keyring is None: return process_bitwarden(args.rows, None)

  keyring = open_keyring(args.keyring)

  if keyring is None: return 1

  return process_bitwarden(args.rows, keyring)


if __name__ == "__main__":
  sys.exit(main())
