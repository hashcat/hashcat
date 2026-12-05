#!/usr/bin/env python3

# Author......: See docs/credits.txt
# License.....: MIT

# Extracts a hashcat hash from a Samourai Wallet or Ashigaru backup file, samourai.txt or
# ashigaru.txt, which is
#
#   {"version":2,"payload":"<base64>","external":false}
#
# A file that is not JSON, or has no payload, is the payload itself, which the wallet reads as
# version 1. The password is the BIP39 passphrase of the wallet, or the backup password given when
# the backup was exported from a wallet without one.
#
# Version 2 is "openssl enc -aes-256-cbc -md sha256 -pbkdf2 -iter 15000 -a", which hash-mode 2310
# takes. The plaintext is the wallet as JSON, and every writer puts the wallet first, so it starts
# with {"wallet":{". The Android app follows that with "testnet" and the desktop library with other
# keys, so the line checks for no more than that, and only for the part in front of the colon.
#
# Version 1 is the 16 byte IV, which is also the PBKDF2 salt, followed by AES-256-CBC under a key of
# 5000 iterations of PBKDF2-HMAC-SHA1. That is the Blockchain.info wallet format hash-mode 15200
# takes.

import argparse
import base64
import binascii
import json
import sys

V2_ITER = 15000
V1_ITER = 5000

# The start of the plaintext of every backup, without the colon that follows it. openssl2hashcat.py
# refuses a colon in the known plaintext, because tools that split a cracked line at its first colon
# would cut it, and both tools keep to that rule. The kernel searches the first block for
# these 9 bytes at eight positions, so a wrong password passes with odds of 8 in 2^72. Together with
# the padding, which lets one in 255 through, that is about one in 2^77.

KPT = '{"wallet"'

# The kernel of hash-mode 15200 reads the IV and the three blocks after it, and its parser wants at
# least 72 bytes. The line carries the first 80 bytes, so its size does not grow with the wallet.

V1_LEN = 80


def v2_line(path, data):
  salt = data[8:16]
  ct   = data[16:]

  if (len(ct) == 0) or ((len(ct) % 16) != 0):
    sys.stderr.write("%s: the ciphertext is not a whole number of AES blocks\n" % path)
    return None

  head = "$openssl-pbkdf2$0$2$%d$8$%s" % (V2_ITER, salt.hex())

  if len(ct) == 16:
    line = "%s$%s$1$1$%s" % (head, ct.hex(), KPT)

    return line

  # the known plaintext is at the start, so the first block is all the search needs

  first = ct[:16]

  line = "%s$%s$0$%d$%s$1$%s" % (head, ct[-32:].hex(), len(first), first.hex(), KPT)

  return line


def v1_line(path, data, bare):
  if (len(data) < V1_LEN) or ((len(data) % 16) != 0):
    if bare is True:
      sys.stderr.write("%s: neither a backup file nor a payload of version 1, which is a whole number of AES blocks and at least %d bytes\n" % (path, V1_LEN))
    else:
      sys.stderr.write("%s: a version 1 payload is a whole number of AES blocks and at least %d bytes, this one is %d\n" % (path, V1_LEN, len(data)))

    return None

  head = data[:V1_LEN]

  line = "$blockchain$v2$%d$%d$%s" % (V1_ITER, len(head), head.hex())

  return line


def process(path):
  try:
    with open(path, "rb") as f:
      raw = f.read()
  except OSError as e:
    sys.stderr.write("%s: %s\n" % (path, e.strerror))
    return False

  version = None
  payload = None

  try:
    backup = json.loads(raw.decode("utf-8"))
  except (UnicodeDecodeError, ValueError):
    backup = None

  if (isinstance(backup, dict) is True) and ("payload" in backup):
    payload = backup["payload"]
    version = backup.get("version", 1)

    # str.isdigit() also takes characters such as superscript digits, which int() refuses

    if (isinstance(version, str) is True) and (version.isascii() is True) and (version.isdigit() is True):
      version = int(version)

    # JSON true and false would pass as the integers 1 and 0

    if (isinstance(payload, str) is False) or (isinstance(version, int) is False) or (isinstance(version, bool) is True):
      sys.stderr.write("%s: the payload or the version is not what a backup holds\n" % path)
      return False

    payload = payload.encode("ascii", "replace")
  else:
    payload = raw

  # the payload carries a line break every 64 characters

  try:
    data = base64.b64decode(b"".join(payload.split()), validate=True)
  except (binascii.Error, ValueError):
    sys.stderr.write("%s: the payload is not base64\n" % path)
    return False

  bare = (version is None)

  if bare is True:
    # The wallet reads a bare payload as version 1. One that starts with the header of version 2
    # can only have been cut out of a version 2 file.

    version = 1

    if data.startswith(b"Salted__") is True: version = 2

  if version == 2:
    if data.startswith(b"Salted__") is False:
      sys.stderr.write("%s: a version 2 payload starts with Salted__, this one does not\n" % path)
      return False

    line = v2_line(path, data)
  elif version == 1:
    line = v1_line(path, data, bare)
  else:
    sys.stderr.write("%s: version %d is not one this tool knows, only 1 and 2 are\n" % (path, version))
    return False

  if line is None: return False

  sys.stdout.write(line + "\n")

  return True


if __name__ == "__main__":
  parser = argparse.ArgumentParser(description="Samourai Wallet or Ashigaru backup to hashcat -m 2310 (version 2) or -m 15200 (version 1)")

  parser.add_argument("files", nargs="+", help="samourai.txt, ashigaru.txt or a bare payload")

  args = parser.parse_args()

  rc = 0

  for path in args.files:
    if process(path) == False: rc = 1

  sys.exit(rc)
