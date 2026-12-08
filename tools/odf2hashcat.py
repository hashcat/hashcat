#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 18410 from an ODF document saved with wholesome encryption, which is
# what LibreOffice 24.8 and later write for a password-protected file in the default ODF format
# version (24.2 only with experimental features on). Such a document holds three files: mimetype,
# META-INF/manifest.xml and encrypted-package.
#
# The manifest gives the Argon2id parameters, the salt and the AES-256-GCM IV. encrypted-package is
# the IV, the ciphertext and a 16-byte tag. Only the start of the ciphertext goes into the hash: the
# kernel decrypts it and inflates it far enough to find the stored mimetype an ODF package starts
# with.
#
# Hash format: $odf$*2*t*m*p*salt*iv*ct
#
#   t, m, p  Argon2id iterations, memory in KiB, lanes
#   salt     the 16-byte Argon2 salt, hex encoded
#   iv       the 12-byte GCM IV, hex encoded
#   ct       the first 512 bytes of the ciphertext at most, hex encoded
#
# Documents encrypted the older way, per file with PBKDF2, are for modes 18400 and 18600 and their
# own extractor.
#

import base64
import sys
import zipfile
import zlib
import xml.etree.ElementTree as ET

CT_MAX = 512

NS_MANIFEST = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"
NS_LOEXT    = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"

ALG_CIPHER    = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
ALG_START_KEY = "http://www.w3.org/2001/04/xmlenc#sha256"
ALG_KDF       = "urn:org:documentfoundation:names:experimental:office:manifest:argon2id"


def m(name):
  return "{%s}%s" % (NS_MANIFEST, name)


def lo(name):
  return "{%s}%s" % (NS_LOEXT, name)


def extract(path):
  try:
    z = zipfile.ZipFile(path)
  except (OSError, zipfile.BadZipFile) as e:
    sys.stderr.write("%s: %s\n" % (path, e))
    return None

  names = z.namelist()

  if (("encrypted-package" in names) is False) or (("META-INF/manifest.xml" in names) is False):
    sys.stderr.write("%s: no encrypted-package, not an ODF document with wholesome encryption\n" % path)
    return None

  try:
    root = ET.fromstring(z.read("META-INF/manifest.xml"))
  except (ET.ParseError, zipfile.BadZipFile, zlib.error, NotImplementedError, KeyError, RuntimeError) as e:
    sys.stderr.write("%s: unreadable manifest: %s\n" % (path, e))
    return None

  entry = None

  for e in root.iter(m("file-entry")):
    if e.get(m("full-path")) == "encrypted-package":
      entry = e

  if entry is None:
    sys.stderr.write("%s: the manifest has no entry for encrypted-package\n" % path)
    return None

  algorithm = entry.find("./%s/%s" % (m("encryption-data"), m("algorithm")))
  start_key = entry.find("./%s/%s" % (m("encryption-data"), m("start-key-generation")))
  kdf       = entry.find("./%s/%s" % (m("encryption-data"), m("key-derivation")))

  if (algorithm is None) or (start_key is None) or (kdf is None):
    sys.stderr.write("%s: the encryption data is incomplete\n" % path)
    return None

  if algorithm.get(m("algorithm-name")) != ALG_CIPHER:
    sys.stderr.write("%s: cipher %s, not AES-256-GCM\n" % (path, algorithm.get(m("algorithm-name"))))
    return None

  if start_key.get(m("start-key-generation-name")) != ALG_START_KEY:
    sys.stderr.write("%s: start key %s, not SHA-256\n" % (path, start_key.get(m("start-key-generation-name"))))
    return None

  if kdf.get(m("key-derivation-name")) != ALG_KDF:
    sys.stderr.write("%s: key derivation %s, not Argon2id\n" % (path, kdf.get(m("key-derivation-name"))))
    return None

  if (kdf.get(m("key-size")) != "32") or (start_key.get(m("key-size")) != "32"):
    sys.stderr.write("%s: a key size other than 32\n" % path)
    return None

  try:
    t = int(kdf.get(lo("argon2-iterations")))
    mem = int(kdf.get(lo("argon2-memory")))
    p = int(kdf.get(lo("argon2-lanes")))

    salt = base64.b64decode(kdf.get(m("salt")))
    iv   = base64.b64decode(algorithm.get(m("initialisation-vector")))
  except (TypeError, ValueError) as e:
    sys.stderr.write("%s: bad Argon2 parameters or encoding: %s\n" % (path, e))
    return None

  if (len(salt) != 16) or (len(iv) != 12):
    sys.stderr.write("%s: salt or IV of unexpected length\n" % path)
    return None

  try:
    blob = z.read("encrypted-package")
  except (zipfile.BadZipFile, zlib.error, NotImplementedError, KeyError, RuntimeError) as e:
    sys.stderr.write("%s: unreadable encrypted-package: %s\n" % (path, e))
    return None

  # the IV, then the ciphertext, then a 16-byte tag

  if len(blob) < 12 + 16 + 16:
    sys.stderr.write("%s: encrypted-package is too short\n" % path)
    return None

  if blob[0:12] != iv:
    sys.stderr.write("%s: the IV in encrypted-package does not match the manifest\n" % path)
    return None

  ct = blob[12:-16][:CT_MAX]

  return "$odf$*2*%d*%d*%d*%s*%s*%s" % (t, mem, p, salt.hex(), iv.hex(), ct.hex())


def main():
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s <document> [document ...]\n" % sys.argv[0])
    return 1

  rc = 0

  for path in sys.argv[1:]:
    line = extract(path)

    if line is None:
      rc = 1
      continue

    print(line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
