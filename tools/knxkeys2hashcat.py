#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Extracts the keyring password check of a KNX ETS keyring (.knxkeys) for hash-mode 50400.
#
# The Signature attribute of the Keyring element is the first 16 bytes of SHA-256 over a byte
# stream built from the document, followed by the base64 of PBKDF2-HMAC-SHA256 (password,
# "1.keyring.ets.knx.org", 65536 iterations, 16 bytes) with a length byte in front. The stream has,
# for each element start, 0x01 and the name, then the attributes sorted by name, each as name and
# value, leaving out xmlns and Signature. Each element end adds 0x02. Every name and value is UTF-8
# with one length byte in front. This follows the readers in xknx (secure/keyring.py) and calimero.
#
# The stream does not depend on the password, so this tool hashes all of it except the last 1 to
# 64 bytes and writes the SHA-256 state, the number of bytes it covers and the rest:
#
#   $knxkeys$*midstate*processed_length*tail*signature

import base64
import re
import struct
import sys
import xml.parsers.expat

from typing import List, Optional

SIGNATURE = "$knxkeys$"

NAMESPACE = "http://knx.org/xml/keyring/1"

FILE_SIZE_MAX = 16 * 1024 * 1024

K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]


class Refused(Exception):
  pass


def usage() -> None:
  sys.stderr.write("usage: %s [--] file.knxkeys [file.knxkeys ...]\n" % sys.argv[0])
  sys.stderr.write("\n")
  sys.stderr.write("The keyring is the .knxkeys file that ETS exports with a keyring password, for\n")
  sys.stderr.write("example for KNX IP Secure tunnelling or KNX Data Secure group keys.\n")


def rotr(x: int, n: int) -> int:
  out = ((x >> n) | (x << (32 - n))) & 0xffffffff

  return out


def sha256_compress(h: List[int], block: bytes) -> List[int]:
  w = list(struct.unpack(">16I", block))

  for i in range(16, 64):
    s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
    s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)

    w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff)

  a, b, c, d, e, f, g, hh = h

  for i in range(64):
    t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ ((e ^ 0xffffffff) & g)) + K[i] + w[i]) & 0xffffffff
    t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & 0xffffffff

    hh = g
    g  = f
    f  = e
    e  = (d + t1) & 0xffffffff
    d  = c
    c  = b
    b  = a
    a  = (t1 + t2) & 0xffffffff

  out = [(x + y) & 0xffffffff for x, y in zip(h, [a, b, c, d, e, f, g, hh])]

  return out


class Stream:
  def __init__(self):
    self.out  = bytearray()
    self.root = True
    self.sig  = None

  def string(self, what: str, value: str) -> None:
    b = value.encode("utf-8")

    # one length byte: xknx raises on a longer string, bussard refuses it, calimero keeps the low
    # byte, and what ETS writes is not known

    if len(b) > 255: raise Refused("%s is %d bytes, more than the one length byte of the signature can describe" % (what, len(b)))

    self.out.append(len(b))
    self.out.extend(b)

  def start(self, name: str, attrs: dict) -> None:
    # xknx signs the qualified names, calimero and bussard the local names, ETS writes no prefixes

    if ":" in name: raise Refused("element name %r has a namespace prefix, the readers disagree on how to sign it" % name)

    for k in attrs:
      if ":" in k: raise Refused("attribute %r has a namespace prefix, the readers disagree on how to sign it" % k)

    if self.root == True:
      if name != "Keyring": raise Refused("the root element is %r, not Keyring" % name)

      if attrs.get("xmlns") != NAMESPACE: raise Refused("the Keyring namespace is %r, not %s" % (attrs.get("xmlns"), NAMESPACE))

      if ("Signature" in attrs) == False: raise Refused("the Keyring element has no Signature attribute")

      self.sig  = attrs["Signature"]
      self.root = False

    self.out.append(1)

    self.string("element name", name)

    for k, v in sorted(attrs.items()):
      if k in ("xmlns", "Signature"): continue

      self.string("attribute name", k)
      self.string("value of attribute %s" % k, v)

  def end(self, name: str) -> None:
    self.out.append(2)


def doctype(*args) -> None:
  raise Refused("the file has a DOCTYPE, which a keyring never has")


def entity(*args) -> None:
  raise Refused("the file declares an entity, which a keyring never does")


def build_stream(data: bytes) -> Stream:
  body = data[3:] if data.startswith(b"\xef\xbb\xbf") else data

  try:
    body.decode("utf-8")
  except UnicodeDecodeError:
    raise Refused("not UTF-8, ETS writes keyrings in UTF-8")

  m = re.match(rb"\s*<\?xml[^>]*?encoding\s*=\s*[\"']([^\"']*)[\"']", body)

  declared = b"utf-8" if m is None else m.group(1).lower()

  if declared != b"utf-8": raise Refused("declared encoding %r, ETS writes UTF-8" % declared.decode("ascii", "replace"))

  s = Stream()

  p = xml.parsers.expat.ParserCreate()

  p.SetParamEntityParsing(xml.parsers.expat.XML_PARAM_ENTITY_PARSING_NEVER)

  p.StartDoctypeDeclHandler = doctype
  p.EntityDeclHandler       = entity
  p.StartElementHandler     = s.start
  p.EndElementHandler       = s.end

  try:
    p.Parse(data, True)
  except xml.parsers.expat.ExpatError as e:
    raise Refused("not well-formed XML (%s)" % e)

  if s.sig is None: raise Refused("no Keyring element")

  return s


def hash_line(data: bytes) -> str:
  s = build_stream(data)

  sig_b64 = s.sig.strip()

  if re.fullmatch(r"[A-Za-z0-9+/]{22}==", sig_b64) is None: raise Refused("the Signature attribute %r is not the base64 of 16 bytes" % s.sig[:64])

  sig = base64.b64decode(sig_b64)

  stream = bytes(s.out)

  # the last 1 to 64 bytes go to the kernel, everything before is a whole number of blocks

  tail_len  = ((len(stream) - 1) % 64) + 1
  processed = len(stream) - tail_len

  h = list(IV)

  for i in range(0, processed, 64):
    h = sha256_compress(h, stream[i:i + 64])

  midstate = b"".join(struct.pack(">I", x) for x in h)

  out = "%s*%s*%d*%s*%s" % (SIGNATURE, midstate.hex(), processed, stream[processed:].hex(), sig.hex())

  return out


def process(path: str) -> Optional[str]:
  try:
    with open(path, "rb") as f:
      data = f.read(FILE_SIZE_MAX + 1)
  except OSError as e:
    sys.stderr.write("%s: cannot read (%s)\n" % (path, e.strerror))
    return None

  if len(data) == 0:
    sys.stderr.write("%s: empty file\n" % path)
    return None

  if len(data) > FILE_SIZE_MAX:
    sys.stderr.write("%s: larger than %d bytes, not a keyring\n" % (path, FILE_SIZE_MAX))
    return None

  try:
    line = hash_line(data)
  except Refused as e:
    sys.stderr.write("%s: %s\n" % (path, e))
    return None

  return line


def main() -> int:
  args = sys.argv[1:]

  if (len(args) > 0) and (args[0] == "--"):
    args = args[1:]
  elif (len(args) > 0) and (args[0].startswith("-")):
    usage()
    return 1

  if len(args) == 0:
    usage()
    return 1

  rc = 0

  for path in args:
    line = process(path)

    if line is None:
      rc = 1
      continue

    print(line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
