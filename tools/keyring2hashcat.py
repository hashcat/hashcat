#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Write the hash line of a GNOME Keyring binary keyring file for hash-mode 36420.
#
# These are the files gnome-keyring keeps in ~/.local/share/keyrings, login.keyring among them. The
# header is in clear: a magic, the keyring name and times, the iteration count and the salt of the
# key derivation, then the item ids and their hashed attributes. The secrets follow in one AES-128-CBC
# block that opens with the MD5 of the rest of itself. That block is what the hash line carries, so
# the item list has to be walked to find where it starts.
#
# The line is the one JtR's keyring format reads: $keyring$salt*iterations*size*0*ciphertext.

import argparse
import struct
import sys

MAGIC = b"GnomeKeyring\n\r\0\n"

# the whole encrypted block goes into the hash, because its MD5 covers all of it. hashcat keeps it in
# a buffer of this size for each hash. A keyring item takes a few hundred bytes, so this holds
# hundreds of them.

CT_MAX = 65536

# a string or byte array length of all ones is a NULL string, and gnome-keyring refuses any length
# from 0x7fffffff up

STR_NULL = 0xffffffff
STR_MAX  = 0x7fffffff

ATTR_STRING = 0
ATTR_UINT32 = 1


class Reader:
  def __init__(self, data: bytes):
    self.data = data
    self.pos  = 0

  def take(self, n: int, what: str) -> bytes:
    if (n > len(self.data)) or (self.pos > (len(self.data) - n)):
      raise ValueError("the file ends inside the %s at offset %u" % (what, self.pos))

    out = self.data[self.pos:self.pos + n]

    self.pos += n

    return out

  def u32(self, what: str) -> int:
    return struct.unpack(">I", self.take(4, what))[0]

  def string(self, what: str) -> None:
    n = self.u32(what + " length")

    if n == STR_NULL: return

    if n >= STR_MAX:
      raise ValueError("the %s at offset %u claims %u bytes" % (what, self.pos - 4, n))

    self.take(n, what)


def hash_line(data: bytes) -> tuple:
  if data[0:len(MAGIC)] != MAGIC:
    if data.lstrip().startswith(b"[keyring]"):
      raise ValueError("an unencrypted keyring, there is no password to recover")

    raise ValueError("no GnomeKeyring magic, this is not a binary keyring file")

  r = Reader(data)

  r.take(len(MAGIC), "magic")

  major, minor, crypto, hash_type = r.take(4, "version")

  if (major != 0) or (minor != 0) or (crypto != 0) or (hash_type != 0):
    raise ValueError("version %u.%u with crypto %u and hash %u is not the AES and SHA-256 keyring this mode reads" % (major, minor, crypto, hash_type))

  r.string("keyring name")

  r.take(8, "creation time")
  r.take(8, "modification time")
  r.take(4, "flags")
  r.take(4, "lock timeout")

  iterations = r.u32("iteration count")

  salt = r.take(8, "salt")

  r.take(16, "reserved words")

  num_items = r.u32("item count")

  # the clear part of each item: an id, a type and its attributes, whose values are hashed

  for i in range(num_items):
    r.u32("item %u id" % i)
    r.u32("item %u type" % i)

    num_attrs = r.u32("item %u attribute count" % i)

    for j in range(num_attrs):
      r.string("item %u attribute %u name" % (i, j))

      attr_type = r.u32("item %u attribute %u type" % (i, j))

      if attr_type == ATTR_STRING:
        r.string("item %u attribute %u value" % (i, j))
      elif attr_type == ATTR_UINT32:
        r.u32("item %u attribute %u value" % (i, j))
      else:
        raise ValueError("item %u attribute %u has unknown type %u" % (i, j, attr_type))

  crypto_size = r.u32("encrypted block size")

  if iterations == 0:
    raise ValueError("the header asks for 0 iterations, which gnome-keyring cannot open either")

  if (crypto_size % 16) != 0:
    raise ValueError("the encrypted block is %u bytes, which is not a whole number of AES blocks" % crypto_size)

  if crypto_size == 0:
    raise ValueError("the encrypted block is empty")

  if crypto_size > CT_MAX:
    raise ValueError("the encrypted block is %u bytes and hash-mode 36420 takes at most %u" % (crypto_size, CT_MAX))

  ct = r.take(crypto_size, "encrypted block")

  line = "$keyring$%s*%u*%u*0*%s" % (salt.hex(), iterations, crypto_size, ct.hex())

  return (line, num_items, iterations)


def main() -> int:
  parser = argparse.ArgumentParser(description="Write the hash line of a GNOME Keyring binary keyring file for hash-mode 36420.")

  parser.add_argument("path", nargs="+", help="a .keyring file, such as ~/.local/share/keyrings/login.keyring")

  args = parser.parse_args()

  rc = 0

  for path in args.path:
    try:
      with open(path, "rb") as fd:
        line, num_items, iterations = hash_line(fd.read())
    except ValueError as e:
      sys.stderr.write("%s: %s\n" % (path, e))

      rc = 1

      continue
    except OSError as e:
      sys.stderr.write("%s: %s\n" % (path, e.strerror))

      rc = 1

      continue

    sys.stderr.write("%s: %u item(s), %u iterations\n" % (path, num_items, iterations))

    print(line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
