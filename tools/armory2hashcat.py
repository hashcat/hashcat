#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash of an encrypted Armory Bitcoin wallet, hash-mode 51400.
#
# Reads the .wallet files of Armory up to 0.96.x. Armory 0.97 writes another format, which is refused. The base64 text of btcrecover's extract-armory-privkey.py is accepted as well, either
# in a file or in place of a file name.
#
# Hash format:
#
#   $armory$1*memory*iterations*seed_hex*iv_hex*encrypted_key_hex*hash160_hex
#
# The line holds the encrypted private key of one address and the hash160 of its public key. Whoever
# cracks the line can spend what is on that address. The keys of a wallet form a chain, and a private
# key together with the chain code and the public key gives every later key as well. The chain code is
# not in the line, but it is not encrypted in the wallet or in a watching-only copy of it. So the last
# key of the chain in the file is taken, which gives the fewest addresses. An imported key is only
# used if the chain has none, and the root key, which gives the whole chain, only if nothing else is
# there. Both cases are reported on stderr.
#

import base64
import binascii
import hashlib
import struct
import sys
import zlib

from typing import List, Optional, Tuple

SIGNATURE = "$armory$1*"

FILE_ID = b"\xbaWALLET\x00"

LMDB_MAGIC = b"\xde\xc0\xef\xbe"

# no more of a file than this is read into memory

FILE_MAX = 256 * 1024 * 1024

# version 1.35, Armory no longer reads anything older

VERSION_MIN = 13500000

POS_VERSION = 8
POS_FLAGS   = 16
POS_KDF     = 334
POS_ROOT    = 846

ADDRESS_LEN = 237
UNUSED_LEN  = 1024

POS_ENTRIES = POS_ROOT + ADDRESS_LEN + UNUSED_LEN

WALLET_ENCRYPTED = 1 << 0
WALLET_WATCHING  = 1 << 1
WALLET_MULTISIG  = 1 << 2

KEY_PRIVATE   = 1 << 0
KEY_ENCRYPTED = 1 << 2
KEY_PENDING   = 1 << 3

ENTRY_KEY             = 0
ENTRY_ADDRESS_COMMENT = 1
ENTRY_TX_COMMENT      = 2
ENTRY_DELETED         = 4

MEMORY_MIN = 1 << 10
MEMORY_MAX = 1 << 31

# btcrecover: "ar:", hash160, encrypted key, IV, memory, iterations, seed, CRC32

BASE64_PREFIX = b"YXI6"
BASE64_LEN    = 156


class Refused(Exception):
  pass


def usage() -> None:
  sys.stderr.write("usage: %s [--] file.wallet|base64 [...]\n" % sys.argv[0])


def checksum_ok(data: bytes, want: bytes) -> bool:
  digest = hashlib.sha256(hashlib.sha256(data).digest()).digest()

  return digest[0:4] == want


def build_line(memory: int, iterations: int, seed: bytes, iv: bytes, ct: bytes, hash160: bytes) -> str:
  if (memory < MEMORY_MIN) or (memory > MEMORY_MAX) or ((memory & (memory - 1)) != 0):
    raise Refused("the KDF memory of %d bytes is not a power of two from 1 KiB to 2 GiB" % memory)

  if iterations == 0:
    raise Refused("the KDF has no iterations")

  line = "%s%d*%d*%s*%s*%s*%s" % (SIGNATURE, memory, iterations, seed.hex(), iv.hex(), ct.hex(), hash160.hex())

  return line


def parse_base64(text: bytes) -> str:
  try:
    data = base64.b64decode(text, validate=True)
  except binascii.Error:
    raise Refused("starts like btcrecover's base64 text, but is not valid base64")

  if len(data) != 115:
    raise Refused("starts like btcrecover's base64 text, but has the wrong length")

  if zlib.crc32(data[0:111]) != struct.unpack("<I", data[111:115])[0]:
    raise Refused("the CRC32 of the base64 text does not match, a character is wrong")

  memory, iterations = struct.unpack("<II", data[71:79])

  line = build_line(memory, iterations, data[79:111], data[55:71], data[23:55], data[3:23])

  return line


# Returns the hash160, IV and encrypted private key of an address, or the reason it has none to use

def parse_address(data: bytes) -> Tuple[Optional[Tuple[bytes, bytes, bytes]], str]:
  hash160 = data[0:20]
  flags   = struct.unpack("<Q", data[28:36])[0]
  iv      = data[88:104]
  ct      = data[108:140]

  if (flags & KEY_PRIVATE) == 0:
    return None, "no private key"

  if (flags & KEY_ENCRYPTED) == 0:
    return None, "a private key that is not encrypted"

  # Armory extends the chain of a locked wallet without the private key. Such an address holds the
  # encrypted key of an earlier one, which does not fit its own hash160.

  if (flags & KEY_PENDING) != 0:
    return None, "a private key that Armory has not computed yet"

  if checksum_ok(hash160, data[20:24]) == False:
    return None, "a damaged hash160"

  if checksum_ok(iv, data[104:108]) == False:
    return None, "a damaged or missing IV"

  if checksum_ok(ct, data[140:144]) == False:
    return None, "a damaged or missing private key"

  return (hash160, iv, ct), ""


# The place of an address in the chain, from 0. Armory gives an imported key -2 and the root key -1.

def chain_index(data: bytes) -> int:
  index = struct.unpack("<q", data[72:80])[0]

  return index


def parse_entries(data: bytes) -> Tuple[List[bytes], str]:
  addresses = []

  pos = POS_ENTRIES

  while pos < len(data):
    kind = data[pos]

    if kind == ENTRY_KEY:
      size = 1 + 20 + ADDRESS_LEN
    elif kind == ENTRY_ADDRESS_COMMENT:
      size = 1 + 20 + 2
    elif kind == ENTRY_TX_COMMENT:
      size = 1 + 32 + 2
    elif kind == ENTRY_DELETED:
      size = 1 + 2
    else:
      return addresses, "unknown entry type %d at offset %d, the rest of the file is not read" % (kind, pos)

    if (pos + size) > len(data):
      return addresses, "the file ends inside an entry"

    if kind == ENTRY_KEY:
      addresses.append(data[pos + 21:pos + size])
    else:
      size += struct.unpack("<H", data[pos + size - 2:pos + size])[0]

    pos += size

  if pos > len(data):
    return addresses, "the file ends inside an entry"

  return addresses, ""


def parse_wallet(data: bytes) -> Tuple[str, List[str]]:
  if len(data) < POS_ENTRIES:
    raise Refused("the wallet file is cut, its header is not complete")

  version = struct.unpack("<I", data[POS_VERSION:POS_VERSION + 4])[0]
  flags   = struct.unpack("<Q", data[POS_FLAGS:POS_FLAGS + 8])[0]

  if version < VERSION_MIN:
    raise Refused("wallet version %d is older than 1.35, which Armory itself no longer reads" % version)

  if (flags & WALLET_MULTISIG) != 0:
    raise Refused("a multi-signature wallet, not supported")

  if (flags & WALLET_WATCHING) != 0:
    raise Refused("a watching-only wallet, it has no private keys")

  if (flags & WALLET_ENCRYPTED) == 0:
    raise Refused("the wallet is not encrypted, there is no password")

  kdf = data[POS_KDF:POS_KDF + 48]

  if checksum_ok(kdf[0:44], kdf[44:48]) == False:
    raise Refused("the checksum of the KDF parameters does not match, the file is damaged")

  memory, iterations = struct.unpack("<QI", kdf[0:12])

  seed = kdf[12:44]

  addresses, note = parse_entries(data)

  notes = []

  if note != "": notes.append(note)

  found    = None
  imported = None

  for address in reversed(addresses):
    usable, _ = parse_address(address)

    if usable is None: continue

    if chain_index(address) >= 0:
      found = usable

      break

    if imported is None: imported = usable

  if (found is None) and (imported is not None):
    found = imported

    notes.append("no address of the chain can be used, so the line holds an imported key")

  if found is None:
    found, reason = parse_address(data[POS_ROOT:POS_ROOT + ADDRESS_LEN])

    if found is None:
      raise Refused("no address has an encrypted private key to test a password on, the root key entry has %s" % reason)

    notes.append("no other address can be used, so the line holds the encrypted root key of the wallet")

  hash160, iv, ct = found

  line = build_line(memory, iterations, seed, iv, ct, hash160)

  return line, notes


def extract(name: str) -> Tuple[str, List[str]]:
  # base64 can hold a slash and is no file name anyone uses

  if (len(name) == BASE64_LEN) and name.startswith(BASE64_PREFIX.decode()):
    line = parse_base64(name.encode("ascii", "replace"))

    return line, []

  with open(name, "rb") as f:
    data = f.read(FILE_MAX + 1)

  if len(data) > FILE_MAX:
    raise Refused("the file is too large for an Armory wallet")

  if data.startswith(FILE_ID):
    line, notes = parse_wallet(data)

    return line, notes

  if data.startswith(BASE64_PREFIX):
    line = parse_base64(data.strip())

    return line, []

  # The wallets of Armory 0.97 are LMDB files. Armory 0.96 already writes such a file for each .wallet
  # file, with the public keys only.

  if data[16:20] == LMDB_MAGIC:
    raise Refused("an LMDB file, as Armory 0.97 uses for wallets. Only the .wallet files up to 0.96.x are supported")

  raise Refused("not an Armory .wallet file")


def main() -> int:
  argv = sys.argv[1:]

  args = []

  for i, arg in enumerate(argv):
    if arg == "--":
      args += argv[i + 1:]

      break

    if arg.startswith("-"):
      usage()

      return 1

    args.append(arg)

  if len(args) == 0:
    usage()

    return 1

  rc = 0

  for name in args:
    try:
      line, notes = extract(name)
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (name, e))

      rc = 1

      continue
    except (OSError, ValueError) as e:
      sys.stderr.write("%s: cannot read the file: %s\n" % (name, e))

      rc = 1

      continue

    for note in notes: sys.stderr.write("%s: %s\n" % (name, note))

    sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
