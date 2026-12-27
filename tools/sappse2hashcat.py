#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash of the PIN from an SAP Personal Security Environment (PSE) file, for mode 50900.
#
# A PSE is one DER SEQUENCE, a version and a container:
#
#   version 2:  [0] { encrypted PIN, algorithm, encrypted content }
#   version 4:  [3] { flags, algorithm, content, SHA1 of the plain content }
#
# The algorithm is pbeWithSHAAnd3-KeyTripleDES-CBC (1.2.840.113549.1.12.1.3) with its salt and
# iteration count. The PKCS#12 KDF gives the 3DES key and the IV from the PIN. In version 2 the PIN
# itself is encrypted under that key. In version 4 the check is the SHA1 of the decrypted content,
# so the line carries the whole encrypted content.
#
# Hash format, the first one is the line pse2john.py writes:
#
#   $pse$1$iterations$salt_len$salt$0$$pin_len$encrypted_pin
#   $pse$4$iterations$salt_len$salt$0$$20$sha1$content_len$encrypted_content
#
# Refused: a PSE without a PIN, PBES2 (another key derivation), a PSE wrapped by local protected
# storage (LPS, version 256), and cred_v2 files.
#

import sys

from typing import List, Tuple

SIGNATURE = "$pse$"

OID_PBE_SHA1_3DES = bytes.fromhex("2a864886f70d010c0103")
OID_PBES2         = bytes.fromhex("2a864886f70d01050d")

TAG_INTEGER  = 0x02
TAG_OCTETS   = 0x04
TAG_OID      = 0x06
TAG_SEQUENCE = 0x30
TAG_V2       = 0xa0
TAG_V4       = 0xa3

VERSION_LPS = 256

# the limits of the module

DATA_MAX = 262144
PIN_MAX  = 136
SALT_MAX = 32
ITER_MAX = 0xffffffff

# no INTEGER of a PSE comes near this, and newer Python versions refuse to print one of thousands of digits

INTEGER_MAX = 8

FILE_MAX = 16 * 1024 * 1024

Node = Tuple[int, bytes]


class Refused(Exception):
  pass


def read_node(data: bytes, pos: int) -> Tuple[Node, int]:
  # one DER element, returned with the position behind it

  if (pos + 2) > len(data):
    raise Refused("the DER structure is cut short")

  tag  = data[pos]
  size = data[pos + 1]

  pos += 2

  if size >= 0x80:
    cnt = size & 0x7f

    if (cnt == 0) or (cnt > 4):
      raise Refused("unsupported DER length encoding")

    if (pos + cnt) > len(data):
      raise Refused("the DER structure is cut short")

    size = int.from_bytes(data[pos:pos + cnt], "big")

    pos += cnt

  end = pos + size

  if end > len(data):
    raise Refused("the DER structure is cut short")

  node = (tag, data[pos:end])

  return (node, end)


def children(data: bytes) -> List[Node]:
  nodes = []

  pos = 0

  while pos < len(data):
    node, pos = read_node(data, pos)

    nodes.append(node)

  return nodes


def expect(nodes: List[Node], tags: List[int], what: str) -> List[bytes]:
  if [n[0] for n in nodes] != tags:
    raise Refused("%s does not have the expected fields" % what)

  values = [n[1] for n in nodes]

  return values


def integer(body: bytes, what: str) -> int:
  if (len(body) < 1) or (len(body) > INTEGER_MAX):
    raise Refused("%s is an INTEGER of %d bytes, not 1 to %d" % (what, len(body), INTEGER_MAX))

  value = int.from_bytes(body, "big", signed=True)

  return value


def algorithm(data: bytes) -> Tuple[bytes, int]:
  # returns the salt and the iteration count

  nodes = children(data)

  if (len(nodes) == 0) or (nodes[0][0] != TAG_OID):
    raise Refused("the encryption algorithm has no identifier")

  oid = nodes[0][1]

  if oid == OID_PBES2:
    raise Refused("the PSE is encrypted with PBES2, mode 50900 covers pbeWithSHAAnd3-KeyTripleDES-CBC only")

  if oid != OID_PBE_SHA1_3DES:
    raise Refused("unsupported encryption algorithm (OID bytes %s)" % oid.hex())

  params = expect(nodes, [TAG_OID, TAG_SEQUENCE], "the encryption algorithm")[1]

  salt, count = expect(children(params), [TAG_OCTETS, TAG_INTEGER], "the salt and iteration count")

  iterations = integer(count, "the iteration count")

  if (iterations < 1) or (iterations > ITER_MAX):
    raise Refused("unsupported iteration count %d" % iterations)

  if (len(salt) < 1) or (len(salt) > SALT_MAX):
    raise Refused("unsupported salt length %d" % len(salt))

  out = (salt, iterations)

  return out


def line_v2(data: bytes) -> str:
  pin, alg, _ = expect(children(data), [TAG_OCTETS, TAG_SEQUENCE, TAG_OCTETS], "the version 2 container")

  salt, iterations = algorithm(alg)

  if (len(pin) < 8) or ((len(pin) % 8) != 0):
    raise Refused("the encrypted PIN has %d bytes, not whole 3DES blocks" % len(pin))

  if len(pin) > PIN_MAX:
    raise Refused("the encrypted PIN has %d bytes, mode 50900 takes %d" % (len(pin), PIN_MAX))

  line = "%s1$%d$%d$%s$0$$%d$%s" % (SIGNATURE, iterations, len(salt), salt.hex(), len(pin), pin.hex())

  return line


def line_v4(data: bytes) -> str:
  flags_raw, alg, ct, sha1 = expect(children(data), [TAG_INTEGER, TAG_SEQUENCE, TAG_OCTETS, TAG_OCTETS], "the version 4 container")

  flags = integer(flags_raw, "the version 4 flags field")

  if flags == 0:
    raise Refused("the PSE has no PIN, its content is not encrypted")

  if flags != 1:
    raise Refused("unsupported version 4 flags %d" % flags)

  salt, iterations = algorithm(alg)

  if len(sha1) != 20:
    raise Refused("the content digest has %d bytes, not the 20 of SHA1" % len(sha1))

  if (len(ct) < 8) or ((len(ct) % 8) != 0):
    raise Refused("the encrypted content has %d bytes, not whole 3DES blocks" % len(ct))

  if len(ct) > DATA_MAX:
    raise Refused("the encrypted content has %d bytes, mode 50900 takes %d" % (len(ct), DATA_MAX))

  line = "%s4$%d$%d$%s$0$$%d$%s$%d$%s" % (SIGNATURE, iterations, len(salt), salt.hex(), len(sha1), sha1.hex(), len(ct), ct.hex())

  return line


def extract(path: str) -> str:
  with open(path, "rb") as f:
    data = f.read(FILE_MAX + 1)

  if len(data) == 0:
    raise Refused("empty file")

  if len(data) > FILE_MAX:
    raise Refused("not a PSE file, larger than %d bytes" % FILE_MAX)

  if data[0] != TAG_SEQUENCE:
    raise Refused("not a PSE file, it does not start with a DER SEQUENCE")

  outer, _ = read_node(data, 0)

  nodes = children(outer[1])

  if (len(nodes) > 0) and (nodes[0][0] == TAG_SEQUENCE):
    raise Refused("not a PSE file, perhaps a cred_v2 file, which holds stored credentials and no PIN check")

  if (len(nodes) != 2) or (nodes[0][0] != TAG_INTEGER):
    raise Refused("not a PSE file, no version and container")

  version = integer(nodes[0][1], "the version")

  tag, body = nodes[1]

  if version == VERSION_LPS:
    raise Refused("the PSE is wrapped by local protected storage (LPS), its outer layer does not depend on a PIN, but a PIN-protected PSE may be inside")

  if (version == 2) and (tag == TAG_SEQUENCE):
    raise Refused("the PSE has no PIN, its content is not encrypted")

  if (version == 2) and (tag == TAG_V2):
    return line_v2(body)

  if (version == 4) and (tag == TAG_V4):
    return line_v4(body)

  raise Refused("not a supported PSE, version %d with container tag 0x%02x" % (version, tag))


def usage() -> None:
  sys.stderr.write("usage: %s [--] file.pse ...\n" % sys.argv[0])
  sys.stderr.write("\n")
  sys.stderr.write("Prints one line for hash-mode 50900 per PIN-protected SAP PSE file (SAPSSLS.pse, SAPSNCS.pse\n")
  sys.stderr.write("and others in the SECUDIR folder). Names after -- are files even if they start with -.\n")


def main() -> int:
  args = []

  argv = sys.argv[1:]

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
      line = extract(name)
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (name, e))

      rc = 1

      continue
    except (OSError, ValueError) as e:
      sys.stderr.write("%s: cannot read the file: %s\n" % (name, e))

      rc = 1

      continue

    sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
