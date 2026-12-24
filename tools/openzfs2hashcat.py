#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash for mode 49900 from an OpenZFS dataset encrypted with keyformat=passphrase.
#
# Every encrypted dataset has a DSL crypto key object. It holds the master key and the 64 byte HMAC
# key, wrapped together with AES-GCM or AES-CCM (the dataset's encryption suite) under a 256-bit
# wrapping key, with a 12 byte IV and a 16 byte MAC. For keyformat=passphrase the wrapping key is
# PBKDF2-HMAC-SHA1 (passphrase, the u64 pbkdf2salt as 8 little-endian bytes, pbkdf2iters, 32). The
# associated data is the key guid as a little-endian u64, followed for key version 1 by the suite
# and the version, each a little-endian u64.
#
# Two sources carry the object. The extractor reads either one without the key and without the
# kernel module:
#
#   - a raw send stream, "zfs send -w pool/dataset@snap > file", plain or compressed with gzip,
#     bzip2 or xz. Every BEGIN record of a raw stream carries the wrapped keys in its crypt_keydata
#     nvlist. Streams made with -R give one line per encrypted dataset. zfs send runs where the
#     pool is imported, with the kernel module loaded.
#
#   - the text output of zdb with the object's ZAP, for example "zdb -dddd pool" (every object of
#     the pool, the crypto key objects among them) or "zdb -dddd pool <object> ...". zdb runs in
#     user space and reads an exported pool or image files too: "zdb -e -p <dir> -dddd pool".
#
# Hash format:
#
#   $zfs$*version*suite*iterations*salt*guid*iv*wrapped_keys*mac
#
# version, suite (3 to 8, the zio_crypt id), iterations, salt (the u64 pbkdf2salt) and guid (the
# key guid) in decimal, iv, wrapped keys (the master key, 16, 24 or 32 bytes for the suite, then the
# HMAC key) and mac in hex.
#

import bz2
import gzip
import lzma
import re
import struct
import sys
import zlib

from typing import Dict, List, Tuple

SIGNATURE = "$zfs$*"

DMU_BACKUP_MAGIC = 0x2F5BACBAC

DRR_RECORD_LEN = 312

DMU_BACKUP_FEATURE_RAW = 1 << 24

DMU_SUBSTREAM      = 1
DMU_COMPOUNDSTREAM = 2

# the largest BEGIN payload read, a compound stream's list of filesystems and snapshots included

PAYLOAD_MAX = 64 * 1024 * 1024

CHUNK = 1024 * 1024

KEYFORMATS = {0: "none", 1: "raw", 2: "hex", 3: "passphrase"}

KEYFORMAT_PASSPHRASE = 3

SUITES = {
  3: ("aes-128-ccm", 16),
  4: ("aes-192-ccm", 24),
  5: ("aes-256-ccm", 32),
  6: ("aes-128-gcm", 16),
  7: ("aes-192-gcm", 24),
  8: ("aes-256-gcm", 32),
}

HMAC_KEY_LEN   = 64
MASTER_KEY_MAX = 32
IV_LEN         = 12
MAC_LEN        = 16

U64_MASK = (1 << 64) - 1

NV_ENCODE_NATIVE = 0
NV_ENCODE_XDR    = 1

DATA_TYPE_BOOLEAN       = 1
DATA_TYPE_BYTE          = 2
DATA_TYPE_INT16         = 3
DATA_TYPE_UINT16        = 4
DATA_TYPE_INT32         = 5
DATA_TYPE_UINT32        = 6
DATA_TYPE_INT64         = 7
DATA_TYPE_UINT64        = 8
DATA_TYPE_STRING        = 9
DATA_TYPE_HRTIME        = 18
DATA_TYPE_NVLIST        = 19
DATA_TYPE_BOOLEAN_VALUE = 21
DATA_TYPE_INT8          = 22
DATA_TYPE_UINT8         = 23
DATA_TYPE_UINT8_ARRAY   = 26
DATA_TYPE_DOUBLE        = 27

NVLIST_DEPTH_MAX = 20


class Refused(Exception):
  pass


class Malformed(Exception):
  pass


def need(buf: bytes, pos: int, n: int) -> None:
  if (pos < 0) or (n < 0) or ((pos + n) > len(buf)): raise Malformed("nvlist ends early")


def xdr_u32(buf: bytes, pos: int) -> int:
  need(buf, pos, 4)

  v = struct.unpack(">I", buf[pos:pos + 4])[0]

  return v


def xdr_nvlist(buf: bytes, pos: int, depth: int) -> Tuple[dict, int]:
  if depth > NVLIST_DEPTH_MAX: raise Malformed("nvlist nested too deep")

  # nvl_version and nvl_nvflag

  need(buf, pos, 8)

  pos += 8

  out = {}

  while True:
    p0 = pos

    enc_len = xdr_u32(buf, pos + 0)
    dec_len = xdr_u32(buf, pos + 4)

    pos += 8

    if dec_len == 0: break

    name_len = xdr_u32(buf, pos)

    need(buf, pos + 4, name_len)

    name = buf[pos + 4:pos + 4 + name_len].decode("utf-8", "replace")

    pos += 4 + ((name_len + 3) & ~3)

    dtype = xdr_u32(buf, pos + 0)
    nelem = xdr_u32(buf, pos + 4)

    pos += 8

    if dtype == DATA_TYPE_NVLIST:
      value, pos = xdr_nvlist(buf, pos, depth + 1)

      out[name] = value

      continue

    if (enc_len < (pos - p0)) or ((p0 + enc_len) > len(buf)): raise Malformed("nvpair size out of range")

    if nelem == 0:
      out[name] = None
    elif dtype in (DATA_TYPE_UINT64, DATA_TYPE_INT64, DATA_TYPE_HRTIME):
      need(buf, pos, 8)

      out[name] = struct.unpack(">Q", buf[pos:pos + 8])[0]
    elif dtype in (DATA_TYPE_BYTE, DATA_TYPE_INT8, DATA_TYPE_UINT8, DATA_TYPE_INT16, DATA_TYPE_UINT16, DATA_TYPE_INT32, DATA_TYPE_UINT32, DATA_TYPE_BOOLEAN_VALUE):
      out[name] = xdr_u32(buf, pos)
    elif dtype == DATA_TYPE_STRING:
      slen = xdr_u32(buf, pos)

      need(buf, pos + 4, slen)

      out[name] = buf[pos + 4:pos + 4 + slen].decode("utf-8", "replace")
    elif dtype == DATA_TYPE_UINT8_ARRAY:
      count = xdr_u32(buf, pos)

      need(buf, pos + 4, count * 4)

      # xdr_char codes each element as a 4 byte integer

      out[name] = bytes(buf[pos + 4 + (i * 4) + 3] for i in range(count))
    else:
      out[name] = None

    pos = p0 + enc_len

  return out, pos


def native_nvlist(buf: bytes, pos: int, order: str, depth: int) -> Tuple[dict, int]:
  if depth > NVLIST_DEPTH_MAX: raise Malformed("nvlist nested too deep")

  out = {}

  while True:
    need(buf, pos, 4)

    size = struct.unpack(order + "i", buf[pos:pos + 4])[0]

    if size == 0:
      pos += 4

      break

    if size < 16: raise Malformed("nvpair size out of range")

    need(buf, pos, size)

    name_sz, _, nelem, dtype = struct.unpack(order + "hhii", buf[pos + 4:pos + 16])

    if (name_sz < 1) or ((16 + name_sz) > size): raise Malformed("nvpair name out of range")

    name = buf[pos + 16:pos + 16 + name_sz - 1].decode("utf-8", "replace")

    v   = pos + ((16 + name_sz + 7) & ~7)
    end = pos + size

    if (v > end) or (nelem < 0): raise Malformed("nvpair value out of range")

    if dtype == DATA_TYPE_NVLIST:
      # the pairs of an embedded list follow the pair that holds it

      value, pos = native_nvlist(buf, end, order, depth + 1)

      out[name] = value

      continue

    if nelem == 0:
      out[name] = None
    elif dtype in (DATA_TYPE_UINT64, DATA_TYPE_INT64, DATA_TYPE_HRTIME):
      if (v + 8) > end: raise Malformed("nvpair value out of range")

      out[name] = struct.unpack(order + "Q", buf[v:v + 8])[0]
    elif dtype == DATA_TYPE_STRING:
      out[name] = buf[v:end].split(b"\x00", 1)[0].decode("utf-8", "replace")
    elif dtype == DATA_TYPE_UINT8_ARRAY:
      if (v + nelem) > end: raise Malformed("nvpair value out of range")

      out[name] = bytes(buf[v:v + nelem])
    else:
      out[name] = None

    pos = end

  return out, pos


def unpack_nvlist(buf: bytes) -> dict:
  if len(buf) < 4: raise Malformed("nvlist ends early")

  encoding = buf[0]
  endian   = buf[1]

  if encoding == NV_ENCODE_XDR:
    out, _ = xdr_nvlist(buf, 4, 0)

    return out

  if encoding == NV_ENCODE_NATIVE:
    order = "<" if endian == 1 else ">"

    # nvl_version and nvl_nvflag of the outer list

    out, _ = native_nvlist(buf, 4 + 8, order, 0)

    return out

  raise Malformed("unknown nvlist encoding %d" % encoding)


def make_line(version: int, suite: int, iters: int, salt: int, guid: int, iv: bytes, master: bytes, hmac_key: bytes, mac: bytes) -> str:
  if (suite in SUITES) == False: raise Refused("unknown encryption suite %d" % suite)

  if (version in (0, 1)) == False: raise Refused("unknown key version %d" % version)

  if (iters < 1) or (iters > 0xffffffff): raise Refused("pbkdf2iters %d is out of range" % iters)

  if len(iv)  != IV_LEN:  raise Refused("the IV is %d bytes, not %d" % (len(iv), IV_LEN))
  if len(mac) != MAC_LEN: raise Refused("the MAC is %d bytes, not %d" % (len(mac), MAC_LEN))

  if len(hmac_key) != HMAC_KEY_LEN: raise Refused("the wrapped HMAC key is %d bytes, not %d" % (len(hmac_key), HMAC_KEY_LEN))

  key_len = SUITES[suite][1]

  if len(master) < key_len: raise Refused("the wrapped master key is %d bytes, %s needs %d" % (len(master), SUITES[suite][0], key_len))

  wrapped = master[0:key_len] + hmac_key

  line = "%s%d*%d*%d*%d*%d*%s*%s*%s" % (SIGNATURE, version, suite, iters, salt & U64_MASK, guid & U64_MASK, iv.hex(), wrapped.hex(), mac.hex())

  return line


def from_keydata(kd: dict, notes: List[str]) -> str:
  if isinstance(kd, dict) == False: raise Refused("crypt_keydata is not an nvlist")

  for k in ("DSL_CRYPTO_SUITE", "DSL_CRYPTO_GUID", "DSL_CRYPTO_MASTER_KEY_1", "DSL_CRYPTO_HMAC_KEY_1", "DSL_CRYPTO_IV", "DSL_CRYPTO_MAC", "keyformat"):
    if kd.get(k) is None: raise Refused("crypt_keydata has no %s" % k)

  for k in ("DSL_CRYPTO_SUITE", "DSL_CRYPTO_GUID", "DSL_CRYPTO_VERSION", "keyformat", "pbkdf2iters", "pbkdf2salt"):
    if kd.get(k) is None: continue

    if isinstance(kd[k], int) == False: raise Refused("%s is not an integer" % k)

  keyformat = kd["keyformat"]

  if keyformat != KEYFORMAT_PASSPHRASE:
    raise Refused("keyformat=%s: the dataset is unlocked with a 32 byte key, not a passphrase, so there is nothing to crack" % KEYFORMATS.get(keyformat, str(keyformat)))

  for k in ("pbkdf2iters", "pbkdf2salt"):
    if kd.get(k) is None: raise Refused("crypt_keydata has no %s" % k)

  for k in ("DSL_CRYPTO_MASTER_KEY_1", "DSL_CRYPTO_HMAC_KEY_1", "DSL_CRYPTO_IV", "DSL_CRYPTO_MAC"):
    if isinstance(kd[k], bytes) == False: raise Refused("%s is not a byte array" % k)

  version = kd.get("DSL_CRYPTO_VERSION")

  # dsl_crypt.c reads a missing version as 0, which only builds before 0.8.0-rc1 wrote

  if version is None:
    version = 0

    notes.append("guid %d: no DSL_CRYPTO_VERSION, assuming key version 0 (written only by builds before 0.8.0-rc1)" % (kd["DSL_CRYPTO_GUID"] & U64_MASK))

  line = make_line(version, kd["DSL_CRYPTO_SUITE"], kd["pbkdf2iters"], kd["pbkdf2salt"], kd["DSL_CRYPTO_GUID"], kd["DSL_CRYPTO_IV"], kd["DSL_CRYPTO_MASTER_KEY_1"], kd["DSL_CRYPTO_HMAC_KEY_1"], kd["DSL_CRYPTO_MAC"])

  return line


class Result:
  def __init__(self):
    self.lines   = []  # type: List[str]
    self.refused = []  # type: List[str]
    self.notes   = []  # type: List[str]

  def add(self, line: str) -> None:
    if line in self.lines: return

    self.lines.append(line)


def scan_stream(f, head: bytes, res: Result) -> None:
  magic_le = struct.pack("<Q", DMU_BACKUP_MAGIC)
  magic_be = struct.pack(">Q", DMU_BACKUP_MAGIC)

  buf = head
  eof = False

  begins = 0
  raw    = 0

  pos = 0

  def fill(want: int) -> bool:
    nonlocal buf, eof

    while (len(buf) < want) and (eof == False):
      chunk = f.read(max(CHUNK, want - len(buf)))

      if len(chunk) == 0:
        eof = True
        break

      buf += chunk

    return len(buf) >= want

  while True:
    i_le = buf.find(magic_le, pos + 8)
    i_be = buf.find(magic_be, pos + 8)

    hits = [i for i in (i_le, i_be) if i >= 0]

    if len(hits) == 0:
      if eof == True: break

      # keep the bytes that can still start a record header

      keep = max(pos, len(buf) - 24)

      buf = buf[keep:]
      pos = 0

      fill(len(buf) + CHUNK)

      continue

    i = min(hits)

    order = "<" if i == i_le else ">"

    rec = i - 8

    if buf[rec:rec + 4] != b"\x00\x00\x00\x00":
      pos = rec + 1

      continue

    if fill(rec + DRR_RECORD_LEN) == False:
      res.refused.append("the stream ends inside a BEGIN record")

      break

    payload_len = struct.unpack(order + "I", buf[rec + 4:rec + 8])[0]

    versioninfo = struct.unpack(order + "Q", buf[rec + 16:rec + 24])[0]

    hdrtype  = versioninfo & 3
    features = (versioninfo >> 2) & ((1 << 56) - 1)

    if (hdrtype in (DMU_SUBSTREAM, DMU_COMPOUNDSTREAM)) == False:
      pos = rec + 1

      continue

    toname = buf[rec + 56:rec + DRR_RECORD_LEN].split(b"\x00", 1)[0].decode("utf-8", "replace")

    begins += 1

    if payload_len > PAYLOAD_MAX:
      res.refused.append("%s: the BEGIN payload of %d bytes is larger than %d" % (toname, payload_len, PAYLOAD_MAX))

      pos = rec + DRR_RECORD_LEN

      continue

    if fill(rec + DRR_RECORD_LEN + payload_len) == False:
      res.refused.append("%s: the stream ends inside the BEGIN payload" % toname)

      break

    payload = buf[rec + DRR_RECORD_LEN:rec + DRR_RECORD_LEN + payload_len]

    pos = rec + DRR_RECORD_LEN + payload_len

    if hdrtype == DMU_COMPOUNDSTREAM: continue

    if (features & DMU_BACKUP_FEATURE_RAW) == 0: continue

    raw += 1

    if payload_len == 0:
      res.refused.append("%s: raw BEGIN record without a payload" % toname)

      continue

    try:
      nvl = unpack_nvlist(payload)
    except Malformed as e:
      res.refused.append("%s: %s" % (toname, e))

      continue

    kd = nvl.get("crypt_keydata")

    if isinstance(kd, dict) == False:
      res.refused.append("%s: raw BEGIN record without crypt_keydata" % toname)

      continue

    notes = []  # type: List[str]

    try:
      res.add(from_keydata(kd, notes))
    except Refused as e:
      res.refused.append("%s: %s" % (toname, e))

    for n in notes:
      res.notes.append("%s: %s" % (toname, n))

  if (begins > 0) and (raw == 0) and (len(res.refused) == 0):
    res.refused.append("not a raw send stream: only \"zfs send -w\" carries the wrapped keys")

  if (begins == 0) and (len(res.refused) == 0):
    res.refused.append("no BEGIN record found")


ZDB_LINE = re.compile(r"^\s+([A-Za-z_][A-Za-z0-9_:.]*) = (.*?)\s*$")

ZDB_OBJECT = re.compile(r"^\s*\d+\s+\d+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S")

# DD_FIELD_CRYPTO_KEY_OBJ, the entry of a DSL directory's ZAP that names its crypto key object

DD_CRYPTO_KEY_OBJ = "com.datto:crypto_key_obj"

ZDB_INT_KEYS = ("DSL_CRYPTO_SUITE", "DSL_CRYPTO_GUID", "DSL_CRYPTO_VERSION", "DSL_CRYPTO_ROOT_DDOBJ", "keyformat", "pbkdf2salt", "pbkdf2iters", DD_CRYPTO_KEY_OBJ)

WKEY_KEYS = ("keyformat", "pbkdf2salt", "pbkdf2iters")

ZDB_HEX_KEYS = ("DSL_CRYPTO_MASTER_KEY_1", "DSL_CRYPTO_HMAC_KEY_1", "DSL_CRYPTO_IV", "DSL_CRYPTO_MAC")


def zdb_value(key: str, value: str):
  if key in ZDB_INT_KEYS:
    # zdb prints 8 byte integers signed, so a guid or salt above 2^63 shows as negative

    if re.fullmatch(r"-?[0-9]{1,20}", value) is None: raise Malformed("%s is not a number: %s" % (key, value[:40]))

    v = int(value)

    if (v < -(1 << 63)) or (v > U64_MASK): raise Malformed("%s is out of range" % key)

    return v & U64_MASK

  if re.fullmatch(r"([0-9a-fA-F]{2})+", value) is None: raise Malformed("%s is not hex" % key)

  return bytes.fromhex(value)


def scan_zdb(f, head: bytes, res: Result) -> None:
  objs = []  # type: List[Dict]

  cur = {}  # type: Dict

  pending = head

  def lines():
    nonlocal pending

    while True:
      nl = pending.find(b"\n")

      if nl >= 0:
        line = pending[:nl]

        pending = pending[nl + 1:]

        yield line

        continue

      chunk = f.read(CHUNK)

      if len(chunk) == 0:
        if len(pending) > 0: yield pending

        return

      pending += chunk

  for raw_line in lines():
    line = raw_line.decode("utf-8", "replace").rstrip("\r")

    if bool(ZDB_OBJECT.match(line)) == True:
      objs.append(cur)

      cur = {"_obj": int(line.split()[0])}

      continue

    m = ZDB_LINE.match(line)

    if m is None: continue

    key = m.group(1)

    if ((key in ZDB_INT_KEYS) == False) and ((key in ZDB_HEX_KEYS) == False): continue

    # a pasted fragment without object headers: a repeated key starts the next object

    if key in cur:
      objs.append(cur)

      cur = {}

    try:
      cur[key] = zdb_value(key, m.group(2))
    except Malformed as e:
      cur.setdefault("_bad", str(e))

  objs.append(cur)

  keys = [o for o in objs if ("DSL_CRYPTO_SUITE" in o) or ("DSL_CRYPTO_MASTER_KEY_1" in o)]

  if len(keys) == 0:
    res.refused.append("no DSL crypto key object (DSL_CRYPTO_MASTER_KEY_1) in the zdb output")

    return

  # OpenZFS reads keyformat, pbkdf2salt and pbkdf2iters from the key object of the encryption
  # root, since early builds wrote wrong ones into other key objects. The root's key object is the
  # one its DSL directory (DSL_CRYPTO_ROOT_DDOBJ) names, when that directory is in the text too.

  by_obj = {}
  dir_key = {}

  for o in objs:
    if "_obj" in o: by_obj.setdefault(o["_obj"], o)

    if ("_obj" in o) and (DD_CRYPTO_KEY_OBJ in o): dir_key.setdefault(o["_obj"], o[DD_CRYPTO_KEY_OBJ])

  # without the directory, an object that lacks them takes them from another key object with the
  # same DSL_CRYPTO_ROOT_DDOBJ

  by_root = {}

  for o in keys:
    if ("keyformat" in o) and ("DSL_CRYPTO_ROOT_DDOBJ" in o): by_root.setdefault(o["DSL_CRYPTO_ROOT_DDOBJ"], o)

  for o in keys:
    if "_bad" in o:
      res.refused.append("zdb object: %s" % o["_bad"])

      continue

    kd = dict(o)

    guid = kd.get("DSL_CRYPTO_GUID", "?")

    rddobj = o.get("DSL_CRYPTO_ROOT_DDOBJ")

    root = by_obj.get(dir_key.get(rddobj))

    if isinstance(root, dict) and ("keyformat" in root):
      for k in WKEY_KEYS:
        if k in root:
          kd[k] = root[k]
        elif k in kd:
          del kd[k]
    else:
      other = by_root.get(rddobj)

      if isinstance(other, dict):
        for k in WKEY_KEYS:
          if ((k in kd) == False) and (k in other): kd[k] = other[k]

    if ("keyformat" in kd) and (kd["keyformat"] == KEYFORMAT_PASSPHRASE):
      if (("pbkdf2salt" in kd) == False) or (("pbkdf2iters" in kd) == False):
        res.refused.append("zdb object with guid %s: no pbkdf2salt or pbkdf2iters, add the crypto key object of its encryption root" % guid)

        continue

    if ("keyformat" in kd) == False:
      res.refused.append("zdb object with guid %s: no keyformat, add the crypto key object of its encryption root" % guid)

      continue

    notes = []  # type: List[str]

    try:
      res.add(from_keydata(kd, notes))
    except Refused as e:
      res.refused.append("zdb object with guid %s: %s" % (guid, e))

    for n in notes:
      res.notes.append("zdb object with %s" % n)


def open_input(name: str):
  f = open(name, "rb")

  magic = f.read(6)

  f.seek(0)

  if magic[0:2] == b"\x1f\x8b": return gzip.GzipFile(fileobj=f, mode="rb")
  if magic[0:3] == b"BZh":      return bz2.BZ2File(f, mode="rb")
  if magic == b"\xfd7zXZ\x00":  return lzma.LZMAFile(f, mode="rb")

  if magic[0:4] == b"\x28\xb5\x2f\xfd":
    f.close()

    raise Refused("zstd compressed, decompress it first (zstd -d)")

  return f


def extract(name: str) -> Result:
  res = Result()

  f = open_input(name)

  with f:
    head = f.read(4096)

    if len(head) == 0: raise Refused("empty file")

    magic_le = struct.pack("<Q", DMU_BACKUP_MAGIC)
    magic_be = struct.pack(">Q", DMU_BACKUP_MAGIC)

    if head[8:16] in (magic_le, magic_be):
      scan_stream(f, head, res)
    elif b"\x00" in head:
      raise Refused("neither a zfs send stream nor zdb output")
    else:
      scan_zdb(f, head, res)

  return res


def main() -> int:
  args = sys.argv[1:]

  if (len(args) == 0) or (args[0] in ("-h", "--help")):
    sys.stderr.write("usage: %s <zfs send -w stream | zdb output> ...\n" % sys.argv[0])

    return 1

  rc = 0

  for name in args:
    try:
      res = extract(name)
    except OSError as e:
      sys.stderr.write("%s: cannot read: %s\n" % (name, e if e.strerror is None else e.strerror))

      rc = 1

      continue
    except (EOFError, lzma.LZMAError, zlib.error, ValueError) as e:
      sys.stderr.write("%s: cannot decompress: %s\n" % (name, e))

      rc = 1

      continue
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (name, e))

      rc = 1

      continue

    for line in res.lines:
      sys.stdout.write("%s\n" % line)

    for note in res.notes:
      sys.stderr.write("%s: note: %s\n" % (name, note))

    for reason in res.refused:
      sys.stderr.write("%s: %s\n" % (name, reason))

    if (len(res.lines) == 0) or (len(res.refused) > 0): rc = 1

  return rc


if __name__ == "__main__":
  sys.exit(main())
