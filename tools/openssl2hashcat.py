#!/usr/bin/env python3

# Author......: See docs/credits.txt
# License.....: MIT

# Extracts a hashcat -m 2300 hash from a file written by "openssl enc" with AES-CBC and the default
# EVP_BytesToKey key derivation, raw or base64 ("openssl enc -a"). The line is the one John the
# Ripper's openssl2john.py writes, without the leading file name.
#
# Files written with -pbkdf2 or -iter derive the key and the IV with PBKDF2 instead and take
# hash-mode 2310. The file does not record the iteration count or the digest, so pass the ones it was
# written with. --pbkdf2 alone means what openssl enc -pbkdf2 means: 10000 iterations of SHA-256.
# --iter N sets the count and implies --pbkdf2, as -iter does.
#
# OpenSSL 3.2 and later can write a salt of 1 to 16 bytes with -saltlen. The file does not record it,
# so pass --saltlen for such a file. The salt is 8 bytes otherwise, as in openssl enc. A salt length
# that leaves the ciphertext not a whole number of AES blocks is refused, and the message names the
# length that would fit. --nosalt reads a file written with -nosalt, which has no "Salted__" header
# and no salt. A file written with -S has no header either, but its salt is not empty, and this tool
# cannot read it.
#
# The padding of the last block alone lets about one wrong password in 255 through, and hash-modes
# 2300 and 2310 refuse a line that checks nothing else. Give the expected plaintext with -p or a
# minimum share of printable ASCII with -a.

import argparse
import base64
import binascii
import math
import sys

CIPHERS = {"aes-256-cbc": 0, "aes-128-cbc": 1}
MDS     = {"md5": 0, "sha1": 1, "sha256": 2}

# the length of a known plaintext that hash-modes 2300 and 2310 take, in bytes

KPT_MIN = 5
KPT_MAX = 255

# openssl enc: -pbkdf2 alone means 10000 iterations. A salt is 8 bytes unless -saltlen says
# otherwise, and the salt buffer holds 16.

PBKDF2_ITER_DEFAULT = 10000
SALT_LEN_DEFAULT    = 8
SALT_LEN_MAX        = 16


# The module counts and compares the known plaintext in bytes, so the line goes out as the bytes its
# length was counted in: UTF-8 whatever the encoding of the console, and an argument that is not
# valid UTF-8 keeps its own bytes.

def line_bytes(text):
  return text.encode("utf-8", "surrogateescape")


# OPENSSL_ENC_ASCII_MIN of src/modules/openssl_enc_common.c, computed rather than copied. It is the
# least number of printable bytes in a window of this size that keeps a wrong password under one in
# 2^32, together with the padding that lets one in 255 through. A random byte is printable with odds
# of 97 in 256 (0x0a, 0x0d and 0x20 to 0x7e). 0 means that no count is enough.

def ascii_count_min(window):
  tail = 0
  need = 0

  for n in range(window, -1, -1):
    tail += math.comb(window, n) * (97 ** n) * (159 ** (window - n))

    if (tail << 32) >= (255 * (256 ** window)): break

    need = n

  return need


# the least -a that hash-modes 2300 and 2310 take for a file of this many bytes of ciphertext, or 0
# if they take none. The modules judge a line by the data it carries less the 16 bytes the padding
# can strip, and a single block carries no data.

def ascii_pct_min(ct_len):
  window = 0

  if ct_len > 16: window = min(ct_len, 256) - 16

  need = ascii_count_min(window)

  if need == 0: return 0

  for pct in range(1, 101):
    if (((pct * window) + 99) // 100) >= need: return pct

  return 0


# a whole file of ciphertext without a header, raw or base64, as openssl enc -nosalt writes it

def nosalt_data(data):
  try:
    decoded = base64.b64decode(b"".join(data.split()), validate=True)
  except (binascii.Error, ValueError):
    decoded = b""

  if (len(decoded) > 0) and ((len(decoded) % 16) == 0): return decoded

  return data


# The salt length that leaves whole AES blocks of ciphertext after the 8 byte header in a salted file
# of this length, or 0 if none does. The salt lengths 1 to 16 each leave a different remainder, so
# at most one fits. A file truncated by a number of bytes that is not a multiple of 16 fits a
# different salt length from the one it was written with, or none.

def pbkdf2_salt_len_fit(data_len):
  for salt_len in range(1, SALT_LEN_MAX + 1):
    ct_len = data_len - 8 - salt_len

    if ct_len < 16: continue

    if (ct_len % 16) == 0: return salt_len

  return 0


def process(path, cipher, md, plaintext, min_ascii, iterations, salt_len, nosalt):
  try:
    with open(path, "rb") as f:
      data = f.read()
  except OSError as e:
    sys.stderr.write("%s: %s\n" % (path, e.strerror))
    return False

  mode = 2300 if iterations is None else 2310

  if nosalt is True:
    if (data.startswith(b"Salted__") is True) or (data.startswith(b"U2FsdGVkX1") is True):
      sys.stderr.write("%s: has the Salted__ header of a salted file, leave out --nosalt\n" % path)
      return False

    salt = b""
    ct   = nosalt_data(data)
  else:
    if data.startswith(b"Salted__") is False:
      try:
        data = base64.b64decode(b"".join(data.split()), validate=True)
      except (binascii.Error, ValueError):
        data = b""

    if data.startswith(b"Salted__") is False:
      sys.stderr.write("%s: not written by openssl enc with a salt\n" % path)
      return False

    # EVP_BytesToKey always takes 8 bytes of salt

    if mode == 2300: salt_len = 8

    salt = data[8:8 + salt_len]
    ct   = data[8 + salt_len:]

  if (len(ct) == 0) or ((len(ct) % 16) != 0):
    if (mode == 2310) and (nosalt is False):
      fit = pbkdf2_salt_len_fit(len(data))

      if fit == 0:
        sys.stderr.write("%s: with a salt of %d bytes the ciphertext is not a whole number of AES blocks, and the file is too short for any salt length from 1 to %d\n" % (path, salt_len, SALT_LEN_MAX))
      else:
        sys.stderr.write("%s: with a salt of %d bytes the ciphertext is not a whole number of AES blocks, so the file was written with -saltlen %d (give --saltlen %d) or it is truncated\n" % (path, salt_len, fit, fit))

      return False

    sys.stderr.write("%s: the ciphertext is not a whole number of AES blocks\n" % path)
    return False

  if plaintext is not None:
    check = "1$%s" % plaintext
  else:
    pct_min = ascii_pct_min(len(ct))

    if pct_min == 0:
      sys.stderr.write("%s: %d bytes of ciphertext are too few for -a, give the known plaintext with -p\n" % (path, len(ct)))
      return False

    if min_ascii < pct_min:
      sys.stderr.write("%s: hash-mode %d needs -a %d or more for %d bytes of ciphertext\n" % (path, mode, pct_min, len(ct)))
      return False

    check = "2$%d" % min_ascii

  if mode == 2300:
    head = "$openssl$%d$%d$8$%s" % (cipher, md, salt.hex())
  else:
    head = "$openssl-pbkdf2$%d$%d$%d$%d$%s" % (cipher, md, iterations, len(salt), salt.hex())

  if len(ct) == 16:
    sys.stdout.buffer.write(line_bytes("%s$%s$1$%s\n" % (head, ct.hex(), check)))
    return True

  # the first 256 bytes are enough to test a known plaintext or the share of ASCII

  first = ct[:256]

  sys.stdout.buffer.write(line_bytes("%s$%s$0$%d$%s$%s\n" % (head, ct[-32:].hex(), len(first), first.hex(), check)))

  return True


if __name__ == "__main__":
  parser = argparse.ArgumentParser(description="openssl enc to hashcat -m 2300, or -m 2310 with --pbkdf2 or --iter")

  parser.add_argument("-c", "--cipher", choices=CIPHERS.keys(), default="aes-256-cbc")
  parser.add_argument("-m", "--md", choices=MDS.keys(), default="sha256", help="the -md of openssl enc, sha256 since OpenSSL 1.1.0, md5 before")
  parser.add_argument("-p", "--plaintext", help="text the decrypted data is known to contain")
  parser.add_argument("-a", "--min-ascii", type=int, help="minimum share of printable ASCII in the decrypted data, in percent")
  parser.add_argument("--pbkdf2", action="store_true", help="the file was written with -pbkdf2, %d iterations unless --iter says otherwise" % PBKDF2_ITER_DEFAULT)
  parser.add_argument("--iter", type=int, help="the -iter of openssl enc, which implies --pbkdf2")
  parser.add_argument("--saltlen", type=int, help="the -saltlen of openssl enc, %d unless the file was written with -saltlen" % SALT_LEN_DEFAULT)
  parser.add_argument("--nosalt", action="store_true", help="the file was written with -nosalt and has no Salted__ header")
  parser.add_argument("files", nargs="+")

  args = parser.parse_args()

  if (args.plaintext is None) and (args.min_ascii is None):
    sys.stderr.write("give the known plaintext with -p or a minimum share of printable ASCII with -a, hash-mode %d refuses a line that checks only the padding\n" % (2300 if ((args.pbkdf2 is False) and (args.iter is None)) else 2310))
    sys.exit(1)

  if (args.plaintext is not None) and ((args.plaintext.find("\n") >= 0) or (args.plaintext.find("\r") >= 0) or (args.plaintext.find(":") >= 0) or (len(line_bytes(args.plaintext)) < KPT_MIN) or (len(line_bytes(args.plaintext)) > KPT_MAX)):
    sys.stderr.write("the known plaintext must be one line of %d to %d bytes without a colon\n" % (KPT_MIN, KPT_MAX))
    sys.exit(1)

  if (args.min_ascii is not None) and ((args.min_ascii < 1) or (args.min_ascii > 100)):
    sys.stderr.write("the ASCII share is a percentage from 1 to 100\n")
    sys.exit(1)

  # What openssl enc makes of -iter 0 depends on its version and on where -pbkdf2 stands, so the
  # count that ran has to be given.

  iterations = None

  if args.pbkdf2 is True: iterations = PBKDF2_ITER_DEFAULT

  if args.iter is not None:
    if args.iter == 0:
      sys.stderr.write("give the iteration count that ran instead of --iter 0: openssl enc reads -iter 0 as one iteration, or as 10000 when -pbkdf2 follows it, and OpenSSL 3.5 refuses it\n")
      sys.exit(1)

    if (args.iter < 1) or (args.iter > 0xffffffff):
      sys.stderr.write("the iteration count is a number from 1 to 4294967295\n")
      sys.exit(1)

    iterations = args.iter

  if (iterations is None) and ((args.saltlen is not None) or (args.nosalt is True)):
    sys.stderr.write("--saltlen and --nosalt apply to files written with -pbkdf2 or -iter only, give --pbkdf2 or --iter as well\n")
    sys.exit(1)

  if (iterations is not None) and (args.md != "sha256"):
    sys.stderr.write("hash-mode 2310 supports PBKDF2 with sha256 only, the default of openssl enc, not %s\n" % args.md)
    sys.exit(1)

  if (args.saltlen is not None) and (args.nosalt is True):
    sys.stderr.write("--saltlen and --nosalt exclude each other\n")
    sys.exit(1)

  if (args.saltlen is not None) and ((args.saltlen < 1) or (args.saltlen > SALT_LEN_MAX)):
    sys.stderr.write("the salt length is a number of bytes from 1 to %d\n" % SALT_LEN_MAX)
    sys.exit(1)

  salt_len = SALT_LEN_DEFAULT

  if args.saltlen is not None: salt_len = args.saltlen

  rc = 0

  for path in args.files:
    if process(path, CIPHERS[args.cipher], MDS[args.md], args.plaintext, args.min_ascii, iterations, salt_len, args.nosalt) == False: rc = 1

  sys.exit(rc)
