#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hash of an Arq Backup encryption password from the file that holds the master
# keys of a backup. Each file gives one line. The file is recognised by its magic, not its name.
#
#   Arq 5: <destination>/<computer UUID>/encryptionv3.dat, or the older encryptionv2.dat and
#   encryptionv1.dat. The magic is "ENCRYPTIONV2" in all three. PBKDF2-HMAC-SHA1, mode 50200.
#
#   Arq Cloud Backup: encrypted_master_keys.dat at the top of the account. The magic is
#   "ARQ_ENCRYPTED_MASTER_KEYS", 112 bytes of ciphertext. PBKDF2-HMAC-SHA1, mode 50200.
#
#   Arq 7: <destination>/<backup set UUID>/encryptedkeyset.dat. The magic is
#   "ARQ_ENCRYPTED_MASTER_KEYS", usually 128 bytes of ciphertext. PBKDF2-HMAC-SHA256, mode 50300.
#
# After the magic: salt (8 bytes), HMAC-SHA256 (32), IV (16), AES-256-CBC ciphertext. The two
# "ARQ_ENCRYPTED_MASTER_KEYS" formats differ only in the PBKDF2 PRF and in the plaintext: Arq
# Cloud Backup encrypts 96 bytes of keys (112 with padding), Arq 7 a version and three length
# prefixed keys (128 with padding). So the length decides, and --prf overrides it for a file that
# does not crack with the mode it was given.
#
# Hash format, in hex:
#
#   $arq$*1*iterations*salt*iv*ciphertext*hmac   (PBKDF2-HMAC-SHA1, mode 50200)
#   $arq$*2*iterations*salt*iv*ciphertext*hmac   (PBKDF2-HMAC-SHA256, mode 50300)
#
# Arq 5, Arq Cloud Backup and Arq 7 all use 200000 iterations and do not store the count.
#

import sys

SIGNATURE = "$arq$*"

ITERATIONS = 200000

MAGIC_V2   = b"ENCRYPTIONV2"
MAGIC_KEYS = b"ARQ_ENCRYPTED_MASTER_KEYS"
MAGIC_OBJ  = b"ARQO"

PRF_SHA1   = 1
PRF_SHA256 = 2

SALT_LEN = 8
MAC_LEN  = 32
IV_LEN   = 16

CLOUD_CT_LEN = 112

# the most ciphertext modes 50200 and 50300 take

CT_LEN_MAX = 1024

READ_MAX = len(MAGIC_KEYS) + SALT_LEN + MAC_LEN + IV_LEN + CT_LEN_MAX + 1


class Refused(Exception):
  pass


def extract(data: bytes, prf_force: int) -> str:
  if len(data) == 0:
    raise Refused("empty file")

  if data.startswith(MAGIC_V2):
    magic = MAGIC_V2
  elif data.startswith(MAGIC_KEYS):
    magic = MAGIC_KEYS
  elif data.startswith(MAGIC_OBJ):
    raise Refused("an Arq encrypted object (ARQO), encrypted with the master keys and not the password. Give encryptionv3.dat or encryptedkeyset.dat instead")
  elif (MAGIC_V2.startswith(data) == True) or (MAGIC_KEYS.startswith(data) == True):
    raise Refused("file ends inside the magic")
  else:
    raise Refused("not an Arq key file, neither ENCRYPTIONV2 nor ARQ_ENCRYPTED_MASTER_KEYS magic")

  if len(data) >= READ_MAX:
    raise Refused("more than %d bytes of ciphertext, modes 50200 and 50300 support up to %d" % (CT_LEN_MAX, CT_LEN_MAX))

  pos = len(magic)

  head_len = pos + SALT_LEN + MAC_LEN + IV_LEN

  if len(data) < head_len:
    raise Refused("file ends inside the salt, HMAC and IV (%d bytes after the magic)" % (SALT_LEN + MAC_LEN + IV_LEN))

  salt = data[pos:pos + SALT_LEN]

  pos += SALT_LEN

  mac = data[pos:pos + MAC_LEN]

  pos += MAC_LEN

  iv = data[pos:pos + IV_LEN]

  pos += IV_LEN

  ct = data[pos:]

  if len(ct) == 0:
    raise Refused("no ciphertext after the IV")

  if len(ct) > CT_LEN_MAX:
    raise Refused("%d bytes of ciphertext, modes 50200 and 50300 support up to %d" % (len(ct), CT_LEN_MAX))

  if (len(ct) % 16) != 0:
    raise Refused("%d bytes of ciphertext, not a multiple of the AES block size, the file is cut or damaged" % len(ct))

  if magic == MAGIC_V2:
    prf = PRF_SHA1
  elif len(ct) == CLOUD_CT_LEN:
    prf = PRF_SHA1
  else:
    prf = PRF_SHA256

  # 0: no --prf given

  if (magic == MAGIC_KEYS) and (prf_force > 0): prf = prf_force

  line = "%s%d*%d*%s*%s*%s*%s" % (SIGNATURE, prf, ITERATIONS, salt.hex(), iv.hex(), ct.hex(), mac.hex())

  return line


def usage() -> None:
  sys.stderr.write("usage: %s [--prf sha1|sha256] [--] keyfile ...\n" % sys.argv[0])
  sys.stderr.write("\n")
  sys.stderr.write("keyfile: encryptionv3.dat (or encryptionv2.dat, encryptionv1.dat) of Arq 5, in the folder of a\n")
  sys.stderr.write("computer UUID; encryptedkeyset.dat of Arq 7, in the folder of a backup set UUID;\n")
  sys.stderr.write("encrypted_master_keys.dat of Arq Cloud Backup. Lines starting $arq$*1* are mode 50200, $arq$*2*\n")
  sys.stderr.write("mode 50300. --prf sets the PRF of every ARQ_ENCRYPTED_MASTER_KEYS file given, which is otherwise\n")
  sys.stderr.write("chosen by its length. Names after -- are files even if they start with -.\n")


def main() -> int:
  argv = sys.argv[1:]

  prf_force = 0

  # options anywhere before "--", file names after it may start with "-"

  args = []

  i = 0

  while i < len(argv):
    arg = argv[i]

    i += 1

    if arg == "--":
      args += argv[i:]

      break

    if arg == "--prf":
      if i >= len(argv):
        usage()

        return 1

      if argv[i] == "sha1":
        prf_force = PRF_SHA1
      elif argv[i] == "sha256":
        prf_force = PRF_SHA256
      else:
        usage()

        return 1

      i += 1

      continue

    if arg.startswith("-") and (arg != "-"):
      usage()

      return 1

    args.append(arg)

  if len(args) == 0:
    usage()

    return 1

  rc = 0

  for name in args:
    try:
      with open(name, "rb") as f:
        data = f.read(READ_MAX)

      line = extract(data, prf_force)
    except OSError as e:
      sys.stderr.write("%s: cannot read: %s\n" % (name, e.strerror))

      rc = 1

      continue
    except Refused as e:
      sys.stderr.write("%s: %s\n" % (name, e))

      rc = 1

      continue

    sys.stdout.write("%s\n" % line)

  return rc


if __name__ == "__main__":
  sys.exit(main())
