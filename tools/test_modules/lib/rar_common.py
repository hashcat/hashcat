##
## Author......: See docs/credits.txt
## License.....: MIT
##

# What the test modules of the RAR modes 46500, 46600, 46700 and 46800 share: the envelope of a
# $rar$NN$ line, the zero padding to a 16 byte block, and the form of a compressed entry. Each
# module carries compressed entries as RAR programs wrote them, unencrypted, with the CRC32 and size
# of their file. Generating a line encrypts one of them under the password, and verifying a line
# decrypts it and looks for the entry it holds.

from typing import NamedTuple

SIGNATURE_STOP = '$/rar$'


class Stream(NamedTuple):
  # an entry as an archive holds it: the CRC32 and size of its file, the method, and the data,
  # packed or stored
  crc: int
  size: int
  method: int
  data: bytes


def split_line(signature: str, line: str, count: int) -> list[str] | None:
  # The fields of a line signature*f1*...*fn$/rar$, or None where it is not one of count fields.
  if not line.startswith(signature + '*') or not line.endswith(SIGNATURE_STOP):
    return None

  fields = line[len(signature) + 1 : -len(SIGNATURE_STOP)].split('*')

  if len(fields) != count:
    return None

  return fields


def join_line(signature: str, fields: list[str]) -> str:
  return signature + '*' + '*'.join(fields) + SIGNATURE_STOP


def pad16(data: bytes) -> bytes:
  # zero filled to whole blocks of 16 bytes, which AES and the RAR 2.0 cipher work on
  return data + bytes(-len(data) % 16)


def find_stream(streams: list[Stream], size: int, decrypted: bytes) -> Stream | None:
  # the entry of a file of this size that a decrypted line begins with, or None
  return next((stream for stream in streams if stream.size == size and decrypted.startswith(stream.data)), None)
