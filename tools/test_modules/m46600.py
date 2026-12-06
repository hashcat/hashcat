#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
## NOTE........: the parts derived from UnRAR 7.3.2 come under UnRAR's license, paragraph 2 below
##

# RAR 2.0: a 32 round block cipher over 16 byte blocks, with a substitution table shuffled by the
# password and a key that moves on with every ciphertext block. A line carries a whole entry, zero
# padded to the block size, $rar$20$*crc*ps*us*method*data$/rar$: the CRC32 of the file, the size of
# the encrypted entry, the size of the file, the method and the entry. A stored entry (method 30)
# hashcat decrypts and checks against the CRC32 of the file, a compressed one (method 31 to 35) it
# also unpacks first.
#
# The compressed entries are streams RAR programs wrote. SECRET.TXT, the entry of the self-test
# hash, is the one RAR 2.06 wrote in S20COMP.RAR, decrypted with its password 'password'. That
# archive is in legacy/rar206 of the regression corpus of junrar (https://github.com/junrar/junrar,
# src/regressionTest/corpus/corpus.zip), whose authors made it with RAR 2.06 under DOSBox-X. The
# text of 12,000 bytes and the 16 bit stereo wave of 12,044 bytes are packed by RAR 2.90 for Linux
# with -m5, the wave with -mmf, which sends its samples through the audio coder. The others are
# packed by rars (https://github.com/bitplane/rars) with --format rar20, whose tables need not fill
# the code space. 100 times 'a', packed by rars 0.13.2 with --level 3, has a distance table of one
# code of one bit, the code rars gives an alphabet of which a block uses one symbol. Packed with
# --solid, it is coded with one of the two fixed tables rars codes every block of a solid archive
# with: at --level 1 every code is 9 bits long, at --level 3 the main table has 9 bit codes for the
# literals and 7 bit codes for the match symbols, which do not fill the code space either. 'ab ' 4
# times and then 'cat ' 4 times, packed by rars 0.4.0 with --level 3, has a BC of codes of a single
# length, which releases up to 0.6.0 write. 64 frames of two channels, the first all zeros, the
# second a sine, packed by rars 0.13.2 with --level 3, go through the audio coder, and the table of
# the silent channel is one code of one bit.
#
# The cipher follows UnRAR 7.3.2 (crypt2.cpp and crypt.cpp).
#
# UnRAR's license, paragraph 2, which has to accompany code derived from its source:
#
#   UnRAR source code may be used in any software to handle
#   RAR archives without limitations free of charge, but cannot be
#   used to develop RAR (WinRAR) compatible archiver and to
#   re-create RAR compression algorithm, which is proprietary.
#   Distribution of modified UnRAR source code in separate form
#   or as a part of other software is permitted, provided that
#   full text of this paragraph, starting from "UnRAR source code"
#   words, is included in license, or in documentation if license
#   is not available, and in source code comments of resulting package.
#
# The full license is in docs/license_libs/UNRAR_LICENSE.txt.

import zlib

from lib.rar_common import Stream, find_stream, join_line, pad16, split_line
from lib.test_helpers import random_bytes, random_number, split_hash_word

SIGNATURE = '$rar$20$'

MASK32 = 0xFFFFFFFF

# The table of the CRC32, entries of which the key setup and the key update read: entry i is the
# register after byte i from a register of 0.

CRC_TABLE = [zlib.crc32(bytes([i]), MASK32) ^ MASK32 for i in range(256)]

# The table every RAR 2.0 key starts from.

INIT_SUBST = bytes.fromhex(
  'd713952349c5c0cdf91c107730dd022a'
  'e801b1e90e58db19dfc3f45a57ef9989'
  'ffc793465c42f60dd8283e1dd9e65606'
  '4718abc46571da7b5d5ba3b2ca432ceb'
  '6bfa4bea31a77dd353729d9020c18f24'
  '9e7cf7bb59d68d2f79e43d82d5c2aefb'
  '616e36e57339985e69f3d437d1f53f0b'
  'a4c81f9c51b0e3154c638bbc7f11f833'
  'cf78bdd208e22948b7cb87a5a63c6207'
  '7a269baa45acfcee27863b80ec1bf050'
  '830355ce914f9a8e9fdcc9854a401481'
  'e0b98a67adb62b22fe52c697e7b43a0a'
  '761a660c328416bf886fa2b32d04946c'
  'a1384e7ef2de0faf921721f1b5be4de1'
  '002ea9ba445fed4135d0fda809126434'
  '74b8a0606d251e6a8c689605cc757054'
)


def _rotl32(x: int, n: int) -> int:
  return ((x << n) | (x >> (32 - n))) & MASK32


def _subst(t: int, st: bytes | bytearray) -> int:
  return st[t & 0xFF] | (st[(t >> 8) & 0xFF] << 8) | (st[(t >> 16) & 0xFF] << 16) | (st[(t >> 24) & 0xFF] << 24)


def _block20(key: list[int], subst: bytes | bytearray, block: bytes, decrypt: bool) -> bytes:
  a = int.from_bytes(block[0:4], 'little') ^ key[0]
  b = int.from_bytes(block[4:8], 'little') ^ key[1]
  c = int.from_bytes(block[8:12], 'little') ^ key[2]
  d = int.from_bytes(block[12:16], 'little') ^ key[3]

  for i in range(32):
    k = key[((31 - i) if decrypt else i) & 3]

    ta = a ^ _subst(((c + _rotl32(d, 11)) & MASK32) ^ k, subst)
    tb = b ^ _subst(((d ^ _rotl32(c, 17)) + k) & MASK32, subst)

    a, b, c, d = c, d, ta, tb

  out = b''.join(v.to_bytes(4, 'little') for v in (c ^ key[0], d ^ key[1], a ^ key[2], b ^ key[3]))

  # the key moves on with the ciphertext, whichever direction this is
  ct = block if decrypt else out

  for i in range(0, 16, 4):
    key[0] ^= CRC_TABLE[ct[i + 0]]
    key[1] ^= CRC_TABLE[ct[i + 1]]
    key[2] ^= CRC_TABLE[ct[i + 2]]
    key[3] ^= CRC_TABLE[ct[i + 3]]

  return out


def _set_key20(password: bytes) -> tuple[list[int], bytearray]:
  subst = bytearray(INIT_SUBST)

  key = [0xD3A3B879, 0x3F6D12F7, 0x7515A235, 0xA4E7F123]

  # zero filled, so an odd length reads a zero for its missing pair byte and the last block is padded
  psw = bytearray(password) + bytes(17)

  for j in range(256):
    for i in range(0, len(password), 2):
      n1 = CRC_TABLE[(psw[i] - j) & 0xFF] & 0xFF
      n2 = CRC_TABLE[(psw[i + 1] + j) & 0xFF] & 0xFF

      k = 1

      while n1 != n2:
        other = (n1 + i + k) & 0xFF

        subst[n1], subst[other] = subst[other], subst[n1]

        n1 = (n1 + 1) & 0xFF

        k += 1

  for i in range(0, len(password), 16):
    psw[i : i + 16] = _block20(key, subst, bytes(psw[i : i + 16]), False)

  return key, subst


def _crypt20(password: bytes, data: bytes, decrypt: bool) -> bytes:
  # data is a multiple of 16 bytes
  key, subst = _set_key20(password)

  out = bytearray()

  for off in range(0, len(data), 16):
    out += _block20(key, subst, data[off : off + 16], decrypt)

  return bytes(out)


STREAMS = [
  # SECRET.TXT, by RAR 2.06: 87 bytes, 96 packed
  Stream(
    0x967E05A2,
    87,
    0x33,
    bytes.fromhex(
      '0941508d00000000010fba1287fd0584903680da15941618e3ba831518c08dffc5786ed21eedead9beda362f40e4e1b96a22bf0d2e1214fab50f8796eeaa28778ccdc5a338549ffd4612c2be790db260b24ade965c3756cb0f92d18000000000'
    ),
  ),
  # the text, by RAR 2.90: 12,000 bytes, 2,174 packed
  Stream(
    0x2A5DD4F0,
    12000,
    0x35,
    bytes.fromhex(
      '11950cd14ccc00001953dce8a5ad7b12722551369d7528dd4df72a454e34e48f300072f960e39a11bc599d241047f5804e8ce7d77a2fe5e5e3fb7bfddd9e9d3f2f1fa3d7a75ecefe9e7dfdbd3d37fefb7c3e3dfeeeb8f7ff7bb7bfb3bbc3cfd8'
      'bf0edfe3ea5d3bbeabd9f9f878fa7dfc7b5fcbb7f5c4624673e50599c6c681f3f0f877797cf1f1f6379fcfcbaf757e8fef9d2b3fc497fecb7f84787ca8a988f19fac177b20eef6c75faefbf3f9cecaebd134d6dafeb57a70716df5f3e9fed544'
      '192bfbbe1f4ff7ad127c413fc7c3ee85bda108627ff8c0624e08f9ec58941fe3f637f4f4ef8d1a1144fc6521c61b6c8d91d0de707131835b4a0b38956c37ace5f3f30548dd3bfffba3e92064c864fb92257de31f5abc14e0d99c8ce2314c79b9'
      'ce529aa9a535b0e79492e1254a228dbb92f4962345dc8bc6cb84ed88faa2f528b82488336b5794f58e16e3a1f46888cd7aef564e55612f5b3f8ce3f279cb11ef892de94cdf381a2068798dcce9d4a778c19f5f49f1971e9c26f9ce10e4e1616e'
      'e4e0dfdb0aa468c9922c26e83224dc29565c9b87068c63684ce6809f3b363499f99dd0146466f888a4ad6ca1495cb3a8461e49c54157b6cf75b120bda83728ea4763462bdbfd1b96484bbcb1789832998da1945ec721884704d2c53066e58465'
      '01c252820eeb8cc68e3e758c6768af08c015b5e3219f3064cca242aad0b4b0d10731f0c29a39f308824a6cd4d0696f811b56bf796a6a60e48a8ff4937253a4aed1ac6f938d93454af2cacf064c8570531bcf8935e895485bd7876979b42268a8'
      '743328848b9390ba9c78a42e15b70e1982fca00aef0e5e19004d2b95aff5c5eb40246766c1cf2606d17ac094585e8b065957410de20da8d4d4e79582ccc71aa59e873ef1a3b41563c50249c27958c67fb9dcae9244d8a4a2ac458b34818d1c47'
      '964c39cfe49f66ae8460e0329866ec8f99c363d4c06f448d8c15900d6d207cec3b7f130cfadabc49adf3255c6d88ad0e8df581565a6e7e866d7b9c401778337e1188c3bb69738096a1012ca9f0234863a725f788dcfeacd2597b732451af6fa5'
      'edff32a060e58d8f96ce4a12eb42ca46a36866464acb65a00aa39ebbfc114206d5c2808dde8348e5652ae6848231867d99329a8e868f37000c94ad38ec1720a41d7a656711953c918eb40127edd7a351f6dbfeb2d25a2129df3b24857160e366'
      '2bf0a98386424e8d835b219dcdf7d6ba73f81efe0538ed3d0567ac27f74b7820eac3bcc9a30628f064d185422ab5a4dc2ca642ef2864c4994f6b29f92dda7e324900a4e0e2597347fea1ba1fb3b3a9117b8eccba985c24d828176457699651da'
      'e0f0d4d5e47051ac6f82c3566ceca526446f876775a61766f3afb883dde74546ab08544f04028f7d75e04ad4f3ae3d83caadeb9d4e3d8eca82cd983a7dc4a58844675755ae440f3a6b5a386daea380c141ad83c732afb4ec615cf166120cf3fa'
      'b84920d70c9ecf1f3f9bdad118b4a7868f66530d061ac2c956319a9c5d00ff3fbf10e856dc002434aec6073a9c985cd037005a33de91663bcb1a1e0489cdae8797a8abcb7395696b64676b53119d74d3997b6c8e77f4930f56ca14165a195c82'
      'c7359ba4dc9425229633184338022c18cb01be3d1342055ebcd949d4af27d73b729143c32d367e59ab0d2da179465252582a7106a2113797baf47429be7e4a3c3813083e338d524842d18fc38ec8db463ece0da563b10ee40a99a4a859dd7750'
      '86de3bb08d86d0d0e2de134a8d9a4389334212d164eab517bf5195c2d45cb2bade72ce0fb69bc3d17a06482436d6dd440dc3565a91115f11da57800114267f836e56d055598f364ed62d59e6338e5b0458d519274965fc21021a242f6c8ad4d4'
      '386867629003e1abe7e50b661aa4a7d120d55a47433ebb5149e46b111795e095a58323c605d8eb0059909b0a94315d30128e4db8570d645c8df45aaf92d837625f82a9c159fa734fc49143463cbff402b71a383f32b21e58a7846f0909ed77b9'
      '0d3f2b6e67f93d7b06356cbadd995635cfba4db6a654e568997f85b0923e0c90a32b5a68d93397853679ad4cb6508f12c5e5a4800652d0ef136867a87e2d55789d60b1b3fd69b3b4b5e935a123634ad6fd12265813e468406bb8c2c361d771a4'
      'b700a18f0fbb0dc47db677e1b5a2404586682b5870acae8d2a17aeaa1115cd1b6cb92938899f950392a6c30b9cb9e3f40056ac3e6e08dd9172c9a8b507135c61ce402a8be35c3a2f5e035722f4fd47edffdcc02e92986e8430e1ff34dc82a596'
      '20bce9af0d3144bd2393f5adf8b456adab10861b27d6c64ebd95d7a24242e49d9c044566be91be793a28d44a0c8c1ecd80eebc2dec11a5a3b0df879a6e45c1f9da1cc0ee1031d16afd6dfb3d5ec464a9896a7950de6947a837ef62d79863ca1d'
      '52f8307d0608bbd399ab610d7d3769cd86868eea7445b93988ab5e5b78eb5d5680719ab74cef3061c06f9f69e9dbba5f020be3a329c70eb8b0b76e0db308fb59dd31bebf37316e16a12b42fcd1cdb2cd6b3a0bbf084072bada26a2d1e2db8ab0'
      'c2d9f40dc566e3e2b3385ba868d410664356e8742c8085d9848552ccf74502e6f41ef90608b178f695bbc968d5da68d32352115a84ae46816bbd821f0176181cb071ee9ca4c83659df8c4d50f1e8e16b059a077f9396fb8e24f4ec16bb4d7382'
      'c1eb1e3447b8f7add89835828867bbc086fc4be9c7a3184130f4e6cee07d09c0bb61055a02c406844b37cf70fc586a06cdbc6cf5caa8a36e536455a27b2b6f7983628edc6509f8218cdc95c96fc4748617afc6958368b9654859ee428e83f59d'
      '8b501fc555d44fb9c8acbb6a7b6fc318ae5e27d61f35ba5da5615d39a4305987d9accee2548383a54293d3690110113eb5758f74d2d5a23233d6fadcafaac6899fa5ae3de9e6e96a1d4d986701f1b9b42bcf117617facf68b910d9b92d7bbcda'
      'ac0f376a15edef89343f3223c23d01897b16a8e8e95f8e0d2d8984d68b1e4f7c74b99aecb049ebc345a613a19a4413f0039e2cf768ed1d1ed0d6807fc628'
    ),
  ),
  # the wave, by RAR 2.90: 12,044 bytes, 1,976 packed
  Stream(
    0x32AFB7BD,
    12044,
    0x35,
    bytes.fromhex(
      '00400000000000000005ffeeddd9ab01b1b32980000019700152a05a08a0eba743d30a10a01b407d097b83c5e0f1695af078bc6f01d01b000c073280d82680699408c07400cc3c9c5efe9a4d269349a4d27afe1ae88ba10e803a02a04a1af950'
      '25cae5d579e04e63f05603e0ca03e4053064053fbfceffbf3f8d3f1cff7eff5effde7f9fbf1c7e78fd5fc7e77f3f7fbf8fd3aff5fd73fbeff9d7f3d7edb7ebef39eb9e73ce79d79cf39e73d73ce79cf39e73ce79cf5cf3af39e73ce4390e45c8'
      '721c8721c8750e45db0e4390e4390e4391721c8750e43b61c8722e4390e4390e4390ea2e43b65bb2d4b52d4b536a5a96a5b4b52d4dbb2d4b52d4b52d4b536a5b4b52d4b765a96a6d4b52d4b52d4b696aacda6298a6298a6298ab14c532a6299b'
      '4c53156298a6298a6298a62aca98a66d314c5314c558a6298a62d75ad6b5d6b5ad6b5ad6b5ad6bad6bad6b5ad6b5ad6bad6b5ad6b5ad6bad6bad6b5ad6b5ad6b5ad75b14c558a6298a654c5314c5314c5314caac5314c5314c5314ca98a6298a'
      '62ac5314ca98a6298a6298a6a5b4b536a5a96a5a96a5b4b52d4b52d4b52d4db4b52d4b52d4b52d4b696a5a96a6d4b52d4b696a5a9721c8721c8751721c8721c8721c8750e4390e4391721c8750e4390e4390e43a8721c8b90e4390e43a81e1e1'
      'e1e1e1e97d0f0f0f0f0f0f17d0f0f0f4787878be8787878787878be87a3c3c3c00400000810000000801000020000004800000040008010000000810000020000040800000040080001000000090000002000040080000004080000100000204'
      '00000020040008000000480000010000200407d9ff3e0800010020000010002000400000024000000800010020000001020000040000081000000080100002000000480003ef0f80400800010000009000000200004008000000400800010000'
      '002400000020004000800000048000001000020040000002040000800000120000001000200040000002040000080000102000000100200004000000900000008001000200000102000004000008100000008010000200000012000000400008'
      '0100000008100000200000408000000400800010000009000000200004008000000400800010000002400000020004000800000048000001000020047d87c1000002040000002004000080000012000000100002004000000204000080000012'
      '00000010002000400000024000000800010020000001020000040000081000000080010002000001020000040000081000000080100002000000480003ef0f804008000100000024000000200040008000000480000100000204000000200040'
      '008000000480000010000200400000020400000800001020000001002000040000009000000800010020000001002000040000009000000080010002000000120000004000080100000008100000200000480000004000800100000008100000'
      '2000004080fb0f8200000480000004000800100000009000000200004008000000408000010000002400000020004000800000048000010000020400000020040000800000120000001000200040000002400000080000102000000100200004'
      '0000024000000800010020000001020000040000081000000080100002000000480000004000080100000008100000200000480003ef0f8040080001000000240000002000400080000004800000100002004000000204000008000010200000'
      '1000020040000002040000080000102000000100200004000000900000008001000200000012000000400008101f61f0400000090000000800100020000001200000040000810000000801000020000004800000040008001000000090000002'
      '000004080000004008000100000024000002000040080000004080000100000204000000200400008000000480000010000200400000020400000800001020000010002000400000024000000800010020000001020000040000009000000080'
      '01000200000012000000400008100000008010000200000048000000400080010000000900000020000040803ef0f80004800000100002004000002000400080000004800000100002004000000204000008000010203ec3e8ff400000900000'
      '008001000200000010200000400000810000000801000020000004800000040008010000000810000020000040800000040080001000000090000002000040080000004080000100000204000000200400080000004800000100002004000000'
      '204000008000001200000010002000400000024000000800010020000010020000400000090000000800100020000001020000040000081000000080100002000000480000004000801000000081000002000004080000004008000100000009'
      '000000200004008000000408000010000020400000020040008000000483ec3e08000000480000fbc3e1000200040000020400000800001020000001002000040000002400000080001002000000102000004000008100000008010000200000'
      '120000004000080100000008010000200000048000000400080010000000900000020000400800000040800010000002400000020004000800000040800001000002040000002004000080000012000000100020004000002040000080000102'
      '0000001002000040000002400000080001002000000102000004000008100000008010000200000120000004000080100000008010000200'
    ),
  ),
  # 100 times 'a', by rars 0.13.2 with --level 3: 100 bytes, 16 packed
  Stream(
    0xAF707A64,
    100,
    0x33,
    bytes.fromhex('008000000000000000855a7f2db52020'),
  ),
  # 100 times 'a', by rars 0.13.2 with --solid --level 1: 100 bytes, 38 packed
  Stream(
    0xAF707A64,
    100,
    0x31,
    bytes.fromhex('080000000080000004036db6db6db6db6db6db6db6db6db6db6db36db6db6db6db6f30c8c000'),
  ),
  # 100 times 'a', by rars 0.13.2 with --solid --level 3: 100 bytes, 40 packed
  Stream(
    0xAF707A64,
    100,
    0x33,
    bytes.fromhex('1000010cc0c00000040336db6db6db6db6db6db6db6db6db6db62b7d5b6c46db6daf6db105460000'),
  ),
  # 'ab ' 4 times and then 'cat ' 4 times, by rars 0.4.0 with --level 3: 28 bytes, 26 packed
  Stream(
    0xA9BC96B3,
    28,
    0x33,
    bytes.fromhex('0cccc00000000000000e1571aa6e0573fc14c0704931e8d642f4'),
  ),
  # 64 frames of two channels, one silent, by rars 0.13.2 with --level 3: 128 bytes, 76 packed
  Stream(
    0xAAA19E55,
    128,
    0x33,
    bytes.fromhex(
      '92500422000000000503f6ffb5b521232cbd2ec16c3dcfc98e26921c842251d0debf66d4b34f708228a006e614490f9e3b552084424d5586bb0c9a1459a71e001e718d8a2486171aca269080'
    ),
  ),
]


def _line(crc: int, size: int, method: int, encrypted: bytes) -> str:
  return join_line(SIGNATURE, [f'{crc:08x}', f'{len(encrypted):x}', f'{size:x}', f'{method:x}', encrypted.hex()])


def _parse_line(line: str) -> tuple[int, int, int, bytes] | None:
  # (crc, unpack_size, method, encrypted), or None where the line is not one of this mode
  fields = split_line(SIGNATURE, line, 5)

  if fields is None:
    return None

  try:
    crc = int(fields[0], 16)
    data_size = int(fields[1], 16)
    unpack_size = int(fields[2], 16)
    method = int(fields[3], 16)
    encrypted = bytes.fromhex(fields[4])
  except ValueError:
    return None

  if len(encrypted) != data_size:
    return None

  return crc, unpack_size, method, encrypted


def module_test_properties() -> dict:
  return {
    'constraints': {
      'pure': {
        'password_length': [1, 127],
        'salt_length': None,
      },
      'optimized': None,
      'combined_length': None,
    },
  }


# Where module_generate_hash is in its cycle of lines.
_draw = None


def module_generate_hash(word: bytes, salt: str, iterations: int | None = None) -> str:
  # The lines go round a cycle from a random start: a stored entry, which the kernel verifies
  # itself, then every stream but SECRET.TXT, the self-test, each of which the host has to unpack.
  # A test.py run without -S or --edge takes 8 lines from test_module_runner.py single, the length
  # of the cycle while STREAMS has 8 entries, so it tries every stream, and most of them are the
  # only test of a table shape a writer produces. An edge run takes 2 lines a process, each from
  # its own random start. The stored entry is small or some tens of kilobytes. A hash is passed as
  # one argument, which bounds its size.
  global _draw

  if _draw is None:
    _draw = random_number(0, len(STREAMS) - 1)

  kind = _draw % len(STREAMS)

  _draw += 1

  if kind != 0:
    stream = STREAMS[kind]

    return _line(stream.crc, stream.size, stream.method, _crypt20(word, pad16(stream.data), False))

  size = random_number(1, 2000) if random_number(0, 1) == 0 else random_number(32769, 36000)

  plaintext = random_bytes(size)

  return _line(zlib.crc32(plaintext), size, 0x30, _crypt20(word, pad16(plaintext), False))


def module_verify_hash(line: bytes) -> tuple[str, bytes] | None:
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_str, word = parts

  parsed = _parse_line(hash_str)

  if parsed is None:
    return None

  crc, unpack_size, method, encrypted = parsed

  if len(encrypted) % 16 != 0:
    return None

  decrypted = _crypt20(word, encrypted, True)

  if method == 0x30:
    if zlib.crc32(decrypted[:unpack_size]) != crc:
      return None
  else:
    stream = find_stream(STREAMS, unpack_size, decrypted)

    if stream is None or (stream.crc, stream.method) != (crc, method):
      return None

  return hash_str, word
