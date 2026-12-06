#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
## NOTE........: the parts derived from UnRAR 7.3.2 come under UnRAR's license, paragraph 2 below
##

# RAR 5.0: one PBKDF2-HMAC-SHA256 run gives three values. After 2^n rounds the output is the
# AES-256 key, 16 rounds later the key the file checksum is keyed with, and 16 rounds after that
# the value that is folded to the 8 byte password check.
#
# Type 0 lines carry the password check value. Type 1 lines carry a whole entry, stored (method 0)
# or compressed (method 3), which hashcat decrypts, unpacks where it has to, and checks against the
# CRC32 of the file (checktype 0), or against that CRC32 keyed with HMAC-SHA256 and folded to 4
# bytes (checktype 1).
#
# The compressed entries are streams rar 6.12 wrote in RAR 5.0 archives (-ma5 -m3): a text of 12,000
# bytes under LZ (-mc-), 2,048 bytes with x86 calls in them under the E8 filter (-mce+), and a 16
# bit stereo wave of 12,044 bytes under the delta filter (-mc4d+).
#
# The HMAC fold of the checksum follows UnRAR 7.3.2 (ConvertHashToMAC in crypt5.cpp).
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

import hashlib
import hmac
import zlib

from Crypto.Cipher import AES

from lib.rar_common import Stream, find_stream, join_line, pad16, split_line
from lib.test_helpers import random_bytes, random_number, split_hash_word

SIGNATURE = '$rar$50$'


def _derive(word: bytes, salt: str, lg2: int, extra: int) -> bytes:
  return hashlib.pbkdf2_hmac('sha256', word, bytes.fromhex(salt), (1 << lg2) + extra, 32)


def _psw_check(word: bytes, salt: str, lg2: int) -> bytes:
  value = _derive(word, salt, lg2, 32)

  return bytes(value[i] ^ value[i + 8] ^ value[i + 16] ^ value[i + 24] for i in range(8))


def _checksum(word: bytes, salt: str, lg2: int, check_type: int, crc: int) -> int:
  if check_type == 1:
    mac = hmac.new(_derive(word, salt, lg2, 16), crc.to_bytes(4, 'little'), hashlib.sha256).digest()

    crc = 0

    for i, b in enumerate(mac):
      crc ^= b << ((i & 3) * 8)

  return crc


STREAMS = [
  # the text, LZ: 12,000 bytes, 2,197 packed
  Stream(
    0x2A5DD4F0,
    12000,
    3,
    bytes.fromhex(
      'cc0f910856553433334f35654f7ac14b1aab6dddb5ab69b9a4ddc7abcf93c1146874ef828c985244c93542876700270d0fc2786f7f61bfcfc7b7fdd7d397d73febdbd3976e7db97af3f9f5f2e7f59fefcba7e3d7d3b63aedd5e5ebcbcfa7ceda'
      '5f7f2fd6ddae7e7b77797f7d3dbebc7e6db7f8f2ff70da93bc72cbeb5b80fbe9efe7f1f78fc6da6f9fbf8ede71e4b75cf153fc397f62b6c6474fcc1530df93dd62ef263bb6dc76dbcbd67c6e856e6c4f1aa8befe38e8a1c5bf77e79ec954105c'
      'afe9efb7efff1c23fe313fdba6ca5b6d8654c3ffeda0c39c0ddbdcb0ca3fdb626ff9f5eadc365543f65961b69b7d8d95d14cd8e2530611262ce199b14d5f6f3db25464a73ffeeaf9c8126422fd922477db5f1cbb14d8d97d8bea30ee79939cad'
      '3ab1a06b62c79392f2b29951323b25e72c370b922d10bcaf6c37768dd4aae0b218cd8e5d97d625ae2a9fa3c436ebbbbf272d5c4bbd3e17d7c9e6ce479d497f4776f7d0c103444c64ce7e49d31633e3b8ff9103cfa4df7948a57d2e5aec9c19ea'
      'c5588c192e45caee6321cdc2b55a09a6019b58bc1241a127ba1adc4bf6d1280c31b77331466ad0a519b2bf20da772716051d5e22eb72418b526e41d54863a395effe6495c84132980631d8bd5323c5390cc2284d2e52c66c388b283cad2620ee'
      'd8cce8dbb71ac48688fca380422edb09fd6325a912195686a58498399f8601a33fb9540e5347a6634b3a128ac79de1b9d0da4d45b66e6e32f466da798cecd90982a47ea33365051bd2d81dcddff1cd78253a96ee10d2b568a2e8797423a8858b'
      '27218536fc752e19b4c0663988e500575972cba00aa570bdfeb9bd68048ba1ac73b981bf69a40595f45ba564cacce829bc31b4dc9839d9a0a3b1b72968a19eb6e1d24aadf8e092509e46b123edd2555922ac4e51ab9162cf20674799f2b986fb'
      'f927d9ebb2ac14064d2cdf0af92035ba4c86f450d8c95a806b4a03ca077fe1a59f08acd1aedb92ce37d4470706fd64550f36fdc356bc9c40176f0e869a4d060b0da60e02daca82ad29f0274867a6e5f598dbf951e4a22dcd114f3d9e2f7ff919'
      '02072ca0f0f9d4b12e382858d06d3ee5b7276566b29205a8e7af1f045081f55e8488082141e0bf596ac5890463091b2e65259d093e6900632d67d760c103a8ebdb2afa8863d49c75a408fdef0fc02cfb54fe36ce5a2129cef5c915816103666b'
      'f964c20332b39901842121cec9d6bb73e47bed1dc8ee558fd75b55feddaf051d1a75a93368c59e08ba31552356ace6e175321776532664c0f6b31f72ddabe2e4900a4a1c55a7337ff50dd1f32bba9117a8eccc2986c286c150be155daa59076a'
      '83c353d791c175cf319d133e05a976e5483219385777adb0be1fce3be24f77ad141aa821515c100a3cf3ab2254b79c6bd03cb57f59e4dba910a62cd9c39fac52588445f97ab5722077e35311c2a2f51c060a8d5d1e38997dab639673386118cf'
      '4f2a84918d70e9e911efe35c5a27574b7860f6463092618d2b955b59aa05e807f7f3ccba2afb800486d5d6d0cf26e617148dc0168d7798598b12c6c78142738ba169ea2ef2c9cb5b5ad159db14c36f5574c53dbc2b9cf43987ad0a16165a5959'
      'efdc58e6f37a55caa12916b199c21ac01160b6d80df16c9a122aee38527533c7e99471d542cb2ea87c3b542643197259c54c054a20da2913997b72315299dfb9466009041edbc4b9242966d7e1476471a32752836aae7625dd40a99b4a861dd5'
      '850cbef225846c369684e3c24a51a3c84d19b2a4b4613a8e4573d443614b2e519d6f596507da55e16cbd0324141b4c6ea246e1eb2d6888bf89112bc8008a127f838e56d255ad4797676c16a91313aeae022d83a1a2724ab2cc7865421b242f8c'
      '8ad6d428685d05200795a68eea93d592eb20d7e118d5ada3a1df55e89cf237888ccaec4ad2e18df8d3ab57a032bdc58e637719cf2751c9a7a570de45c0ff45eaf8318367fa7d4bd60ad1d316fc39143c62d3ff402b71a3d1f90d21698ade6891'
      '9d253daf3721b7e698bc5dbba5aca67568dad5d96b3aeb25271b523272d44d3fc358a50f83a4546575b68d17398853879ad6cb42919a62f0da40032969778ab475e622a17d5ab5889d60b1b47d69c3b55bf4931091c1a56c7e9499933a69161e'
      'bcf5f158633dbd791a4bf00b18f164b0e447dd0efdb8b44808b08f056c0e11b5d3c565baeab112b068a8cd8954f5132fb50382e6c32b9883c5f8006b761f17a237c2aead1a8bd04d5710739905518c6b87456fc04be456dfa6f37f2f700aaca4'
      '1ba10c388fcd39209da5892f2aeb8400ba801d6bd99299f695e2940c43d4a7854ed6d7186d7a28243249e39af2c26b31dc64e783e146825074611668077afa5bd02355b3b0e7876b6e4641f7443881dc2463a315fc6c07a428dc2a8a2699358d'
      'f2b4a261b5752fd89e1b8863d50ea98c163e83845e29cd55b1535f4e5a7381a127bb4f845b83dc451cf571e3d6faad00e3376e9ade60cb80e73ed3f1dbaadf020b9f86527d3ae302ddbd1b6651f6c3ba677d27b27c74862ce3cba1be68f76ca3'
      'dabf02b1c2141b36b499a8c4795c7156185a4681c8ac9ebe2bfb0557e4344b08228356f83a2b4021966292aaad4f74582e7341e7608116311e94b75a2d1bbb4d9a646a426b595ae468125b5096d3d10e64968e5f63c91e162bfc661a879856f6'
      '74c3e5a077f83db7d3ea4fa7d05aaf35c60b05bc78d91ea3deb7d1306f0512cf58810ff94ce9c7e18c20985b735d20b704a05db082ad21620342259d1be98e2a10403cab1995f92baded36a32d15d9ae3de40d8d21b8d213f64b1a7b35a5e517'
      '7a6620afc221e0cad392c9d4b2e4851f03f5a18b501fc5d5d04fd07255d76d6f6dfd319582f15eb119a9f176968575e74960a38fa3d9a245558384e2b2c4f4e240a28243eb57cc7ba6d6ad13916f9beb257d58344d7d1e59c8fd693a0363a9c3'
      '0ca03e393685f9e26ec33f59fa8ba8a6ce496be5e6d580793ea855c7be28d0bee445947d01897c16b4847a5fe2ed8edefd4e0558b47b9f8b9913f2b3ebe9a2d329d0ed2249f32469900d40628ffa7ea1ad00ff6d50'
    ),
  ),
  # the x86 calls, E8: 2,048 bytes, 1,286 packed
  Stream(
    0x7EB704B3,
    2048,
    3,
    bytes.fromhex(
      'cf92020527054555332f3605792319f1b1bb958c1a289c23e0c1f0a536528342231152c83293c2d83e0bbaa2362148847e22156c6960fc396be1bbe0f857c10415a2b5a94a40942a9c4e02b2884a53be2f82c4a0a656a8cb2c92d96c2cbdef6c'
      'd6b37be77f9ae8739cdfc33359ad66f379dfe7f3335bcccde7cf5fb5ad7f39da001000833b930747575647263f647c1efc9ee6babaff87e55d4c9b9eea187c09e695324b21c777361dfcbfd48be8e5bd5fac4c4cf1b71d7958bf1f2805bbb5a6'
      'c2c9c43e01ad67fe3553e5af1a821aac89fc758385c0353f2ea0c29b8b41b2b9a69045ba5af2ca939024ccb220af7b992a827a4a25eeba77ab42e3fcd82378c44074ce88607bc0aa73d39a4dadd65cbe9e648c052e3f4c9bc9d1d430ba47d064'
      '77705ffe8d976d7714d7a6095d9d088386e18ef3af4c7bdee953584feb235f33db03a39b0fad913f1aea0ec1ba1b2136a82d1b48aebe7a8bf9a69650dc23d94a5fce7478b29f5811755f6f914c3707cc54e4e998605ae7297bd66548addfecc3'
      '47924ae9967701005e3a33f3da4692d8cce80163cd46b6f2032707f95282983b82a0347de2533d83805e890ec9aaec8b83c1aa6f398655ee4042fc1a70ddf14afa6ab937e66627a85b57979b1223ded058dbf5e12cd36477650aa0aff2baca7c'
      'f9b5cb475b05db83850833972537da8b3b6e5316d20c338959b3cc94ad87056c5574c8510b827123018e5075f32ca13be5b79406ef050d0a9f4cfa34b6b30fc00c18f04547cc8af64f9d20fee0f774d78a27ac454d992d8868856d3aa2696694'
      'b295b6328948a31599a584780a482bdec00099c08a9f00e8b32112901793f0b1a06404ef4a1532f580afa663ce70ddd3b35cbc8158e99438e019d37652c0c4e4afb582d28516f0884e58a40f1495b324c4e7db2c158c19b8ca2df4e92ca9e204'
      'dcee823c143f9ec434b3e58c7334a4835fb8612da3af6d184234370a8f9d5ae9c641bf8229298117f50e200084d56cd07d04ed969eaea86321d792019f0cd753581df5c47c9c1b08d6d026049e5575579ba0a9d32a11d5a69edb3aa074512f8c'
      '026317f090528a150429e684fc0530fe4bc34ee091b616512c78dbf485438de1ade0923cd251571d03d3cfadabc9236fd5b72e92803c61c6020789b0a8fbace9939de8ee01b1393b9b50bf395515c3807d3766b0a791f08004b3b1623326de36'
      '7fd57af1e66780fd2b78aad308979c216d269f20bf03b1921242fe13797b43fe3473ec0e7e15fa6d2b847ce3003ef95fe9c520ea76be3e71d3bd1d0f2dae3edad50a0cbd1b35d46b54a58c337a06756ea1d08bb5eb778e9816d4133695f0d7b0'
      '4f885140a8f209d61d3e1a881e4f6b39d239b423be4841679473cc26fd38078db129b0694f0d49936b75529ee59ee172cd33bccb84e69ab2e175616f2f7e1de41ab8649732c23344e4e45d44b11a3dfecb9be44f2f5f41bb18d83c266ea468ea'
      '74f6cd6afc6aa1856b1d3111db6184990817530d8360a7c97c411d2b465b1131c01700b987bc78af774f1cb866a8ed32730d897c2b92510221e6efda10938311d3b42f02be1e3bcb8a0a7922c0019fdeb7807f995bbc4b2d18a48cf4fa049e6c'
      'ea3d642c31cfd2a0e4093e7a990f09feeabdc885f90e1e98518834e2e607f12b2d16a6d8fad66123e8b4b62a88cb0a01a1d22d98b7ec4efca753a02c4f0ff0706a0aad01fc3068bd49613be567af49548bce1c2b567d91feda6c2f39e7420129'
      '0ea6a6409cc9e3299614b5addcb607160210736879d3444c61d0fc906f3a732a3850694cc24c'
    ),
  ),
  # the wave, delta: 12,044 bytes, 260 packed
  Stream(
    0x32AFB7BD,
    12044,
    3,
    bytes.fromhex(
      'ca91000126653442f834cd6e41b106ada5e04a0d995ed9b5234b53c01af7823c01e0086b720a0d486a3c2301af6b6b69416d435464451e008a6b9b3330cdc1bbd467b2af4cf7a4cc338f61fd590243ea20425924249e90909c0ba800861781e8'
      '873f1bd5b65bab9713f2b6d17e5edf62af68aa8ffb3ade6c01a95a6ab1c36e135de7a63b509ba180be52f5a8497e85896f1d3b52c0b0c61c468e40469c5efb2444589af1d4e6c4be5a2e4e37d4d45b445e3a76a5b961572419b7453549b9648b'
      '1d77061700e9fc3a16065260775f0662e24835d97fc7fce8f06ff24f1850f4ebb88abf5e1e4314853d275145fa18e421a811df4e0677d10b03171e431c841a84073a14a0'
    ),
  ),
]


def _line_pswcheck(word: bytes, salt: str, lg2: int, iv: str) -> str:
  # type 0: the password check value, and the five fields of a type 1 line empty
  return join_line(SIGNATURE, ['0', salt, f'{lg2}', iv, _psw_check(word, salt, lg2).hex(), '0', '', '', '', '', ''])


def _line_data(word: bytes, salt: str, lg2: int, iv: str, check_type: int, stream: Stream) -> str:
  # type 1: a whole entry, zero padded to the AES block size, and the checksum of the file
  data = AES.new(_derive(word, salt, lg2, 0), AES.MODE_CBC, bytes.fromhex(iv)).encrypt(pad16(stream.data))

  checksum = _checksum(word, salt, lg2, check_type, stream.crc)

  return join_line(SIGNATURE, ['1', salt, f'{lg2}', iv, '', f'{check_type}', f'{checksum:08x}', f'{len(data):x}', f'{stream.size:x}', f'{stream.method}', data.hex()])


def module_test_properties() -> dict:
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 256],
        'salt_length': [32, 32],
      },
      'optimized': None,
      'combined_length': None,
    },
  }


def module_generate_hash(word: bytes, salt: str, iterations: int | None = None) -> str:
  lg2 = 15 if iterations is None else int(iterations)

  kind = random_number(0, 2)

  if kind == 0:
    return _line_pswcheck(word, salt, lg2, '0' * 32)

  if random_number(0, 1) == 0:
    plaintext = random_bytes(random_number(1, 100))

    stream = Stream(zlib.crc32(plaintext), len(plaintext), 0, plaintext)
  else:
    stream = STREAMS[random_number(0, len(STREAMS) - 1)]

  return _line_data(word, salt, lg2, random_bytes(16).hex(), kind - 1, stream)


def module_verify_hash(line: bytes) -> tuple[str, bytes] | None:
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_str, word = parts

  fields = split_line(SIGNATURE, hash_str, 11)

  if fields is None:
    return None

  try:
    salt, lg2, iv = fields[1], int(fields[2]), fields[3]

    if fields[0] == '0':
      return _line_pswcheck(word, salt, lg2, iv), word

    check_type = int(fields[5])
    checksum = int(fields[6], 16)
    unpack_size = int(fields[8], 16)
    method = int(fields[9], 16)
    data = bytes.fromhex(fields[10])

    if fields[0] != '1' or check_type > 1 or len(data) % 16 != 0:
      return None

    decrypted = AES.new(_derive(word, salt, lg2, 0), AES.MODE_CBC, bytes.fromhex(iv)).decrypt(data)
  except ValueError:
    return None

  if method == 0:
    crc = zlib.crc32(decrypted[:unpack_size])
  else:
    stream = find_stream(STREAMS, unpack_size, decrypted)

    if stream is None or stream.method != method:
      return None

    crc = stream.crc

  if _checksum(word, salt, lg2, check_type, crc) != checksum:
    return None

  return hash_str, word
