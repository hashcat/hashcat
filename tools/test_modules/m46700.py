#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# RAR 3.0: header encryption (type 0), and file encryption (type 1) of a stored entry and of a
# compressed one, which hashcat has to unpack. A stored entry is padded to the block with random
# bytes that no check may read. The rar releases checked pad the sizes made here with zeros, while
# rar 3.x, 4.11 and 4.20 pad a stored entry of 70,001 bytes and more with bytes that are not zero. A
# type 1 line comes in the new form or in the $RAR3$ form of the former modes 23700 and 23800. The
# AES-128 key comes from a 0x40000 round SHA1 over the UTF-16LE password and the salt, with RAR's
# quirk of hashing the buffer while an in-place SHA1 rewrites it, and every 0x4000th round
# contributes one IV byte. The key is the byte swapped first 16 bytes of the final digest. A type 0
# line holds the first 16 bytes of AES-CBC over a fixed block, or the encrypted end header of a
# volume: 20 bytes, 32 once encrypted, whose second block is all zero.
#
# The compressed entries of type 1 lines are streams rar 6.12 wrote in RAR 3.0 archives (-ma4 -m3):
# a text of 12,000 bytes under LZ (-mc-) and under PPMd (-mct+), 2,048 bytes with x86 calls in
# them under the E8 filter (-mce+), a 16 bit stereo wave of 12,044 bytes under the audio filter
# (-mca+), and an RGB image of 9,216 bytes under the RGB filter (-mcc+) and the delta filter
# (-mc3d+).
#
# Three more are streams rars (https://crates.io/crates/rars-cli) wrote with --format rar29, whose
# tables are not complete codes as those of rar are: rars 0.13.2 --level 5 on eight times the
# bytes 0 to 255 four times and 1,024 zero bytes, where LDC is one code of one bit, rars 0.13.2
# --level 1 on 600 bytes of random letters and spaces with spans copied from at least 260 bytes
# back, where RC is one code of one bit, and rars 0.4.0 --level 3 on the line
# 'hello world, hello world, hello there, hello world', where BC is 6 codes of 3 bits.

import hashlib
import struct
import zlib

from Crypto.Cipher import AES

from lib.rar_common import Stream, find_stream, join_line, pad16, split_line
from lib.test_helpers import random_bytes, random_number, split_hash_word, utf16le

SIGNATURE = '$rar$30$'

SIGNATURE_OLD = '$RAR3$'

RAR30_ROUNDS = 0x40000

MASK32 = 0xFFFFFFFF

FIXED_RAW_STRING = bytes.fromhex('c43d7b00400700000000000000000000')

# sizes at the block edges for a stored file, which a single hash has to carry on a command line
STORED_SIZES = [1, 15, 16, 17, 31, 32, 33, 100, 1000, 4095, 4096, 4097]


def _rotl32(x: int, n: int) -> int:
  return ((x << n) | (x >> (32 - n))) & MASK32


def _mangle_block(block: bytes | bytearray) -> bytes:
  # RAR hashes the password buffer with a SHA1 that also overwrites it, one 64 byte block at a time.
  # The rewritten block is words W[64..79] of the SHA1 message schedule, which depends only on the
  # input bytes, so the hash state is not needed here.
  w = [int.from_bytes(block[k * 4 : k * 4 + 4], 'big') for k in range(16)]

  for i in range(16, 80):
    w.append(_rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))

  return b''.join(w[64 + k].to_bytes(4, 'little') for k in range(16))


def _sha1_update_rar30(ctx: 'hashlib._Hash', buf: bytearray, length: int, count: int) -> None:
  ctx.update(bytes(buf))

  j = count & 63

  if (j + length) <= 63:
    return

  i = 64 - j

  if (i + 63) >= length:
    return

  while (i + 63) < length:
    buf[i : i + 64] = _mangle_block(buf[i : i + 64])

    i += 64


def _derive(word: bytes, salt: bytes) -> tuple[bytes, bytes]:
  # The UTF-16LE of the characters of the password, as rar takes it and hashcat hands it to both
  # kernels (OPTS_TYPE_POST_AMP_UTF16LE).
  buf = bytearray(utf16le(word) + salt)

  length = len(buf)
  count = 0

  ctx = hashlib.sha1()

  iv = b''

  for i in range(RAR30_ROUNDS):
    _sha1_update_rar30(ctx, buf, length, count)

    count += length

    ctx.update(struct.pack('<I', i)[0:3])

    count += 3

    if (i & 0x3FFF) == 0:
      iv += ctx.copy().digest()[19:20]

  k = ctx.digest()

  # byte swap the first four 32 bit words into the AES-128 key
  key = b''.join(k[t * 4 : t * 4 + 4][::-1] for t in range(4))

  return key, iv


def _volume_end_header() -> bytes:
  # header CRC, type 0x7b, flags (next volume, data CRC, reserved space, volume number), size 0x14,
  # data CRC and volume number, then 7 reserved and 12 padding bytes, all zero
  flags = [0x400F, 0x400E][random_number(0, 1)]

  head = random_bytes(2) + bytes([0x7B]) + struct.pack('<HH', flags, 0x14) + random_bytes(4)

  head += struct.pack('<H', random_number(0, 99))

  return head + bytes(32 - len(head))


def _header_data(key: bytes, iv: bytes, crypted: bytes | None) -> bytes:
  # What a type 0 line carries. With crypted, the data of a line under test, the same is made again
  # from what it decrypts to, which gives the line back only when the password is right.
  if crypted is None:
    plain = FIXED_RAW_STRING if random_number(0, 1) == 0 else _volume_end_header()
  elif len(crypted) == 32:
    # an end header: what the first block decrypts to, ahead of a zero block
    plain = AES.new(key, AES.MODE_CBC, iv).decrypt(crypted)[0:16] + bytes(16)
  else:
    plain = FIXED_RAW_STRING

  return AES.new(key, AES.MODE_CBC, iv).encrypt(plain)


STREAMS = [
  # the text, LZ: 12,000 bytes, 2,198 packed
  Stream(
    0x2A5DD4F0,
    12000,
    0x33,
    bytes.fromhex(
      '1195511148cfcd5953deb0518d78c13610c10a006943cf6e1f8109826cba9e8a9d6e6ad3c08970bbbaa9a9ecdccdde169fc278eb5f60bfaf8f7ff1e1f2eaf4e9fa77fddf2e9e5d5dbd3cfb7afa7a67fbebeefa76fcbcb1e1fe6ebedeaeceef3f'
      '72fcfaffbf62e9d9ecbd5faf777fa7c7e7bdfc7aff7c36a46f1cb2fad6e03edddf3ecf1fb63e9ee6f3fb78f97647917ae78a9fe1cbff85bfd23bbeb054c37e4f758bbd4c777be3cbdb7c27c6e85706c4f1a88bf1e38e8d1c5c777cfa7fd54105'
      'caff2f9fdffe63847fc627f7f77c296f7832987ffdb4187381bb7c161d47f7fe0dfdbd3b5b866550fd97586da6e363657413363890c184498b38766c1357dbcf6c151929cfff957ce40932117ec9123bedaf8e5d8a6c6cbec5f518873cc9ce56'
      '9d58d54d6c29e4e4b6594ea8991d92f3961b85c917485b2f6c37768dd4aae0b218cd8e5dd7d634d7154fd1e21b75eaf5e4e5ab897ad3e17d7c9e6ee479d497f4876f7d0c103644c64ce7e49d31633e3b8ff9303cfa4e37948a57d2b35d93833d'
      '58ab118325c8acbb98c87370ad57826d40336b1382483404f7435b897ed94a030c6ddea628ed5a54a3b657e41b4ee4e2c0a3ab88bae09062d41b90755218e8e57c7f99257215532d40318ec4ead48f10e43308d134b94b19b2e22ea0d9693107'
      '2d8cce8dbb71ac48688fca380422edb09fd6325e9121956c6a58498399f862a68cfeb2a0729a3d331a59d084563cf10dce86d26a2db37371d7a3b6d1cc6766c84c1523f5199ba828de96c10e6eff8e6bc12a14b7a8434ad5a28ba225d08ea216'
      '2c9c8614dbf214b866da80cc7411ca00aeb2e5d3a00aa572bdfef9bd6c048ba1ac73b981c769e404cbe8b74ac995d9d053786369b93a9ceed051d8db94b450cf5b70e92556fc8049284f235891f6e92aac91562728d5c8b1679033a369f2b986'
      'fbf927d9eb9958280c9e59bc2be480d6e9321bd94363256a01ad280f281dbf87967c22baa35aee4b38e3511c1c1bf59154bcdbf70d5af271005dc43a1a693c182c3698380b699415694f813a433d372facc6dfca8f25316e688a39ecf17c7fc8'
      'c81039610797cea58971c14ac68369f72db91b2b3594902d473d78f822840fab142440410a0f05faeb566c48231848d973292ce849f368018eb59f5d830410a3af6cabea258f5271d69023f7b87e0167da27f1b672d1094e77ae48ac0b081b33'
      '5f664c203196732030842439aa75bedcfd0f7de3b91dcab1fb0b6a9fdc35e0a3a34eb5266d18b3c117462aa46ad59cdc2ea642eeea64cc9aa7b598fb96ed5f1724805268e2ad399bffa86e87995dd488bd4766614c36126c150bc2abb54b20ed'
      '50786e7af2382f0cf319d13be05a976e5483219385777adb0bc3f9c77c49eef5a28355042a2b8201479e75644a96f3d75e81e5abfacf26dd450a62cd9c39fac52588445f97ab5722077e35311c222f51c060a8d4d1e39997dab62cce7586118c'
      'f3e5509231ae1d3d223dfc6b8b446ae96f0c1ec8c6124c31a572ab6b3740bd00fefe7d4ba2afb800486d5d6d0cf26e617348dc0168d779c598b12c6c78142738ba169ea2ef2c9cb5b5ad159db14c36f5574cd3db85739e8730f72142c2cb4b2b'
      '3dfb8b1cde6f4ab9542522d633384358022c16db01be2d9342455ea38527733c7e994721542cb2e887cbb542643197259c54c054a20da2913997b82315299dfb9475004820f6de25c9214b36bf0a3b238d18f52836aae7625dd40a99b4a861dd'
      '585067de29611b0da5a1ac78494a34790d51999496cc2751c8ae7a896c2965ca33acd65941f695785b2f40c90506d31ba891b87acb5a222fe22895e40045093fc1c72b692ad6a3c9b3b60b548989d7570117c074364e4956598f065086c90be3'
      '22b5b50a1a17414801f4b4d1dd527ab25d641adc231ab5b4743beabd139e46f111995d895b5c31bf1e756af40657b85398ddc673c9d47269e95c3791723fd17abe4c60d9fe9f531582b474cdbf0e450f18b4ffd80adc6cf47e4b485a62b79a64'
      '67494f6fcdc86df9a62f186ee96b299d5a36b5765aceb952938da919396a269fe1ac5287c1d22a32badb468b9cc429c3cd6b65a548ea98bcb69000ca5a5de2ad1e1d04542fab56b113bc16368fadb876ab7e9262123834ad8fd29332774d22c3'
      'df9ebe6b0c67b7bf23497e01631e152c3911f843bf2e2d12022c23c15b03846d76714cdd775889583444654954f5132fb50392e6c32b9983c5f8006b761f37a237855d5a3517a0d55710738c0aa318d70e8adf8097c8adbf4de6ffef700aaca4'
      '1ba10c388fcdb920a1a5892f2aeb8400ba801d6c599299f695e2940c43d4a7844ed6d7196d7b28243249e3a272c26b31dc64e793e146825074611668077afa5bd02355b3b0e7877b6e4641f7443981dc2463b315fc6c07a428dc2a8a2699358d'
      'f2b4a261b5752fd89e1b9863d50ea98c163e83845e29cd55b1435f6e5a7381a127bb4f845b93dc451cf571e3d6faad80e3376e9ade60cb80e73edbf1dbaadf020bd7c329af4eb8c0b76f46d9947db0ee99df49ec9f1d218b38f2ec6f9b3ddb28'
      'f6afc0ac708506edad266a311e571c55861691a0722b27af8afec155f90d12c209a0d5be0e8ad0086598a4aaab53dd960b9cd079d820458c47a52dd68b46eed366991a909ad32d7234092da84b69e887324b472f53c91e166bfc661a4f30adec'
      'e983cb40eff27b6fb5ea4fa7d05aaf35ce0b05bc78d91ea3deb7d1306f0512cf58810ff94ce9c7e18c20985b735d205e0940bb61055a42c406844b37df6a38b44100f2ac6657e4aeb7b4da8cb45766b8f790363486e3484fc92c69ecd697945d'
      'e99882bf0887c195b725942965c90a3e07eb4316e03f8baba09f7392aebb6b7b6fe98cac178af588cd4f8bb4b42baf3a4b051c7d1ecca45558383c53313db89028a089f5bbe63ddb6b56c9c8bfcdf592beec1a26be912ce47eb49d01b1d4e186'
      '501f1c9b42fcf137619facfd45d4536724b5f2f36ec03c9f542ae3df14685f7222ca3e80c4be0b5a423d2ff186c76f7ea722ac5a3debe2e629f959f5f4d16d94e8769124fd491b5201a80c51ff4fd435b01fedaafe90'
    ),
  ),
  # the text, PPMd: 12,000 bytes, 1,319 packed
  Stream(
    0x2A5DD4F0,
    12000,
    0x33,
    bytes.fromhex(
      'e30eff75f74ef037dde4a63a398c5e188ae2b6b69ac0ea42dd9cd6dc5e573576ccc5a9914daa303cc70feb828d99dcc4d9bfdf5b84daaaeffbaee5b0254fc61ec6818d34e9e0b55638748dd28a8dcc80e4b5e2896cd9fc1cb0982e52efa01cd0'
      '5d080d4efc063fda62f280a3a8965ab011c935c8f5de784859329c20fa660dd475b4e41ec1aeee46ffa7f332e416b32f192ac76bdd625c86b199ddfeb99813c61163d0c8f8a7c1234fa768b7641058c1c680b04191bbc39a2d8b59bda1eb007f'
      '48e44d47ad37a807605a69121597b418cab0c7e8a578f0a1c118526210fff8cae53f9c8f52afb21d543fe40cee61d9528cb633ecb21c876aee1d56b86c882891924f80cda9cbacc41de845ee8ef7d3a51dc54d6a9d2ea9fe53e596f64daa73cc'
      '45e7dd226089cd30dcbe550e9d06570d887447366aa126ad4a8d022e357daf2054a0604ed5d22f7fa7b9b997cfddfd2f675ea7dd5d7885cadc62bc101f7d200c54325af8b98d27e8a3bd1b07c66654a7e411c15cb8151682a5278c5dedf11b08'
      '9163e47364b755d84282753606ec83c678dd596ade4589ea257aa5111255d37507283d0d2d7c4a16b93d69f43852aa495d54ec29957d8a6bf9a0150e3aff38c072a4ac1bad33518dcf791b69963f3c45dd3b5cb7c7e9fcf89af4a3fffa8e0595'
      'f11e6c0ad2d82a9e4b2098b6b7217d61bc32f74ebefef6b76b78d978ac5c623b33c23eedb7db50b2222a79951a1297e3a8c5e878d2b94fde6c928495b45d201e931a96eb8bd719394ca0cb6fdc10cc964df0e1307b46a60aa9075aaedfbd7bdc'
      '404753190d1dd336dcf6abd5b6b9097785a37d8755c6204485aa00f6a30cf16a77afcfb60abac0421dcb409c227d9c4e3d7ba8030649327563aaebb8a07bc7aec827e5e4426f513c052ecba86f57ab90fab00ee62970b453f42c44efb44face4'
      '826fd38d492773e4c1917bd1e69288345aa8f22a574886d486f44672f69b30ebf60f5b573a2d6163044ecef9956f6b4109790de060493f0a752f26b4874c1bee18868b38e9991893633f421ba1f691bf53218db365bde7f35bb9caaa9ca8e518'
      '81290b7b6e704a6724646b2013abd2f295a8be7cdfa0b5223220d516ba5fc477f3574d7b5f18fccfacab5bd178627adf1647f167868f54d7cd942b74937977032da6ba75bba86e60942a412ae27010e9e916cc1954999cfddc159f6853117ace'
      '0a49747cebe02f15b7d5b4a298fd15eaba892e326ee1045c31a4a1ded0521236ab0e8503ac8c0f21edb4988ec3e0ea929ee37254c15cf426275e1d6fec039ef1ecb05a4bcd68ced866c9d2a779d9f6a4c904047faab1f520d7dcb1f463e7fb73'
      'ab356f0cca3315a757709f455728fd8f18a47e2fbb9657e8e6bbf3754f7769e109cd59b23764b5cd0b710c7db969b3ec31f4663eede67a19c0d682c576e89d17086759cedce898fef390c02ae0c7b8a91f6d3a487937fd74519dc7d1247de172'
      '11fdb7c1f3cdf9f19a6de4a087b99c75e44329880ad4cefdff18596fb321f582fbdf9eaeda903e3daabb287fdb3d1b368da162c74dea4ab4ec3787b041b75783b7fa2f2b532574b53b0619bbb54c4d0789ec18913fe6320f78989c047254f78a'
      '5d38252c1efb7098b3685dd757f8631c041bc86b49413ae316fefc592458ea765a44d17616c5f2350450a39b70fae28d0a98644f10b3f7716d6ce0f2002bc77450d29b7662111f6d778d4d97e56d26716d98098546a368b13ecef2fb852a816e'
      '1ab3a73a2f4fdb2c8abd057289423348095b8326e1ca4a3ec203d039966b11b0caad7fe59b2c1cd429c4d747b1ff45bcfa1d86d8d0c306fa27c33e04f1e20000bf8867f6a9ffd4'
    ),
  ),
  # the x86 calls, E8: 2,048 bytes, 1,339 packed
  Stream(
    0x7EB704B3,
    2048,
    0x33,
    bytes.fromhex(
      '09c151554ccbcd815e48c67c6c6ee563068a2708f8307c294d94a0d088c454b20ca4f0b60f82eea88d8852211f88855b1a583f0e5af86ef83e15f0410568ad6a5290250aa71380aca21294ef8be0b1282995aa32c6496cac2c5ef7b659de737b'
      'e6b37be767f1bce737cdf33799acd66b339fcde6f359f4de661afdad6bf8cffe98cc00208004d65c6c04a01c1a602000000344e840564bb1432e6482e497c0a464554c0c4ab94440d564ad801055b5019aac08d12410d80948fa5c023515fe7e'
      '9e9c1ab62f5e8eabe2f6b59597bc3f1ae222dcf6ced3de4714258e18c6bb98b06f61fda03ec3d6ecfca0b0b364b7efc283f0b8582dcd9d14063e20e98dea3fb914be1ad911971b197e9d59667a244fbbfca84b7165249fb450336e96bc329461'
      'c4595601cab5a9109b8fce3797b2a8d66d27afef433cc40f12cb31eec9797d4ca597340b53a8b75d1ca810d438fd30242e8e9087e80ed2895da0e479b61d85cbe5bf3da5f5f39ee795f51dd75a8eabbdd0a270afc604ae25a5c33525de53017d'
      'b5938da57bbe333872167d93e7bf8e92f628a18657b3fc830c463678b08ed7cfe29f75c0621b81d619727444326d730c3de9229436efe629079202e5923e8d0e6f5539f9eb12407f5329ce2c58a7dede39f4347f14ab516eed49b4fd60a65a05'
      '01760874454f635b1d0d312290657f72c24fc486efaf8227e8a9e2df99985e806d755e4bc06b5a5acedfacf2fc5b21f5866ae6a395d531e7c5ae723bd81fcddc06e933971cb7da4e3b6dcb0ec9cc33005931c4542d050bd89cf687a216c06204'
      '36185baf9160f3a036f298e5d043614a44b9f6b6b1764602d86fc288322fd51d74a5a707b7a2ea531d50296cc07ecb995ed3a80d2cb12b185b630828cdf3559a17479894017bd7303894d14bdc162c8744a06be5f657cefa615bd122964ea1ab'
      'e888f29526e8d89faf202c72c814e5b396ec4acd81455b66e9ce798b781e0b9612058497b300c2e7da1c1508a9b8c6f6f9741c55712672353a449a3fd7fd76d66c2f8e65894a567b02149ab6ff4d4331d2bc2881bb591d4927df8496898cf985'
      '20c001aa989dcd69fb2d1d36ae6a4aea0635df9aeb4a25beb83d0b835d3adb69b32391594de4e71cba65492b58df6db329058995e0802c41c40414210ab408e279f8d465a15d1a77693b618510cf4dbf07a8793a46ef401e282aab9e81d9e7ce'
      '9754a92fd1b51c38580e20a6260fc0d8527d563440fd762f0491181b9e285e8f5392f86e7416ecd614702dd00d307c2bea62dbcf878a6f4e7accb61142d5f37cb000794cb12055e20e73763241403880de75d0fe8d1d7a82bf05fa7895c01d71'
      '980f747c82e287398daf075c72ee45823b173f4eb2856cbd1b13dc4a4c258953798675ee9f61372eb6ef0cafad27066d2b5dbf5c5ef0452142103bf2cbdda470e8eeb39d02933c9df03a0b1c22bd3cd82e01d36c2a2890a376e445b5b8a54ef3'
      'e7785cb34ceb32e4b9a6acb85d47e3cbdb7df1c8b8201f88e13960e3e45c3c333a3dfdc73cb80bc7d7ce2ec43c0203374a7477197ae6b57df3986059bf6d99f61833221d232be95b240950af038d50a6a5af063b00e00e7a5e62be7ddd2c55c3'
      '3545d31730f04bdf5b808700ceb77e4e850d184a8d337b3512e7b8b69c3ec71800d9fdab573a399ad7c4e2cd0609cd2f9013c98cdfd603033cfd09c64d2bcb3119d1f7e673ee33f3c634f4e685934632607e25459394fd0bd6c308175712d866'
      'f1933472a5503b0c5bf4177625d2e80c13bff83b6b9abce1f864d12503856f8d9eb4a1302f38515a73e89ff6da5f99cf29d005405a69630398bc2312bd2dea753b00e3004c9cf10f1967831858440e64546654f09cd4594019ff20'
    ),
  ),
  # the wave, audio: 12,044 bytes, 881 packed
  Stream(
    0x32AFB7BD,
    12044,
    0x33,
    bytes.fromhex(
      '00bf885fdae9ffbb6d80008bc00088ec2380cd20caf2b906e132413a499258a0036c1c220054009a08ee50dd00cc866201988cd20333113026cd2006b347306818200c1360e47b731309bc490474285e2d03e374fa9054d0769b99a39cb34838'
      '0cd1cde792c1c060de980b37119a49c08b04d8280c1da6e42602cdc46294703b49c84c059b88c52ce240212421d4a3f7219a3023ea2506dde9acd243770284a013649a123b50183510750110025020a84f281ff370944a2300dec5a07834089b'
      '64d0c91c08a0ce544a887728331580104a888201315633463565132059338da5936632453138d15c0410c01008fe0ca202f7542d445475d2a78c04808104189230313031300c0c4c4479ddfb7f7c42c4fc41c4961fafdfffbc7efabadf9978b3'
      '81a40d606d03881cc0ea026eb2c5792957ab2d57ad2c57ab2d57ad2c57aa000000000000000000000000000000000000ee00d41140be08b43886900fc0c510d24c418511121c4044788bf72f27563df4fbf3c3bfef5e7af64040404040404040'
      '40834a8cda3368d4a0202027101020d2a3368cda3528c1b88080808080808081010c5a3368d4a33680808080809c4080862d19b46a519b466d388080808080810101010101010101010101020d2a3368cda02020202020202720202020202020'
      '2020202041a5466d19b46a5013880808081069519b466d1a940404040ff009519808fe0cfc2102040810204b5c6a644e20e00e04e08e388e04d4d088e16d7f836fdec1b8ec7fa9ef63197fc73bb8b38d70baffdd97da1f287ba1ea879a1e2859'
      '4120b74dd3c9e05ba6c9e4f09ec34f013d073cea9e8000000000000000000000000000000000398000d55010093d8ca7a8e47f52254478b211e08ad4608529f8963292d96c50c41c497c7afcfa7fc3dfdbe820010013004c013004c013004d80'
      '46008c026009802600980260098026004c013004c013004c013004c009802600980260098026009fd2ff3effc4c0100100080080385203b92038d203b9203b920020020020020f020020020020020010010070a407724071a407724077240040'
      '041e0400400400400400400400200200e1480ee480e3480ee480ee48781001000800800800800800800800400401c2901dc901c6901dc901fb5781001001001000800800800800800800800400401c2901dc901c690fc840110bd13d1040e00b'
      '4322082e0b943bfe0073ffe77e52e31691'
    ),
  ),
  # the image, RGB: 9,216 bytes, 465 packed
  Stream(
    0x5009D28C,
    9216,
    0x33,
    bytes.fromhex(
      '00bf885fdae9ffbb696000890001b86032b8a0334832b934c9b74962815e9370098002b4d500e4c559389170cc4641f0cc8480ccce23331988666633200cd10666199a21d301666688019a28ccc33345198930166668a019a30ccc3334619913'
      '0166668c099a20cd14a40c4cd10668c500a1e641899a28cd18a0083c91f910abc04f9924d0307613b85bd38f159acd1681ce3b7649270dc0454588256213104920629e9c32e0041091100fe4ca6d11fee1fa2258a7b260801480a0f38d7746f7'
      'f0c7b1b063d8d831ec6c18f6360c7b1b063d8d831ec6c18f6360c7b1b063d8d831ec6f7aabe800910fec88bfd972745b99e3c92903224a3936f69b7b4dbda6ded36f69b7b4dbda6ded36f69b80000000000000007c10d414d0d53d1410b2b87f'
      '13e0cbb4bc0b9f372db736a45cff67e6ffe3f2563f149f8a58fc11639d09ce858e64163950272a058e44058e340271a0163890058e14009c28016381001637d0009be80058de4f058dd4f14dd4f158dc4f258db4f34db4f358da4f458d94f54d'
      '94f558d84f658d74f74d74f758d64f82c6aa7c53553e2b1a89f258d34f9a69a7cd63493a163453a53453a563413a963bd3ad3bd3ad63b93e8b1da9f54ed4faac7627d9600000000fe800bf8867f6a9ffd4'
    ),
  ),
  # the image, delta: 9,216 bytes, 98 packed
  Stream(
    0x5009D28C,
    9216,
    0x33,
    bytes.fromhex(
      '14cd14be8cb9fea416a1ff782d499a74de29620e226e1709eb61d000890000868e9780cd20c07613a41784bb36e9f520adaca2740bae70b648a6271fbb8009cbe02cdf016ef80b73f1b8d2fb07bbee02d5f7016a67db585f60f77de02d5f780b'
      '5d40'
    ),
  ),
  # rars 0.13.2, LDC of one code: 16,384 bytes, 91 packed
  Stream(
    0xB5CB62CB,
    16384,
    0x35,
    bytes.fromhex(
      '0080cc800000000000009bfd995ea68de20a4b8801053f6c3a001200001111d2f019a4180ec27482f09766dd3ea415b5944e8175ce16c914c4e3f77001adde350482ffc00124c9ef2ffc00090f67bdbff000243c9ee5ff800121f2'
    ),
  ),
  # rars 0.13.2, RC of one code: 600 bytes, 331 packed
  Stream(
    0x4CC5A58A,
    600,
    0x31,
    bytes.fromhex(
      '0d14ccd0110000001014e1571ab4d356fadbe09a6e7ad03604ddccb862aa1f24a1e01100ffd4141e315a1e2c87b8b81e3d667943c85c58cb8bf48b6a9e4a946306f424b6af42a754dd1494d8ee6511474dc0d751e58639f4794e1bcd3680db6c'
      '310950920a498c055b34b78a2f4f54c4e57cbc0f332875d674985909dd50a4fce4a75a59e8e0ebf8e7f0df4de80c05b696a5dc6d68cb7526161bf84d966fa2e5d96eeb74e65b190e7186564c4b6b1c9957c729c2fc0bb4ec495b739983f6ad61'
      'f90e35293aeef18b8a3eb4f6c3e1f6d4c5b31e2b861b8cac98f3c7a725040f237fa331fd6ab2975d504fd3c30146d0c8aded1aa6b17c244b781eab4e5cf3f4c6dffc74977ff4ac1abf63859658e691278417ff77f5163deae599dc3adf90c9c8'
      '5567e54a0ccbc57754b582d3fa232606fdb3ed10c97c4f302694afe9095749c054ff3f03becb86dee1eff1'
    ),
  ),
  # rars 0.4.0, BC of 6 codes of 3 bits: 51 bytes, 45 packed
  Stream(
    0x1E12E782,
    51,
    0x33,
    bytes.fromhex(
      '0cc0cc0000000000000ce77453a01d58d00e0403018603bf5d18c0745906a7350c02657268bb2f82e050e4a6c0'
    ),
  ),
]


def _line_header(salt: bytes, data: bytes) -> str:
  # type 0, header encryption: the encrypted block behind the fixed CRC, sizes and method 0
  return join_line(SIGNATURE, ['0', salt.hex(), 'c43d7b00', f'{len(data):x}', f'{len(data):x}', '0', data.hex()])


def _pad16_random(data: bytes) -> bytes:
  # random bytes to the AES block size, the last one not zero, which no check may read
  pad = -len(data) % 16

  if pad == 0:
    return data

  return data + random_bytes(pad - 1) + bytes([random_number(1, 255)])


def _line_data(word: bytes, salt: bytes, stream: Stream, old_format: bool) -> str:
  # type 1, file encryption: a whole entry padded to the AES block size, a stored one at random
  key, iv = _derive(word, salt)

  plain = _pad16_random(stream.data) if stream.method == 0x30 else pad16(stream.data)

  data = AES.new(key, AES.MODE_CBC, iv).encrypt(plain)

  if old_format:
    crc = stream.crc.to_bytes(4, 'little').hex()

    return f'{SIGNATURE_OLD}*1*{salt.hex()}*{crc}*{len(data)}*{stream.size}*1*{data.hex()}*{30 + stream.method - 0x30}'

  return join_line(SIGNATURE, ['1', salt.hex(), f'{stream.crc:08x}', f'{len(data):x}', f'{stream.size:x}', f'{stream.method:x}', data.hex()])


def _split_old(line: str) -> list[str] | None:
  # the fields of a $RAR3$*1* line in the order of the new form, with the CRC and the numbers in hex
  fields = line.split('*')

  if len(fields) != 9 or fields[0] != SIGNATURE_OLD or fields[1] != '1' or fields[6] != '1':
    return None

  try:
    crc = int.from_bytes(bytes.fromhex(fields[3]), 'little')

    return ['1', fields[2], f'{crc:08x}', f'{int(fields[4]):x}', f'{int(fields[5]):x}', f'{0x30 + int(fields[8]) - 30:x}', fields[7]]
  except ValueError:
    return None


def module_stored_padding(hash_str: str, word: bytes) -> bytes | None:
  # the padding behind a stored entry, None when the entry fails its CRC, which tools/test.py reads to
  # tell a rar that pads with zeros
  fields = _split_old(hash_str) if hash_str.startswith(SIGNATURE_OLD) else split_line(SIGNATURE, hash_str, 7)

  if fields is None or fields[0] != '1' or int(fields[5], 16) != 0x30:
    return None

  key, iv = _derive(word, bytes.fromhex(fields[1]))

  decrypted = AES.new(key, AES.MODE_CBC, iv).decrypt(bytes.fromhex(fields[6]))

  unpack_size = int(fields[4], 16)

  if zlib.crc32(decrypted[:unpack_size]) != int(fields[2], 16):
    return None

  return decrypted[unpack_size:]


def module_test_properties() -> dict:
  return {
    'constraints': {
      'pure': {
        'password_length': [0, 128],
        'salt_length': [8, 8],
      },
      'optimized': {
        'password_length': [0, 20],
        'salt_length': [8, 8],
      },
      'combined_length': None,
    },
  }


def module_generate_hash(word: bytes, salt: str, iterations: int | None = None) -> str:
  salt_bytes = salt.encode('latin-1')

  kind = random_number(0, 2)

  old_format = random_number(0, 1) == 1

  if kind == 1:
    if random_number(0, 1) == 0:
      size = STORED_SIZES[random_number(0, len(STORED_SIZES) - 1)]
    else:
      size = random_number(1, 4096)

    plaintext = random_bytes(size)

    return _line_data(word, salt_bytes, Stream(zlib.crc32(plaintext), len(plaintext), 0x30, plaintext), old_format)

  if kind == 2:
    return _line_data(word, salt_bytes, STREAMS[random_number(0, len(STREAMS) - 1)], old_format)

  key, iv = _derive(word, salt_bytes)

  return _line_header(salt_bytes, _header_data(key, iv, None))


def module_verify_hash(line: bytes) -> tuple[str, bytes] | None:
  parts = split_hash_word(line)

  if parts is None:
    return None

  hash_str, word = parts

  fields = _split_old(hash_str) if hash_str.startswith(SIGNATURE_OLD) else split_line(SIGNATURE, hash_str, 7)

  if fields is None:
    return None

  try:
    salt = bytes.fromhex(fields[1])
    data = bytes.fromhex(fields[6])

    if fields[0] == '0':
      key, iv = _derive(word, salt)

      return _line_header(salt, _header_data(key, iv, data)), word

    if fields[0] != '1' or len(data) % 16 != 0:
      return None

    crc = int(fields[2], 16)
    unpack_size = int(fields[4], 16)
    method = int(fields[5], 16)
  except ValueError:
    return None

  key, iv = _derive(word, salt)

  decrypted = AES.new(key, AES.MODE_CBC, iv).decrypt(data)

  if method == 0x30:
    if zlib.crc32(decrypted[:unpack_size]) != crc:
      return None
  else:
    stream = find_stream(STREAMS, unpack_size, decrypted)

    if stream is None or (stream.crc, stream.method) != (crc, method):
      return None

  return hash_str, word
