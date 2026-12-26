#!/usr/bin/env python3
# /// script
# requires-python = ">=3.8"
# dependencies = []
# ///

#
# Author......: See docs/credits.txt
# License.....: MIT
#
# The archive layouts, their flags and sizes are those of RAR's technical notes: technote.txt,
# which RAR ships from 2.x to 4.x, for the layout of RAR 1.5 to 4.x, and technote.htm, the RAR 5.0
# archive format description. The names are this file's own. Where a note leaves a rule open, the
# archives give it: the type of the end block of RAR 1.5 to 4.x, which cipher an entry of RAR 1.5
# to 3.0 uses by its unpack version, and the checksum of the RAR 5.0 password check value, see
# where they are used. Two facts the notes leave out are as https://github.com/bitplane/rar-research
# describes them: that an unpacked size of all ones in RAR 1.5 to 4.x means it is not known, and
# that RAR 5.21 wrote zeroed check values into service headers.
#

"""Read a password protected RAR archive and write the hash lines for hashcat modes 46500 to 46800.

The lines, field for field:

    $rar$15$*crc*ps*us*method*data$/rar$                             RAR 1.5        -m 46500
    $rar$20$*crc*ps*us*method*data$/rar$                             RAR 2.0        -m 46600
    $rar$30$*type*salt*crc*ps*us*method*data$/rar$                   RAR 3.0        -m 46700
    $rar$50$*type*salt*lg2*iv*pswcheck*ct*cksum*ps*us*method*data$/rar$  RAR 5.0       -m 46800

It reads the RAR 1.5 to 4.x layout and the RAR 5.0 layout as RAR's technical notes describe them
(see the comment above). Which entry is picked, and what is left out:

  * An archive with encrypted headers (rar -hp) gets one line. For RAR 3.0 that is its encrypted end
    block and the salt in front of it, at the end of the archive. For RAR 5.0 it is the password
    check value, or the first encrypted header blocks where the archive carries none.
  * Otherwise the encrypted entries are ranked and the best one gets a line: a RAR 5.0 entry with a
    password check value first, then a file of 4 bytes or more, then an entry that fits the
    preferred size, a stored one before a compressed one, a small one before a large one.
    --all-hashes writes a line for every entry. A line for a file of 1 to 3 bytes, whose CRC32 a
    wrong password matches about once in 256 to 16 million tries, comes with a warning.
  * An entry gets no line when no password could be confirmed from it: an empty file, one whose
    encrypted data is over 4 MiB, a compressed member of a solid archive that needs the files
    before it, or one that continues in another volume.
  * RAR 1.3 and 1.4 archives get none. Their key has 24 bits, too few to need a hashcat mode.

A self-extracting archive is read from its RAR signature on, searched for in the whole file.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import zlib
from dataclasses import dataclass

SIGNATURE_RAR14 = b"RE~^"
SIGNATURE_RAR15 = b"Rar!\x1a\x07\x00"
SIGNATURE_RAR50 = b"Rar!\x1a\x07\x01\x00"

# What the marker block of RAR 1.5 to 4.x and the signature of RAR 5.0 share. The byte behind it
# names the layout, 0 for RAR 1.5 and 1 for RAR 5.0. Both notes say to skip the module of a
# self-extracting archive by searching for it, which the module itself does not contain.

SIGNATURE_STEM = b"Rar!\x1a\x07"

AES_BLOCK_SIZE = 16

FORMAT_RAR14 = 14
FORMAT_RAR15 = 15
FORMAT_RAR50 = 50

# The cipher of one entry. RAR 1.5 to 3.0 archives give it by UNP_VER, the version needed to
# unpack, which technote.txt does not tie to a cipher. The archives do: RAR 1.55 writes 15 and
# encrypts with the cipher of RAR 1.5, rar 2.90 writes 20 and encrypts with that of RAR 2.0, an
# entry of rar 2.90 rewritten to 26 opens under the same password where rewritten to 15 or 29 it
# does not, and rar 3.x writes 29 and encrypts with AES. 13 is RAR 1.3, which gets no
# line.

CIPHER_NONE = 0
CIPHER_RAR13 = 13
CIPHER_RAR15 = 15
CIPHER_RAR20 = 20
CIPHER_AES_RAR30 = 30
CIPHER_AES_RAR50 = 50

CIPHER_BY_UNP_VER = {13: CIPHER_RAR13, 15: CIPHER_RAR15, 20: CIPHER_RAR20, 26: CIPHER_RAR20}

# RAR 1.5 to 4.x blocks (technote.txt): HEAD_TYPE, the HEAD_FLAGS of the archive header and of a
# file header, and the fixed part of a block, a file header and the end block of a volume. The note
# lists no type for the end block; every archive rar 3.x and 4.x writes ends with one of type 0x7b.

TYPE3_ARCHIVE = 0x73
TYPE3_FILE = 0x74
TYPE3_SUBBLOCK = 0x7A
TYPE3_END = 0x7B

BLOCK3_HEAD_SIZE = 7
LONG3_HEAD_SIZE = 11
FILE3_HEAD_SIZE = 32
END3_VOLUME_SIZE = 32

FLAG3_ADD_SIZE = 0x8000

ARC3_VOLUME = 0x0001
ARC3_SOLID = 0x0008
ARC3_HEADERS_ENCRYPTED = 0x0080

FILE3_FROM_PREV = 0x0001
FILE3_TO_NEXT = 0x0002
FILE3_ENCRYPTED = 0x0004
FILE3_COMMENT = 0x0008
FILE3_SOLID = 0x0010
FILE3_HIGH_SIZE = 0x0100
FILE3_SALT = 0x0400

SALT30_SIZE = 8

METHOD3_STORED = 0x30

# An unpacked size of all ones says the size is not known (not in the note, see the comment above).

SIZE_UNKNOWN_32 = 0xFFFFFFFF

# The UNP_VER values these modes unpack: RAR 1.5, RAR 2.0 as 20 and 26, and RAR 3.0.

UNP_VERSIONS = {15, 20, 26, 29}

# RAR 5.0 blocks (technote.htm): the vint, the header types, the flags common to every header,
# the file flags, the compression version, the extra records of a file header and the flags of
# its encryption record, and the sizes of the encryption fields.

VINT_BITS = 64
VINT_MAX_SIZE = 10

TYPE5_FILE = 2
TYPE5_SERVICE = 3
TYPE5_ENCRYPTION = 4
TYPE5_END = 5

HEAD5_EXTRA_AREA = 0x0001
HEAD5_DATA_AREA = 0x0002
HEAD5_FROM_PREV = 0x0008
HEAD5_TO_NEXT = 0x0010

FILE5_MTIME = 0x0002
FILE5_CRC32 = 0x0004
FILE5_SIZE_UNKNOWN = 0x0008

# The low six bits of the compression information: 0 is the algorithm of RAR 5.0, 1 that of RAR 7.0,
# which is all the note knows of.

COMP5_VERSION_MASK = 0x3F
COMP5_VERSION_MAX = 1

EXTRA5_ENCRYPTION = 0x01
EXTRA5_HASH = 0x02

ENC5_CHECK_VALUE = 0x0001
ENC5_TWEAKED_CHECKSUMS = 0x0002

SALT5_SIZE = 16
IV5_SIZE = 16
CHECK5_VALUE_SIZE = 8
CHECK5_SUM_SIZE = 4
BLAKE2SP_SIZE = 32

# The note leaves the largest KDF count to the release. This is the largest -m 46800 takes.

KDF5_LOG2_MAX = 31

# The name of the entry made for the archive encryption header of RAR 5.0, which has no file name.

HEADER_ENCRYPTED_NAME = b"<header-encrypted>"

# The CRC32 field of a type 0 $rar$30$ line: the first bytes of the end header every archive has.

RAR30_HEADER_CRC = 0xC43D7B00

# What a hash prefers to carry and what it can carry at most. hashcat verifies a stored RAR 1.5 or
# 2.0 entry of up to 256 KiB and a stored RAR 3.0 entry of up to 320 KiB on the GPU, and its parser
# takes lines with up to 4 MiB of data.

PREFERRED_LEGACY_DATA = 256 * 1024
PREFERRED_HASH_DATA = 327680
MAX_INLINE_DATA = 4 * 1024 * 1024

# How many bytes of encrypted headers a RAR 5.0 line carries when the archive has no check value.
# hashcat needs the whole main header in them. The largest part of it is the archive name that
# rar -am stores, a file name of up to 255 UTF-16 units on Windows or 765 bytes of UTF-8. With
# the locator, a volume number and the time the header stays under 832 bytes.

RAR50_HEADER_DATA = 1024

TIER_PSWCHECK = 0
TIER_DATA = 1
TIER_UNUSABLE = 2

# The size from which the CRC32 of a file lets no more wrong passwords through than for any other.

WEAK_CHECK_SIZE = 4


class RarError(Exception):
    """The file is not a RAR archive, or its headers cannot be read."""


@dataclass
class Entry:
    """One file or service header, or the archive encryption header of RAR 5.0."""

    name: bytes = b""
    compressed_size: int = 0
    uncompressed_size: int = 0
    crc32: int = 0
    encryption: int = CIPHER_NONE
    method: int = 0
    salt: bytes = b""
    iv: bytes = b""
    lg2count: int = 0
    has_psw_check: bool = False
    psw_check: bytes | None = None
    psw_check_csum: bytes | None = None
    data_offset: int = 0
    has_hashmac: bool = False
    blake2sp: bytes | None = None
    header_type: int = 0
    split_before: bool = False
    split_after: bool = False
    solid: bool = False
    unknown_size: bool = False
    has_checksum: bool = True
    unknown_version: bool = False


@dataclass
class Archive:
    """What the headers of an archive say."""

    version: int
    entries: list[Entry]
    header_encrypted: bool = False
    volume: bool = False
    broken_headers: int = 0


@dataclass
class Block50:
    """The fields every RAR 5.0 block header starts with."""

    head_type: int
    flags: int
    end: int
    extra_size: int
    data_size: int


def u8(buf: bytes, off: int) -> int:
    """Read one byte."""
    if off < 0 or off >= len(buf):
        msg = "read past the end of the file"
        raise RarError(msg)
    return buf[off]


def u16(buf: bytes, off: int) -> int:
    """Read a little endian 16 bit number."""
    if off < 0 or off + 2 > len(buf):
        msg = "read past the end of the file"
        raise RarError(msg)
    return int.from_bytes(buf[off : off + 2], "little")


def u32(buf: bytes, off: int) -> int:
    """Read a little endian 32 bit number."""
    if off < 0 or off + 4 > len(buf):
        msg = "read past the end of the file"
        raise RarError(msg)
    return int.from_bytes(buf[off : off + 4], "little")


def vint(buf: bytes, off: int) -> tuple[int, int]:
    """Read a RAR 5.0 variable length number: 7 bits a byte, least significant first. Returns it and its length."""
    value = 0
    shift = 0
    used = 0
    while True:
        byte = u8(buf, off + used)
        used += 1
        if shift >= VINT_BITS:
            msg = "variable length number too long"
            raise RarError(msg)
        value |= ((byte & 0x7F) << shift) & 0xFFFFFFFFFFFFFFFF
        shift += 7
        if byte & 0x80 == 0:
            break
        if used >= VINT_MAX_SIZE:
            msg = "variable length number too long"
            raise RarError(msg)
    return value, used


def padded(buf: bytes, size: int) -> bytes:
    """Cut or zero fill to size bytes."""
    return buf[:size].ljust(size, b"\x00")


# ---- where the archive starts ----


def is_signature(data: bytes, pos: int) -> bool:
    """Say whether the marker of RAR 1.5 to 4.x or the signature of RAR 5.0, or of a layout to come, stands at pos."""
    return data.startswith(SIGNATURE_STEM, pos) and pos + len(SIGNATURE_STEM) < len(data)


def rar_offset(data: bytes) -> int:
    """Return where the archive starts: 0, or behind the module of a self-extracting archive.

    The technical notes say to skip the module by searching for the signature. The note of RAR 5.0
    puts the module at no more than 1 MB for now and says that may grow, so the whole file is
    searched. A RAR 1.4 archive is taken only where it starts the file.
    """
    if data.startswith(SIGNATURE_RAR14):
        return 0
    pos = data.find(SIGNATURE_STEM)
    while pos >= 0 and not is_signature(data, pos):
        pos = data.find(SIGNATURE_STEM, pos + 1)
    return max(pos, 0)


def rar_format(data: bytes) -> int:
    """Return the archive format the signature at the start of data names."""
    if data.startswith(SIGNATURE_RAR50):
        return FORMAT_RAR50
    if data.startswith(SIGNATURE_RAR15):
        return FORMAT_RAR15
    if data.startswith(SIGNATURE_RAR14):
        return FORMAT_RAR14
    if is_signature(data, 0):
        msg = "a RAR format newer than this tool reads"
        raise RarError(msg)
    msg = "not a RAR archive"
    raise RarError(msg)


def header_crc15(data: bytes, pos: int, size: int) -> int:
    """Return the checksum of a RAR 1.5 to 4.x block header: the low 16 bits of the CRC32 from HEAD_TYPE on, as technote.txt has it."""
    return zlib.crc32(data[pos + 2 : pos + size]) & 0xFFFF


# ---- RAR 1.5 to 3.0 ----


def crypt15_method(unp_ver: int) -> int:
    """Return the cipher an entry uses, by the version needed to unpack it."""
    return CIPHER_BY_UNP_VER.get(unp_ver, CIPHER_AES_RAR30)


def parse_rar15_file(data: bytes, pos: int, flags: int, head_size: int) -> Entry:
    """Read a file header of a RAR 1.5 to 3.0 archive."""
    compressed_size = u32(data, pos + 7)
    uncompressed_size = u32(data, pos + 11)
    crc32 = u32(data, pos + 16)
    unp_ver = u8(data, pos + 24)
    method = u8(data, pos + 25)
    name_size = u16(data, pos + 26)

    header_end = pos + 32

    if flags & FILE3_HIGH_SIZE and header_end + 8 <= len(data):
        compressed_size |= u32(data, header_end) << 32
        uncompressed_size |= u32(data, header_end + 4) << 32
        header_end += 8

    name_end = min(header_end + name_size, pos + head_size)
    name = data[header_end:name_end]

    # Without the large flag, all ones in the unpacked size alone say it is not known.

    unknown_size = uncompressed_size == (SIZE_UNKNOWN_32 << 32 | SIZE_UNKNOWN_32 if flags & FILE3_HIGH_SIZE else SIZE_UNKNOWN_32)

    encrypted = flags & FILE3_ENCRYPTED != 0

    # The salt follows the name.

    salt = b""
    if encrypted and flags & FILE3_SALT and name_end + SALT30_SIZE <= pos + head_size:
        salt = data[name_end : name_end + SALT30_SIZE]

    return Entry(
        name=name,
        compressed_size=compressed_size,
        uncompressed_size=uncompressed_size,
        crc32=crc32,
        encryption=crypt15_method(unp_ver) if encrypted else CIPHER_NONE,
        method=method,
        salt=salt,
        data_offset=pos + head_size,
        header_type=TYPE3_FILE,
        split_before=flags & FILE3_FROM_PREV != 0,
        split_after=flags & FILE3_TO_NEXT != 0,
        solid=flags & FILE3_SOLID != 0,
        unknown_size=unknown_size,
        unknown_version=method != METHOD3_STORED and unp_ver not in UNP_VERSIONS,
    )


def header15_broken(data: bytes, pos: int, flags: int, head_size: int) -> bool:
    """Say whether the checksum of a file header fails. Such a header is counted, and the walk goes on."""
    # A header that holds a file comment is not checked.
    if flags & FILE3_COMMENT or pos + head_size > len(data):
        return False
    return header_crc15(data, pos, head_size) != u16(data, pos)


def block15_data_size(data: bytes, pos: int, head_type: int, flags: int, head_size: int) -> int:
    """Return the size of the data behind a block that is not a file: a comment or a recovery record."""
    if flags & FLAG3_ADD_SIZE == 0 or head_size < LONG3_HEAD_SIZE or head_type == TYPE3_ARCHIVE:
        return 0
    data_size = u32(data, pos + 7)
    # A service block has the layout of a file header, with the high half of a large size behind it.
    if head_type == TYPE3_SUBBLOCK and flags & FILE3_HIGH_SIZE and head_size >= FILE3_HEAD_SIZE + 8:
        data_size |= u32(data, pos + FILE3_HEAD_SIZE) << 32
    return data_size


def mark_solid15(entries: list[Entry]) -> None:
    """Mark the RAR 1.3 and 1.5 encrypted members of a solid archive as solid, all but the first."""
    for entry in entries[1:]:
        if entry.encryption in {CIPHER_RAR13, CIPHER_RAR15}:
            entry.solid = True


def parse_rar15(data: bytes) -> Archive:
    """Walk the blocks of a RAR 1.5 to 3.0 archive."""
    if len(data) <= len(SIGNATURE_RAR15):
        msg = "file too small"
        raise RarError(msg)

    archive = Archive(FORMAT_RAR15, [])
    archive_solid = False
    pos = len(SIGNATURE_RAR15)

    while pos + BLOCK3_HEAD_SIZE <= len(data):
        head_type = u8(data, pos + 2)
        flags = u16(data, pos + 3)
        head_size = u16(data, pos + 5)

        # technote.txt ends the archive at its end block. What stands behind it is not part of it.

        if head_size < BLOCK3_HEAD_SIZE or head_type == TYPE3_END:
            break

        if head_type == TYPE3_ARCHIVE:
            archive.volume = flags & ARC3_VOLUME != 0
            if flags & ARC3_HEADERS_ENCRYPTED:
                archive.header_encrypted = True
                break
            archive_solid = flags & ARC3_SOLID != 0
        elif head_type == TYPE3_FILE:
            if pos + FILE3_HEAD_SIZE > len(data) or head_size < FILE3_HEAD_SIZE:
                break
            entry = parse_rar15_file(data, pos, flags, head_size)
            archive.entries.append(entry)
            archive.broken_headers += header15_broken(data, pos, flags, head_size)
            pos += head_size + entry.compressed_size
            continue

        pos += head_size + block15_data_size(data, pos, head_type, flags, head_size)

    # technote.txt gives the solid flag of a file header for RAR 2.0 and later. RAR 1.5 has only the
    # flag of the whole archive, where that is every member but the first.

    if archive_solid:
        mark_solid15(archive.entries)

    return archive


# ---- RAR 5.0 ----


def psw_check_sound(entry: Entry) -> bool:
    """Say whether the check value agrees with its own checksum.

    technote.htm calls the last 4 of the 12 bytes a checksum of the first 8. In every check value
    of the RAR 5.0 archives at hand that is not zeroed, they are the first 4 bytes of the SHA-256 of
    the 8. Where they are not, the check value is not used and the entry is tested by the checksum
    of its data.
    """
    if entry.psw_check is None or entry.psw_check_csum is None:
        return True
    return hashlib.sha256(entry.psw_check).digest()[:CHECK5_SUM_SIZE] == entry.psw_check_csum


def parse_rar50_crypt_record(data: bytes, start: int, rec_end: int, entry: Entry) -> None:
    """Read the encryption record in the extra area of a file header."""
    cpos = start

    try:
        enc_ver, used = vint(data, cpos)
    except RarError:
        enc_ver, used = 0, 1
    cpos += used

    if enc_ver > 0:
        return

    try:
        enc_flags, used = vint(data, cpos)
    except RarError:
        enc_flags, used = 0, 1
    cpos += used

    entry.has_hashmac = enc_flags & ENC5_TWEAKED_CHECKSUMS != 0

    lg2count = data[cpos] if cpos < len(data) else 15
    cpos += 1

    if lg2count > KDF5_LOG2_MAX:
        return

    if cpos + SALT5_SIZE <= rec_end:
        entry.salt = data[cpos : cpos + SALT5_SIZE]
        cpos += SALT5_SIZE

    if cpos + IV5_SIZE <= rec_end:
        entry.iv = data[cpos : cpos + IV5_SIZE]
        cpos += IV5_SIZE

    has_psw_check = enc_flags & ENC5_CHECK_VALUE != 0

    if has_psw_check and cpos + CHECK5_VALUE_SIZE <= rec_end:
        entry.psw_check = data[cpos : cpos + CHECK5_VALUE_SIZE]
        cpos += CHECK5_VALUE_SIZE
        if cpos + CHECK5_SUM_SIZE <= rec_end:
            entry.psw_check_csum = data[cpos : cpos + CHECK5_SUM_SIZE]

    entry.lg2count = lg2count
    entry.has_psw_check = has_psw_check and psw_check_sound(entry)
    entry.encryption = CIPHER_AES_RAR50


def parse_rar50_extra(data: bytes, hpos: int, hdr_end: int, extra_size: int, entry: Entry) -> None:
    """Read the records of the extra area, which ends the header."""
    if extra_size <= 0 or hpos >= hdr_end or extra_size > hdr_end:
        return

    epos = max(hdr_end - extra_size, hpos)

    while epos < hdr_end:
        try:
            rec_size, used = vint(data, epos)
        except RarError:
            break
        rec_start = epos + used
        rec_end = rec_start + rec_size
        if rec_end > hdr_end:
            break
        try:
            rec_type, used = vint(data, rec_start)
        except RarError:
            break

        if rec_type == EXTRA5_ENCRYPTION:
            parse_rar50_crypt_record(data, rec_start + used, rec_end, entry)
        elif rec_type == EXTRA5_HASH:
            cpos = rec_start + used
            try:
                hash_type, used = vint(data, cpos)
            except RarError:
                hash_type, used = 0xFF, 1
            cpos += used
            if hash_type == 0 and cpos + BLAKE2SP_SIZE <= rec_end:
                entry.blake2sp = data[cpos : cpos + BLAKE2SP_SIZE]

        epos = rec_end


def parse_rar50_file(data: bytes, start: int, block: Block50) -> Entry:
    """Read a file or service header of a RAR 5.0 archive."""
    hpos = start

    file_flags, used = vint(data, hpos)
    hpos += used
    uncompressed_size, used = vint(data, hpos)
    hpos += used
    _attributes, used = vint(data, hpos)
    hpos += used

    if file_flags & FILE5_MTIME:
        u32(data, hpos)
        hpos += 4

    has_crc32 = file_flags & FILE5_CRC32 != 0
    crc32 = 0
    if has_crc32:
        crc32 = u32(data, hpos)
        hpos += 4

    compression, used = vint(data, hpos)
    hpos += used
    _host_os, used = vint(data, hpos)
    hpos += used
    name_size, used = vint(data, hpos)
    hpos += used

    name = data[hpos : hpos + name_size]
    hpos += name_size

    entry = Entry(
        name=name,
        compressed_size=block.data_size,
        uncompressed_size=uncompressed_size,
        crc32=crc32,
        method=(compression >> 7) & 0x07,
        data_offset=block.end,
        header_type=block.head_type,
        split_before=block.flags & HEAD5_FROM_PREV != 0,
        split_after=block.flags & HEAD5_TO_NEXT != 0,
        solid=compression & 0x0040 != 0,
        unknown_size=file_flags & FILE5_SIZE_UNKNOWN != 0,
        unknown_version=compression & COMP5_VERSION_MASK > COMP5_VERSION_MAX,
    )

    parse_rar50_extra(data, hpos, block.end, block.extra_size, entry)

    entry.has_checksum = has_crc32 or entry.blake2sp is not None

    return entry


def parse_rar50_crypt_header(data: bytes, start: int, hdr_end: int) -> Entry | None:
    """Read the archive encryption header. Returns None where it cannot be used."""
    hpos = start

    enc_ver, used = vint(data, hpos)
    hpos += used
    if enc_ver > 0:
        return None

    enc_flags, used = vint(data, hpos)
    hpos += used

    lg2count = u8(data, hpos)
    hpos += 1
    if lg2count > KDF5_LOG2_MAX:
        return None

    if hpos + SALT5_SIZE > hdr_end:
        return None

    entry = Entry(
        name=HEADER_ENCRYPTED_NAME,
        encryption=CIPHER_AES_RAR50,
        lg2count=lg2count,
        header_type=TYPE5_ENCRYPTION,
    )

    entry.salt = data[hpos : hpos + SALT5_SIZE]
    hpos += SALT5_SIZE

    if enc_flags & ENC5_CHECK_VALUE and hpos + CHECK5_VALUE_SIZE <= len(data):
        entry.psw_check = data[hpos : hpos + CHECK5_VALUE_SIZE]
        hpos += CHECK5_VALUE_SIZE
        if hpos + CHECK5_SUM_SIZE <= len(data):
            entry.psw_check_csum = data[hpos : hpos + CHECK5_SUM_SIZE]
        entry.has_psw_check = psw_check_sound(entry)

    return entry


def parse_rar50(data: bytes) -> Archive:
    """Walk the blocks of a RAR 5.0 archive."""
    if len(data) <= len(SIGNATURE_RAR50):
        msg = "file too small"
        raise RarError(msg)

    archive = Archive(FORMAT_RAR50, [])
    crypt_entry = None
    pos = len(SIGNATURE_RAR50)

    while pos + 4 < len(data):
        hdr_size, used = vint(data, pos + 4)
        hdr_start = pos + 4 + used
        hdr_end = hdr_start + hdr_size

        if hdr_end > len(data):
            break

        # A header whose checksum fails is counted, and the walk goes on.

        archive.broken_headers += zlib.crc32(data[pos + 4 : hdr_end]) != u32(data, pos)

        hpos = hdr_start
        head_type, used = vint(data, hpos)
        hpos += used
        hflags, used = vint(data, hpos)
        hpos += used

        extra_size = 0
        if hflags & HEAD5_EXTRA_AREA:
            extra_size, used = vint(data, hpos)
            hpos += used

        data_size = 0
        if hflags & HEAD5_DATA_AREA:
            data_size, used = vint(data, hpos)
            hpos += used

        if head_type == TYPE5_ENCRYPTION:
            archive.header_encrypted = True
            crypt_entry = parse_rar50_crypt_header(data, hpos, hdr_end)
            break

        if head_type in {TYPE5_FILE, TYPE5_SERVICE}:
            archive.entries.append(parse_rar50_file(data, hpos, Block50(head_type, hflags, hdr_end, extra_size, data_size)))
        elif head_type == TYPE5_END:
            break

        pos = hdr_end + data_size

    if crypt_entry is not None:
        archive.entries.append(crypt_entry)

    return archive


# ---- which entry gets a line ----


def is_stored(entry: Entry) -> bool:
    """Say whether the entry needs no decompressor once it is decrypted."""
    if entry.encryption in {CIPHER_AES_RAR50, CIPHER_RAR13}:
        return entry.method == 0
    return entry.method == METHOD3_STORED


def weak_check(entry: Entry) -> bool:
    """Say whether a file is so small that its CRC32 lets wrong passwords through.

    Only the CRC32 of the file confirms a password, and a file of n bytes under 4 has 256^n
    possible contents, so about 1 wrong password in 256^n matches: 1 in 256 for one byte.
    """
    return 0 < entry.uncompressed_size < WEAK_CHECK_SIZE and entry.blake2sp is None


def score(entry: Entry) -> tuple[int, bool, bool, bool, bool, int, int]:
    """Rank an entry as something to crack. Lower is better, and the fields compare in order."""
    unusable = (TIER_UNUSABLE, True, True, True, True, 0xFF, 0xFFFFFFFFFFFFFFFF)

    if entry.encryption == CIPHER_AES_RAR50 and entry.has_psw_check:
        if entry.header_type == TYPE5_SERVICE and entry.psw_check == bytes(CHECK5_VALUE_SIZE):
            return unusable
        return (TIER_PSWCHECK, False, False, False, False, entry.lg2count, 0)

    if entry.split_before:
        return unusable

    compressed = not is_stored(entry)
    chain_dependent = entry.solid and compressed

    if entry.encryption == CIPHER_NONE:
        return unusable

    lg2count = entry.lg2count if entry.encryption == CIPHER_AES_RAR50 else 0
    preferred = PREFERRED_LEGACY_DATA if entry.encryption in {CIPHER_RAR15, CIPHER_RAR20} else PREFERRED_HASH_DATA
    oversize = entry.compressed_size > preferred
    too_large = entry.compressed_size > MAX_INLINE_DATA

    # An empty file has nothing to check a password against, an entry over the ceiling cannot be
    # carried whole, and a compressed solid member cannot be unpacked without the files before it.
    # Nor can a password be confirmed where the archive does not say how large the file is or keeps
    # no checksum of it, or where it is packed with a method these modes do not unpack.

    untestable = entry.unknown_size or not entry.has_checksum or (compressed and entry.unknown_version)

    unusable_entry = entry.uncompressed_size == 0 or entry.compressed_size == 0 or too_large or chain_dependent or untestable

    return (
        TIER_UNUSABLE if unusable_entry else TIER_DATA,
        weak_check(entry),
        chain_dependent,
        oversize,
        compressed,
        lg2count,
        entry.compressed_size,
    )


def why_no_hash(entry: Entry, *, chain_dependent: bool) -> str:
    """Say why an entry gets no line."""
    if entry.unknown_size:
        return "the archive does not say how large the file is, and only a file of the right size confirms a password"
    if not entry.has_checksum:
        return "the archive keeps no checksum of it, so nothing could confirm a password"
    if entry.unknown_version and not is_stored(entry):
        return "it is packed with a method these modes do not unpack"
    if entry.uncompressed_size == 0 or entry.compressed_size == 0:
        return "it is empty, so every password would match"
    if chain_dependent and entry.compressed_size <= MAX_INLINE_DATA:
        return "it is a compressed solid member, which cannot be unpacked without the files before it"
    return f"its {entry.compressed_size} bytes of encrypted data exceed the {MAX_INLINE_DATA} a hash can carry, and a cut stream cannot be checked"


# ---- the lines ----


def line_rar50_pswcheck(entry: Entry) -> str | None:
    """Type 0 of $rar$50$: the password check value."""
    if entry.encryption != CIPHER_AES_RAR50 or not entry.has_psw_check or entry.psw_check is None:
        return None

    # RAR 5.21 and earlier write service headers with the flag set and the value zeroed, which every
    # password would match.

    if entry.header_type == TYPE5_SERVICE and entry.psw_check == bytes(CHECK5_VALUE_SIZE):
        return None

    return f"$rar$50$*0*{padded(entry.salt, SALT5_SIZE).hex()}*{entry.lg2count}*{bytes(IV5_SIZE).hex()}*{entry.psw_check.hex()}*0*****$/rar$"


def line_rar50_data(data: bytes, entry: Entry) -> str | None:
    """Type 1 of $rar$50$: the whole encrypted entry and the checksum of the file."""
    start = entry.data_offset
    size = entry.compressed_size

    if size % 16 != 0 or size > MAX_INLINE_DATA or start + size > len(data):
        return None

    if entry.unknown_size or not entry.has_checksum or (entry.unknown_version and not is_stored(entry)):
        return None

    if entry.blake2sp is not None:
        check_type = 3 if entry.has_hashmac else 2
        checksum = entry.blake2sp.hex()
    else:
        check_type = 1 if entry.has_hashmac else 0
        checksum = f"{entry.crc32:08x}"

    salt = padded(entry.salt, SALT5_SIZE).hex()
    iv = padded(entry.iv, IV5_SIZE).hex()

    return f"$rar$50$*1*{salt}*{entry.lg2count}*{iv}**{check_type}*{checksum}*{size:x}*{entry.uncompressed_size:x}*{entry.method:x}*{data[start : start + size].hex()}$/rar$"


def crypt50_header_end(data: bytes) -> int | None:
    """Find where the archive encryption header of a RAR 5.0 archive ends, None where the blocks hold none."""
    pos = len(SIGNATURE_RAR50)

    while pos + 4 < len(data):
        hdr_size, used = vint(data, pos + 4)
        hdr_start = pos + 4 + used
        hdr_end = hdr_start + hdr_size
        if hdr_end > len(data):
            break

        hpos = hdr_start
        head_type, used = vint(data, hpos)
        hpos += used
        hflags, used = vint(data, hpos)
        hpos += used

        data_size = vint(data, hpos)[0] if hflags & HEAD5_DATA_AREA else 0

        if head_type == TYPE5_ENCRYPTION:
            return hdr_end

        pos = hdr_end + data_size

    return None


def line_rar50_header(data: bytes, archive: Archive) -> str | None:
    """Type 1 of $rar$50$ with check type 4: the first encrypted header blocks of an archive without a check value."""
    entry = next((e for e in archive.entries if e.encryption == CIPHER_AES_RAR50), None)
    if entry is None:
        return None

    try:
        iv_start = crypt50_header_end(data)
    except RarError:
        return None
    if iv_start is None:
        return None

    # What follows the encryption header is an IV and then the encrypted headers.

    enc_start = iv_start + IV5_SIZE
    if enc_start > len(data):
        return None
    size = min(RAR50_HEADER_DATA, len(data) - enc_start) & ~0xF
    if size < AES_BLOCK_SIZE:
        return None
    salt = padded(entry.salt, SALT5_SIZE).hex()
    iv = data[iv_start:enc_start].hex()
    return f"$rar$50$*1*{salt}*{entry.lg2count}*{iv}**4**{size:x}*{size:x}*0*{data[enc_start : enc_start + size].hex()}$/rar$"


def line_rar30_header(data: bytes, archive: Archive) -> str | None:
    """Type 0 of $rar$30$: the salt and the encrypted end block of a header-encrypted archive.

    Every encrypted header has a salt in front of it, and the end block is the last header of the
    archive, one AES block, or in a volume one or two. Where the salt of the first header stands
    in front of exactly that much at the end, it is that of the end block too, and gives its size.
    Otherwise the end block has a salt of its own: one block, or two in a volume, from the end.
    None when the archive is too short to hold one.
    """
    pos = len(SIGNATURE_RAR15)
    if pos + 7 > len(data):
        return None
    salt_start = pos + int.from_bytes(data[pos + 5 : pos + 7], "little")
    if salt_start + SALT30_SIZE > len(data):
        return None
    first_salt = data[salt_start : salt_start + SALT30_SIZE]

    rest = len(data) - data.rfind(first_salt, salt_start) - SALT30_SIZE
    if rest == AES_BLOCK_SIZE or (archive.volume and rest == END3_VOLUME_SIZE):
        size = rest
    else:
        size = END3_VOLUME_SIZE if archive.volume else AES_BLOCK_SIZE
    if salt_start + SALT30_SIZE + size > len(data):
        return None
    salt = data[len(data) - size - SALT30_SIZE : len(data) - size]
    enc_data = data[len(data) - size :]
    return f"$rar$30$*0*{salt.hex()}*{RAR30_HEADER_CRC:08x}*{size:x}*{size:x}*0*{enc_data.hex()}$/rar$"


def line_rar30_data(data: bytes, entry: Entry) -> str | None:
    """Type 1 of $rar$30$: the whole encrypted entry and the CRC32 of the file."""
    if not entry.salt:
        return None

    start = entry.data_offset
    size = entry.compressed_size

    if size < AES_BLOCK_SIZE or size > MAX_INLINE_DATA or start + size > len(data):
        return None

    return f"$rar$30$*1*{padded(entry.salt, SALT30_SIZE).hex()}*{entry.crc32:08x}*{size:x}*{entry.uncompressed_size:x}*{entry.method:x}*{data[start : start + size].hex()}$/rar$"


def line_rar1520(data: bytes, entry: Entry) -> str | None:
    """Write $rar$15$ or $rar$20$: the whole encrypted entry and the CRC32 of the file."""
    start = entry.data_offset
    size = entry.compressed_size

    # RAR 2.0 encrypts whole blocks of 16 bytes.

    if entry.encryption == CIPHER_RAR20:
        size &= ~0xF

    if size <= 0 or start + size > len(data):
        return None

    return f"$rar${entry.encryption}$*{entry.crc32:08x}*{size:x}*{entry.uncompressed_size:x}*{entry.method:x}*{data[start : start + size].hex()}$/rar$"


def line_for_entry(data: bytes, entry: Entry) -> str | None:
    """Return the line for one entry, by its encryption."""
    if entry.encryption == CIPHER_AES_RAR50:
        return line_rar50_pswcheck(entry) if entry.has_psw_check else line_rar50_data(data, entry)
    if entry.encryption == CIPHER_AES_RAR30:
        return line_rar30_data(data, entry)
    if entry.encryption in {CIPHER_RAR15, CIPHER_RAR20}:
        return line_rar1520(data, entry)
    return None


def why_no_line(data: bytes, entry: Entry) -> str:
    """Say why line_for_entry () wrote no line for an entry that score () takes."""
    if entry.encryption == CIPHER_AES_RAR50 and entry.has_psw_check:
        return "the archive says it has a password check value, but it is not there"
    if entry.data_offset + entry.compressed_size > len(data):
        return f"the archive ends inside its data, {max(0, len(data) - entry.data_offset)} of its {entry.compressed_size} bytes are there"
    if entry.encryption == CIPHER_RAR13:
        return "it is encrypted as RAR 1.3 does it, which has no hash-mode, its key is short enough to search"
    if entry.encryption == CIPHER_AES_RAR30 and not entry.salt:
        return "it has no salt, and the key of RAR 3.0 is made from one"
    if entry.encryption in {CIPHER_AES_RAR30, CIPHER_AES_RAR50, CIPHER_RAR20} and (entry.compressed_size < AES_BLOCK_SIZE or entry.compressed_size % AES_BLOCK_SIZE != 0):
        return f"its {entry.compressed_size} bytes of encrypted data are not whole blocks of {AES_BLOCK_SIZE}"
    return "no line can be written for it"


def lines_header_encrypted(data: bytes, archive: Archive, notes: list[str]) -> list[str]:
    """Return the one line of an archive with encrypted headers."""
    if archive.version == FORMAT_RAR15:
        line = line_rar30_header(data, archive)
        if line is None:
            notes.append("its headers are encrypted, and the archive ends before its encrypted end block")
        return [] if line is None else [line]

    for entry in archive.entries:
        line = line_rar50_pswcheck(entry)
        if line is not None:
            return [line]

    line = line_rar50_header(data, archive)
    if line is None:
        notes.append("its headers are encrypted, and the archive ends before the encrypted headers a line is made from")
    return [] if line is None else [line]


def candidates_of(archive: Archive, notes: list[str]) -> list[tuple[tuple[int, bool, bool, bool, bool, int, int], int]]:
    """Score the encrypted entries that may get a line, as (score, index) in the order of the entries. Where a volume cut leaves none, say so in notes."""
    candidates = []
    whole_entry_missing = False

    for index, entry in enumerate(archive.entries):
        if entry.name == HEADER_ENCRYPTED_NAME or entry.encryption == CIPHER_NONE:
            continue
        split = entry.split_before or entry.split_after
        if split and not (entry.encryption == CIPHER_AES_RAR50 and entry.has_psw_check):
            whole_entry_missing = whole_entry_missing or entry.encryption != CIPHER_RAR13
            continue
        candidates.append((score(entry), index))

    if not candidates and whole_entry_missing:
        notes.append("the encrypted entry continues in another volume, a hash needs the volume that holds the whole entry")

    return candidates


def hashes_of(data: bytes, *, all_hashes: bool, notes: list[str], warnings: list[str]) -> list[str]:
    """Return the hash lines of an archive. Reasons for an entry without one go to notes, and lines a wrong password can easily match to warnings."""
    data = data[rar_offset(data) :]
    version = rar_format(data)

    if version == FORMAT_RAR14:
        notes.append("RAR 1.3 and 1.4 archives have no hash, their key is short enough to search")
        return []

    archive = parse_rar15(data) if version == FORMAT_RAR15 else parse_rar50(data)

    if archive.broken_headers:
        notes.append(f"{archive.broken_headers} of its headers fail their checksum, so the archive is damaged")

    if archive.header_encrypted:
        return lines_header_encrypted(data, archive, notes)

    candidates = candidates_of(archive, notes)

    if not candidates:
        return []

    candidates.sort()

    lines = []

    # Without --all-hashes the best entry that gives a line gets it. One that ranks well can still
    # give none, its data cut off by the end of the file for one.

    for rank, index in candidates:
        entry = archive.entries[index]
        name = entry.name.decode("utf-8", "replace")
        if rank[0] == TIER_UNUSABLE:
            if all_hashes and entry.encryption == CIPHER_AES_RAR50:
                data_line = line_rar50_data(data, entry)
                if data_line is not None and data_line not in lines:
                    lines.append(data_line)
                    continue
            notes.append(f"{name}: {why_no_hash(entry, chain_dependent=rank[2])}")
            if not all_hashes:
                break
            continue
        line = line_for_entry(data, entry)
        if line is None:
            notes.append(f"{name}: {why_no_line(data, entry)}")
            continue
        if line not in lines:
            lines.append(line)
            if rank[1]:
                size = entry.uncompressed_size
                warnings.append(f"{name}: the file is {size} byte{'s' if size > 1 else ''}, so about 1 wrong password in {256**size:,} matches its CRC32; run hashcat with --keep-guessing")
        if not all_hashes:
            break

    return lines


def main() -> int:
    """Write the hash lines of every archive named on the command line."""
    parser = argparse.ArgumentParser(description="Write the hashcat lines of password protected RAR archives, for modes 46500 (RAR 1.5), 46600 (RAR 2.0), 46700 (RAR 3.0) and 46800 (RAR 5.0).")
    parser.add_argument(
        "archives",
        metavar="ARCHIVE",
        nargs="+",
        help="a RAR archive, or a self-extracting one",
    )
    parser.add_argument(
        "-a",
        "--all-hashes",
        action="store_true",
        help="write a line for every encrypted entry, not only for the best one",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="do not say on stderr why an entry has no line",
    )
    args = parser.parse_args()

    status = 0

    for path in args.archives:
        notes: list[str] = []
        warnings: list[str] = []
        try:
            with open(path, "rb") as handle:
                data = handle.read()
            lines = hashes_of(data, all_hashes=args.all_hashes, notes=notes, warnings=warnings)
        except (OSError, RarError) as error:
            sys.stderr.write(f"{path}: {error}\n")
            status = 1
            continue

        for line in lines:
            sys.stdout.write(line + "\n")

        for warning in warnings:
            sys.stderr.write(f"{path}: weak hash: {warning}\n")

        if not args.quiet:
            for note in notes:
                sys.stderr.write(f"{path}: no hash: {note}\n")

    return status


if __name__ == "__main__":
    sys.exit(main())
