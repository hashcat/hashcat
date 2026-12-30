#!/usr/bin/env python3
"""Utility to extract Bitwarden hash for hashcat from Google Chrome / Firefox / Desktop local data"""

#
# Script to extract the hash for use with hashcat mode 23400, or mode 23430 for clients from 2026.4.0 on.
#
# Based on bitwarden2john.py https://github.com/willstruggle/john/blob/master/bitwarden2john.py
#
# Various data locations are documented here: https://bitwarden.com/help/data-storage/#on-your-local-machine
#
# Author: https://github.com/Greexter
# License: MIT
#

import os
import argparse
import sys
import base64
import traceback

try:
    import json
    assert json
except ImportError:
    try:
        import simplejson as json
    except ImportError:
        print("Please install json module which is currently not installed.\n", file=sys.stderr)
        sys.exit(-1)


def is_pbkdf2(email, kdf_type):
    # Hash-mode 23400 covers only PBKDF2-HMAC-SHA256 (kdfType 0). Data written before the field
    # existed carries no type and is PBKDF2.
    if kdf_type is None or kdf_type == 0:
        return True

    kdf_name = "Argon2id" if kdf_type == 1 else "an unknown KDF (kdfType %s)" % kdf_type
    print("Skipping %s: the account uses %s, which no hashcat mode covers." % (email, kdf_name), file=sys.stderr)
    return False


def process_sqlite(path):
    try:
        import snappy
    except ImportError:
        print("Please install python-snappy module.\n", file=sys.stderr)
        sys.exit(-1)
    try:
        import sqlite3
    except ImportError:
        print("Please install sqlite3 module.\n", file=sys.stderr)
        sys.exit(-1)

    conn = sqlite3.connect(path)
    cur = conn.cursor()
    data = cur.execute('SELECT * FROM object_data')
    fetched = data.fetchall()

    # uses undocumented nonstandard data format
    # probably can break in the future
    dataValue = snappy.decompress(fetched[0][4])

    key_hash = dataValue.split(b"keyHash")[1][9:53].decode()
    # An email whose length is a multiple of 8 has no zero padding after it, so its length comes
    # from the string header: bit 31 marks Latin-1, bit 30 is an in-process flag never stored, and
    # the bits below are the length.
    email_data = dataValue.split(b"email")[1]
    email_word = int.from_bytes(email_data[3:7], byteorder="little")
    email_len = email_word & 0x7fffffff
    if email_word & 0x80000000:
        email = email_data[11:11 + email_len].decode("latin-1")
    else:
        email = email_data[11:11 + 2 * email_len].decode("utf-16-le")
    iterations = int.from_bytes(dataValue.split(b"kdfIterations")[1][3:7], byteorder="little")
    kdf_type = None
    if b"kdfType" in dataValue:
        kdf_type = int.from_bytes(dataValue.split(b"kdfType")[1][1:5], byteorder="little")
    if not is_pbkdf2(email, kdf_type):
        return []

    return [(email, key_hash, iterations)]


def process_leveldb(path):
    try:
        import leveldb
    except ImportError:
        print("Please install the leveldb module for full functionality!\n", file=sys.stderr)
        sys.exit(-1)

    db = leveldb.LevelDB(path, create_if_missing=False)

    try:
        out = []
        accIds = db.Get(b'authenticatedAccounts')
        accIds = json.loads(accIds)

        for id in accIds:
            authAccData = json.loads(db.Get(id.strip('"').encode()))
            if is_pbkdf2(authAccData["profile"]["email"], authAccData["profile"].get("kdfType")):
                out.append(extract_json_profile(authAccData))

        return out
    except(KeyError):
        # support for older Bitwarden versions (before account switch implementation)
        # data is stored in different format
        print("Failed to extract data, trying old format.", file=sys.stderr)
        email = db.Get(b'userEmail')\
            .decode('utf-8')\
            .strip('"')
        key_hash = db.Get(b'keyHash')\
            .decode("ascii").strip('"')
        iterations = int(db.Get(b'kdfIterations').decode("ascii"))
        try:
            kdf_type = json.loads(db.Get(b'kdf'))
        except KeyError:
            kdf_type = None
        if not is_pbkdf2(email, kdf_type):
            return []

    return [(email, key_hash, iterations)]


def process_json(data):
    data = json.loads(data)
    out = []
    
    # new version: userId from global_account_activeAccountId
    try:
        user_id = data.get("global_account_activeAccountId", None)
        if user_id:
            email, hash, iterations, kdf_type = extract_json_profile_new(user_id, data)

            # Both can come back as None when the vault carries the key but not the value, and the
            # iteration count reaches a "%d" further down. Fall through to the older readers instead
            # of returning a row that cannot be formatted.

            if hash and iterations:
                if is_pbkdf2(email, kdf_type):
                    out.append((email, hash, iterations))

                return out
    except (KeyError, TypeError):
        pass
    
    # old: several accounts (leveldb-style)
    try:
        accIds = data["authenticatedAccounts"]
        for id in accIds:
            authAccData = data[id.strip('"')]
            if is_pbkdf2(authAccData["profile"]["email"], authAccData["profile"].get("kdfType")):
                out.append(extract_json_profile(authAccData))
        return out
    except KeyError:
        pass
    
    # old fallback: single old account
    try:
        email = data["rememberedEmail"]
        hash = data["keyHash"]
        iterations = data["kdfIterations"]
        if is_pbkdf2(email, data.get("kdf")):
            out.append((email, hash, iterations))
        return out
    except KeyError:
        pass
    
    print("Missing values, user is probably logged out.", file=sys.stderr)
    return []


def extract_json_profile_new(user_id, root_data):
    # get masterKeyHash and iteration keys
    master_hash_key = f"user_{user_id}_masterPassword_masterKeyHash"
    kdf_config_key = f"user_{user_id}_kdfConfig_kdfConfig"
    
    hash = root_data.get(master_hash_key, None)
    kdf_config = root_data.get(kdf_config_key, {})
    iterations = kdf_config.get("iterations", None) if isinstance(kdf_config, dict) else None
    kdf_type = kdf_config.get("kdfType", None) if isinstance(kdf_config, dict) else None
    
    # get email - first from global_account_accounts (newest version)
    accounts = root_data.get("global_account_accounts", {})
    account_info = accounts.get(user_id, {})
    email = account_info.get("email", None)
    
    # if not found, then get email from profile (older version)
    if not email:
        account_data = root_data.get(user_id, {})
        profile = account_data.get("profile", {})
        email = profile.get("email", "No email found")
    
    return email, hash, iterations, kdf_type


def extract_json_profile(data):
    profile = data["profile"]
    email = profile["email"]
    iterations = profile["kdfIterations"]
    hash = profile["keyHash"]
    return email, hash, iterations


def process_file(filename, legacy = False):
    try:
        if os.path.isdir(filename):
            # Chromium based
            data = process_leveldb(filename)
        elif filename.endswith(".sqlite"):
            # Firefox
            data = process_sqlite(filename)
        elif filename.endswith(".json"):
            # json - Desktop
            with open(filename, "rb") as f:
                data = f.read()
                data = process_json(data)
        else:
            print("Unknown storage. Don't know how to extract data.", file=sys.stderr)
            sys.exit(-1)

    except (ValueError, KeyError):
        traceback.print_exc()
        print("Missing values, user is probably logged out.", file=sys.stderr)
        return
    except:
        traceback.print_exc()
        return

    iterations2 = 1 if legacy else 2
    for entry in data:
        if len(entry) != 3:
            print("[error] %s could not be parsed properly!\nUser is probably logged out." % filename, file=sys.stderr)
            continue

        print("$bitwarden$2*%d*%d*%s*%s" %
            (entry[2], iterations2, base64.b64encode(entry[0].encode("ascii")).decode("ascii"), entry[1]))


#
# --pin: the PIN unlock data of every account in the file, for modes 23420 to 23423.
#
# Bitwarden clients wrote three PIN formats over time:
#
#   A  the 32 byte master key, wrapped as an EncString of type 2 (48 byte ct) under the PIN key
#   B  the 64 byte user key, wrapped the same way (80 byte ct)
#   C  the user key in a COSE PasswordProtectedKeyEnvelope with its own salt and KDF parameters
#
# For A and B the PIN key is the account's KDF run on the PIN, salted with the e-mail address exactly
# as stored. Unlike the master password, the clients do not trim or lowercase it, so neither does
# this tool. PBKDF2 accounts give a -m 23420 line and Argon2id accounts a -m 23421 line.
#
# C does not depend on the e-mail address or the account's KDF. The envelope names its own KDF:
# Argon2id gives a -m 23422 line and PBKDF2 (the FIPS suite) a -m 23423 line.
#
# Per account the first of these that is present is used:
#
#   user_<id>_pinUnlock_pinProtectedUserKeyEnvelopePersistent    C
#   user_<id>_pinUnlock_pinKeyEncryptedUserKeyPersistent          B
#   user_<id>_pinUnlock_oldPinKeyEncryptedMasterKey               A
#   <id>.settings.pinKeyEncryptedUserKey                          B, before the state providers
#   <id>.settings.pinProtected.encrypted                          A, before the state providers
#   pinProtectedKey with userEmail and kdfIterations              A, before account switching
#
# Only the stores of the desktop app, the CLI and the browser extensions are read. The Android and
# iOS apps keep their PIN data in their own preference files, which this tool does not read.
#
# The imports of this part sit here rather than at the top of the file, so that the line numbers
# of the master password code, which appear in its tracebacks, stay as they were.
#

import math
import re
import struct

PIN_SIGNATURE = "$bitwarden-pin$"

PIN_KDF_PBKDF2 = 0
PIN_KDF_ARGON2ID = 1


def pin_unwrap(value):
    # The browser extensions store {"__json__": true, "value": "<json text>"}, the desktop and CLI
    # data.json stores the value itself

    if isinstance(value, dict) and value.get("__json__") is True and isinstance(value.get("value"), str):
        try:
            value = json.loads(value["value"])
        except ValueError:
            return None

    return value


def pin_store_json(path):
    with open(path, "rb") as f:
        store = json.loads(f.read())

    return store


def pin_store_leveldb(path):
    try:
        import leveldb
    except ImportError:
        print("Please install the leveldb module for full functionality!\n", file=sys.stderr)
        sys.exit(-1)

    db = leveldb.LevelDB(path, create_if_missing=False)

    store = {}

    for key, value in db.RangeIter():
        try:
            store[bytes(key).decode("utf-8")] = json.loads(bytes(value).decode("utf-8"))
        except ValueError:
            continue

    return store


def pin_idb_key(raw):
    # IndexedDB encodes a string key as 0x30, then every character below 0x7f as its code plus one.
    # The keys Bitwarden uses are ASCII, so anything else is not one of them.

    if len(raw) < 2 or raw[0] != 0x30:
        return None

    name = ""

    for i in range(1, len(raw)):
        if raw[i] == 0:
            break

        if raw[i] >= 0x80:
            return None

        name += chr(raw[i] - 1)

    return name


def pin_sc_read(data):
    # A minimal reader for the SpiderMonkey structured clone format that Firefox keeps IndexedDB
    # values in. It reads 64 bit little endian (data, tag) pairs and handles null, booleans,
    # numbers, strings and plain objects, which is all that Bitwarden stores.

    pos = [0]

    def pair():
        if pos[0] + 8 > len(data):
            raise ValueError("structured clone data ends early")

        lo, hi = struct.unpack_from("<II", data, pos[0])

        pos[0] += 8

        return lo, hi

    def string(lo):
        count = lo & 0x7fffffff
        latin1 = (lo & 0x80000000) != 0
        size = count if latin1 else count * 2

        raw = data[pos[0]:pos[0] + size]

        if len(raw) != size:
            raise ValueError("structured clone string ends early")

        pos[0] += (size + 7) & ~7

        return raw.decode("latin-1") if latin1 else raw.decode("utf-16-le")

    def value():
        lo, hi = pair()

        if hi < 0xfff00000:
            return struct.unpack("<d", struct.pack("<II", lo, hi))[0]

        if hi in (0xffff0000, 0xffff0001):
            return None

        if hi == 0xffff0002:
            return lo != 0

        if hi == 0xffff0003:
            return struct.unpack("<i", struct.pack("<I", lo))[0]

        if hi == 0xffff0004:
            return string(lo)

        if hi == 0xffff0008:
            obj = {}

            while True:
                key_lo, key_hi = pair()

                if key_hi == 0xffff0013:
                    return obj

                if key_hi == 0xffff0004:
                    key = string(key_lo)
                elif key_hi == 0xffff0003:
                    key = str(key_lo)
                else:
                    raise ValueError("structured clone key tag 0x%08x" % key_hi)

                obj[key] = value()

        raise ValueError("structured clone tag 0x%08x" % hi)

    # newer versions start with a header pair

    lo, hi = pair()

    if hi != 0xfff10000:
        pos[0] = 0

    return value()


def pin_store_sqlite(path):
    try:
        import snappy
    except ImportError:
        print("Please install python-snappy module.\n", file=sys.stderr)
        sys.exit(-1)
    try:
        import sqlite3
    except ImportError:
        print("Please install sqlite3 module.\n", file=sys.stderr)
        sys.exit(-1)

    conn = sqlite3.connect(path)

    store = {}

    for key, data in conn.execute("SELECT key, data FROM object_data"):
        name = pin_idb_key(bytes(key))

        if name is None:
            continue

        try:
            store[name] = pin_sc_read(snappy.decompress(bytes(data)))
        except Exception:
            continue

    return store


def pin_get(store, key):
    value = pin_unwrap(store.get(key))

    return value


def pin_legacy_account(store, user_id):
    account = pin_get(store, user_id)

    if isinstance(account, dict):
        return account

    return {}


def pin_account_ids(store):
    # every account the file holds, not only the active one

    ids = []

    accounts = pin_get(store, "global_account_accounts")

    if isinstance(accounts, dict):
        ids.extend(accounts.keys())

    authenticated = pin_get(store, "authenticatedAccounts")

    if isinstance(authenticated, list):
        ids.extend(x.strip('"') for x in authenticated if isinstance(x, str))

    for key in store.keys():
        m = re.match(r"user_([0-9A-Fa-f-]+)_pinUnlock_", key)

        if m is None:
            continue

        ids.append(m.group(1))

    seen = []

    for user_id in ids:
        if user_id in seen:
            continue

        seen.append(user_id)

    return seen


def pin_account_email(store, user_id):
    accounts = pin_get(store, "global_account_accounts")

    if isinstance(accounts, dict) and isinstance(accounts.get(user_id), dict):
        email = accounts[user_id].get("email")

        if isinstance(email, str):
            return email

    profile = pin_legacy_account(store, user_id).get("profile")

    if isinstance(profile, dict) and isinstance(profile.get("email"), str):
        return profile["email"]

    return None


def pin_account_kdf(store, user_id):
    # (kdfType, iterations, memory in MiB, parallelism)

    config = pin_get(store, "user_%s_kdfConfig_kdfConfig" % user_id)

    if isinstance(config, dict) and isinstance(config.get("kdfType"), (int, float, str)):
        return (config.get("kdfType"), config.get("iterations"), config.get("memory"), config.get("parallelism"))

    profile = pin_legacy_account(store, user_id).get("profile")

    if isinstance(profile, dict) and isinstance(profile.get("kdfIterations"), (int, float, str)):
        return (profile.get("kdfType", PIN_KDF_PBKDF2), profile.get("kdfIterations"), profile.get("kdfMemory"), profile.get("kdfParallelism"))

    return None


def pin_encstring(value):
    # "2.iv|ct|mac", all three base64

    if isinstance(value, str) is False:
        raise ValueError("the PIN-wrapped key is not an EncString")

    enc_type, _, rest = value.partition(".")

    if enc_type == "0":
        raise ValueError("EncString type 0 (AES-CBC without a MAC) is not supported, it gives no reliable check")

    if enc_type != "2":
        raise ValueError("EncString type %s is not supported, only type 2 (AES-CBC with HMAC-SHA256)" % enc_type)

    parts = rest.split("|")

    if len(parts) != 3:
        raise ValueError("EncString type 2 needs iv|ct|mac")

    iv, ct, mac = [base64.b64decode(x, validate=True) for x in parts]

    if len(iv) != 16:
        raise ValueError("EncString iv is %d bytes, expected 16" % len(iv))

    if len(mac) != 32:
        raise ValueError("EncString mac is %d bytes, expected 32" % len(mac))

    if (len(ct) == 0) or (len(ct) > 96) or ((len(ct) % 16) != 0):
        raise ValueError("EncString ct is %d bytes, expected a multiple of 16 up to 96" % len(ct))

    return iv, ct, mac


def pin_line(kdf, email, iv, ct, mac):
    b64 = lambda x: base64.b64encode(x).decode("ascii")

    kdf_type, iterations, memory, parallelism = kdf

    fields = (b64(email.encode("utf-8")), b64(iv), b64(ct), b64(mac))

    if int(kdf_type) == PIN_KDF_PBKDF2:
        if iterations is None:
            raise ValueError("the account's PBKDF2 iteration count is missing")

        line = "%s0*%d*%s*%s*%s*%s" % ((PIN_SIGNATURE, int(iterations)) + fields)

        return 23420, line

    if int(kdf_type) == PIN_KDF_ARGON2ID:
        if (iterations is None) or (memory is None) or (parallelism is None):
            raise ValueError("the account's Argon2id parameters are incomplete")

        line = "%s1*%d*%d*%d*%s*%s*%s*%s" % ((PIN_SIGNATURE, int(iterations), int(memory), int(parallelism)) + fields)

        return 23421, line

    raise ValueError("unknown kdfType %s" % kdf_type)


PIN_ENVELOPE_SIGNATURE = "$bitwarden-pin-envelope$"

PIN_COSE_A256GCM = 3
PIN_COSE_XCHACHA20_POLY1305 = -70000
PIN_COSE_ARGON2ID = -71000
PIN_COSE_PBKDF2 = -71010

PIN_AEAD_XCHACHA20_POLY1305 = 0
PIN_AEAD_AES256_GCM = 1


def pin_cbor(data, pos=0, depth=0):
    # A minimal CBOR reader, enough for a COSE_Encrypt: integers, byte and text strings, arrays,
    # maps, tags (skipped), false, true and null. Returns (value, position after it).

    if depth > 16:
        raise ValueError("the CBOR data is nested too deeply")

    if pos >= len(data):
        raise ValueError("the CBOR data ends early")

    major = data[pos] >> 5
    info = data[pos] & 0x1f

    pos += 1

    sizes = {24: 1, 25: 2, 26: 4, 27: 8}

    if info < 24:
        arg = info
    elif info in sizes:
        size = sizes[info]

        if pos + size > len(data):
            raise ValueError("the CBOR data ends early")

        arg = int.from_bytes(data[pos:pos + size], "big")

        pos += size
    else:
        raise ValueError("CBOR additional information %d is not supported" % info)

    if major == 0:
        return arg, pos

    if major == 1:
        return -1 - arg, pos

    if major in (2, 3):
        if pos + arg > len(data):
            raise ValueError("the CBOR data ends early")

        raw = bytes(data[pos:pos + arg])

        return (raw if major == 2 else raw.decode("utf-8")), pos + arg

    if major == 4:
        out = []

        for _ in range(arg):
            item, pos = pin_cbor(data, pos, depth + 1)

            out.append(item)

        return out, pos

    if major == 5:
        out = {}

        for _ in range(arg):
            key, pos = pin_cbor(data, pos, depth + 1)
            item, pos = pin_cbor(data, pos, depth + 1)

            if isinstance(key, (list, dict)):
                raise ValueError("a CBOR map key is not a plain value")

            out[key] = item

        return out, pos

    if major == 6:
        return pin_cbor(data, pos, depth + 1)

    if major == 7 and info in (20, 21, 22):
        return {20: False, 21: True, 22: None}[info], pos

    raise ValueError("CBOR major type %d with additional information %d is not supported" % (major, info))


def pin_cbor_map(raw):
    # a protected header: a bstr that holds a CBOR map, where an empty bstr is an empty map

    if len(raw) == 0:
        return {}

    out, end = pin_cbor(raw)

    if (isinstance(out, dict) is False) or (end != len(raw)):
        raise ValueError("a protected header is not a CBOR map")

    return out


def pin_cbor_int(header, label, name):
    value = header.get(label)

    if (isinstance(value, int) is False) or (isinstance(value, bool) is True):
        raise ValueError("the envelope's %s is missing" % name)

    if value < 1:
        raise ValueError("the envelope's %s is %d" % (name, value))

    return value


def pin_cbor_bytes(header, label, name, length):
    value = header.get(label)

    if isinstance(value, bytes) is False:
        raise ValueError("the envelope's %s is missing" % name)

    if len(value) != length:
        raise ValueError("the envelope's %s is %d bytes, expected %d" % (name, len(value), length))

    return value


def pin_envelope_line(value):
    # Format C, the PasswordProtectedKeyEnvelope: the base64 of a COSE_Encrypt
    #
    #   [protected bstr, {5: nonce}, ct || tag, [[bstr {1: KDF}, {KDF parameters}, null]]]
    #
    # The protected header goes on the line as it is, because the AEAD authenticates it. Returns
    # (mode, line).

    if isinstance(value, str) is False:
        raise ValueError("the envelope is not a string")

    try:
        data = base64.b64decode(value, validate=True)
    except ValueError:
        raise ValueError("the envelope is not base64")

    envelope, end = pin_cbor(data)

    if end != len(data):
        raise ValueError("the envelope has trailing data")

    if (isinstance(envelope, list) is False) or (len(envelope) != 4):
        raise ValueError("the envelope is not a COSE_Encrypt")

    prot, unprot, ct_tag, recipients = envelope

    if (isinstance(prot, bytes) is False) or (isinstance(unprot, dict) is False) or (isinstance(ct_tag, bytes) is False):
        raise ValueError("the envelope is not a COSE_Encrypt")

    if (len(prot) < 1) or (len(prot) > 255):
        raise ValueError("the envelope's protected header is %d bytes, expected 1 to 255" % len(prot))

    # the content cipher. Envelopes sealed before the cipher was written to the header have no alg
    # and were sealed with XChaCha20-Poly1305

    alg = pin_cbor_map(prot).get(1)

    if alg == PIN_COSE_A256GCM:
        aead = PIN_AEAD_AES256_GCM
        nonce = pin_cbor_bytes(unprot, 5, "nonce", 12)
    elif (alg is None) or (alg == PIN_COSE_XCHACHA20_POLY1305):
        aead = PIN_AEAD_XCHACHA20_POLY1305
        nonce = pin_cbor_bytes(unprot, 5, "nonce", 24)
    else:
        raise ValueError("its content algorithm %s is not supported" % alg)

    ct, tag = ct_tag[:-16], ct_tag[-16:]

    if (len(ct) < 16) or (len(ct) > 192):
        raise ValueError("the envelope's ciphertext is %d bytes, expected 16 to 192" % len(ct))

    if (isinstance(recipients, list) is False) or (len(recipients) != 1):
        raise ValueError("the envelope does not have exactly one recipient")

    recipient = recipients[0]

    if (isinstance(recipient, list) is False) or (len(recipient) != 3) or (isinstance(recipient[0], bytes) is False) or (isinstance(recipient[1], dict) is False):
        raise ValueError("the envelope's recipient is malformed")

    kdf = pin_cbor_map(recipient[0]).get(1)

    params = recipient[1]

    b64 = lambda x: base64.b64encode(x).decode("ascii")

    if kdf == PIN_COSE_ARGON2ID:
        salt = pin_cbor_bytes(params, -71001, "Argon2id salt", 16)
        t = pin_cbor_int(params, -71002, "Argon2id iterations")
        m = pin_cbor_int(params, -71003, "Argon2id memory")
        p = pin_cbor_int(params, -71004, "Argon2id parallelism")

        line = "%s1*%d*%d*%d*%d*%s*%s*%s*%s*%s" % (PIN_ENVELOPE_SIGNATURE, t, m, p, aead, b64(salt), b64(nonce), b64(prot), b64(ct), b64(tag))

        return 23422, line

    if kdf == PIN_COSE_PBKDF2:
        if aead != PIN_AEAD_AES256_GCM:
            raise ValueError("a PBKDF2 envelope that is not sealed with AES-256-GCM is not supported")

        iterations = pin_cbor_int(params, -71011, "PBKDF2 iterations")
        salt = pin_cbor_bytes(params, -71012, "PBKDF2 salt", 16)

        line = "%s0*%d*%d*%s*%s*%s*%s*%s" % (PIN_ENVELOPE_SIGNATURE, iterations, aead, b64(salt), b64(nonce), b64(prot), b64(ct), b64(tag))

        return 23423, line

    raise ValueError("its KDF %s is not supported" % kdf)


def pin_candidates(store, user_id):
    # (format, value), in the order the clients replaced them

    legacy = pin_legacy_account(store, user_id)

    settings = legacy.get("settings") if isinstance(legacy.get("settings"), dict) else {}

    pin_protected = settings.get("pinProtected") if isinstance(settings.get("pinProtected"), dict) else {}

    candidates = [
        ("C", pin_get(store, "user_%s_pinUnlock_pinProtectedUserKeyEnvelopePersistent" % user_id)),
        ("B", pin_get(store, "user_%s_pinUnlock_pinKeyEncryptedUserKeyPersistent" % user_id)),
        ("A", pin_get(store, "user_%s_pinUnlock_oldPinKeyEncryptedMasterKey" % user_id)),
        ("B", settings.get("pinKeyEncryptedUserKey")),
        ("A", pin_protected.get("encrypted")),
    ]

    present = []

    for fmt, value in candidates:
        if value is None:
            continue

        present.append((fmt, value))

    return present


def pin_has_ephemeral_only(store, user_id):
    # The PIN encrypted under the user key is on disk whenever a PIN is set. With "require master
    # password on restart" the PIN-wrapped key itself is only ever held in memory.

    legacy = pin_legacy_account(store, user_id)

    settings = legacy.get("settings") if isinstance(legacy.get("settings"), dict) else {}

    if (pin_get(store, "user_%s_pinUnlock_userKeyEncryptedPin" % user_id) is None) and (settings.get("protectedPin") is None):
        return False

    return True


def pin_emit(label, kdf, email, fmt, value):
    try:
        iv, ct, mac = pin_encstring(value)

        if kdf is None:
            raise ValueError("the account's KDF settings are missing")

        mode, line = pin_line(kdf, email, iv, ct, mac)
    except ValueError as e:
        print("%s: format %s PIN data found, but %s" % (label, fmt, e), file=sys.stderr)

        return False

    print(line)

    print("%s: format %s, use -m %d" % (label, fmt, mode), file=sys.stderr)

    # The clients salt with the address exactly as stored. If that ever differs from the trimmed,
    # lower case address, the line for that form is given as well, in case the first one fails.

    email_norm = email.strip().lower()

    if email_norm != email:
        mode, line_norm = pin_line(kdf, email_norm, iv, ct, mac)

        print("%s: the e-mail address is stored with upper case letters or surrounding spaces. The line above uses it as stored, as the clients do. If it does not crack, try this line, which uses the trimmed lower case address:" % label, file=sys.stderr)

        print(line_norm, file=sys.stderr)

    return True


def pin_length_value(value):
    # the plain text PIN length that recent clients store, if it is a plausible count

    if (isinstance(value, bool) is True) or (isinstance(value, (int, float)) is False):
        return None

    if math.isfinite(value) is False:
        return None

    if value != int(value):
        return None

    if (value < 1) or (value > 64):
        return None

    return int(value)


def pin_process_account(store, user_id):
    email = pin_account_email(store, user_id)

    label = user_id if email is None else "%s (%s)" % (user_id, email)

    pin_length = pin_length_value(pin_get(store, "user_%s_pinUnlock_pinLength" % user_id))

    if isinstance(pin_length, int):
        print("%s: the PIN is %d characters long, for a numeric PIN use -a 3 with %s" % (label, pin_length, "?d" * pin_length), file=sys.stderr)

    candidates = pin_candidates(store, user_id)

    if len(candidates) == 0:
        if pin_has_ephemeral_only(store, user_id):
            print("%s: a PIN is set, but its unlock key is only kept in memory (\"require master password on restart\"), nothing on disk can be cracked" % label, file=sys.stderr)
        else:
            print("%s: no PIN unlock data found" % label, file=sys.stderr)

        return

    kdf = pin_account_kdf(store, user_id)

    for fmt, value in candidates:
        if fmt == "C":
            try:
                mode, line = pin_envelope_line(value)
            except ValueError as e:
                print("%s: format C PIN envelope found, but %s" % (label, e), file=sys.stderr)

                continue

            print(line)

            print("%s: format C, use -m %d" % (label, mode), file=sys.stderr)

            return

        # A and B are salted with the e-mail address

        if email is None:
            print("%s: format %s PIN data found, but the account's e-mail address is missing" % (label, fmt), file=sys.stderr)

            continue

        if pin_emit(label, kdf, email, fmt, value) is True:
            return


def pin_process_single(store):
    # before account switching: one account at the top level, always PBKDF2

    value = pin_unwrap(store.get("pinProtectedKey"))

    email = pin_unwrap(store.get("userEmail"))

    if (value is None) or (isinstance(email, str) is False):
        if pin_unwrap(store.get("protectedPin")) is None:
            print("No PIN unlock data found.", file=sys.stderr)
        else:
            print("A PIN is set, but its unlock key is only kept in memory (\"require master password on restart\"), nothing on disk can be cracked.", file=sys.stderr)

        return

    kdf_type = pin_unwrap(store.get("kdf"))

    kdf = (PIN_KDF_PBKDF2 if kdf_type is None else kdf_type, pin_unwrap(store.get("kdfIterations")), None, None)

    pin_emit(email, kdf, email, "A", value)


def process_file_pin(filename):
    try:
        if os.path.isdir(filename):
            # Chromium based
            store = pin_store_leveldb(filename)
        elif filename.endswith(".sqlite"):
            # Firefox
            store = pin_store_sqlite(filename)
        elif filename.endswith(".json"):
            # json - Desktop and CLI
            store = pin_store_json(filename)
        else:
            print("Unknown storage. Don't know how to extract data.", file=sys.stderr)
            sys.exit(-1)
    except Exception:
        traceback.print_exc()
        return

    if isinstance(store, dict) is False:
        print("%s does not hold a key-value store." % filename, file=sys.stderr)
        return

    user_ids = pin_account_ids(store)

    # A malformed value in one account must not stop the others, or the next file

    if len(user_ids) == 0:
        try:
            pin_process_single(store)
        except Exception as e:
            print("%s: the PIN unlock data could not be read (%s: %s)" % (filename, type(e).__name__, e), file=sys.stderr)

        return

    for user_id in user_ids:
        try:
            pin_process_account(store, user_id)
        except Exception as e:
            print("%s: the PIN unlock data could not be read (%s: %s)" % (user_id, type(e).__name__, e), file=sys.stderr)


#
# The master password unlock data of clients from 2026.4.0 on, for mode 23430.
#
# These clients no longer write masterKeyHash. They keep the salt, the KDF settings and the user
# key wrapped under the master key in user_<id>_masterPasswordUnlock_masterPasswordUnlockKey.
#
# Like process_json(), this reads the active account only. A store that the readers above handle
# still goes to them and gives a -m 23400 line. The LevelDB and Firefox readers above predate
# masterKeyHash, so a browser store with that leftover key gives a -m 23430 line.
#

import contextlib
import io

VAULT_SIGNATURE = "$bitwarden-vault$"


def vault_store(filename):
    # Leave any error, including a missing module, for process_file() to report

    try:
        with contextlib.redirect_stderr(io.StringIO()):
            if os.path.isdir(filename):
                store = pin_store_leveldb(filename)
            elif filename.endswith(".sqlite"):
                store = pin_store_sqlite(filename)
            elif filename.endswith(".json"):
                store = pin_store_json(filename)
            else:
                return None
    except (Exception, SystemExit):
        return None

    if isinstance(store, dict) is False:
        return None

    return store


def vault_has_legacy(filename, store, user_id):
    if os.path.isdir(filename):
        return ("authenticatedAccounts" in store) or ("userEmail" in store)

    if filename.endswith(".sqlite"):
        # process_sqlite() either returns or raises, and an empty list means it skipped the account

        try:
            with contextlib.redirect_stderr(io.StringIO()):
                process_sqlite(filename)
        except (Exception, SystemExit):
            return False

        return True

    try:
        _, key_hash, iterations, _ = extract_json_profile_new(user_id, store)
    except (KeyError, TypeError):
        key_hash, iterations = None, None
    except Exception:
        return True

    if key_hash and iterations:
        return True

    if "authenticatedAccounts" in store:
        return True

    return all(k in store for k in ("rememberedEmail", "keyHash", "kdfIterations"))


def vault_line(unlock):
    salt = unlock.get("salt")

    if isinstance(salt, str) is False:
        raise ValueError("the salt is missing")

    # The clients trim and lowercase the salt before they derive the master key

    salt = salt.strip().lower().encode("utf-8")

    if (len(salt) == 0) or (len(salt) > 256):
        raise ValueError("the salt is %d bytes, expected 1 to 256" % len(salt))

    iterations = unlock["kdf"].get("iterations")

    if (isinstance(iterations, bool) is True) or (isinstance(iterations, int) is False):
        raise ValueError("invalid PBKDF2 iteration count %r" % (iterations,))

    if (iterations < 1) or (iterations > 0xffffffff):
        raise ValueError("invalid PBKDF2 iteration count %r" % (iterations,))

    wrapped = unlock.get("masterKeyWrappedUserKey")

    if isinstance(wrapped, str) is False:
        raise ValueError("the wrapped user key is not an EncString")

    iv, ct, mac = pin_encstring(wrapped)

    b64 = lambda x: base64.b64encode(x).decode("ascii")

    line = "%s0*%d*%s*%s*%s*%s" % (VAULT_SIGNATURE, iterations, b64(salt), b64(iv), b64(ct), b64(mac))

    return line


def vault_find(filename):
    store = vault_store(filename)

    if store is None:
        return None

    user_id = pin_get(store, "global_account_activeAccountId")

    if isinstance(user_id, str) is False:
        return None

    unlock = pin_get(store, "user_%s_masterPasswordUnlock_masterPasswordUnlockKey" % user_id)

    # A null value is what a logged out account leaves, and process_file() already reports that

    if (unlock is None) or (vault_has_legacy(filename, store, user_id) is True):
        return None

    return store, user_id, unlock


def process_file_vault(filename, legacy=False):
    # Whatever goes wrong in this lookup must not stop a run that process_file() would continue

    try:
        found = vault_find(filename)
    except (Exception, SystemExit):
        found = None

    if found is None:
        process_file(filename, legacy)

        return

    store, user_id, unlock = found

    email = pin_account_email(store, user_id)

    label = user_id if email is None else "%s (%s)" % (user_id, email)

    try:
        if isinstance(unlock, dict) is False:
            raise ValueError("it is not an object")

        kdf = unlock.get("kdf")

        if isinstance(kdf, dict) is False:
            raise ValueError("the KDF settings are missing")

        kdf_type = kdf.get("kdfType")

        if (isinstance(kdf_type, bool) is True) or (isinstance(kdf_type, int) is False):
            raise ValueError("invalid kdfType %r" % (kdf_type,))

        if is_pbkdf2(label, kdf_type) is False:
            return

        line = vault_line(unlock)
    except Exception as e:
        print("%s: the master password unlock data could not be read (%s: %s)" % (label, type(e).__name__, e), file=sys.stderr)

        return

    print(line)

    print("%s: use -m 23430" % label, file=sys.stderr)

    if legacy:
        print("--legacy has no effect on mode 23430.", file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("paths", type=str, nargs="+")
    parser.add_argument("--legacy", action="store_true", help="Used for older versions of Bitwarden (before static iteration count had been changed).")
    parser.add_argument("--pin", action="store_true", help="Extract the PIN unlock data of every account instead of the master password hash (modes 23420 to 23423).")

    args = parser.parse_args()

    if args.pin and args.legacy:
        print("--legacy has no effect with --pin, the PIN formats carry their own iteration count.", file=sys.stderr)

    for p in args.paths:
        if args.pin:
            process_file_pin(p)
        else:
            process_file_vault(p, args.legacy)
