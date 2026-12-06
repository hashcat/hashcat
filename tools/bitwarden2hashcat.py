#!/usr/bin/env python3
"""Utility to extract Bitwarden hash for hashcat from Google Chrome / Firefox / Desktop local data"""

#
# Script to extract the hash for use with hashcat mode 23400.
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("paths", type=str, nargs="+")
    parser.add_argument("--legacy", action="store_true", help="Used for older versions of Bitwarden (before static iteration count had been changed).")

    args = parser.parse_args()

    for p in args.paths:
        process_file(p, args.legacy)
