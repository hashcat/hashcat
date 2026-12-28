#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Author: Gabriele 'matrix' Gristina
# Version: 2.1
# Date: Thu 28 Aug 2023 05:12:40 PM CEST
# License: MIT

# Extract metamask vault from browser and save to file, then you can use this tool
# reference: https://metamask.zendesk.com/hc/en-us/articles/360018766351-How-to-use-the-Vault-Decryptor-with-the-MetaMask-Vault-Data
# From version 2.0 works also for Metamask Mobile
# reference: https://github.com/3rdIteration/btcrecover/pull/346

# Update: b8vr
# Version: 2.3
# Date: Mon 15 Dec 2025 09:50
# The vault extraction routine has been updated to accomodate both persist-root and persist-KeyringController

# Update: banaanhangwagen
# Version: 3
# Date: 17 Dec 2026
# Reworked vault extraction:
# - Parse the file as real JSON and decode nested JSON strings layer by layer.
# - Fallback for malformed/truncated JSON: find the actual "vault" key and decode only that object.
# - Clearer errors for unreadable files and missing/invalid vault fields.

import json
import argparse
import base64
import re
import sys


def build_parser():
  parser = argparse.ArgumentParser(description="metamask2hashcat.py extraction tool")
  parser.add_argument('--vault', required=True, help='set metamask vault (json) file from path', type=str)
  parser.add_argument('--shortdata', help='force short data, can only be used with m26610, ', action='store_true')
  parser.add_argument('--shortdata32', help='force short data cut to 32 bytes, can only be used with m37240', action='store_true')
  return parser


def is_vault_object(obj):
  return (isinstance(obj, dict) and 'salt' in obj and 'iv' in obj
          and ('data' in obj or 'cipher' in obj))


def decode_nested_json(value, max_layers=6):
  # Repeatedly JSON-decode a value that is a JSON-encoded string.
  #
  # persist-root stores most controller state as strings containing JSON, and the
  # vault itself is a JSON string inside one of those. Returns the innermost value
  # once it stops being a JSON container string.
  cur = value
  for _ in range(max_layers):
    if not isinstance(cur, str):
      return cur
    s = cur.strip()
    if not s or s[0] not in '{[':
      return cur
    try:
      cur = json.loads(s)
    except ValueError:
      return cur
  return cur


def find_vault_in(obj, depth=0, max_depth=16):
  # Walk a decoded JSON structure, decoding nested JSON strings, for a vault.
  if depth > max_depth:
    return None

  if isinstance(obj, dict):
    # Prefer an actual "vault" key so an unrelated object shaped like a vault
    # elsewhere in the state cannot win the search.
    for key, val in obj.items():
      if isinstance(key, str) and key.lower() == 'vault':
        candidate = decode_nested_json(val)
        found = find_vault_in(candidate, depth + 1, max_depth)
        if found is not None:
          return found

    if is_vault_object(obj):
      return obj

    for val in obj.values():
      found = find_vault_in(val, depth + 1, max_depth)
      if found is not None:
        return found

  elif isinstance(obj, list):
    for val in obj:
      found = find_vault_in(val, depth + 1, max_depth)
      if found is not None:
        return found

  elif isinstance(obj, str):
    s = obj.strip()
    if s[:1] in ('{', '['):
      try:
        parsed = json.loads(s)
      except ValueError:
        return None
      return find_vault_in(parsed, depth + 1, max_depth)

  return None


_VAULT_KEY_RE = re.compile(r'\\*"vault\\*"\s*:\s*', re.IGNORECASE)


def extract_vault_relaxed(text):
  # Fallback for files that are not valid JSON as a whole.
  #
  # Finds an actual "vault" key followed by a colon (so string values such as the
  # token symbol "VAULT" are ignored) and decodes only the candidate object,
  # rather than stripping every backslash from the entire file.
  decoder = json.JSONDecoder()
  for match in _VAULT_KEY_RE.finditer(text):
    rest = text[match.end():].lstrip()
    if rest.startswith('{'):
      try:
        obj, _ = decoder.raw_decode(rest)
        if is_vault_object(obj):
          return obj
      except ValueError:
        pass

    chunk = text[match.start():].replace('\\', '')
    start = chunk.find('{')
    if start == -1:
      continue

    depth = 0
    in_string = False
    escaped = False
    for i in range(start, len(chunk)):
      ch = chunk[i]
      if in_string:
        if escaped:
          escaped = False
        elif ch == '\\':
          escaped = True
        elif ch == '"':
          in_string = False
      else:
        if ch == '"':
          in_string = True
        elif ch == '{':
          depth += 1
        elif ch == '}':
          depth -= 1
          if depth == 0:
            try:
              obj = json.loads(chunk[start:i + 1])
              if is_vault_object(obj):
                return obj
            except ValueError:
              pass
            break
  return None


def load_vault(file):
  with open(file, 'rb') as fh:
    text = fh.read().decode('utf-8', 'ignore')

  try:
    root = json.loads(text)
  except ValueError:
    vault = extract_vault_relaxed(text)
    if vault is None:
      raise ValueError("file is not valid JSON and no vault could be extracted")
    return vault

  vault = find_vault_in(root)
  if vault is None:
    vault = extract_vault_relaxed(text)
  if vault is None:
    raise ValueError("no vault object found in JSON file")
  return vault


def get_iterations(vault, default):
  try:
    return int(vault['keyMetadata']['params']['iterations'])
  except (KeyError, TypeError, ValueError):
    return default


def metamask_parser(file, shortdata, shortdata32=False):
  try:
    j = load_vault(file)

    lib = j.get('lib')
    isMobile = lib == 'original' or (isinstance(lib, (str, dict, list)) and 'original' in lib)

    if isMobile is False:
      if 'data' not in j:
        raise ValueError("vault has no 'data' field and is not a mobile vault")

      iter_count = get_iterations(j, 10_000)

      if((len(j['data']) > 3000) or shortdata or shortdata32):
        data_bin = base64.b64decode(j['data'])
        # TODO limit data to 16 bytes, we only check the first block of data, so we don't need more data.
        #  The use of smaller buffers should speedup the attack.
        #  Still the pbkdf 10k iter will be taking the most time by far probably.

        # m26610 checks both blocks of the vault and needs 64 bytes, m37240 checks the 32 byte
        # prefix and needs only those. Both are re-encoded from the bytes rather than cut out of
        # the base64 string, which would leave a last character that carries bits of the byte
        # after the cut.
        vault_len = 32 if shortdata32 else 64

        j['data'] = base64.b64encode(data_bin[0:vault_len]).decode("ascii")

        if iter_count != 10000:
          print('$metamask-short$rounds=' + str(iter_count) + '$' + j['salt'] + '$' + j['iv'] + '$' + j['data'])
        else:
          print('$metamask-short$' + j['salt'] + '$' + j['iv'] + '$' + j['data'])
      else:
        if iter_count != 10000:
          print('$metamask$rounds=' + str(iter_count) + '$' + j['salt'] + '$' + j['iv'] + '$' + j['data'])
        else:
          print('$metamask$' + j['salt'] + '$' + j['iv'] + '$' + j['data'])

    else:
      if 'cipher' not in j:
        raise ValueError("mobile vault has no 'cipher' field")

      iter_count = get_iterations(j, 5_000)

      # extract first 32 bytes of ciphertext for enhanced resistance to false-positives
      cipher_bin = base64.b64decode(j['cipher'])
      j['cipher'] = base64.b64encode(cipher_bin[:32]).decode("ascii")

      if iter_count != 5000:
        print('$metamaskMobile$rounds=' + str(iter_count) + '$' + j['salt'] + '$' + j['iv'] + '$' + j['cipher'])
      else:
        print('$metamaskMobile$' + j['salt'] + '$' + j['iv'] + '$' + j['cipher'])

  except OSError as e:
    print("! Cannot read vault file: " + str(e), file=sys.stderr)
    exit(1)

  except ValueError as e:
    if str(e):
      print("! " + str(e), file=sys.stderr)
    build_parser().print_help()
    exit(1)

  exit(0)


if __name__ == "__main__":
  parser = build_parser()
  args = parser.parse_args()

  if args.vault:
      metamask_parser(args.vault, args.shortdata, args.shortdata32)
  else:
      parser.print_help()
      exit(1)
