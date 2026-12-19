#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

#
# Extracts the hashes for mode 48900 from Evernote encrypted note text. It reads an Evernote
# export (.enex) or a note body (ENML or HTML) and prints one line per <en-crypt> element.
#
# Evernote writes the AES format, <en-crypt cipher="AES" length="128">. The element text is
# base64 of ENC0, a 16 byte salt, a 16 byte HMAC salt, a 16 byte IV, the AES-128-CBC ciphertext
# and a 32 byte HMAC-SHA256 over all of the bytes in front of it. Both keys come from
# PBKDF2-HMAC-SHA256 with 50000 iterations, which the blob does not store.
#
# The older RC2 format (no cipher attribute, or cipher="RC2" length="64") is not supported.
#
# Hash format: $evernote$*0*iterations*salt*hmac_salt*iv*ciphertext*hmac, the last five in hex.
#

import base64
import binascii
import html
import re
import sys

from typing import Dict, List, Optional, Tuple

SIGNATURE = "$evernote$*0*"

ITERATIONS = 50000

HEADER_LEN = 4 + 16 + 16 + 16
MAC_LEN    = 32

# what the module takes. A note can hold more, up to about 3.75 MiB.

CT_LEN_MAX = 262144

# A note body is at most 5242880 characters (EDAM_NOTE_CONTENT_LEN_MAX). An element up to twice
# that is read whole, so a refusal can name its size.

ELEMENT_LEN_MAX = (2 * 5242880) + 65536

CHUNK_LEN = 16 * 1024 * 1024

TAG_LEN_MAX = 65536

# the ENML inside an .enex is normally CDATA, but some writers escape it instead

START_RAW = re.compile(rb"<en-crypt(?=[\s>/])", re.I)
START_ESC = re.compile(rb"&lt;en-crypt(?=[\s&/])", re.I)

# XML allows > in a quoted attribute value, and so does the escaped form. An escaped form can
# quote with &quot; or, when the writer escapes only & < and >, with a literal quote.

TAG_END_RAW = re.compile(rb"(?:[^>\"']|\"[^\"]*\"|'[^']*')*>")
TAG_END_ESC = re.compile(rb"(?:&quot;(?:(?!&quot;).)*&quot;|\"[^\"]*\"|'[^']*'|(?!&gt;|&quot;|[\"']).)*&gt;", re.S)

CLOSE_RAW = re.compile(rb"</en-crypt\s{0,16}>", re.I)
CLOSE_ESC = re.compile(rb"&lt;/en-crypt\s{0,16}&gt;", re.I)

CLOSE_LEN_MAX = 40

# HTML also allows an unquoted value. A / at its end belongs to a self-closing tag.

ATTR = re.compile(r"([A-Za-z_][A-Za-z0-9_.:-]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'=<>`/]+(?:/+[^\s\"'=<>`/]+)*))")

B64_CHARS = re.compile(rb"^[A-Za-z0-9+/]*={0,2}$")


def printable(text: str) -> str:
  out = []

  for c in text:
    if (ord(c) < 0x20) or (ord(c) == 0x7f):
      out.append("\\x%02x" % ord(c))
    else:
      out.append(c)

  res = "".join(out)

  return res


def report(path: str, msg: str) -> None:
  text = "%s: %s\n" % (path, printable(msg))

  try:
    sys.stderr.write(text)
  except UnicodeEncodeError:
    sys.stderr.write(text.encode("ascii", "backslashreplace").decode("ascii"))


def parse_attrs(tag: str) -> Dict[str, str]:
  attrs = {}

  for m in ATTR.finditer(tag):
    value = m.group(4)

    if m.group(2) is not None:
      value = m.group(2)
    elif m.group(3) is not None:
      value = m.group(3)

    attrs[m.group(1).lower()] = html.unescape(value)

  return attrs


def to_line(attrs: Dict[str, str], text: bytes) -> Tuple[Optional[str], Optional[str]]:
  # the ENML DTD defaults are cipher="RC2" length="64"

  if ("cipher" in attrs) == False:
    return None, "no cipher attribute, so the older RC2 format, which is not supported"

  cipher = attrs["cipher"]
  length = attrs.get("length", "64")

  if cipher.upper() == "RC2":
    return None, "RC2 encrypted text, the older format, is not supported"

  if cipher.upper() != "AES":
    return None, "unknown cipher \"%s\"" % cipher

  if length != "128":
    return None, "AES with length \"%s\", only 128 exists" % length

  b64 = re.sub(r"\s+", "", html.unescape(text.decode("latin-1"))).encode("latin-1", "replace")

  if len(b64) == 0:
    return None, "the element is empty"

  if B64_CHARS.match(b64) is None:
    return None, "the element text is not base64"

  try:
    data = base64.b64decode(b64 + b"=" * (-len(b64) % 4), validate=True)
  except (binascii.Error, ValueError):
    return None, "the base64 does not decode"

  if data[0:4] != b"ENC0":
    return None, "the decoded text does not start with ENC0"

  ct_len = len(data) - HEADER_LEN - MAC_LEN

  if ct_len < 16:
    return None, "too short for ENC0 encrypted text"

  if (ct_len % 16) != 0:
    return None, "%d bytes of ciphertext, not whole AES blocks" % ct_len

  if ct_len > CT_LEN_MAX:
    return None, "%d bytes of ciphertext, more than the %d the mode takes" % (ct_len, CT_LEN_MAX)

  salt      = data[4:20]
  hmac_salt = data[20:36]
  iv        = data[36:52]
  ct        = data[HEADER_LEN:-MAC_LEN]
  mac       = data[-MAC_LEN:]

  line = "%s%d*%s*%s*%s*%s*%s" % (SIGNATURE, ITERATIONS, salt.hex(), hmac_salt.hex(), iv.hex(), ct.hex(), mac.hex())

  return line, None


def read_more(f, path: str) -> Optional[bytes]:
  try:
    chunk = f.read(CHUNK_LEN)
  except OSError as e:
    report(path, "cannot read: %s" % e.strerror)

    return None

  return chunk


def extract(path: str, seen: Dict[str, int]) -> Tuple[List[str], int, int]:
  # returns the new lines, the number of elements and the number of refused elements

  res = []

  found   = 0
  refused = 0

  try:
    f = open(path, "rb")
  except OSError as e:
    report(path, "cannot read: %s" % e.strerror)

    return res, 0, 1

  with f:
    buf = b""

    # the scan position in buf, and the line number at buf[line_pos]

    pos = 0

    line_no  = 1
    line_pos = 0

    eof = False

    # the next start tag of each form, searched again only when it lies behind pos or buf changed

    m_raw = None
    m_esc = None

    stale = True

    while True:
      if (stale == True) or ((m_raw is not None) and (m_raw.start() < pos)):
        m_raw = START_RAW.search(buf, pos)

      if (stale == True) or ((m_esc is not None) and (m_esc.start() < pos)):
        m_esc = START_ESC.search(buf, pos)

      stale = False

      m = m_raw

      if (m is None) or ((m_esc is not None) and (m_esc.start() < m.start())):
        m = m_esc

      # where buf has to start to complete what the scan holds, or -1 when it is complete

      keep_from = -1

      if m is None:
        if eof == True:
          break

        # keep a tail that could hold the start of a tag cut by the chunk

        keep_from = max(pos, len(buf) - 16)
      else:
        escaped = (m is m_esc)

        tag_end_re = TAG_END_ESC if escaped == True else TAG_END_RAW

        m_tag = tag_end_re.match(buf, m.end(), min(len(buf), m.end() + TAG_LEN_MAX))

        # the text is base64 and whitespace, so it ends where the next tag starts

        stop = -1

        if m_tag is not None:
          stop = buf.find(b"&lt;" if escaped == True else b"<", m_tag.end())

        if eof == False:
          if (m_tag is None) and ((len(buf) - m.end()) < TAG_LEN_MAX):
            keep_from = m.start()

          if (m_tag is not None) and (stop == -1) and ((len(buf) - m.start()) <= ELEMENT_LEN_MAX):
            keep_from = m.start()

          # the closing tag can be cut by the chunk

          if (stop != -1) and ((len(buf) - stop) < CLOSE_LEN_MAX):
            keep_from = m.start()

      if keep_from != -1:
        line_no += buf.count(b"\n", line_pos, keep_from)

        buf = buf[keep_from:]

        pos      = 0
        line_pos = 0

        chunk = read_more(f, path)

        if chunk is None:
          return res, found, refused + 1

        if len(chunk) == 0:
          eof = True

        buf += chunk

        stale = True

        continue

      start = m.start()

      line_no += buf.count(b"\n", line_pos, start)

      line_pos = start

      found += 1

      where = "line %d" % line_no

      if m_tag is None:
        report(path, "%s: an <en-crypt> start tag that does not end within %d bytes" % (where, TAG_LEN_MAX))

        refused += 1

        pos = m.end()

        continue

      tag_len = 4 if escaped == True else 1

      self_closing = (buf[m_tag.end() - tag_len - 1:m_tag.end() - tag_len] == b"/")

      m_close = None

      if (self_closing == False) and (stop != -1):
        m_close = (CLOSE_ESC if escaped == True else CLOSE_RAW).match(buf, stop)

      if (self_closing == False) and (m_close is None):
        if stop == -1:
          if (len(buf) - start) > ELEMENT_LEN_MAX:
            report(path, "%s: an <en-crypt> element longer than %d bytes, more than the mode takes" % (where, ELEMENT_LEN_MAX))
          else:
            report(path, "%s: an <en-crypt> element without its closing tag" % where)

          pos = m_tag.end()
        else:
          report(path, "%s: the <en-crypt> element text is not base64, or the closing tag is missing" % where)

          pos = stop

        refused += 1

        continue

      # the start tag without its closing > or &gt;

      tag = buf[m.start():m_tag.end() - tag_len].decode("utf-8", "replace")

      text = b""

      pos = m_tag.end()

      if self_closing == False:
        text = buf[m_tag.end():stop]

        pos = m_close.end()

      if escaped == True:
        tag = html.unescape(tag)

      attrs = parse_attrs(tag)

      line, err = to_line(attrs, text)

      if line is None:
        report(path, "%s: %s" % (where, err))

        refused += 1
      elif line in seen:
        report(path, "%s: the same encrypted text as hash %d, printed once" % (where, seen[line]))
      else:
        seen[line] = len(seen) + 1

        res.append(line)

        # the hint is what the user wrote to remember the passphrase

        if "hint" in attrs:
          report(path, "%s: hash %d has the hint \"%s\"" % (where, seen[line], attrs["hint"]))

  if found == 0:
    report(path, "no <en-crypt> element")

    refused += 1

  return res, found, refused


def main() -> int:
  if len(sys.argv) < 2:
    sys.stderr.write("usage: %s notes.enex [note.enml ...]\n" % sys.argv[0])

    return 1

  rc = 0

  # hash numbers count the lines on stdout

  seen = {}

  for path in sys.argv[1:]:
    lines, found, refused = extract(path, seen)

    for line in lines:
      sys.stdout.write("%s\n" % line)

    if refused > 0:
      rc = 1

  return rc


if __name__ == "__main__":
  sys.exit(main())
