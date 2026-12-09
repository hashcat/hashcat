#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Writes the module options cache of one platform from the cache of another.
#
# The rows a module registers are the same whatever it was built for, so the cache a native build
# writes already holds everything a cross-built package needs. What differs is the name of each module
# file, its size, the time it carries, and the platform named in the build line. Those are rewritten
# here and the rows are copied across untouched.
#
# The times are the reason this is possible at all. A package gives every file the same modification
# time, which is SOURCE_DATE_EPOCH when the build names one and the moment of packing otherwise, so
# what a module will look like on the machine that unpacks it is known while the package is being
# built. Windows counts that time in 100 nanosecond ticks from 1601 and the unix platforms count
# seconds from 1970, which is the one conversion below.

import argparse
import os
import sys

# the first line of the file, which says what it is and which layout it uses
MAGIC = "hashcat module options cache"
FORMAT = 1

# 1601-01-01 to 1970-01-01 in seconds, the offset between a Windows FILETIME and a unix time
FILETIME_EPOCH_DELTA = 11644473600


def die(message: str) -> None:
  sys.stderr.write("module_cache_retarget: %s\n" % message)
  sys.exit(1)


# What hashcat will read back from a file that carries whole_seconds and no fraction, in the form the
# cache of that platform records. Every other platform hashcat builds for reads a unix time.

def identity_time(whole_seconds: int, target_os: str) -> tuple:
  if target_os == "windows":
    ticks = (whole_seconds + FILETIME_EPOCH_DELTA) * 10000000

    identity = (ticks // 10000000, (ticks % 10000000) * 100)

    return identity

  identity = (whole_seconds, 0)

  return identity


# A string field is written as = followed by the text, with anything outside printable ascii escaped,
# and a field of - is a string that was not there. A module file name needs no escape, so one that
# carries an escape is not a name this tool should be rewriting.

def field_text(field: str, what: str) -> str:
  if field.startswith("=") == False:
    die("%s is %s rather than a string" % (what, field))

  text = field[1:]

  if "\\" in text:
    die("%s holds an escape, which a module file name does not" % what)

  return text


# The hash-mode a module file name holds, or -1 for a name that is not one. hashcat builds the name it
# expects for a mode and compares the whole of it, suffix included, so this does the same: anything else
# is a file its scan passes over, and a cache describing it would not match what the scan finds.

def mode_of(base: str, suffix: str) -> int:
  tail = ".%s" % suffix

  if base.endswith(tail) == False:
    return -1

  stem = base[:len(base) - len(tail)]

  if stem.startswith("module_") == False:
    return -1

  digits = stem[len("module_"):]

  if len(digits) != 5:
    return -1

  # str.isdigit () would do here but it accepts other scripts' digits, which int () then maps onto a
  # mode that is already taken. Stripping the ten characters hashcat writes leaves nothing only for a
  # name made of those, and it asks nothing of the Python the build image happens to carry.

  if digits.strip("0123456789") != "":
    return -1

  mode = int(digits)

  # The name rebuilt and compared whole, which is what module_file_mode () does with the name it
  # expects. A file this does not reproduce is one the scan passes over.

  if base != ("module_%05d%s" % (mode, tail)):
    return -1

  return mode


def main() -> None:
  parser = argparse.ArgumentParser(description="write one platform's module options cache from another's")

  parser.add_argument("--in", dest="source", required=True, help="the cache to read, as a native build wrote it")
  parser.add_argument("--source-modules", dest="source_modules", required=True, help="the directory the cache being read describes, so that a cache left behind by an earlier build is refused rather than rewritten")
  parser.add_argument("--modules", required=True, help="the directory holding the modules to describe")
  parser.add_argument("--suffix", required=True, help="the module file suffix of the target, dll or so")
  parser.add_argument("--os", dest="target_os", default=None, help="the target's name in the build line, windows or linux. Left out, the one the source names is kept, which is what the target of the same kind as the source wants")
  parser.add_argument("--cpu", dest="target_cpu", default=None, help="the target's cpu in the build line, x86_64 or arm64. Left out, the one the source names is kept, which is what a package holding one architecture wants")
  parser.add_argument("--epoch", type=int, required=True, help="the time every packaged file carries, which the caller is about to stamp on them")
  parser.add_argument("--out", required=True, help="the cache to write")

  args = parser.parse_args()

  # hashcat names the file module_options.<suffix>.cache, so the suffix the source describes is in its
  # own name. The source and the target can be the same kind, which is how the unix cache is written.

  source_name = os.path.basename(args.source)

  if (source_name.startswith("module_options.") == False) or (source_name.endswith(".cache") == False):
    die("%s is not named the way hashcat names a module options cache" % args.source)

  source_suffix = source_name[len("module_options."):len(source_name) - len(".cache")]

  if source_suffix == "":
    die("%s names no module kind" % args.source)

  with open(args.source, "r", encoding="utf-8", newline="") as fp:
    lines = fp.read().split("\n")

  if len(lines) < 2:
    die("%s is too short to be a cache" % args.source)

  head = lines[0].split("\t")

  if (len(head) != 2) or (head[0] != MAGIC):
    die("%s does not start with the cache marker" % args.source)

  if head[1] != str(FORMAT):
    die("%s is layout %s and this tool writes layout %d, so it would write a file hashcat refuses" % (args.source, head[1], FORMAT))

  build = lines[1].split("\t")

  # build, version, comptime, abi, context size, interface minimum, pointer size, os-cpu
  if (len(build) != 8) or (build[0] != "build"):
    die("%s has no build line where one belongs" % args.source)

  source_os = build[7].split("-", 1)[0]
  source_cpu = build[7].split("-", 1)[1] if ("-" in build[7]) else ""

  if source_cpu == "":
    die("%s names no cpu in its build line" % args.source)

  # The identity check below reads times the way every platform but Windows records them, seconds and
  # nanoseconds from 1970. A cache hashcat.exe wrote holds 100 nanosecond ticks from 1601 instead, and
  # comparing those against a stat here would be meaningless, so such a cache is not an input.

  if source_os == "windows":
    die("%s was written by a Windows build, and this tool reads a cache a unix build wrote" % args.source)

  if args.target_cpu is None:
    target_cpu = source_cpu
  else:
    target_cpu = args.target_cpu

  if args.target_os is None:
    target_os = source_os
  else:
    target_os = args.target_os

  build[7] = "%s-%s" % (target_os, target_cpu)

  # Every module block of the source, kept by hash-mode, with its row lines exactly as they were read.

  rows_of = {}
  order = []
  ended = False

  i = 2

  while i < len(lines):
    line = lines[i]

    if line == "":
      i += 1
      continue

    field = line.split("\t")

    # the trailer, which says how many modules the file described

    if field[0] == "end":
      if (len(field) != 2) or (field[1] != str(len(order))):
        die("%s ends saying it holds %s modules and it holds %d" % (args.source, field[1] if len(field) > 1 else "?", len(order)))

      ended = True

      break

    if field[0] != "module":
      die("%s has a %s line where a module belongs" % (args.source, field[0]))

    if len(field) != 6:
      die("%s has a module line of %d fields rather than 6" % (args.source, len(field)))

    base = field_text(field[1], "a module name")

    mode = mode_of(base, source_suffix)

    if mode < 0:
      die("%s describes %s, which is not a name hashcat's own scan would have produced" % (args.source, base))

    count = int(field[5])

    body = lines[i + 1:i + 1 + count]

    if len(body) != count:
      die("%s ends inside the rows of module %d" % (args.source, mode))

    for row in body:
      if row.startswith("row\t") == False:
        die("%s has a line that is not a row among the rows of module %d" % (args.source, mode))

    # The rows are only as current as the module they were read from. Everything that ties them to a
    # module file, the name and the size and the time, is written fresh below, so a cache left behind by
    # an earlier build would be rewritten into one hashcat accepts and told to describe modules it
    # never saw. Checking the source's own identity against the source's own files is what makes that
    # impossible: it is the one comparison this tool does not get to regenerate.

    recorded = (int(field[2]), int(field[3]), int(field[4]))

    path = os.path.join(args.source_modules, base)

    if os.path.isfile(path) == False:
      die("%s describes %s and there is no such file in %s" % (args.source, base, args.source_modules))

    stat = os.stat(path)

    present = (stat.st_size, stat.st_mtime_ns // 1000000000, stat.st_mtime_ns % 1000000000)

    if recorded != present:
      die("%s describes %s as %s and the file is %s, so the cache is older than the modules. Build it again before packing." % (args.source, base, recorded, present))

    rows_of[mode] = body
    order.append(mode)

    i += 1 + count

  # A file cut short describes modules that may not all be there, and a cache written from it would
  # claim to be complete.

  if ended == False:
    die("%s has no end line, so it was not written all the way through" % args.source)

  # The targets, which are what the new cache has to describe, in the order hashcat reads them.

  if os.path.isdir(args.modules) == False:
    die("%s is not a directory" % args.modules)

  targets = []

  for name in os.listdir(args.modules):
    if mode_of(name, args.suffix) < 0:
      continue

    targets.append(name)

  if len(targets) == 0:
    die("%s holds no module file named the way hashcat expects" % args.modules)

  targets.sort(key=lambda name: mode_of(name, args.suffix))

  mtime_sec, mtime_nsec = identity_time(args.epoch, target_os)

  out = []

  out.append("\t".join(head))
  out.append("\t".join(build))

  described = 0
  skipped = []

  for name in targets:
    mode = mode_of(name, args.suffix)

    # A mode the source cache leaves out is one hashcat's own scan left out, because that cache was
    # written by the scan and is only written when every module it did load loaded cleanly. The scan
    # passes over a mode whose number is an alias of another, and a build tree can still hold the file
    # from before the rename. Describing it would make this cache name a module hashcat never counts,
    # and the count it checks would then disagree and the whole file be refused.

    if (mode in rows_of) == False:
      skipped.append(name)

      continue

    size = os.path.getsize(os.path.join(args.modules, name))

    out.append("module\t=%s\t%d\t%d\t%d\t%d" % (name, size, mtime_sec, mtime_nsec, len(rows_of[mode])))
    out.extend(rows_of[mode])

    described += 1

  out.append("end\t%d" % described)
  out.append("")

  with open(args.out, "w", encoding="utf-8", newline="") as fp:
    fp.write("\n".join(out))

  if len(skipped) > 0:
    sys.stderr.write("module_cache_retarget: passed over %d file(s) the source cache does not describe, as hashcat's scan does: %s\n" % (len(skipped), ", ".join(skipped[:4])))

  sys.stderr.write("module_cache_retarget: wrote %s, %d modules of the %d the source described\n" % (args.out, described, len(order)))


if __name__ == "__main__":
  main()
