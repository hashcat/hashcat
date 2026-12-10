#!/usr/bin/env sh

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# Every command below either decides what goes into the archive or writes it, so the first one that
# fails ends the script. A build that runs this then stops, rather than carrying on with an archive
# that is missing whatever failed to copy.

set -e

# The archive is named after the binary inside it. VERSION_TAG is what the build stamped into that
# binary, so it is asked of the Makefile instead of being written out again here, where it said 7.1.2
# whatever commit was actually built and an archive from any other commit carried the release name.
# The leading v is dropped because the archive has never had one.

VERSION_TAG=$(make -s version 2>/dev/null | tail -1)

case "$VERSION_TAG" in
  v[0-9]*) ;;
  *)
    echo "! the Makefile reported no version, so the archive cannot be named after the binary. It said: $VERSION_TAG"
    exit 1
    ;;
esac

export VERSION=${VERSION_TAG#v}

# The core library is named after the version of its interface, which is not the release version,
# so that is asked of the Makefile as well.

LIBRARY_VERSION=$(make -s library_version 2>/dev/null | tail -1)

case "$LIBRARY_VERSION" in
  [0-9]*) ;;
  *)
    echo "! the Makefile reported no library version, so the core library cannot be named. It said: $LIBRARY_VERSION"
    exit 1
    ;;
esac

export LIBRARY_LINUX=libhashcat.so.$LIBRARY_VERSION
export LIBRARY_WIN=hashcat-$LIBRARY_VERSION.dll

export IN=.
export OUT=$HOME/xy/hashcat-$VERSION

# what the archive is laid out around: a frontend per platform and the core each one shares with its
# plugins. A make that stopped early leaves some of them behind, and packing what is there produces
# an archive that looks ordinary and cannot run, so the name of the missing one is said here instead

for artifact in hashcat.bin hashcat.exe $LIBRARY_LINUX $LIBRARY_WIN; do

  if [ -f "$IN/$artifact" ]; then
    continue
  fi

  echo "! $artifact was not built. The archive is laid out around it, so nothing is packed."
  exit 1

done

# and the folders it lays beside them. cp writes its complaint to stderr and carries on, so a folder
# that was renamed in the tree left an archive missing it and said nothing that stopped the build.
# layouts became tables/layouts and that is exactly what happened.

for folder in docs charsets tables masks bridges feeds modules rules extra tunings pcfg tokensets OpenCL; do

  if [ -d "$IN/$folder" ]; then
    continue
  fi

  echo "! $folder is not in the tree, so it cannot be packed. Either it moved and this script has not been told, or the build is incomplete."
  exit 1

done

rm -rf $OUT
rm -rf $OUT.7z
rm -rf $OUT.zip
rm -rf $OUT.verify
rm -rf $OUT.ziplist

mkdir -p $OUT

mkdir -p $OUT/tools
mkdir -p $OUT/Python
mkdir -p $OUT/Rust/hashcat-sys
mkdir -p $OUT/Rust/bridges/generic_hash
mkdir -p $OUT/Rust/bridges/dynamic_hash

cp    $IN/hashcat.exe                   $OUT/
cp    $IN/hashcat.bin                   $OUT/
cp    $IN/hashcat.hcstat2               $OUT/

# the core each binary and its plugins share. On Linux it is found beside hashcat.bin and one
# directory above every plugin, on Windows it is found beside hashcat.exe, so the archive is
# unpacked and run with nothing set in the environment

cp    $IN/$LIBRARY_LINUX                $OUT/
cp    $IN/$LIBRARY_WIN                  $OUT/

# The compressors, for the Windows package only. hashcat loads these at runtime, and a Linux or macOS
# box gets them from the system, but Windows provides none of them. Without liblzma the package
# cannot read its own hashcat.hcstat2 and every mask attack fails, so it is not optional there.
#
# WIN_DLL_DIR is set by the build image, which compiles them from pinned upstream tags. A build
# outside that image simply has nothing to copy, which is the case on a developer's machine. Where
# the image did set it, a missing compressor is treated the way a missing binary is above: an archive
# that packed without one would look ordinary and fail on the first mask attack.

if [ -n "$WIN_DLL_DIR" ]; then

  for compressor in liblzma.dll zlib1.dll libzstd.dll; do

    if [ -f "$WIN_DLL_DIR/$compressor" ]; then
      continue
    fi

    echo "! $compressor was not built. The Windows package cannot read its own hashcat.hcstat2 without it, so nothing is packed."
    exit 1

  done

  cp $WIN_DLL_DIR/*.dll $OUT/

fi

cp -r $IN/docs                          $OUT/
cp -r $IN/charsets                      $OUT/
cp -r $IN/tables                        $OUT/
cp -r $IN/masks                         $OUT/
cp -r $IN/bridges                       $OUT/
cp -r $IN/feeds                         $OUT/
cp -r $IN/modules                       $OUT/
cp -r $IN/rules                         $OUT/
cp -r $IN/extra                         $OUT/
cp -r $IN/tunings                       $OUT/
cp -r $IN/tokensets                     $OUT/

# The PCFG rulesets, which are what -a 4 runs with no ruleset named. Not in the line ending passes
# below: a ruleset is one .tar.xz and converting it is corrupting it.

cp -r $IN/pcfg                          $OUT/

cp    $IN/README.md                     $OUT/
cp    $IN/example.dict                  $OUT/
cp    $IN/example[0123456789]*.hash     $OUT/
cp    $IN/example[0123456789]*.cmd      $OUT/
cp -r $IN/Python/*.py                   $OUT/Python/
cp -r $IN/Rust/hashcat-sys/src                  $OUT/Rust/hashcat-sys/
cp    $IN/Rust/hashcat-sys/Cargo.*              $OUT/Rust/hashcat-sys/
cp    $IN/Rust/hashcat-sys/build.rs             $OUT/Rust/hashcat-sys/
cp -r $IN/Rust/bridges/generic_hash/src         $OUT/Rust/bridges/generic_hash/
cp    $IN/Rust/bridges/generic_hash/Cargo.*     $OUT/Rust/bridges/generic_hash/
cp    $IN/Rust/bridges/generic_hash/build.rs    $OUT/Rust/bridges/generic_hash/
cp -r $IN/Rust/bridges/dynamic_hash/src         $OUT/Rust/bridges/dynamic_hash/
cp    $IN/Rust/bridges/dynamic_hash/Cargo.*     $OUT/Rust/bridges/dynamic_hash/
cp    $IN/Rust/bridges/dynamic_hash/build.rs    $OUT/Rust/bridges/dynamic_hash/
cp -r $IN/OpenCL                        $OUT/
cp    $IN/tools/*hashcat.pl             $OUT/tools/
cp    $IN/tools/*hashcat.py             $OUT/tools/

# since for the binary distribution we still use .bin, we need to rewrite the commands
# within the example*.sh files

for example in example[0123456789]*.sh; do

  sed 's!./hashcat !./hashcat.bin !' $IN/${example} > $OUT/${example}

done

dos2unix $OUT/tables/*.table
dos2unix $OUT/tables/layouts/*.table
dos2unix $OUT/masks/*.hcmask
dos2unix $OUT/rules/*.rule
dos2unix $OUT/rules/hybrid/*.rule
dos2unix $OUT/docs/*
dos2unix $OUT/docs/license_libs/*
dos2unix $OUT/docs/plugin-development-workshop/*
dos2unix $OUT/example*
dos2unix $OUT/tools/*
dos2unix $OUT/tunings/*

unix2dos $OUT/tables/*.table
unix2dos $OUT/tables/layouts/*.table
unix2dos $OUT/masks/*.hcmask
unix2dos $OUT/rules/*.rule
unix2dos $OUT/rules/hybrid/*.rule
unix2dos $OUT/README.md
unix2dos $OUT/docs/*
unix2dos $OUT/docs/license_libs/*
unix2dos $OUT/docs/plugin-development-workshop/*
unix2dos $OUT/example*.cmd
unix2dos $OUT/Python/*
unix2dos $OUT/OpenCL/*
unix2dos $OUT/tools/*
unix2dos $OUT/tunings/*

chmod 755 $OUT
chmod 755 $OUT/rules
chmod 644 $OUT/rules/*
chmod 755 $OUT/rules/hybrid
chmod 644 $OUT/rules/hybrid/*
chmod 644 $OUT/README.md
chmod 755 $OUT/docs
chmod 644 $OUT/docs/*
chmod 755 $OUT/docs/license_libs
chmod 644 $OUT/docs/license_libs/*
chmod 755 $OUT/docs/plugin-development-workshop
chmod 644 $OUT/docs/plugin-development-workshop/*
chmod 755 $OUT/charsets
chmod 755 $OUT/charsets/*
chmod 755 $OUT/tables
chmod 644 $OUT/tables/*
chmod 755 $OUT/tables/layouts
chmod 644 $OUT/tables/layouts/*
chmod 755 $OUT/masks
chmod 644 $OUT/masks/*
chmod 755 $OUT/bridges
chmod 644 $OUT/bridges/*
chmod 755 $OUT/bridges/subs

# bridges/subs holds what the Rust plugin builds, and the repository tracks only a .gitkeep there,
# which a glob does not match. A build without a usable Rust toolchain leaves nothing else, so the
# unmatched glob under set -e stopped the packaging here, after the whole tree had been copied. A
# missing Rust toolchain is safe to ignore at build time, per src/rust_toolchain.mk, so it is
# ignored here too.

set -- $OUT/bridges/subs/*

if [ -e "$1" ]; then
  chmod 644 "$@"
else
  echo "* bridges/subs holds no Rust plugin, so this package carries none"
fi

chmod 755 $OUT/feeds
chmod 644 $OUT/feeds/*
chmod 755 $OUT/modules
chmod 644 $OUT/modules/*
chmod 644 $OUT/example*
chmod 755 $OUT/example*.sh
chmod 755 $OUT/extra
chmod 755 $OUT/extra/tab_completion/*.sh
chmod 755 $OUT/extra/tab_completion/install
chmod 755 $OUT/Python
chmod 644 $OUT/Python/*
chmod 755 $OUT/Rust
#chmod 644 $OUT/Python/*
chmod 755 $OUT/OpenCL
chmod 644 $OUT/OpenCL/*
chmod 755 $OUT/tunings
chmod 644 $OUT/tunings/*
chmod 755 $OUT/pcfg
chmod 644 $OUT/pcfg/*
chmod 755 $OUT/tokensets
chmod 644 $OUT/tokensets/*
chmod 644 $OUT/*.exe
chmod 644 $OUT/*.dll
chmod 755 $OUT/*.bin
chmod 755 $OUT/$LIBRARY_LINUX
chmod 644 $OUT/hashcat.hcstat2
chmod 755 $OUT/tools/*hashcat.pl
chmod 755 $OUT/tools/*hashcat.py

# The options every module registers, so that unpacking the archive and running it does not mean
# loading all of them first. A start without this file opens every module before it prints anything,
# which on Windows is around 25 seconds, with nothing on the console for the first two of them.
#
# The rows come from the cache the native binary writes, and the rest is worked out from the files here
# together with the time the touch below is about to give them. That time is the only reason this can be
# written before anybody unpacks the archive, so what the cache needs is a time this script knows rather
# than a reproducible build. SOURCE_DATE_EPOCH is that time when the caller names one, and the moment of
# packing serves as well when nobody does, because the touch below puts whichever it is on every file in
# the archive. A build that names no epoch is as unreproducible as it ever was, and it carries a cache.
#
# The cache is written here, immediately before it is read, rather than taken from wherever the tree
# happens to have one. A cache older than the modules beside it describes options those modules no
# longer register, and since everything that ties the two together is rewritten below, a stale one
# would be rewritten into a cache hashcat accepts and believes. The tool checks that too, against the
# modules the cache claims to describe, so the two guards are independent.
#
# A rebuild that does not produce a file leaves the archive without a cache rather than stopping the
# packaging. Two reasons can reach us. One is this machine, a cache directory that cannot be written,
# which is no reason to refuse to pack a release. The other is a module that could not be loaded, which
# does say something about the release, and it is still not fatal here because the package is the same
# package either way: it would ship that module whether or not a cache went with it, and refusing the
# archive would hide the rest of the build behind one plugin. hashcat names the reason itself, so that
# line is left to reach the builder rather than swallowed here.
#
# The rebuild can also succeed without writing anything, when HASHCAT_MODULE_CACHE_DISABLE is set, which
# is why the file itself is what decides below and not the exit status.
#
# The cache path is named rather than assumed: an installed tree, or one given a profile directory,
# writes its cache under the user's home instead of here.

packed_caches=0

source_cache=$IN/cache/module_options.so.cache

pack_epoch=${SOURCE_DATE_EPOCH:-$(date +%s)}

# Taken out of the way first, so that a cache an earlier build left here cannot become the source for
# this one if the rebuild below fails. The rebuild writes it again, and a tree this leaves without one
# writes its own on the next start, as a tree that never had one does.
#
# Naming the cache path keeps the cache in the tree rather than under the user's home, and it is also
# what switches hashcat's own mkdir off, so the directory has to exist first. A release tree has none:
# it is not in the repository and make clean removes it.
#
# Neither of these may end the packaging. A cache this machine cannot write is not a reason to refuse
# to pack a release, which is what the paragraph above says, so the test below decides on the file
# rather than on how it came not to be there.

rm -f "$source_cache" 2>/dev/null || true

mkdir -p "$IN/cache" 2>/dev/null || true

if "$IN/hashcat.bin" --module-cache-rebuild --cache-path "$IN/cache"; then
  echo "* the module options cache was built from the modules in this tree"
else
  echo "! the module options cache could not be built, so none is packed and a first start loads every module once"
fi

if [ -f "$source_cache" ]; then

  mkdir -p $OUT/cache

  # One per kind of module file the archive carries. macOS is left out: its modules are not packed
  # here, and a cache is read only by a build whose own platform the build line names.
  #
  # The Windows cpu is named rather than inherited from this machine, because the Windows compiler the
  # Makefile uses targets x86_64 whatever this machine is, and a cache whose build line names another
  # cpu is one hashcat.exe sets aside without a word.

  for target in -:so:- windows:dll:x86_64; do

    target_os=${target%%:*}
    target_rest=${target#*:}
    target_suffix=${target_rest%%:*}
    target_cpu=${target_rest#*:}

    if [ -z "$(find $OUT/modules -maxdepth 1 -name "module_*.$target_suffix" -print -quit)" ]; then
      continue
    fi

    cpu_arg=""
    os_arg=""

    if [ "$target_cpu" != "-" ]; then
      cpu_arg="--cpu $target_cpu"
    fi

    # The native target keeps the platform the source cache already names, so a build on a system this
    # loop does not list does not have its own cache labelled as another system's.

    if [ "$target_os" != "-" ]; then
      os_arg="--os $target_os"
    fi

    target_file=$OUT/cache/module_options.$target_suffix.cache

    if python3 $IN/tools/module_cache_retarget.py --in "$source_cache" --source-modules $IN/modules --modules $OUT/modules --suffix $target_suffix $os_arg $cpu_arg --epoch $pack_epoch --out $target_file; then
      packed_caches=$((packed_caches + 1))
      continue
    fi

    echo "! the $target_suffix module options cache was not written, so a first start there loads every module"
    rm -f $target_file

  done

fi

if [ "$packed_caches" -gt 0 ]; then
  chmod 755 $OUT/cache
  chmod 644 $OUT/cache/*
else
  rm -rf $OUT/cache
  echo "* no module options cache is packed, so a first start loads every module once"
fi

# One time on every file in the archive, which 7z stores and which the cache above has already been
# told. A reproducible archive needs it to be the same time on every build, which is what
# SOURCE_DATE_EPOCH is for, and a build that names none needs the one time all the same. This comes
# after the cache above, so that the cache files and the directory holding them are given the same time
# as everything else.

find $OUT -exec touch -h -d @$pack_epoch {} +

# The cache read end to end once, by the binary beside it, on the times the touch above has just set.
# What this proves is the whole chain: the format, the identities worked out from the epoch, the order
# of the modules, and the directory it was put in. It says nothing about the Windows half: only the
# native binary runs here. What stands behind that half is that the binaries target builds both
# frontends in one make invocation, which gives them one compile time, and that a release is built
# that way.
#
# Checked on a copy, because a run inside $OUT would write a cache of its own and change the times.
# --help is used rather than --version, which no longer builds the catalog at all.

if [ "$packed_caches" -gt 0 ]; then

  # The copy is the whole tree again, a few hundred megabytes, to run one --help. A machine that cannot
  # hold it twice is not a reason to throw away a package that is already built, which is the same
  # reasoning the cache itself gets above, so setting the check up is as non-fatal as the check failing.

  verify_dir=$OUT.verify

  copied=no

  # cp keeps its stderr: a tree that cannot be copied because a file in it cannot be read is a worse
  # thing than a tree that will not fit, and the message below cannot tell them apart on its own.

  if mkdir -p "$verify_dir" && cp -a "$OUT/." "$verify_dir/"; then
    copied=yes
  fi

  if [ "$copied" = "no" ]; then
    echo "* the packed module options cache was not checked, because a second copy of the tree could not be made here"
  elif HASHCAT_OPTION_DEBUG=1 $verify_dir/hashcat.bin --help 2>&1 | grep -q "OPTION-CACHE read"; then
    echo "* the packed module options cache is read by the packed binary"
  else
    echo "! the packed module options cache is not read by the packed binary, so a first start will collect the options itself"
  fi

  # This is the copy of the tree, so it is the one removal here with anything to do and the one that can
  # realistically fail. Its complaint is kept: a copy left behind is collected as a release by the build
  # images, which move every hashcat-* directory they find beside the packages.

  rm -rf "$verify_dir" || echo "! $verify_dir could not be removed, so take it out before the packages are collected"

fi

time 7z a -t7z -m0=lzma2:d31 -mx=9 -mmt=8 -ms=on $OUT.7z $OUT

# The tree as a zip as well, asked for in #4215: winget, the Windows package manager, installs portable
# applications from zip archives only. Zip's deflate gets nowhere near lzma2 on the kernels, so this
# archive is several times the size of the 7z, and it is packed beside it, not instead of it.
#
# The cache is the one thing the zip does not carry. A zip entry holds the exact time only in an NTFS
# extra field, beside a DOS field that has two second granularity and no timezone, and the extractors
# Windows itself provides read the DOS one. A module then carries a time no cache can match, whatever
# it was built from, so hashcat scans past the file and writes its own. Packing it there would mean
# shipping a file that most unpackings cannot use.
#
# Left out of this archive rather than deleted from the tree, because deleting it changes the time on
# the directory that held it, which 7z stores for the top of the tree and which would then differ
# between two builds of the same commit. The path is named in full because the stored entries all begin
# with the version directory, so a bare name matches none of them and excludes nothing at all. The
# recursive form, -xr!cache, matches instead but takes a cache directory anywhere under the tree with
# it, and only out of this archive.

time 7z a -tzip -mx=9 -mmt=8 "-x!hashcat-$VERSION/cache" $OUT.zip $OUT

# And that the pattern did what it says, because a cache this archive carries is one hashcat cannot
# replay. The first start scans every module anyway and writes a cache holding their real times, and
# the starts after it read that one, so what a packed cache saves is exactly the first start it was
# added for. The listing is read into a file first: piped into grep, a 7z that cannot open the archive
# at all would be indistinguishable from an archive with no cache in it, and a grep that cannot read
# the listing is told apart from a grep that found nothing for the same reason. Unlike at every exit
# above, an archive exists by the time these run, so the zip they reject is removed with them. The 7z
# is a correct archive either way and stands. Each of them says why before removing anything, because a
# removal that failed would end the script on set -e and take the explanation with it.

listed=0

7z l $OUT.zip > $OUT.ziplist || listed=$?

if [ "$listed" -ne 0 ]; then
  echo "! the zip could not be listed, so it cannot be checked for a module options cache and is not packed"
  rm -f $OUT.ziplist $OUT.zip
  exit 1
fi

zip_cache=0

grep -qF "hashcat-$VERSION/cache" $OUT.ziplist || zip_cache=$?

rm -f $OUT.ziplist

if [ "$zip_cache" -eq 0 ]; then
  echo "! the zip carries a module options cache, which no Windows extractor will give a time it can match, so it is not packed"
  rm -f $OUT.zip
  exit 1
fi

if [ "$zip_cache" -ne 1 ]; then
  echo "! the zip could not be searched for a module options cache, so it is not packed"
  rm -f $OUT.zip
  exit 1
fi
