# GPU-decoded compressed wordlists (.hcwl)

A `.hcwl` container is a wordlist compiled into a front-coded, block-structured form that hashcat decodes
on the GPU. In a fast-hash straight-dictionary run with no or few amplifiers, the single host thread that
reads and feeds candidate words is the bottleneck; a `.hcwl` container moves that per-word work onto the
device, so the host only ships compressed bytes and the attack runs several times faster.

```
hashcat -m 1000 -a 0 hashes.txt wordlist.hcwl
```

Pass a container where you would pass a plaintext wordlist. hashcat recognizes it by the `.hcwl` extension
and the `HCWL` file magic and loads it through a feed plugin. It carries the exact same candidates in the
same order as the source list, so `--skip`, `--limit`, `--restore`, rules (`-r`), and a multi-GPU split
all work unchanged -- they are positions and amplifiers over the container's word count.

## When it helps

The win is the low-amplification fast-hash case: `-a 0` with no rules or a small rule set, against a fast
hash (NTLM, MD5, SHA-1, and similar). There the host word producer, not the GPU, sets the speed. With
heavy amplification (a large rule set, a long mask) the GPU is already saturated by the amplifier and a
container runs at the plaintext-wordlist speed -- it neither helps nor hurts.

## Building a container

Containers are produced offline by the `hcwl` tool. It is C rather than a `tools/*.py` script so it can
stream multi-billion-word, tens-of-GB corpora:

```
gcc -O3 -o hcwl tools/hcwl.c
./hcwl build  wordlist.txt wordlist.hcwl    # compile a container
./hcwl verify wordlist.txt wordlist.hcwl    # re-stream the input and assert every word round-trips
./hcwl dump   wordlist.hcwl [N]             # decode and print the first N words, self-check the count
```

`build` streams the input in file order and preserves it, which keeps time-to-first-crack priority on a
popularity-ordered list; front-coding still compresses locally. Sorting the input first (`LC_ALL=C sort`)
front-codes about 20% smaller if order does not matter.

The compiler extracts each candidate the way hashcat's wordlist reader does: it strips a trailing CR (so
Windows CRLF lists produce the same words), strips a leading UTF-8 byte-order mark, decodes `$HEX[...]`, and
keeps empty lines -- so a container carries the same candidates, in the same positions, as the source list.
The one deviation is the 255-byte word cap noted below.

`HCWL_K=<n>` (default 32) sets the words per block, which is the unit of GPU parallelism and the
restore/seek granularity. The default is a balanced size: it is the largest block the coalesced (fast)
decode kernel accepts, so every non-fused mode gets that decoder rather than the slow strided one, and the
fused path (see below) still runs at about 80% of its large-block peak. A run cracking only a fused mode
(NTLM with `-O`, a multi-hash recipe) can rebuild at `HCWL_K=256` for the remaining ~20% -- the fused
kernels prefer large blocks and are not bound by the decode kernel's 32-word limit. A larger block also
makes the container file smaller; it does not change device memory, which is staged one batch at a time.

Words longer than 255 bytes cannot be stored (the format's per-word suffix length is a single byte) and are
dropped with a warning at build time -- a container misses the rare over-length line that a plaintext
wordlist would still try.

## Device paths

A `.hcwl` run picks one of three paths automatically. They produce identical results and differ only in
speed:

- **Fused** -- the hash kernel decodes the container and hashes each candidate in one launch, with no
  intermediate candidate buffer. The fastest path, on CUDA, HIP, and OpenCL. It applies to the straight
  attack of the modes that ship a fused kernel: the recipe engine (mode 4000, when the session cracks more
  than one hash) and NTLM (mode 1000, with `-O`). A run that does not meet those conditions -- another mode,
  the Metal backend, a single-hash recipe, or NTLM without `-O` -- automatically uses the decode path below,
  which still GPU-decodes the container; it just hashes from a candidate buffer rather than inline. Build
  containers at `HCWL_K=256` for a fused-only workflow (see above) to squeeze out the last of the fused speed.
- **Coalesced / strided decode** -- a device kernel decodes the container into candidates that the normal
  hash kernel then consumes. Used for other modes, other backends, or wherever fusion does not apply.

## Limitations

- Fusion runs on CUDA, HIP, and OpenCL; Metal uses the decode path.
- `--brain-client` falls back to the host feed: the brain deduplicates candidates host-side, which the
  device decode cannot provide. The session still cracks correctly, without the device-decode speedup.
- A base rule (`-j`) other than the identity falls back to the host feed, because the base rule is applied
  host-side before the device sees the candidate.
- The device speedup applies to the straight attack (`-a 0`) only. A container still works in other attack
  modes, but it is decoded on the host there, at plaintext-wordlist speed.
- `$HEX[...]` lines are decoded when the container is compiled, so a container matches a plaintext wordlist
  that uses them. Encoding conversion (`--encoding-from` and `--encoding-to` set to differ) is refused with
  an error rather than silently ignored, because a container holds final candidate bytes and cannot
  reproduce the conversion -- convert the source wordlist first, then compile.
- A container is untrusted input. hashcat validates its structure on load and the device decoders bound
  every read and write against a crafted file, but treat a container from an untrusted source as you would
  any downloaded wordlist.
