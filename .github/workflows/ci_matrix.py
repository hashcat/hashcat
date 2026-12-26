#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

## Works out what .github/workflows/test.yml and fuzz.yml run, as a job matrix.
##
##   ci_matrix.py test|fuzz pr <base>       the modes a pull request touches
##   ci_matrix.py test|fuzz all             every mode, sharded
##   ci_matrix.py test|fuzz list "<modes>"  the modes named, for a manual run
##
## Writes run=, matrix= and summary= lines for $GITHUB_OUTPUT. A mode lands in
## the shard its number hashes to, so a mode keeps its shard, and with it its
## fuzz corpus, when modes are added or removed elsewhere. Not mode % SHARDS,
## because most modes are a multiple of 100 and four shards would get them all.

import json
import math
import os
import re
import subprocess
import sys
import zlib
from statistics import median

# Edge checks cover both kernel families and five vector widths. The 96 edge shards plus
# 48 shards for each ordinary kind and 16 container shards fit GitHub's 256-job matrix limit.
SHARDS = {"test": 48, "edge": 96, "fuzz": 16, "container": 16}

# Target an hour per test job, including setup and 20 percent variation in measured mode times.
TEST_SHARD_SECONDS = 3600
TEST_SETUP_SECONDS = 300

# A pull request is bounded by this many modes. Past it the rest is left to the
# weekly run, and the summary says which were left out.

PR_MODE_CAP = {"test": 30, "fuzz": 20}

# A shared-code test change runs the -M set, 24 representative modes (test.py handles the container
# families now, so they go through the normal per-mode path). Run in one job it is ~17 minutes, so
# split it into shards balanced by a rough per-mode cost: the container and slow-KDF modes dominate,
# 14600 most of all because it loops ~72 LUKS files. Anything unlisted costs 1.

MINIMAL_MODES  = [0, 100, 110, 400, 500, 2600, 3000, 3200, 6211, 11600, 13711, 14200, 14511,
                  14600, 14900, 15400, 15700, 20510, 22000, 29511, 33000, 33500, 34100, 46700]
MINIMAL_WEIGHT = {14600: 12, 13711: 6, 3200: 4, 34100: 3, 29511: 3, 6211: 2, 14511: 2, 400: 2, 500: 2}
MINIMAL_SHARDS = 6

# The modes of that set without an optimized kernel run with the pure one, in shards of their own.

MINIMAL_PURE_SHARDS = 2


def minimal_shards(modes, n):
    """Longest-processing-time bin-packing of modes, taken from MINIMAL_MODES, into n shards balanced by
    MINIMAL_WEIGHT, so the one heavy mode (14600) lands alone rather than stretching a shard it shares."""
    bins = [[] for _ in range(n)]
    load = [0] * n

    for mode in sorted(modes, key=lambda m: MINIMAL_WEIGHT.get(m, 1), reverse=True):
        i = load.index(min(load))
        bins[i].append(mode)
        load[i] += MINIMAL_WEIGHT.get(mode, 1)

    return [sorted(b) for b in bins if b]


# How a PR spreads its impacted test modes across shards. A host-engine mode hashes on the CPU
# (ATTACK_EXEC_OUTSIDE_KERNEL: the container, wallet and document families), which dominates the time
# on a GPU-less runner, and the heavier MINIMAL_WEIGHT kernels (bcrypt, scrypt, LUKS, argon) cost
# almost as much. Two of those landing in one shard is what overran the 90 minute PR timeout, so each
# heavy mode gets a shard to itself while the light ones bundle, this many at a time, to still share a
# build. The shard a mode lands in is not stable here, unlike the crc32 placement entries () uses, but
# a test shard carries no per-shard state that needs to be, so balancing wins.
PR_LIGHT_PER_SHARD = 8

_HOST_ENGINE = {}


def host_engine(mode):
    # True when the module hashes on the host rather than in the kernel, read off the module source the
    # way tools/test.py does. Cached, since a PR asks about several.
    if mode not in _HOST_ENGINE:
        try:
            with open("src/modules/module_%05d.c" % mode, "rb") as fh:
                _HOST_ENGINE[mode] = b"ATTACK_EXEC_OUTSIDE_KERNEL" in fh.read()
        except OSError:
            _HOST_ENGINE[mode] = False

    return _HOST_ENGINE[mode]


# test.py skips a mode whose test module declares no optimized kernel, unless it is run with -P. The
# declaration is read as text, because the plan job has none of the packages the test modules import.
NO_OPTIMIZED_KERNEL = re.compile(r"^\s*['\"]optimized['\"]\s*:\s*None\b", re.M)


def pure_only(mode):
    # True when the test module declares a pure kernel and no optimized one.
    try:
        with open("tools/test_modules/m%05d.py" % mode, encoding="utf-8") as fh:
            return NO_OPTIMIZED_KERNEL.search(fh.read()) is not None
    except OSError:
        return False


def mode_weight(mode):
    # Cost estimate for balancing shards. A host-engine mode runs its KDF on the CPU and dominates on a
    # GPU-less runner; the MINIMAL_WEIGHT entries carry the known slow kernels (bcrypt, scrypt, LUKS,
    # argon) at their measured weight. Everything else is light.
    if mode in MINIMAL_WEIGHT:
        return MINIMAL_WEIGHT[mode]

    return 6 if host_engine(mode) else 1


def is_heavy(mode):
    # Slow enough that two of them in one PR shard risk the 90 minute timeout.
    return mode_weight(mode) >= 3


def pr_test_shards(modes):
    """Spread a PR's impacted test modes so no shard runs two heavy modes. Each heavy mode gets a shard
    of its own; the light ones are chunked, so the fast modes still amortize one build across a shard."""
    heavy = sorted(m for m in modes if is_heavy(m))
    light = sorted(m for m in modes if not is_heavy(m))

    shards = [[m] for m in heavy]

    for i in range(0, len(light), PR_LIGHT_PER_SHARD):
        shards.append(light[i:i + PR_LIGHT_PER_SHARD])

    return shards


def balance_shards(modes, n):
    """Longest-processing-time bin-packing of modes into n shards by mode_weight, so the heavy modes
    spread across the shards instead of piling into whichever one crc32 happened to draw them to. For
    the weekly all-mode test run, which must bundle (far more modes than shards) and keeps no per-shard
    state that a stable hash placement would protect."""
    bins = [[] for _ in range(n)]
    load = [0] * n

    for mode in sorted(modes, key=lambda m: (mode_weight(m), m), reverse=True):
        i = load.index(min(load))
        bins[i].append(mode)
        load[i] += mode_weight(mode)

    return [sorted(b) for b in bins if b]


def test_matrix(groups, kinds):
    # One matrix entry per shard and kind: optimized, pure, Python bridge or edge tests.
    # The kinds are separate parallel jobs rather than passes in one,
    # so running several does not add their times in a single shard. The shard number is only a label
    # here (unlike fuzz, which keys its corpus off it); the kind is appended to the name so the jobs
    # of a shard are told apart in the run list.
    return [{"name": "shard-%d-%s" % (i, kind), "shard": i, "kind": kind,
             "modes": " ".join(str(m) for m in group)}
            for kind in kinds
            for i, group in enumerate(groups)]


def timed_test_groups(modes, timings, limit, lower=None):
    # Balance measured costs and conservative estimates for untimed modes within the job budget.
    # lower holds the time a failed or cut off run took, which a mode is never planned below.
    if not modes:
        return []
    if not timings:
        return balance_shards(modes, limit)

    lower = lower or {}
    unit_seconds = max(60, math.ceil(median(seconds / mode_weight(mode)
                                           for mode, seconds in timings.items())))
    costs = {mode: math.ceil(max(timings.get(mode, unit_seconds * mode_weight(mode)), lower.get(mode, 0)) * 1.2)
             for mode in modes}
    budget = TEST_SHARD_SECONDS - TEST_SETUP_SECONDS
    count = min(limit, len(modes), max(1, math.ceil(sum(costs.values()) / budget)))
    groups = [[] for _ in range(count)]
    loads = [0] * count

    for mode in sorted(modes, key=lambda mode: (costs[mode], mode), reverse=True):
        shard = min(range(count), key=lambda i: (loads[i], i))
        groups[shard].append(mode)
        loads[shard] += costs[mode]

    return [sorted(group) for group in groups if group]


def ci_timings(modes, reduced=False, lower=False):
    # Missing reduced measurements retain the saved normal cost. With lower, the same is read from
    # the lower bounds that failed or cut off runs saved.
    path = os.path.join(os.path.dirname(__file__), "ci_timings.json")
    if not os.path.isfile(path):
        return {}
    with open(path) as source:
        data = json.load(source)
    if lower:
        data = data.get("lower", {})
    timings = {}
    for mode in modes:
        seconds = dict(data.get("normal", {}).get(str(mode), {}))
        if reduced:
            seconds.update(data.get("reduced", {}).get(str(mode), {}))
        for kind, value in seconds.items():
            timings.setdefault(kind, {})[mode] = value
    return timings


def kernel_test_matrix(modes, kinds, reduced=False):
    # Balance each test kind independently using its normal or reduced mode timings.
    timings = ci_timings(modes, reduced)
    lower = ci_timings(modes, reduced, lower=True)
    matrix = []
    for kind in kinds:
        limit = SHARDS["edge" if kind == "edge" else "test"]
        groups = timed_test_groups(modes, timings.get(kind, {}), limit, lower.get(kind, {}))
        matrix += test_matrix(groups, [kind])
    return matrix


def test_modes(option):
    # Ask test.py for mode lists that cannot be inferred from the files on disk.
    out = subprocess.run([sys.executable, "tools/test.py", option],
                         stdout=subprocess.PIPE, check=True).stdout.decode()

    return {int(m) for m in out.split()}


def container_matrix(groups):
    # The container kind is its own pool (container_modes), not the kernel pool, and runs once rather
    # than per kernel kind, since cracking a container file is not an optimized/pure/bridge choice.
    return [{"name": "container-%d" % i, "shard": i, "kind": "container",
             "modes": " ".join(str(m) for m in group)}
            for i, group in enumerate(groups)]

# A PR that touches shared code, but no mode of its own, still gets a run:
# test.py -M for the kernels, and the starting set of parser targets for fuzz.
# That starting set is FUZZ_MODES in tools/fuzz/build.sh, where the reason for
# each mode is written down, and it is read from there so the two cannot drift.

def fuzz_default_modes():
    with open("tools/fuzz/build.sh") as fh:
        m = re.search(r'^FUZZ_MODES=\$\{FUZZ_MODES:-"([0-9 ]+)"\}', fh.read(), re.M)

    if m is None:
        sys.exit("ci_matrix.py: no FUZZ_MODES default found in tools/fuzz/build.sh")

    return [int(x) for x in m.group(1).split()]


FUZZ_DEFAULT_MODES = fuzz_default_modes()

# The host files the fuzz targets link, which is the CORE list in
# tools/fuzz/build.sh, plus what builds and drives them.

FUZZ_SHARED = re.compile(r"^(src/(rp|rp_cpu|parser|memory|convert|shared|paw64|timer|bitops|cpu_crc32|"
                         r"recipe|mpsp|"
                         r"keyboard_layout|ext_lzma|ext_zlib|dynloader|folder|path|plugin_abi|status_rc|emu_[a-z0-9_]+)\.c"
                         r"|include/.*|tools/fuzz/.*|tools/asan/hashconfig\.[ch]"
                         r"|\.github/workflows/(fuzz\.yml|fuzz_report\.py|ci_matrix\.py))$")

# Everything test.py builds on or runs through that does not belong to one mode.

TEST_SHARED = re.compile(r"^(OpenCL/.*|src/.*|include/.*|deps/.*|Makefile|tools/test\.py"
                         r"|tools/test_module_runner\.py|tools/test_iterations\.py|tools/test_modules/lib/.*"
                         r"|tools/install_modules\.sh|tools/requirements\.txt"
                         r"|\.github/workflows/(test\.yml|ci_matrix\.py))$")

MODE_OF = {
    "test": [re.compile(r"^src/modules/module_(\d{5})\.c$"),
             re.compile(r"^OpenCL/m(\d{5})[-_.]"),
             re.compile(r"^tools/test_modules/m(\d{5})\.(pm|py)$")],
    "fuzz": [re.compile(r"^src/modules/module_(\d{5})\.c$")],
}


def modes_on_disk(kind):
    modes = set()

    for name in os.listdir("src/modules"):
        m = re.fullmatch(r"module_(\d{5})\.c", name)

        if m:
            modes.add(int(m.group(1)))

    if kind == "test":
        modes -= test_modes("--list-hardware-modes")

    if kind == "test":
        tested = set()

        for name in os.listdir("tools/test_modules"):
            m = re.fullmatch(r"m(\d{5})\.(pm|py)", name)

            if m:
                tested.add(int(m.group(1)))

        modes &= tested

    return modes


def changed_files(base):
    out = subprocess.run(["git", "diff", "--name-only", f"{base}...HEAD"],
                         check=True, capture_output=True, text=True).stdout

    return [line for line in out.splitlines() if line]


def shard_of(kind, mode):
    return zlib.crc32(str(mode).encode()) % SHARDS[kind]


def entries(kind, modes, rule_tok):
    """One matrix entry per shard that has something to run."""

    by_shard = {}

    for mode in sorted(modes):
        by_shard.setdefault(shard_of(kind, mode), []).append(mode)

    if kind == "fuzz" and rule_tok:
        by_shard.setdefault(0, [])

    out = []

    for shard in sorted(by_shard):
        entry = {"name": f"shard-{shard}", "shard": shard,
                 "modes": " ".join(f"{m:05d}" if kind == "fuzz" else str(m) for m in by_shard[shard])}

        if kind == "fuzz":
            entry["rule_tok"] = rule_tok and shard == 0

        out.append(entry)

    return out


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("test", "fuzz") or sys.argv[2] not in ("pr", "all", "list"):
        sys.exit(__doc__ or "usage: ci_matrix.py test|fuzz pr <base> | all | list \"<modes>\" [--kinds opt,pure,bridge]")

    kind, scope = sys.argv[1], sys.argv[2]

    pool = modes_on_disk(kind)

    # The container modes crack a container file through the container kind, not a kernel, so take them
    # out of the kernel pool: a couple of them (14600, 34100) have a test module and would otherwise
    # also be drawn into the opt/pure/bridge shards and cracked twice.
    cpool = test_modes("--list-container-modes") if kind == "test" else set()
    pool -= cpool

    # A test all/list run covers up to five kinds, as parallel jobs: "opt" and "pure" run the mode's
    # optimized and pure kernels, "bridge" cracks the mode's own test oracle through the Python bridge
    # (tools/test_bridge.py) with no mode kernel, and "container" cracks the shipped or fetched
    # container files for the TrueCrypt, VeraCrypt, CryptoLoop and LUKS modes. The first three draw
    # from the on-disk mode pool. Edge uses that pool with more shards and covers both kernel families
    # in one pass. Container has its own pool and runs once, not per kernel kind.
    # --kinds picks the subset to emit, which is how a manual dispatch selects kinds with
    # its checkboxes. It defaults to all five. A fuzz run has no kinds, and a pull request runs one
    # kernel family per mode whatever is passed.
    ALL_KINDS  = ("opt", "pure", "bridge", "container", "edge")
    test_kinds = list(ALL_KINDS)

    if "--kinds" in sys.argv:
        i = sys.argv.index("--kinds")
        chosen = set(sys.argv[i + 1].split(",")) if i + 1 < len(sys.argv) else set()
        test_kinds = [k for k in ALL_KINDS if k in chosen] or test_kinds

    kernel_kinds   = [k for k in test_kinds if k not in ("container", "edge")]
    want_container = "container" in test_kinds
    want_edge      = "edge" in test_kinds
    reduced = os.environ.get("ARTIFICIALLY_LOW_ITERATION_COUNT", "false").lower()
    if reduced not in ("true", "false"):
        sys.exit("ARTIFICIALLY_LOW_ITERATION_COUNT must be true or false")
    reduced = reduced == "true"

    matrix = []
    notes = []

    if scope == "all":
        if kind == "test":
            matrix = kernel_test_matrix(pool, kernel_kinds, reduced)

            if want_edge:
                matrix += kernel_test_matrix(pool, ["edge"], reduced)

            if want_container:
                matrix += container_matrix(balance_shards(cpool, SHARDS["container"]))

                notes.append(f"{len(cpool)} container modes")
        else:
            matrix = entries(kind, pool, True)

        notes.append(f"all {len(pool)} modes in {len(matrix)} shards")

    elif scope == "list":
        asked = {int(m) for m in re.findall(r"\d+", sys.argv[3] if len(sys.argv) > 3 else "")}

        asked_kernel   = asked & pool
        asked_cont     = (asked & cpool) if want_container else set()
        not_testable   = asked - pool - asked_cont

        if not_testable:
            notes.append("not testable here, skipped: " + " ".join(str(m) for m in sorted(not_testable)))

        if kind == "test":
            matrix = kernel_test_matrix(asked_kernel, kernel_kinds, reduced)

            if want_edge:
                matrix += kernel_test_matrix(asked_kernel, ["edge"], reduced)

            if asked_cont:
                matrix += container_matrix(balance_shards(asked_cont, SHARDS["container"]))
        else:
            matrix = entries(kind, asked & pool, kind == "fuzz")

        notes.append(f"{len(asked_kernel | asked_cont)} modes named")

    else:
        files = changed_files(sys.argv[3])

        impacted = set()
        shared = False

        for path in files:
            hit = False

            for rx in MODE_OF[kind]:
                m = rx.match(path)

                if m:
                    mode = int(m.group(1))

                    impacted.add(mode)

                    # Only a mode the suite can still run counts as covering this file. OpenCL/m72000-pure.cl
                    # names a mode that no longer exists, and mode 74000 is what loads that kernel now, so
                    # attributing the file to 72000 and letting the pool drop it again would test nothing.

                    if mode in pool:
                        hit = True

            if not hit and (FUZZ_SHARED if kind == "fuzz" else TEST_SHARED).match(path):
                shared = True

        impacted &= pool

        cap = PR_MODE_CAP[kind]

        if len(impacted) > cap:
            left = sorted(impacted)[cap:]
            impacted = set(sorted(impacted)[:cap])
            notes.append(f"{len(left)} more impacted modes left to the weekly run: " + " ".join(map(str, left)))

        if kind == "fuzz":
            if shared:
                impacted |= set(FUZZ_DEFAULT_MODES) & pool

            matrix = entries(kind, impacted, shared)
        else:
            # A pull request runs one kernel family per mode, to keep its latency down: the optimized
            # kernels, or the pure ones where a mode has no other. The pure kernels of a mode with both,
            # and the bridge kind, are left to the weekly and manual runs.
            pure = {m for m in impacted if pure_only(m)}
            matrix = (test_matrix(pr_test_shards(impacted - pure), ["opt"])
                      + test_matrix(pr_test_shards(pure), ["pure"]))

            if shared:
                # A container mode cracks a file whatever its test module declares, so it stays with opt.
                minimal_pure = [m for m in MINIMAL_MODES if m not in cpool and pure_only(m)]
                minimal_opt  = [m for m in MINIMAL_MODES if m not in minimal_pure]

                for family, modes, count in (("opt", minimal_opt, MINIMAL_SHARDS),
                                             ("pure", minimal_pure, MINIMAL_PURE_SHARDS)):
                    for i, shard in enumerate(minimal_shards(modes, count)):
                        matrix.append({"name": f"minimal-{i}-{family}", "shard": -1, "kind": family,
                                       "modes": " ".join(str(m) for m in shard)})

        note = f"{len(impacted)} impacted modes"

        if shared:
            note += (f", minimal full-test (test.py -M) in {MINIMAL_SHARDS + MINIMAL_PURE_SHARDS} shards"
                     if kind == "test" else ", shared code changed")

        notes.append(note)

    if len(matrix) > 256:
        sys.exit(f"ci_matrix.py: {len(matrix)} jobs exceed GitHub's 256-job matrix limit. Reduce shard counts or selected kinds.")

    print(f"run={'true' if matrix else 'false'}")
    print("matrix=" + json.dumps({"include": matrix}, separators=(",", ":")))
    print("summary=" + "; ".join(notes))


if __name__ == "__main__":
    main()
