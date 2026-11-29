# Requirements

This document describes the runtime requirements for installing and packaging hashcat.

Everything here is what hashcat checks at startup. A device that does not meet a requirement is either skipped, with the reason printed, or handed to a backend that can drive it.

## The short answer

```
NVIDIA GPU     the NVIDIA driver, plus the CUDA Toolkit
AMD GPU        Linux: ROCm.  Windows: the Adrenalin driver, plus the AMD HIP SDK
Intel GPU      the Intel Graphics Compute Runtime, known as NEO
CPU            the Intel CPU Runtime for OpenCL, or PoCL
Apple          none, macOS carries Metal and OpenCL itself
```

## Two packages, not one, on NVIDIA and AMD

Hashcat compiles its kernels while it runs, and on NVIDIA and AMD, the compiler is not in the driver.

```
backend   runtime library                          compiler library              same package?
------------------------------------------------------------------------------------------------
CUDA      libcuda.so.1, nvcuda.dll                 libnvrtc.so.N, nvrtc64_XY.dll      no
HIP       libamdhip64.so.N, amdhip64_N.dll         libhiprtc.so.N, hiprtcXXYY.dll     no
OpenCL    libOpenCL.so.1, OpenCL.dll               inside the vendor's driver         yes
Metal     Metal.framework                          inside the framework               yes
```

A machine with the NVIDIA driver and no CUDA Toolkit has no CUDA backend. The same card still works through OpenCL, which is slower, and hardware monitoring is unaffected. The same is true of an AMD machine with the graphics driver and no HIP.

For package maintainers, the CUDA and HIP compiler libraries are runtime dependencies of their respective backends, not of hashcat itself. Hashcat runs without either backend as long as an OpenCL runtime is available.

## Minimum versions

```
component                      minimum     what happens below it
------------------------------------------------------------------------------------------------
CUDA driver                    12.0        the CUDA backend is disabled, OpenCL is used instead
NVRTC, from the CUDA Toolkit   12.0        same
HIP runtime, Linux and Windows 6.2.0       the HIP backend is disabled, OpenCL is used instead
macOS, for Metal               13.0        the Metal backend is disabled, OpenCL is used instead
macOS, for Apple OpenCL        13.0        the device is skipped, --force overrides
OpenCL platform                1.2         the device is skipped
OpenCL C, per device           1.2         the device is skipped
PoCL                           5.0         the device is skipped, --force overrides
PoCL's LLVM                    10.0        the device is skipped, --force overrides
Intel CPU Runtime for OpenCL   2020        the device is skipped, --force overrides
AMD OpenCL driver              3000        the device is skipped, --force overrides
NVIDIA OpenCL driver           500         the device is skipped, --force overrides
```

The CUDA and HIP minimums are set by what a current distribution can install rather than by what the vendor still lists as supported. Ubuntu 24.04 is the oldest release targeted. Its own archive carries nvidia-cuda-toolkit 12.0.140 and offers driver 535, which is CUDA 12.2, so CUDA 12.0 is met there without additional packages. It ships no ROCm, and AMD publishes 6.2.4 for it, so HIP 6.2.0 is reachable. PoCL stays at 5.0 because that is exactly what 24.04 ships.

Every number in that table is defined once, in `include/requirements.h`, and used from there by the runtime checks and by the headers that set the API level the build targets. Changing a floor means changing that file and this page together.

PoCL stays at 5.0 for a second reason beyond what 24.04 ships. No PoCL release has been good for hashcat, because of the compilers used to build it, so asking for a newer one would refuse installs without making anything work better.

## Runtimes with no enforced minimum

Hashcat checks no version for Intel's Graphics Compute Runtime, for Mesa's rusticl, or for any runtime it does not recognise. Hashcat uses them on a best-effort basis. If one misbehaves, check its version manually because hashcat cannot evaluate it.

A version string hashcat cannot parse is not treated as an old driver. Hashcat reports the unrecognized version once and uses the device anyway.

## Hard capability checks

These checks describe capabilities that hashcat needs to run kernels correctly. Option `--force` does not override them.

```
OpenCL                  OpenCL and OpenCL C 1.2, device, compiler and kernel execution available, little endian
CUDA, HIP, Metal        at least 32768 bytes of shared memory
OpenCL with CL_LOCAL    at least 32768 bytes of local memory
CUDA, OpenCL CL_LOCAL   at least 65536 bytes of constant memory
```

## What --force does

The CUDA/NVRTC and HIP version floors are backend-wide checks and cannot be overridden with `--force`. For OpenCL, the option bypasses the recognized driver floors in the table and some known compatibility guards. It also bypasses unstable-mode warnings and the Windows HIP hardware guard. It cannot provide a missing runtime, API, compiler or device capability. Results from a run that needed `--force` should not be reported as bugs.

Option `--backend-info` is diagnostic. It suppresses some per-device driver and compatibility checks so hashcat can describe the hardware, but the backend must still load and hard capability checks still apply.

## The Python and Rust plugins

Two optional hash modes use a language runtime. Hashcat runs without them, and their toolchains are not required to build or run the rest of the program.

```
mode     needs                          minimum   why that number
------------------------------------------------------------------------------------------------
73000    Python, as a separate process  3.9       the oldest the bridge has been run on
74000    Rust                           1.85      the crates are edition 2024
```

Mode 73000 needs its interpreter only at run time. By default, it finds `python3` on PATH and starts
it as a separate program rather than loading a library, so there is nothing to install to build it.

The normal PCFG (`-a 4`) and table (`-a 5`) feeds are written in C and need no language runtime. The optional `rust_random` sample feed used through `-a 8` needs the same Rust toolchain as mode 74000. Mode 70000 is also a C assimilation bridge and adds no separate runtime requirement.

The Rust 1.85 minimum is above what Ubuntu 24.04 delivers, so use rustup when building that plugin. A build without the Rust toolchain still succeeds: it skips the affected plugin, reports why, and produces everything else.

`docs/hashcat-python-plugin-requirements.md` and `docs/hashcat-rust-plugin-requirements.md` cover each runtime in full.

## Hardware monitoring

Hardware monitoring is optional on every platform. Without it, hashcat continues cracking but omits the temperature, fan, clock and bus columns from the status display.

```
              Linux            Windows          macOS
NVIDIA        NVML             NVML             not applicable
AMD           sysfs            ADL              not applicable
Intel GPU     sysfs            none             not applicable
Apple         not applicable   not applicable   IOKit
```

NVML is supplied by the NVIDIA driver, so package maintainers should treat libnvidia-ml as an optional runtime dependency. For AMD devices on Linux, no additional package is required because the readings come from sysfs.

What is reported can include temperature, fan speed, power, utilisation, core and memory clocks and bus width. On an NVIDIA card there is also a warning when heat or a power brake slows the card. That information comes from NVML and therefore works wherever NVML does.

## Building

See `BUILD.md`. The build requirements are separate from everything above: a machine that builds hashcat does not need any GPU runtime, and a machine that runs it does not need a compiler toolchain.
