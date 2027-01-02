# Compiling hashcat with MSYS2

Tested on Windows 11 23H2 x64

## Prerequisites

1. **Install MSYS2** from the [official website](https://www.msys2.org/) and follow steps 1-7.
2. **Open the MSYS2 MINGW64 terminal**
   Do *not* use the plain MSYS or UCRT terminals.
3. **Update the base system:**

    ```sh
    pacman -Syu
    ```

    If prompted to close the terminal after core updates, do so, then reopen **MINGW64** and run:

    ```sh
    pacman -Syu
    ```

4. **Install build dependencies:**

     ```sh
     export _GW="mingw-w64-x86_64"
     pacman -S --needed git make gcc python3 $_GW-clang $_GW-toolchain $_GW-llvm $_GW-lld mingw-w64-ucrt-x86_64-rustup
     ```

     MSYS2 has no `rustup` package for MINGW64, so this installs the one for UCRT64.

5. **Ensure MinGW toolchain is first on PATH for this session, and `rustup` last:**

   ```sh
   export PATH="/mingw64/bin:$PATH:/ucrt64/bin"
   ```

6. **Set up Rust:**

   ```sh
   rustup default stable-x86_64-pc-windows-gnu
   ```

   On Windows, `stable` alone selects the MSVC toolchain, which needs Visual Studio.

## Build

1. **Fetch the latest hashcat source code from GitHub:**

   ```sh
   git clone https://github.com/hashcat/hashcat.git ~/hashcat
   cd $_
   ```

2. **Compile:**

   ```sh
   make -j"$(nproc)"
   ```

   > The `-j$(nproc)` just speeds things up.
   >
   > To rebuild cleanly later, use:
   >
   > ```sh
   > make clean && make -j"$(nproc)"
   > ```

---

## Running

### Running inside MSYS2

```sh
./hashcat.exe
```

### Running outside the MSYS2 shell (portable setup)

Copy the dependent DLLs next to `hashcat.exe`. The common one is:

* `msys-2.0.dll`

(it can be found in `msys64/usr/bin`)

`--encoding-from` and `--encoding-to` need `msys-iconv-2.dll` from the same folder. hashcat opens it
at runtime and only when one of those two options asks for a conversion, so every other run works
without it.

To verify which dependencies are missing:

#### Option A: `ldd`

```sh
ldd ./hashcat.exe
```

#### Option B: `ntldd`

```sh
pacman -S --needed mingw-w64-x86_64-ntldd
ntldd -R ./hashcat.exe
```

`ntldd -R` recursively shows transitive DLLs; copy anything not in `C:\Windows\System32` to the same folder as `hashcat.exe`.

## Post-build sanity check

To confirm GPU/OpenCL devices are detected:

```sh
./hashcat.exe -I
```

If your GPUs appear here, your build is good to go.
