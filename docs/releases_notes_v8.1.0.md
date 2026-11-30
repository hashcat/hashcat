# hashcat 8.1.0 - Release Notes

The hashcat development team is happy to announce the release of hashcat 8.1.0.

This release comes one month after v8.0.0. It brings 59 new hash-modes and 166 bug fixes, with contributions from 22 people, 13 of whom are first-time contributors. Two of the three plans named in the v8.0.0 release notes have since been implemented: salted hash lists are now processed in a new order, and a module now assigns only the hooks it implements, so adding a hook no longer means editing every module.

Five features stand out:

* **[Earlier Cracks on Salted Hash Lists](#1-earlier-cracks-on-salted-hash-lists).** Every attack now tests each part of a candidate chunk against all uncracked salts before moving on, so good candidates reach every salt sooner unless `-S` is used
* **[Known Password Fragments in PCFG Attacks](#2-known-password-fragments-in-pcfg-attacks).** The new `contains` setting limits a PCFG attack to candidates that include known fragments, such as a year, a name or digits, wherever they occur
* **[Faster scrypt on GPUs](#3-faster-scrypt-on-gpus).** Under CUDA, HIP and NVIDIA's OpenCL, four work items now share one candidate in scrypt and in other scrypt-based hash-modes, such as the Ethereum, MultiBit and Exodus wallets. Mode 8900 runs 2.3 to 3.2 times as fast on an RTX 4090 and an RX 7900 XTX at all but the lowest cost setting
* **[Support for 128-bit Keyspaces](#4-support-for-128-bit-keyspaces).** On 64-bit hosts, keyspace positions and counts now have 128 bits instead of 64, so masks up to ?a^19 run, and `--skip` and `--limit` reach every candidate
* **[Token Masks, Attack-Mode 13](#5-token-masks-attack-mode-13).** A mask attack whose custom charsets hold whole tokens instead of bytes, so one position can be a Cyrillic letter, an emoji or a syllable. It ships with 20 token files

The numbers below compare this release with v8.0.0. The first table counts what changed in hashcat itself, and the second what happened around it on GitHub.

| hashcat v8.1.0            | Since v8.0.0 |
|:--------------------------|-------------:|
| Release highlights        |            5 |
| New hash-modes            |           59 |
| New extraction tools      |           27 |
| Fixed bugs                |          166 |
| Performance improvements  |           36 |
| Changelog entries         |          385 |
| Files changed             |        2,178 |
| Lines added               |      150,246 |
| Lines deleted             |       92,178 |

| On GitHub              | Since v8.0.0 |
|:-----------------------|-------------:|
| New contributors       |           13 |
| Returning contributors |            9 |
| Issues closed          |          189 |
| Issues opened          |           32 |
| Pull requests merged   |          118 |

> If you build plugins, package hashcat, run brain clients or split attacks across machines, please read section 7, "Before You Upgrade", first.

---

1. **[Earlier Cracks on Salted Hash Lists](#1-earlier-cracks-on-salted-hash-lists)**
2. **[Known Password Fragments in PCFG Attacks](#2-known-password-fragments-in-pcfg-attacks)**
3. **[Faster scrypt on GPUs](#3-faster-scrypt-on-gpus)**
4. **[Support for 128-bit Keyspaces](#4-support-for-128-bit-keyspaces)**
5. **[Token Masks, Attack-Mode 13](#5-token-masks-attack-mode-13)**
6. **[More New Features](#6-more-new-features)**
   - [6.1 PRINCE, Attack-Mode 10](#61-prince-attack-mode-10)
   - [6.2 New Rule Functions](#62-new-rule-functions)
   - [6.3 Status and Progress](#63-status-and-progress)
   - [6.4 Folders, Sessions and Windows Installs](#64-folders-sessions-and-windows-installs)
   - [6.5 Hash Formats](#65-hash-formats)
7. **[Before You Upgrade](#7-before-you-upgrade)**
8. **[New Algorithms](#8-new-algorithms)**
9. **[Performance](#9-performance)**
10. **[Bug Fixes](#10-bug-fixes)**
11. **[List of Contributors](#11-list-of-contributors)**

---

## 1. Earlier Cracks on Salted Hash Lists

Large hash lists today mostly contain salted hashes, usually with one hash per salt. The order in which hashcat pairs candidates with salts therefore determines how soon each salt is cracked. Once every hash sharing a salt has been cracked, hashcat skips that salt for the rest of the run.

Until now, hashcat tested a whole chunk of candidates against one salt before it moved on to the next. That order dates from a time when large hash lists were mostly unsalted, such as raw MD5. A strong candidate reached the last salt in a list only after hashcat had tested the whole chunk against every preceding salt in the list.

Every attack now prepares each part of a chunk once and tests it against every uncracked salt before it prepares the next part. The candidates from the first rules or the first mask positions are therefore tested against the whole list first. This does not reduce the work it takes to exhaust a keyspace. Instead, it moves the cracks forward, which matters for every run that is stopped before the keyspace has been exhausted. `docs/hashcat-attack-order.md` describes the order in detail.

A fast hash kernel still loops over every rule, mask position or word of its part, so for fast hashes the new order applies per part rather than per candidate. With `-S`, the candidates of a chunk are already complete, so the chunk is a single part and no salt is cracked sooner.

The new order also saves work. For slow hashes, the amplifier kernel and any UTF-16 conversion now run once per part for all salts, instead of once per salt. The new module hook `module_salt_sweep()` also lets a kernel test many uncracked salts in one launch. The optimized straight and mask kernels of hash-modes 2811 and 5500 use it, except for 5500 under Metal and Apple's OpenCL. On an RTX 4090, mode 2811 took 32 seconds instead of 46 for 100000 salts against 10 million candidates. On the same GPU, mode 5500 attacks with 1000 challenges ran 9 to 330 times as fast.

## 2. Known Password Fragments in PCFG Attacks

The `mask` setting of a PCFG attack narrows the run to a known shape, but it needs the length of the password and the position of every known character. Often you know a piece of a password, such as a year, a name, or four digits of a PIN, but not where it appears.

The new `contains` setting accepts such fragments. It keeps only the candidates that contain them. It also filters the grammar in the same way `mask` does, so the run does not spend time on candidates it would throw away.

Fragments are written in mask syntax, so `contains=19?d?d` accepts any year of the 1900s. Several fragments are separated by commas, and they must all appear without sharing a byte:

```
$ ./hashcat -m 0 -a 4 example0.hash /path/to/ruleset contains=1987,tom
```

A literal fragment is matched byte for byte. `contains=tom` therefore does not admit `Tom`, but `-1 tT contains=?1om` admits both. `docs/hashcat-pcfg.md` has the details, including how much the grammar grows with each fragment.

PCFG attacks also gained keyboard-walk rulesets for 10 layouts: US English, Russian, Arabic, French AZERTY, Czech QWERTZ, Greek, Hebrew, Persian, Thai and Vietnamese. They are named `keyboard-walks-<language>` and combine with other rulesets:

```
$ ./hashcat -m 0 -a 4 example0.hash default-passwords keyboard-walks-russian weights=9:1
```

## 3. Faster scrypt on GPUs

The scrypt KDF needs a large state per candidate. Until now, each GPU work item computed a whole scrypt candidate and kept its full SMix state, which did not fit in the registers and spilled to memory.

Under CUDA, HIP and NVIDIA's OpenCL, four work items now share one candidate and keep its state in registers. This applies to other scrypt-based hash-modes as well, such as the Ethereum (15700), MultiBit (22700 and 27700), Exodus (28200) and Bisq (29800) wallets. Under HIP, the four work items exchange values through DPP. At r=16, the full state is too large for the registers. Under HIP, part of it therefore stays in LDS. Autotune also measures TMTO, the lane count and the candidate count on each GPU. Before, each module selected its TMTO by a fixed rule before any kernel had run.

With mode 8900, hashcat runs 2.3 to 3.2 times as fast on an RTX 4090 and an RX 7900 XTX at all but the lowest cost setting. Because four work items share a candidate, a quarter as many candidates keep a GPU fully occupied, so a shorter wordlist is enough.

For the scrypt-based hash-modes, `-n` now counts candidates, up to 65536, instead of workgroups. Entries in the tuning-db no longer affect their speed. Hashes for scrypt and yescrypt may also use any N while the self-test is enabled. Previously, hashcat refused a hash whose N differed from the self-test hash's N unless `--self-test-disable` was given.

Under CUDA, setting `HASHCAT_SCRYPT_NATIVE_CUBIN=1` makes NVRTC compile the scrypt-based hash-modes for the device's own sm, rather than leaving the PTX compilation to the driver. On an RTX 4090, this made modes 8900, 15700 and 24000 run 1 to 16 percent faster.

## 4. Support for 128-bit Keyspaces

Hashcat stored every keyspace position and count in 64 bits. Masks reach that limit quickly. A mask such as ?a^10 was refused, although its base of 95^7 words fits easily. Products such as the number of wordlist lines times the number of rules, or a keyspace times many salts, saturated or wrapped. The affected runs showed no total or an incorrect total, percentage and estimate. The `--skip` and `--limit` options could not address a position past the 64-bit limit.

On 64-bit hosts, keyspace positions and counts now have 128 bits. `--skip` and `--limit` accept any 128-bit value. A mask attack runs, with or without rules, as long as the number of candidates in a round fits in 128 bits. This allows masks up to ?a^19. The feeds gained 128-bit entry points. As a result, the combinator, hybrid and wordlists-in-masks attacks with rules, as well as PCFG and table attacks, can now also count, skip to and crack candidates past the 64-bit limit. The mask part of the hybrid and wordlists-in-masks attacks still has to fit in 64 bits.

The status screen, `--status-json`, `--machine-readable`, `--keyspace`, `--total-candidates` and the crack positions in an outfile show exact values, and every value that fits in 64 bits prints as before:

```
$ ./hashcat -a 3 --keyspace ?a?a?a?a?a?a?a?a?a?a?a?a?a
59873693923837890625
```

Restore files keep their layout, so the wider positions do not prevent a restore file saved by an older version from loading. Section 7.2 lists the attacks whose candidates changed. A 32-bit host keeps the 64-bit counts and the previous limits.

## 5. Token Masks, Attack-Mode 13

A mask position holds one byte. A character that takes several bytes in UTF-8, such as a Cyrillic letter or an emoji, therefore does not fit in one position. The new token mask attack uses the same mask syntax, but its custom charsets `?1` to `?8` hold tokens instead of bytes. A charset file contains one token per line, so one mask position can hold a multibyte character, a syllable or a whole word.

The new `tokensets/` folder contains 20 ready-made token files: emoji, the Cyrillic, Greek, Hebrew and Arabic alphabets, the two Japanese kana scripts, and the letters beyond A to Z used by Latin-script languages such as French, German, Polish and Turkish. A script file is used on its own, and a language file is combined with `?l` and `?u`:

```
$ ./hashcat -a 13 -m 0 hashes.txt ?1?1?1 -1 tokensets/cyrillic.tokenset
$ ./hashcat -a 13 -m 0 hashes.txt ?2?2?2?2 -1 tokensets/french.tokenset -2 ?l?u?1
```

On fast hashes without rules, the device expands the trailing mask positions with the same engine used by PCFG and table attacks. A token mask therefore runs within a small factor of a byte mask of the same size. `-a 13` is an alias for the `tokenmask` feed of the generic attack-mode. The attack accepts one mask per run, but it does not accept a mask file. The options `--increment`, `--skip`, `--limit` and `--restore` work with it, as do rules. `docs/hashcat-tokenmask.md` has the details.

## 6. More New Features

### 6.1. PRINCE, Attack-Mode 10

PRINCE builds candidates by chaining words from one wordlist: `sun` and `flower` become `sunflower`, and `my`, `cat` and `2019` become `mycat2019`. It is now part of hashcat as the feed `prince` of the generic attack-mode, and it also has an attack-mode number of its own, 10. The feed generates princeprocessor's candidates in the same order as `pp`, round schedule included, and builds them on the device for most fast hash-modes. There is no pipe in between, so pausing, restoring, `--skip`, `--limit` and distributed runs work as in any other attack:

```
$ ./hashcat -m 0 hashes.txt -a 10 wordlist.txt
```

`docs/hashcat-prince.md` describes its options.

### 6.2. New Rule Functions

`AN"STR"`, from JtR, inserts the string STR at position N, or appends it for N = z. The quotes are only delimiters. The character after N opens the string and its next occurrence closes it, so `A2"xy"`, `A2/xy/` and `A2.xy.` are the same rule. A string that contains `"` therefore needs another delimiter. Each byte of STR counts as one of the 31 functions a rule may hold. `NnXY` replaces occurrence n of the character X with Y, counting from 0. Both work in rule files loaded with `-r` as well as with `-j` and `-k`.

### 6.3. Status and Progress

The Recovered/Time line now projects how many hashes will have been recovered after another minute, hour and day, instead of multiplying the minute figure by 60 and 1440. It shows all three counts from the first update, and its history records one entry per second, so the hour and day counts are no longer too low on runs with many batches. The new Recovered.Limit line estimates how many hashes the current attack would recover if it kept running. The Remaining and Recovered/Time lines now appear for every list with more than one hash, not only for lists of more than 1000.

For a queue of two or more masks, the new Queue.Keyspace and Queue.Estimated lines report the progress and the remaining time of the whole queue, rather than only the current round. The new `--bypass-eta` option skips a queue item whose estimated time remaining exceeds the given number of seconds. The check runs once per item, as soon as a speed has been measured.

`--status` prints its first status as soon as a speed is available. After a pause, Time.Started now also shows the running time, which does not count the pause. `--progress-only` reports the estimated runtime of the whole attack. An estimate of 100 years or more now reads "Next Century (> 100 years)", and one of at least 13.7 billion years reads "Next Big Bang (> 13.7 billion years)". Before, hashcat showed dates until the C library could no longer format them, which happens after the year 9999 with glibc.

### 6.4. Folders, Sessions and Windows Installs

The new `--profile-dir` option selects where hashcat stores the potfile and sessions, instead of using the XDG data directory, `%LOCALAPPDATA%\hashcat` or the folder of a portable copy.

A new session no longer replaces a restore file that an earlier session of the same name left behind. The old file is moved aside, with its last modification time added to its name. `--show`, `--left`, `--keyspace`, `--total-candidates`, `--lookup`, `--identify` and `--hash-info` can now run while a cracking session of the same name is running.

On Windows, installed copies under Program Files, the per-user Programs folder or winget's packages now keep their user data in `%LOCALAPPDATA%\hashcat`, instead of beside `hashcat.exe`, where an upgrade or uninstall could remove it. Older files are left in place. The binary release now comes as a zip archive beside the 7z archive, because winget uses the zip format when it installs portable applications.

### 6.5. Hash Formats

* Mode 17240, PKZIP (Streaming), reads the ZIP archive itself as the hash file and checks each surviving candidate against the entire member. It supports members larger than the 320 KB limit of modes 17200 to 17230, and `--pkzip-member-index` selects the member to attack
* Mode 11600 (7-Zip) supports archives that use the BCJ, PPC, IA64, ARM, ARMT, SPARC or Delta filter, such as executables compressed by 7-Zip 23
* The KeePass modes 13400, 34300 and 34301 accept the 64 bytes that a Windows user account contributes to a database's composite key
* Mode 11400 (SIP digest authentication) also supports the MD5-sess algorithm from RFC 2617
* The Kerberos 5 modes 7500, 13100, 18200, 19800, 19900, 35300, 35400 and 38500 accept a `$user$realm$checksum$data` layout beside their existing ones
* Modes 22000 and 22001 crack 802.11r FT handshakes of key version 2, whose MIC some clients compute with HMAC-SHA1 instead of AES-CMAC
* Mode 18100 (TOTP) takes an optional time step for codes that do not use the 30 second step of RFC 6238
* Hash recipes (mode 4000) gained xxh64 and xxh32 with an optional seed, Tiger with four passes as tiger192_4, and lookup8
* `--hash-info` reports the encoding of a separate salt field, and how much a long salt reduces the room for the password in optimized kernels

## 7. Before You Upgrade

### 7.1. Plugins, Libraries and Packages

* The interface versions of modules, feeds and bridges went from 800 to 810, so plugins built for v8.0.0 need a rebuild. A rebuild is usually enough, because modules and bridges now assign only the hooks they implement, and every hook left unset keeps its default. A module that calls one of its own hooks before its definition must now declare that hook, since `include/modules.h` no longer declares the hooks. The plugin guide explains how to port external modules
* The core library is now named `libhashcat.so.8.1` on Linux, `libhashcat.8.1.dylib` on macOS and `hashcat-8.1.dll` on Windows, where v8.0.0 had `libhashcat.so.8`, `libhashcat.8.dylib` and `hashcat.dll`. Programs and plugins built for v8.0.0 must be rebuilt to load it
* The layouts of `hashcat_status_t`, `user_options_t` and `status_ctx_t` changed. Progress counts, restore points, skip and limit are now 128 bits wide
* Rust plugins built against an older hashcat-sys are refused with a message to rebuild them
* A feed may export the new 128-bit keyspace and seek entry points. A feed that exports only one of the two is refused, and feeds without the new exports run as before
* The binary packages and `make install` both provide a new `tokensets/` folder with the token files of attack-mode 13

### 7.2. Different Candidates for the Same Command

For the same command line, some attacks now produce the same candidates in a different order or produce different candidates. If you split one attack across machines with `--skip` and `--limit`, run the same version on every machine.

* A mask attack now varies the last position fastest in the part of the mask that changes within each base word, instead of the first. The candidates are the same, but the `--stdout` order and the crack positions differ from v8.0.0
* An MD4 mask attack with a single hash and eight or more mask positions varies four positions within each base word instead of three, while at least 1,048,576 base words remain. For these masks, `--skip` and `--limit` values and restore points from v8.0.0 refer to different candidates
* On Windows and macOS, characters with equal Markov counts are now ordered as on Linux, so the same `--skip` and `--limit` select the same candidates on every platform. Sessions saved there by v8.0.0 resume in the new order
* `-g` now generates distinct rules and can also select N, so a given `--generate-rules-seed` produces different rules than in v8.0.0
* The rules `e` and `~e?C` keep the case of the separator on every rule engine. This also changes the candidates of `~e?l`, `~e?u`, `~e?h` and `~e?H`
* The rule engines now agree where they previously differed. As a result, these rules produce different candidates than they did in v8.0.0: `~s??Y`, `~@??` and `~e??` on the device rule engines, rule positions written as `\xHH` such as `D\x35` with `-r`, rule `3` with a repeated separator under `-j` and `-k`, and `e`, `E`, `~e?C` and `3` on words of exactly 256 bytes in pure kernels
* PCFG sessions saved by v8.0.0 need to be restarted if they use hint words or if they combine a ruleset with non-ASCII letters and a `mask` that admits bytes above 0x7e. With `--restore`, they may resume at different candidates

### 7.3. Brain

* The brain attack identities changed for hash-modes whose option flags changed since v8.0.0, among them 1000, 5600, 13100, 22000 and the scrypt-based modes. For these modes, v8.0.0 and v8.1.0 clients no longer share reservations, and attacks saved by v8.0.0 clients start again from the beginning
* Mask attacks, and hybrid attacks with rules, now include the mask, its charsets, the Markov options and the full values of `--skip` and `--limit`, not only their low 32 bits, in their identity. Before, runs that differed only in these fields shared their coverage
* Brain clients that reserve attack ranges stop at a round that goes past the 64-bit limit, because the brain protocol still carries 64-bit positions. Use `--brain-client-features 1` for PCFG and table attacks beyond that limit
* Brain runs on modes 5300 and 5400 compute a different session id because the hash lines those modes encode have changed. The runs therefore start against an empty brain. `--brain-session` with the old id keeps the old brain session

### 7.4. Removed and Changed

* `--spin-damp` is gone. It had defaulted to 0 since v6.0.0, and only the OpenCL code for NVIDIA GPUs still read it
* The `HASHCAT_SALT_INNER` environment variable is gone. For slow hashes, it selected the salt order that section 1 describes. Every attack now uses that same order
* The `COMPUTE` environment variable is gone. It was meant to set `DISPLAY`, but it has not worked since v4.0.0. Set `DISPLAY` directly instead
* Mode 40080, NTLM(NTLM_bin($pass)), is gone. Mode 4000 computes the same hash with the hash recipe `md4(zext16(md4_bin(utf16le(pass))))`
* SIGTERM now aborts the session with its final status, and hashcat exits with status 2
* `--keyspace` and `--total-candidates` now report that an attack cannot be counted, as with the random feed, and exit with status -2 instead of printing 18446744073709551615
* `--generate-rules-func-max` refuses values above 31
* `--encrypt-with-pubkey` checks the key against the longest password that the hash-mode and attack can report, instead of a fixed 256 bytes. Most combinator and hybrid attacks with pure kernels now refuse a 4096 bit key

### 7.5. Tools That Read hashcat's Output

* Progress counts in `--machine-readable` and `--status-json` can now exceed 64 bits. Parsers must accept wider values
* The JSON status gained the fields `guess_rules_count`, `recovered_est_hour`, `recovered_limit`, `time_running`, `busgen` and `estimated_runtime`
* `--hash-info --machine-readable` gained `salt_encoding`
* Mask queues from `--increment` or mask files, and wordlist queues in the mask and wordlist hybrid attack, print one final status instead of one per item. `--machine-readable` and `--status-json` no longer report an exhausted status while work remains
* Queues whose last item is skipped or bypassed now exit with status 1 and remove their restore file. In v8.0.0, such queues exited with -1 or 0. If you request a checkpoint or finish during a bypassed round, hashcat now exits with status 3 for a checkpoint or 5 for a finish

## 8. New Algorithms

This release adds 59 hash-modes. It also adds 27 new extraction tools in `tools/` that turn the original files into hash lines. Mode 40080 was removed, as described in section 7.4.

**Wallets and keystores**

* 15800: xchain-crypto Keystore (THORChain, THORSwap)
* 30800: TronLink Wallet (PBKDF2-HMAC-SHA512, AES-256-CTR)
* 32501: Dogechain.info Wallet (AES-GCM)
* 36001: BIP39 Seed Recovery (ASCII, P2SH/P2PKH/P2WPKH)
* 36700: Cardano Daedalus Wallet (Byron era, spending password)
* 37230: Copay Wallet Backup (sjcl, AES-CCM)
* 37231: BitGo Wallet Key (sjcl, AES-CCM)
* 37232: Block.io Wallet Key (Secret PIN)
* 37240: MetaMask Wallet (short hash, 32 byte vault)
* 44200: Sollet Wallet (PBKDF2-SHA256, XSalsa20)
* 44300: Bitcoin BIP38 Private Key (no EC multiply)
* 44500: Tezos Presale Wallet (PBKDF2-SHA512, ed25519)
* 45500: Monero Wallet
* 45600: SubWallet / polkadot-js keyring (scrypt + XSalsa20-Poly1305)
* 45700: Jaxx Liberty Wallet (PBKDF2-SHA256 5000, AES-256-GCM)
* 45800: Brave Wallet (PBKDF2-HMAC-SHA256, AES-256-GCM-SIV)
* 45900: Sparrow Wallet (SPRW1, Argon2id 256MiB + XTS-AES-128)
* 46000: Phantom Wallet (scrypt + XSalsa20-Poly1305)
* 46001: Phantom Wallet (PBKDF2-HMAC-SHA256 + XSalsa20-Poly1305)
* 46002: Lace Wallet (SBV1, Argon2id + ChaCha20-Poly1305)
* 46003: Cardano EMIP-003 Wallet (PBKDF2-HMAC-SHA512, ChaCha20-Poly1305)

**Disks, containers, archives and password managers**

* 2200: EncFS (AES)
* 2300: OpenSSL enc (AES-CBC, EVP_BytesToKey)
* 17060, 17070, 17080: GPG (AES-256 (SHA-1, SHA-256 or SHA-512($pass)), Symmetric, MDC)
* 17240: PKZIP (Streaming)
* 29514, 29524, 29534, 29544: LUKS v1 with SHA-1, SHA-256, SHA-512 or RIPEMD-160 + Blowfish
* 34900: Dashlane (legacy, local master password)
* 37200: gocryptfs
* 37800, 37801: PuTTY Private Key (PPK) v2, AES-256-CBC, and v3, Argon2 + AES-256-CBC
* 37900 to 37903: BestCrypt Container (.jbc), SHA-256 + AES-CBC, SHA-256 + AES-XTS, SHA-512 and Whirlpool-512
* 38301, 38302: Apple DMG (encrcdsa v2 and cdsaencr v1, PBKDF2-HMAC-SHA1 + 3DES)
* 44000, 44100: Android FDE >= 4.4 (scrypt) and >= 5.0 (scrypt, keymaster RSA)
* 44800: bcrypt file encryption (.bfe)

**Network and authentication**

* 38100: IKE-PSK SHA256
* 39000: Kerberos 5, etype 3, AS-REQ Pre-Auth
* 39100, 39200, 39300: Kerberos 5, etype 1, TGS-REP, AS-REP and AS-REQ Pre-Auth
* 39400: Kerberos 5, etype 23, AS-REQ Pre-Auth (NT)
* 40008: Oracle o5logon (AUTH_SESSKEY padding check)
* 47000, 47001: OSDP Secure Channel (SCBK) and (MK)

**Raw hashes, ciphers and checksums**

* 14300: 3DES (2 key, PT = $salt, key = $pass)
* 35900: Hashids (salt search)
* 39500, 39600: xxHash64 and xxHash32
* 40176: Tiger-192,4
* 44400: Jenkins lookup8

## 9. Performance

Section 3 covers scrypt. These are the other changes that stand out. Results depend on the device, runtime and workload:

* Kerberos 5 etype 23 (7500, 13100, 18200): the pure kernels hash passwords of up to 27 ASCII characters with one MD4 block and reject candidates in stages. On an RTX 4090, an attack using a wordlist with rules runs 2.1 to 3.2 times as fast
* Kerberos 5 DES (38400, 38500, 38600): with rules, they run 1.2 to 1.4 times as fast on a Radeon 780M under OpenCL, and mask attacks gain another 5.5 to 10.7 times from bit sliced DES
* MD4 and NTLM: single hash mask attacks with `-O` reject candidates in round 2, for a 30 to 50 percent speed gain on MD4 and a 6 to 16 percent gain on NTLM on an RX 7900 XTX, an RTX 4090 and an RTX A400
* Rules: most operators of the optimized rule engine work on whole registers, and mixed rule files gained 1.11 to 4.63 percent on an RTX 4090
* Brain clients prepare the next batch over a second connection per device while the device runs the current one. phpass runs 41 to 53 percent faster on an RTX A400 and an RTX 2000 Ada
* 7-Zip archives that share one NumCyclesPower now share one key derivation per candidate: processing 70 archives took 7.2 seconds instead of 331 seconds on a Radeon PRO W7800
* PCFG attacks against hash-modes with a password length limit start much sooner: a ruleset of 321769 structures took over 11 minutes to start against bcrypt and now takes 13 seconds
* Metal no longer builds every kernel at the size optimization level. That setting had made Skip32, Radmin3, scrypt and other modes run 1.6 to 9.6 times slower on a Radeon Pro W5700X. On AMD GPUs, the Metal backend also no longer copies a whole buffer back to host memory after every copy between device buffers. Slow hash-modes therefore run 58 to 61 percent faster in mask attacks on the same card
* With its vectorizer turned off, the Intel CPU Runtime for OpenCL builds kernels sooner. On a Ryzen 9 7950X with this setting, yescrypt runs 2.3 times as fast, while bcrypt runs 3 to 4 percent slower
* MD6 (256): the optimized kernels run 2.0 to 2.6 times as fast on a Radeon PRO W7800 and an RTX A400

## 10. Bug Fixes

This release fixes 166 bugs. `docs/changes.txt` lists all of them by area.

### 10.1. Security Fixes

These fixes close security issues in v8.0.0 and earlier versions:

| Issue                 | What was fixed                                                          |
|:----------------------|:------------------------------------------------------------------------|
| Brain server          | Connections that never authenticated could fill every client slot       |
| RACF, 14200 and 37500 | A crafted hash line could make the kernel write outside a device buffer |
| Restore command line  | A crafted restore file could break its quoting in fish and PowerShell   |
| --debug-mode          | A rule line of only spaces wrote stack memory into the debug file       |

The brain server issue affects every release since v5.0.0. The RACF issue affects 14200 since v7.0.0 and 37500 since v8.0.0. The restore issue affects v8.0.0, and the debug file issue every release since v3.5.0.

### 10.2. Passwords That v8.0.0 Missed

* The SAP CODVN modes 7700 to 7801 missed hashes whose user names are padded with spaces, and 7800 and 7801 missed passwords longer than 40 bytes in optimized mask attacks
* Mode 10100 missed passwords longer than 31 bytes in optimized mask and combinator attacks, and mode 11100 missed hashes with a 32 character user name in optimized kernels
* Modes 18200 and 35400 missed AS-REP hashes whose encrypted part holds the application tag 0x7a, which some KDCs send
* TGS-REP tickets with an EncTicketPart of 128 or 129 bytes, or of 256 to 258 bytes, failed to crack in 13100, 19600, 19700, 35300 and 38500
* Modes 28800 and 28900 cracked only one of several hashes whose realm and user name start with the same 16 bytes
* Modes 22000 and 22001 tested only one of several EAPOL records whose frames differ only after byte 256, or, for 802.11r FT records, only in the mobility domain or key holder IDs. The record tested could be one that never cracks
* Association attacks silently failed on hashes whose second loop count or repeat count differed from the first hash's. Such lists are now refused
* Brain clients skipped the start of every mask after the first, and counted candidates as tested that had never been looked up, so a run could end Exhausted with untested keyspace
* Slow hash attacks lost cracks or reported incorrect passwords when paused or stopped
* Hashes that shared a salt but differed in another cost parameter, such as the second iteration count of mode 23400 (Bitwarden) or the scrypt r and p of mode 8900, were cracked as one. As a result, only one of those hashes could crack. Each hash is now tested with its own parameters. The scrypt modes refuse such a list instead, because their kernels are built for one combination of N, r and p
* When the potfile, outfile or debug file was an existing xz or zstd file, cracks were shown but never written. The same happened when the outfile or debug file was a gzip file. Such files are now refused before cracking starts. On Windows, a gzip potfile kept only the first crack of each run. It now keeps every crack
* PKZIP (17200, 17220) and Electrum (21800) cracked nothing on Intel Arc GPUs, because a compiler fault made the inflate step reject every candidate

### 10.3. Other Notable Fixes

* Combinator and hybrid attacks truncated recovered passwords to 256 bytes, so the output did not hash to the cracked digest
* `-O` with rules wrote an incorrect password to the outfile and potfile for slow hashes with candidates longer than 31 bytes
* A failed restore file write, for example on a full disk, replaced the previous restore file with an empty one
* A kill or a power loss while hashcat updated its restore file could leave the session without one, because the old file was deleted before the new one was moved into place
* Potfiles, outfiles and session logs that began with a byte order mark could not be opened for writing
* A cached kernel that the runtime rejected, for example after a driver or OS update, made the device fail on every startup. The kernel is now rebuilt from source
* Installed copies of hashcat on Apple silicon could not build any Metal kernel
* On Intel GPUs with the xe driver, measuring free memory moved the buffers of other processes to system memory, so a second hashcat or `-I` next to a running session could stall both. Hashcat now reads the free memory from the xe driver on Linux 6.18, 6.17.4, 6.12.54 and later
* Keys pressed during startup, such as q, were echoed but ignored. They are now handled as soon as the attack starts
* Mode 23800 reported a false crack when an attack was stopped and the archive's CRC32 was 00000000
* Modes 5300 and 5400 printed a hash line different from the one loaded when a field length was not a multiple of four bytes or the nonces were not 20 bytes each. Where that line had lost bytes, it did not crack when fed back
* Hybrid attacks with rules named the wrong wordlist on the status line and in `--debug-mode 5`. In those attacks, the bypass key ended the attack instead of moving to the next wordlist
* The brain server lost a client slot each time it could not start the thread for a new connection. After enough failures, it refused every new client
* Installed copies of hashcat crashed at startup when the user ID had no user database entry, as can happen under `docker run -u`
* The Rust bridge plugins embedded the directory they were built in, which makepkg on Arch reports as a reference to `$srcdir`

---

## 11. List of Contributors

We would like to thank the following people who contributed to hashcat 8.1.0:

| Name              | Name              | Name              | Name              | Name              |
|-------------------|-------------------|-------------------|-------------------|-------------------|
| 84634E1A607A      | arbelonson-source | Banaanhangwagen   | bardrop           | Chick3nman        |
| dany74q           | DimopoulosElias   | Eliaxs1900        | GusterNovar       | jessevz           |
| jsteube           | kasparovabi       | marinelay         | matrix            | mohemiv           |
| msatdt            | noraj             | PenguinKeeper7    | quasarwatch       | StrongWind1       |
| thatux            | ventaquil         |                   |                   |                   |

These are GitHub account names. Each profile page is at https://github.com/ followed by the name.
