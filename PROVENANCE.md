# Provenance — what was taken from other projects

Everything under `upstream/` is unmodified source of other open projects, copied for study and as the starting point of our implementation.  Each folder keeps the licence files it came with.  Our own changes are made outside `upstream/` (or marked in the file).  Sources only: binary files and files over 1 MB were left out.

| folder | origin | commit | licence | files |
|---|---|---|---|---|
| `upstream/Libc` | apple-oss-distributions/Libc | `71bbe35` | APSL 2.0 (file headers; the project has no single licence file) | 1447 (7129 KB) |
| `upstream/libpthread` | apple-oss-distributions/libpthread | `42d026d` | APSL 2.0 | 205 (1101 KB) |
| `upstream/libplatform` | apple-oss-distributions/libplatform | `2512ffd` | Apache-2.0 | 134 (559 KB) |
| `upstream/libmalloc` | apple-oss-distributions/libmalloc | `c49dafa` | APSL 2.0 | 218 (2676 KB) |
| `upstream/libclosure` | apple-oss-distributions/libclosure | `3668b08` | **unresolved**: the files say `@APPLE_LLVM_LICENSE_HEADER@` (a placeholder never expanded) and the repository has no LICENSE; it was listed here as APSL 2.0 without proof. Not used. The same runtime with an explicit licence is in `src/libclosure` (below). | 136 (513 KB) |
| `upstream/xnu-libsyscall` | apple-oss-distributions/xnu (libsyscall/ only) | `f6217f8` | APSL 2.0 | 253 (1130 KB) |

## Adapted into our code (`src/`)
| folder | origin | licence | what we changed |
|---|---|---|---|
| `src/closed/libsandbox/tinyscheme` | `upstream/tinyscheme`: TinyScheme 1.42 (tinyscheme-1.42.tar.gz of sourceforge.net/projects/tinyscheme, sha256 in `upstream/tinyscheme/SOURCE`), the interpreter Apple's libsandbox also embeds | BSD-3-Clause (`COPYING`) | symbols keep their case; `#"..."` is a raw string; `ts.c` and `config.h` are ours (BSD-2-Clause) |
| `src/libclosure` | apple/swift-corelibs-libdispatch `src/BlocksRuntime` (copy in `../libdispatch/upstream/swift-corelibs-libdispatch`) | Apache-2.0 with Runtime Library Exception (in the file headers) | nothing in the sources; own Makefile and test (see `src/libclosure/CHANGES`) |

## Fetched at build time (not stored here)
`tools/build.sh` compiles the clones that `dyld/tools/sdk/fetch-sources.sh` and `build-dyld.sh` make in WORK: xnu `xnu-12377.121.6`, Libc `Libc-1752.120.2`, libplatform `libplatform-375.120.2`, libpthread `libpthread-539.100.4`, dyld `dyld-1378`, and unpinned heads of libmalloc, Libsystem, cctools (APSL 2.0 / Apache-2.0, per file headers).  `upstream/` here is not what is compiled.  `Libsystem/init.c` is read for the order of initialisation only.

| folder | origin | commit | licence | files |
|---|---|---|---|---|
| `upstream/libiconv` | apple-oss-distributions/libiconv (`citrus/`, `libiconv_modules/`, `xcodeconfig/`) | `f96c1fc` (libiconv-115.100.1) | BSD 2/3-clause (file headers) | compiled by `src/libiconv/build.sh`; Apple's `libcharset.c` (APSL 1.0) and the generated data `i18n/` are not copied |
| `upstream/libresolv` | apple-oss-distributions/libresolv | `e48cd91` (libresolv-96) | APSL 2.0 (`APPLE_LICENSE`), ISC and BSD file headers | sources and headers |

## Written by us from the macOS 26.7.2 libraries (round 5, 2026-12-20)
`src/libsystem/kernel_extra.c`, `kernel_uexc.s`, `platform_extra.c`, `pthread_extra.c` (BSD-2-Clause): exports that Apple's open source does not contain (the work interval instance calls and the version data of libsystem_kernel, `register_uexc_handler`, the `*_sse_np` string functions, `fls`, `__no_overread_variant_setup`, `_pthread_mutex_enable_legacy_mode`).  Source of the behaviour: a disassembly (llvm-objdump) of the x86_64 images of `libsystem_kernel`, `libsystem_platform` and `libsystem_pthread` extracted from the Mac's own dyld cache with `ipsw`; no Apple code or binary is stored here, only the layout of a 0x60 byte structure, a string and a number, and what each function does, written again in C.  Evidence in `docs/development/NO-MAC-ROADMAP.md`.

## The closed libraries of `src/closed` (2026-12-25)
Written by us (BSD-2-Clause) from the behaviour and decompilation of the x86_64 libraries of macOS 26.7.2: `quarantine`, `libsandbox` (`/usr/lib/libsandbox.1.dylib`), `secinit`, `featureflags`, `sanitizers`, `eligibility` (its domain table `domains.h` is generated from what the library answers); `coreservices/client.c`, `relative.c` and `sysdir.c` likewise.  `coreservices/dirhelper.c` is derived from `_dirhelper.c` of Libc-825 (APSL-2.0).  `exports/*.exp` are the names of Apple's libraries.  No Apple file is stored.

## Added 2026-12-15 (system-daemons slice)
| folder | origin | commit | licence | files |
|---|---|---|---|---|
| `upstream/copyfile` | apple-oss-distributions/copyfile | `9f91eb6` | APSL 2.0 (APPLE_LICENSE kept) | copyfile(3), fcopyfile, xattr_flags, copyfile_test |
| `upstream/removefile` | apple-oss-distributions/removefile | `ff74f69` | APSL 2.0 (LICENSE kept) | removefile(3), checkint, test |
| `upstream/Libnotify` | apple-oss-distributions/Libnotify | `715d461` | APSL 2.0 | notify(3) client library, notifyd (Apple's), notifyutil, MIG defs; pristine; libsystem_asl.tproj is built by tools/small-libs.sh (219 of 219 exports) |
| `upstream/syslog` | apple-oss-distributions/syslog | `69d8586` | APSL 2.0 | libsystem_asl, syslogd, aslmanager, newsyslog, util; pristine; libsystem_asl.tproj is built by tools/small-libs.sh (219 of 219 exports) |

Pristine copies (Xcode projects kept, files over 1 MB and `*.plist` left out).  `src/copyfile-removefile` builds copyfile and removefile from these unmodified files as private-path dylibs on macOS and diffs their behaviour with the system's.

## FreeBSD message digests (2026-12-25)
| folder | origin | commit | licence | files |
|---|---|---|---|---|
| `upstream/freebsd-md` | freebsd/freebsd-src `releng/14.5`, `sys/kern` and `sys/sys` | `6883ae722e14` | RSA Data Security MD4/MD5 licence and BSD (file headers) | `md4c.c`, `md5c.c`, `md4.h`, `md5.h`, unmodified; used by `src/commoncrypto` (the SHA code is `dyld/upstream/freebsd-sha`) |

## Fetched at build time (not stored in this repository)

| what | from | licence | use |
|---|---|---|---|
| OpenSSL 3.5.4 `libcrypto` | release tarball, checked by SHA-256 (`src/commoncrypto/openssl.sh`) | Apache-2.0 | unmodified, linked statically into `libcommonCrypto` and `libcorecrypto`: the ciphers, public keys and big numbers under our `CC*` calls |
| CommonCrypto `libcn` and headers | apple-oss-distributions/CommonCrypto | APSL-2.0 (file headers) | `libcn/*.c` (CRC, base encoders) compiled unmodified into `libcommonCrypto`; the headers type-check our code |
| configd (`tools/small-libs.sh`) | apple-oss-distributions/configd configd-1405.100.8 | APSL-2.0 | unmodified client sources compiled into `libsystem_configuration` (36 of 36 names); `src/configuration/shim` is ours |

`src/commoncrypto/*.c` is our code (BSD-2-Clause), written to the published headers and to the behaviour of macOS 26.7.2 (differential tests `test/commoncrypto_test.c`, `test/commoncrypto_full_test.c`).  `test/commoncrypto_keys.h` holds throwaway keys made for the test.

## upstream/bearssl
BearSSL by Thomas Pornin, MIT (LICENSE.txt), https://www.bearssl.org/git/BearSSL commit 7bea48e5e850ab4cafbe68d3765cdaba13a86d6f: `inc/`, `src/`, unmodified.  Used by src/corecrypto.

## upstream/openbsd-crypto
https://github.com/openbsd/src `sys/crypto` at 99172294b62f492e4d2cc5797be24a6fbc5bb178: blf.c, blf.h (Niels Provos, BSD-3-Clause), cast.c, cast.h, castsb.h (Steve Reid, public domain), unmodified.

## upstream/kyber

The pq-crystals Kyber reference code (`ref/`), CC0 or Apache-2.0 (LICENSE), https://github.com/pq-crystals/kyber commit ce492cd3d56bfca61bd941b6a73da3764e799aae (the last before FIPS 203's domain separation in key generation: macOS's "Kyber"), unmodified.  Used by src/corecrypto.

## src/corecrypto
Ours (BSD-2-Clause), from the standards (FIPS, NIST SP, RFC) and the behaviour of macOS 26.7.2 observed by test programs.  No Apple corecrypto source or header is used.  md2_pi.h is the table of RFC 1319.  sigma.c has no published specification: its transcripts and layouts were read with lldb from the library running on macOS 26.7.2, and its three KDF salts and labels, which both ends of an exchange must share, from that process's memory.

`he.c` and `he_params.h` (`cche_*`) are the BFV and BGV schemes with the serialization of Apple's swift-homomorphic-encryption (Apache-2.0, commit 5f0e7a84cf1b1babdc29037d714457f171f53649, read only, no code taken); call signatures from disassembly and behaviour from differential tests of macOS 26.7.2.
