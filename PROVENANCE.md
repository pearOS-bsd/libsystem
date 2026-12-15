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
| `src/libclosure` | apple/swift-corelibs-libdispatch `src/BlocksRuntime` (copy in `../libdispatch/upstream/swift-corelibs-libdispatch`) | Apache-2.0 with Runtime Library Exception (in the file headers) | nothing in the sources; own Makefile and test (see `src/libclosure/CHANGES`) |

## Fetched at build time (not stored here)
`tools/build.sh` compiles the clones that `dyld/tools/sdk/fetch-sources.sh` and `build-dyld.sh` make in WORK: xnu `xnu-12377.121.6`, Libc `Libc-1752.120.2`, libplatform `libplatform-375.120.2`, libpthread `libpthread-539.100.4`, dyld `dyld-1378`, and unpinned heads of libmalloc, Libsystem, cctools (APSL 2.0 / Apache-2.0, per file headers).  `upstream/` here is not what is compiled.  `Libsystem/init.c` is read for the order of initialisation only.

| folder | origin | commit | licence | files |
|---|---|---|---|---|
| `upstream/libiconv` | apple-oss-distributions/libiconv (`citrus/`, `libiconv_modules/`, `xcodeconfig/`) | `f96c1fc` (libiconv-115.100.1) | BSD 2/3-clause (file headers) | compiled by `src/libiconv/build.sh`; Apple's `libcharset.c` (APSL 1.0) and the generated data `i18n/` are not copied |
| `upstream/libresolv` | apple-oss-distributions/libresolv | `e48cd91` (libresolv-96) | APSL 2.0 (`APPLE_LICENSE`), ISC and BSD file headers | sources and headers |
