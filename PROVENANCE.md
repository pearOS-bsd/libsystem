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

## Added 2026-12-15 (system-daemons slice)
| folder | origin | commit | licence | files |
|---|---|---|---|---|
| `upstream/copyfile` | apple-oss-distributions/copyfile | `9f91eb6` | APSL 2.0 (APPLE_LICENSE kept) | copyfile(3), fcopyfile, xattr_flags, copyfile_test |
| `upstream/removefile` | apple-oss-distributions/removefile | `ff74f69` | APSL 2.0 (LICENSE kept) | removefile(3), checkint, test |
| `upstream/Libnotify` | apple-oss-distributions/Libnotify | `715d461` | APSL 2.0 | notify(3) client library, notifyd (Apple's), notifyutil, MIG defs; pristine, not built yet |
| `upstream/syslog` | apple-oss-distributions/syslog | `69d8586` | APSL 2.0 | libsystem_asl, syslogd, aslmanager, newsyslog, util; pristine, not built yet |

Pristine copies (Xcode projects kept, files over 1 MB and `*.plist` left out).  `src/copyfile-removefile` builds copyfile and removefile from these unmodified files as private-path dylibs on macOS and diffs their behaviour with the system's.
