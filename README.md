# libsystem

The system C library layer (what `/usr/lib/libSystem.B.dylib` is made of): `libsyscall` (system calls and Mach traps, the user side of `darwinator`), `Libc`, `Libm`, `libpthread`, `libplatform`, `libmalloc`, `libclosure`, `libinfo`, `copyfile`, `removefile`.

**Status (2026-12-15): Apple's split layout.** `tools/build.sh DYLDREPO WORK OUT` (FreeBSD, llvm21) builds `dyld`, `/usr/lib/libSystem.B.dylib` (re-exporting) and eight libraries under `/usr/lib/system`; `test/run.sh WORK OUT` runs 34 checks under darwinator with the dyld cache refused.  Coverage of the exports of macOS 26.7.2 (`exports/`, names only; a name is not proof of behaviour):

| library | exported / Apple's |
|---|---|
| libsystem_kernel | 1326 / 1581 |
| libsystem_platform | 181 / 192 |
| libsystem_pthread | 200 / 209 |
| libsystem_malloc | 118 / 118 |
| libsystem_c | 1196 / 1360 |
| libsystem_blocks | 19 / 19 |
| libdyld | built from Apple's source, not counted |
| libsystem_info | 249 / 431 |
| libsystem_m | not built |

`tools/split.py` puts every object in its library and leaves out only those that need a symbol nothing defines (`WORK/libsystem-obj/split/left-out.txt`: psort wants libdispatch, utmpx, filesec/ACL, arc4random.c wants corecrypto).  `src/libsystem/stubs.c` holds what says "not available" (os_log, asl, vouchers, vm reclaim, nano zone, notifyd) and what stands in for libdispatch in Libinfo.  Libinfo answers from the files of `/etc` through its own search and cache modules; its XPC modules (opendirectoryd, mDNSResponder) need libxpc and are not built, so there is no DNS and no `membership` API.  Known gap: `sleep()`/`nanosleep()` with a remainder fail under darwinator (`clock_get_time`).  Not in the pearOS image yet; on a Mac these libraries are part of the dyld cache and were not put in place of Apple's.

## Libraries that do replace Apple's on a Mac
| library | build | test on macOS (CI, `.github/workflows/mac.yml`) |
|---|---|---|
| `libiconv.2.dylib`, `libcharset.1.dylib`, 25 modules in `/usr/lib/i18n` | `src/libiconv/build.sh OUT` | macOS 26: the same 989 lines of output as Apple's, loaded with `DYLD_LIBRARY_PATH` |
| `libresolv.9.dylib` (155 of 155 exports) | `src/libresolv/build.sh OUT` | macOS 15 and 26: the same 389 lines as Apple's, loaded with `DYLD_LIBRARY_PATH` |

The data libiconv reads (`/usr/share/i18n`) is the system's.

Source: the open projects at github.com/apple-oss-distributions (APSL 2.0); our changes are marked as such.

## Upstream sources (starting point)
`upstream/` holds unmodified source of other open projects (see [PROVENANCE.md](PROVENANCE.md): origin, commit, licence), taken so that this repository starts from working code instead of from nothing.  Our own work goes beside it, not inside it.
The survey of the projects these come from: https://github.com/pearOS-bsd/docs/blob/main/development/EXISTING-PROJECTS.md
