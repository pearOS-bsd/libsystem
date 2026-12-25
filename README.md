# libsystem

The system C library layer (what `/usr/lib/libSystem.B.dylib` is made of): `libsyscall` (system calls and Mach traps, the user side of `darwinator`), `Libc`, `Libm`, `libpthread`, `libplatform`, `libmalloc`, `libclosure`, `libinfo`, `copyfile`, `removefile`.

**Status (2026-12-20, round 5): Apple's split layout, nine libraries.** `tools/build.sh DYLDREPO WORK OUT` (FreeBSD, llvm21) builds `dyld`, `/usr/lib/libSystem.B.dylib` (re-exporting) and eight libraries under `/usr/lib/system`; `test/run.sh WORK OUT` runs 78 checks under darwinator (the work interval instances, version data, `register_uexc_handler`, the `_sse_np` functions, the `$NOCANCEL` pthread variants and `res_*` are in; on the lab VM the old `select()` check fails with the module loaded there, with the baseline build too) with the dyld cache refused.  Coverage of the exports of macOS 26.7.2 (`exports/`, names only; a name is not proof of behaviour):

| library | exported / Apple's |
|---|---|
| libsystem_kernel | 1581 / 1581 (the `work_interval_instance_*` calls, the version data and `register_uexc_handler` are written from the 26.7.2 library, `src/libsystem/kernel_extra.c`, `kernel_uexc.s`; the exclaves, skywalk, vm_reclaim, zone and voucher wrappers are Apple's own libsyscall sources, built) |
| libsystem_platform | 192 / 192 (`_os_lock_type_*` and `_ffsl` aliases of Apple's alias list; the `*_sse_np` string functions, `_fls` and `___no_overread_variant_setup` are ours, `src/libsystem/platform_extra.c`) |
| libsystem_pthread | 209 / 209 (the `$NOCANCEL` variants and plain cancelable names as Apple builds `pthread_cancelable.c` twice; Apple's `pthread.aliases`; `_pthread_mutex_enable_legacy_mode` only sets a flag, `src/libsystem/pthread_extra.c`) |
| libsystem_malloc | 118 / 118 |
| libsystem_c | 1283 / 1360 (1360 / 1360 with `PEAR_EXTERNAL=1`; `__atexit_receipt` and the `exit(0xad)` hook are written from the 26.7.2 library, `src/libsystem/atexit_receipt.c`, since Libc's `darwin/atexit_receipt.c` has no body) |
| libsystem_blocks | 19 / 19 |
| libdyld | built from Apple's source, not counted |
| libsystem_info | 392 / 431 (431 / 431 with `PEAR_EXTERNAL=1`; `res_init`, `res_query`, `res_search`, `_res` are Apple's `res_query.c`; without the mDNS module the two queries fail with `NO_RECOVERY`) |
| libsystem_m | 846 / 846 (the simd predicates are ours, long double arithmetic, not Apple's exact one; `tools/build-m.sh`, `src/libm`) |

`tools/split.py` puts every object in its library and leaves out only those that need a symbol nothing defines (`WORK/libsystem-obj/split/left-out.txt`: 29 objects by default, 0 with `PEAR_EXTERNAL=1`: the utmpx, `os/assumes.c` (libmacho, libsystem_trace), filesec/ACL and `psort` objects want libsystem_asl, libxpc, libdispatch and so on, which are weak imports then; arc4random.c is Apple's, with `src/libsystem/ccrng.c` answering `ccrng()`/`ccrng_uniform()` from `getentropy`).  `tools/libc-variants.sh` builds the other variant targets of Libc's Xcode project (32-bit inode `opendir`/`readdir`/`scandir`/`fts`/`glob`/`nftw`/`getmntinfo`/`statx_np`, `daemon`, `popen$DARWIN_EXTSN`, cancelable `lockf`/`system`/`sigpause`) and the `memcpy`... aliases of `xcodescripts/alias.list`; `Libc/emulated` (`brk`, `bsd_signal`, `lchflags`, `lchmod`, `lutimes`, `tcgetsid`) is built.  `src/libsystem/stubs.c` holds what says "not available" (os_log, asl, vouchers, vm reclaim, nano zone, notifyd) and what stands in for libdispatch in Libinfo.  Libinfo answers from the files of `/etc` through its own search and cache modules; its XPC modules (opendirectoryd, mDNSResponder) need libxpc and are not built, so there is no DNS and no `membership` API.  `sleep()` and an interrupted `nanosleep()` (remainder from `clock_get_time`) pass under darwinator.  Not in the pearOS image yet; on a Mac these libraries are part of the dyld cache and were not put in place of Apple's.

## Libraries of `/usr/lib/system` outside the nine
`tools/small-libs.sh` builds them.  Two that looked closed have open code: **libsystem_darwin** is `Libc/libdarwin` (built whole, 75 of 75; only `dirstat.c` without its APFS fast path) and **libsystem_coreservices** grew out of Libc code that was open until Libc-825; `src/closed/coreservices` has all 18 names (`_dirhelper_test` and `_dirhelper_remove_test` answer EINVAL).  `test/darwin_test.c` and `test/sysdir_test.c` give the same output as Apple's libraries on a Mac VM (202 and 390 lines; run them with `DYLD_LIBRARY_PATH`, not in CI: the libraries are built on FreeBSD).  On pearOS the sysdir test matches too; `os_variant_copy_description` dies with SIGILL under darwinator with Apple's library as well as ours (open, a kernel-side gap).  A library that has only part of Apple's exports must not replace the cache's copy (other cache libraries import the rest).

## The closed libraries, written from the macOS 26.7.2 ones
| library | names | ours | state |
|---|---|---|---|
| libquarantine | 78 | 78 | `src/closed/quarantine` |
| libsystem_coreservices | 18 | 18 | `src/closed/coreservices` |
| libsystem_secinit | 5 | 5 | `src/closed/secinit` |
| libsystem_featureflags | 2 | 2 | `src/closed/featureflags` |
| libsystem_sanitizers | 57 | 57 | `src/closed/sanitizers`: with no sanitizer switched on; the ASan runtime is not written |
| libsystem_sandbox | 167 | 167 | `src/closed/sandbox`: the policy calls (`__sandbox_ms`), extensions and `rootless_*` |
| libsystem_trace | 197 | 197 | `src/closed/trace` |
| libcache | 34 | 34 | `src/closed/cache`: least recently used eviction (Apple's is adaptive) |
| libkeymgr | 11 | 11 | `src/closed/keymgr` |
| libsystem_trial | 6 | 6 | `src/closed/trial` |
| libsystem_containermanager | 423 | 349 | `src/closed/containermanager`: the client of containermanagerd (errors, XPC commands, objects, queries with the binary reply set `CSet`, references, notifications, clients, sandbox extensions). Missing: `container_traverse_*`, `container_paths_*`, `container_perfect_hash_*`, log replication and the test seams (used by containermanagerd itself) |
| libcorecrypto | 1088 | 331 | ours (`src/corecrypto`, BSD-2-Clause, plus BearSSL and OpenBSD ciphers): digests, HMAC, KDFs, random, block cipher modes, GCM/CCM/CMAC/ChaCha20-Poly1305/wrap, DER, number conversion. Not yet: RSA, EC, DH, ccz, curve25519, SRP, HPKE, post-quantum, DRBG. Apple's published source may not be used (review-only licence) |

`libsystem_asl` is Apple's (`upstream/syslog`, unmodified, built by `tools/small-libs.sh`): 219 of 219 exports; `test/asl_test.c` prints the same lines on macOS 26.7.2 and in the full root.  `test/closed-freebsd.sh WORK ROOT [EXPECTED]` runs `test/closed_test.c` in the full root: keymgr, trial and cache print the same lines as Apple's on macOS; sandbox runs to the end, with differences where darwinator has no Sandbox policy.

**libsystem_containermanager**: `test/closed.sh OUT containermanager` prints the same 107 lines as Apple's library on macOS 26.7.2: pure functions, sets and serialised references written by one library and read by the other, and queries to Apple's containermanagerd.  It has only part of Apple's exports, so it must not replace the cache's copy where containermanagerd or its tests run.  Apple's `container_frozenset_create` writes a perfect hash in its string table; ours writes none, which Apple's reader accepts.

`test/closed.sh` compares ours with Apple's (the `closed` job of `.github/workflows/mac.yml`).  On pearOS (Apple's cache under darwinator) featureflags, secinit and sanitizers print the same lines as Apple's; quarantine and coreservices differ in a few lines, to be settled on a Mac.  darwinator loads no "Quarantine" policy and answers success to it, so no file reads as quarantined there.

**libsystem_trace** (`src/closed/trace`, 197 of Apple's 197 exports) is closed at Apple, so it is written from the behaviour and disassembly of 26.7.2: `os_log` objects, types, enablement and preference plists, argument buffers, composition and packs, hooks, activities, signposts, state handlers, metrics, the `_os_trace_*` helpers, the RTLog rings and log backtraces.  Tracepoints go to logd through libdispatch's voucher calls, as Apple's do.  `libSystem`'s initializer calls `_libtrace_init`, and the fork child handler `_libtrace_fork_child`.  `test/trace_test.c` calls the same functions of two libraries: `sh src/closed/trace/mac.sh OUT` compares ours with Apple's on a Mac (CI job `libsystem_trace` of `mac.yml`); in the full root (`tools/full.sh`, `kern.darwinator.use_cache=0`) the program gives the same output with our library as ours does elsewhere, apart from image ids and the empty texts of `mach_error_string` there.  Not verified: what logd and diagnosticd receive (the payload layout of log, signpost and activity tracepoints is partly inferred and no logd has read it), the `diagnosticd`/`logd` pipes and control messages, and the layout of the private blob structure that `os_log_fmt_compose` and `os_log_backtrace_serialize_to_blob` take.

## The full root
`test/corecrypto.sh` (macOS, CI job `corecrypto`) links one program with Apple's libcorecrypto and with our objects: 1806 lines, identical (macOS 26.7.2; the same output from our dylib under darwinator).  `test/corecrypto_pk_test.c` (same script) covers big number arithmetic, AES-SIV, scrypt, HMAC-MD2, X25519/X448 and Ed25519/Ed448 (signatures of macOS are randomized; each side verifies the other's).  Known difference: PBKDF2 over MD2 (ours is RFC 8018; macOS's output is not), which the test leaves out.

`tools/full.sh DYLDREPO WORK OUT LIBDISPATCH LIBXPC LIBCXX LLVMDIR LIBOBJC` builds dyld, every library we have and a `libSystem.B` that re-exports all of `/usr/lib/system` (`PEAR_EXTERNAL=1`: `libsystem_c` 1360/1360, `libsystem_info` 431/431), and lists strong imports nothing exports.  `tools/small-libs.sh` also builds `libremovefile` (Apple's source, 14/14) and `libcommonCrypto` (222/245: our code over OpenSSL's libcrypto and Apple's libcn; missing only the 23 collaborative key generation calls `CCCKG*`, whose protocol is not published; `src/commoncrypto/mac.sh` compares it with Apple's).  State, boot test and what blocks: `docs/development/USR-LIB-SYSTEM.md`.

## Libraries that do replace Apple's on a Mac
| library | build | test on macOS (CI, `.github/workflows/mac.yml`) |
|---|---|---|
| `libiconv.2.dylib`, `libcharset.1.dylib`, 25 modules in `/usr/lib/i18n` | `src/libiconv/build.sh OUT` | macOS 26: the same 989 lines of output as Apple's, loaded with `DYLD_LIBRARY_PATH` |
| `libresolv.9.dylib` (155 of 155 exports) | `src/libresolv/build.sh OUT` | macOS 15 and 26: the same 389 lines as Apple's, loaded with `DYLD_LIBRARY_PATH` |

| `libsystem_m.dylib` (846 of 846 exports) | `src/libm/mac.sh OUT` | macOS 15 and 26: 21,904 results of 115 functions, 96.8 % bit for bit the same, all within 2 ulp (tgamma/lgamma: Apple's shipped code differs from the open source) |
| `libsystem_info.dylib` (431 of 431 exports, no mDNS module) | `src/libinfo/mac.sh OUT` | macOS 15 and 26: 31 lines identical (passwd/group, `mbr_*` through the real opendirectoryd, getaddrinfo from the files) |
| `libsystem_malloc.dylib` (118 of 118 exports) | `src/libmalloc/mac.sh OUT` | macOS 15 and 26 CI: the same 52 lines as Apple's, put in by interposing.  `DYLD_LIBRARY_PATH` replaces it only where dyld accepts roots, see below |
| `libsystem_blocks.dylib` (19 of 19) | `src/libclosure/mac.sh OUT` | macOS 15 and 26: the Blocks test |
| `libcopyfile.dylib` (11 of 11 exports) | `src/libcopyfile/mac.sh OUT` | macOS 15 and 26: copyfile(3) flags, recursive copies, xattrs, state callbacks, `xattr_flags` calls, outputs compared (job added in round 4) |
| `libmacho.dylib` (90 of 90 exports, cctools) | `src/libmacho/mac.sh OUT` | macOS 15 and 26: arch table, fat arch choice, section lookups on the program's own header, the `swap_*` functions on made-up structures, outputs compared (job added in round 4) |
| `libsystem_dnssd.dylib` (45 of 61 exports; the other 16, `DNSServiceAttr*` and the `*Ex` calls, are Apple additions not in the open source) | `src/libdnssd/mac.sh OUT`, FreeBSD: `tools/small-libs.sh` | macOS 15 and 26: TXT record calls, full names, a query for localhost, register + browse + resolve against the system's mDNSResponder, outputs compared (job added in round 4) |

**When dyld takes a file instead of the cache's copy** (`ProcessConfig::DyldCache::isOverridablePath`, dyld source).  A Mac with a sealed system volume and no root found at boot (the CI runners) is in "customer" mode: only `libdispatch.dylib` can be replaced.  Otherwise every cache dylib can, except `libSystem.B`, `libsystem_secinit` and `libsystem_sandbox`, which also need the AMFI answer bit `0x200`.  Checked 2026-12-25: on a Mac VM with SIP off and `amfi_get_out_of_my_way=1`, and on pearOS (darwinator, Apple's cache, both Apple's dyld 1387.2 and ours), `DYLD_LIBRARY_PATH` replaces `libsystem_malloc` (`dladdr(malloc)` names our file) and `test/malloc_test.c` prints the same 52 lines, with the Mac-built and with the FreeBSD-built (`tools/build.sh`) library.  So nothing has to change in dyld for pearOS.  One condition to keep: once our dyld runs as PID 1 it scans for roots at the on-disk paths, so the replacement libraries should be installed at `/usr/lib/system/`, not only named by `DYLD_LIBRARY_PATH`.

The data libiconv reads (`/usr/share/i18n`) is the system's.  `libSystem.B.dylib` itself cannot be replaced on a Mac: Apple's dyld calls Apple's initializer; it runs under our dyld and darwinator (`test/run.sh`).

**XPC modules of libsystem_info.**  Libinfo's directory, membership and configuration-profile code speaks XPC to opendirectoryd.  Its private headers are replaced by small shims in `src/libsystem/include` (`xpc/private.h`, `opendirectory/odipc.h`, `bootstrap_priv.h`, `os/activity.h`), written from the observed wire.  A root without libxpc must not run code that calls into it, so by default `tools/split.py` leaves those objects out.  With `PEAR_EXTERNAL=1` (set it for `tools/build.sh` or `tools/resplit.sh`) it keeps them (15 objects of Libc and Libinfo: `psort`, filesec/ACL, `mbr_*`, the NIS client, the directory-service module) and links each library with a weak two-level reference to `libdispatch`, `libxpc` and `libsystem_notify` (stub `.tbd` files made from the names used): a root that has those libraries binds as Apple's does, `tools/umbrella.sh` re-exports them from `libSystem.B`.  The stand-ins for `dispatch_*` and `notify_*` in `stubs.c` are not built then, so they cannot hide the real ones.  Tested under darwinator with libdispatch, libxpc (157 of 800 exports implemented, the rest answer 0), libobjc, libc++, libcompiler_rt and the small libraries in the root: 47 checks, 0 failed (the CI job runs the default root only).

Source: the open projects at github.com/apple-oss-distributions (APSL 2.0); our changes are marked as such.

## Upstream sources (starting point)
`upstream/` holds unmodified source of other open projects (see [PROVENANCE.md](PROVENANCE.md): origin, commit, licence), taken so that this repository starts from working code instead of from nothing.  Our own work goes beside it, not inside it.
The survey of the projects these come from: https://github.com/pearOS-bsd/docs/blob/main/development/EXISTING-PROJECTS.md

## copyfile, removefile (done), Libnotify client (in progress)
`src/copyfile-removefile`: Apple's `copyfile` and `removefile` built unmodified on macOS as private-path dylibs, with shims for the private SDK headers.  `make test` runs one program against the system's library and against ours and diffs the output; `make exports` compares the export tables (11 of 11 and 14 of 14); `make interpose-test` injects ours with `DYLD_INSERT_LIBRARIES` into real programs and proves by a log that ours ran.  CI: `.github/workflows/compat-macos.yml` (macOS runner).  Details and evidence: `docs/development/SYSTEM-DAEMONS.md`.
`src/libnotify`: the same method for the `notify(3)` client library (`upstream/Libnotify`), work in progress.  `upstream/syslog` (ASL, syslogd) is only stored so far.
