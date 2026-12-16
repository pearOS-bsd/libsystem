# libsystem

The system C library layer (what `/usr/lib/libSystem.B.dylib` is made of): `libsyscall` (system calls and Mach traps, the user side of `darwinator`), `Libc`, `Libm`, `libpthread`, `libplatform`, `libmalloc`, `libclosure`, `libinfo`, `copyfile`, `removefile`.

**Status: started** — `src/libclosure` (the Blocks runtime) is integrated, builds and passes its tests on FreeBSD; the rest is still only in `upstream/`.  It is one piece of a cache of our own for pearOS (see `docs/development/CACHE-LIBRARIES.md` in https://github.com/pearOS-bsd/docs).

Source: the open projects at github.com/apple-oss-distributions (APSL 2.0); our changes are marked as such.

## Upstream sources (starting point)
`upstream/` holds unmodified source of other open projects (see [PROVENANCE.md](PROVENANCE.md): origin, commit, licence), taken so that this repository starts from working code instead of from nothing.  Our own work goes beside it, not inside it.
The survey of the projects these come from: https://github.com/pearOS-bsd/docs/blob/main/development/EXISTING-PROJECTS.md

## copyfile, removefile (done), Libnotify client (in progress)
`src/copyfile-removefile`: Apple's `copyfile` and `removefile` built unmodified on macOS as private-path dylibs, with shims for the private SDK headers.  `make test` runs one program against the system's library and against ours and diffs the output; `make exports` compares the export tables (11 of 11 and 14 of 14); `make interpose-test` injects ours with `DYLD_INSERT_LIBRARIES` into real programs and proves by a log that ours ran.  CI: `.github/workflows/compat-macos.yml` (macOS runner).  Details and evidence: `docs/development/SYSTEM-DAEMONS.md`.
`src/libnotify`: the same method for the `notify(3)` client library (`upstream/Libnotify`), work in progress.  `upstream/syslog` (ASL, syslogd) is only stored so far.
