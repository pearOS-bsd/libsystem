# libsystem

The system C library layer (what `/usr/lib/libSystem.B.dylib` is made of): `libsyscall` (system calls and Mach traps, the user side of `darwinator`), `Libc`, `Libm`, `libpthread`, `libplatform`, `libmalloc`, `libclosure`, `libinfo`, `copyfile`, `removefile`.

**Status: milestone M1** — `tools/build.sh DYLDREPO WORK OUT` (FreeBSD, llvm21) builds `dyld`, `libSystem.B.dylib` and `libdyld.dylib` as Mach-O from Apple's open sources and our `src/libsystem`; `test/run.sh WORK OUT` runs 14 checks under darwinator with the dyld cache refused.  One image for now, exports on demand (`src/libsystem/exports.txt`); what is stubbed is listed in [NO-MAC-ROADMAP.md](https://github.com/pearOS-bsd/docs/blob/main/development/NO-MAC-ROADMAP.md).  It is not yet in the pearOS image.

Source: the open projects at github.com/apple-oss-distributions (APSL 2.0); our changes are marked as such.

## Upstream sources (starting point)
`upstream/` holds unmodified source of other open projects (see [PROVENANCE.md](PROVENANCE.md): origin, commit, licence), taken so that this repository starts from working code instead of from nothing.  Our own work goes beside it, not inside it.
The survey of the projects these come from: https://github.com/pearOS-bsd/docs/blob/main/development/EXISTING-PROJECTS.md
