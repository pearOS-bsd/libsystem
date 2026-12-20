# SPDX-License-Identifier: BSD-2-Clause (our script; the sources it compiles are Apple's Libc, APSL-2.0)
# Sourced by tools/build.sh and tools/resplit.sh (needs CC CFL LCF NM B LC W R and the directory $B/cvar): the other variant targets of Libc's Xcode project
# (xcodescripts/variants.xcconfig, x86_64) that make the names libsystem_c exports besides the base ones:
#   INODE32: fts, getmntinfo, glob, nftw, opendir, readdir, rewinddir, scandir, seekdir, telldir, scandir_b, statx_np with 32-bit inodes (the plain names; the base objects are $INODE64)
#   PRE1050: daemon (the plain name; the base object is daemon$1050)
#   DARWINEXTSN: popen ($DARWIN_EXTSN)
#   CANCELABLE: lockf, system, sigpause (system.c is in stdlib) (the plain names; the base objects are $NOCANCEL)
# The Apple flags are those of the xcconfig; a symbol the variant defines that the base objects define too gets a private name.
mkdir -p $B/cvar
$NM -g -U -j $B/c/*.o 2>/dev/null | sort -u > $B/cvar/base_all.syms
for f in fts getmntinfo glob nftw opendir readdir rewinddir scandir seekdir telldir scandir_b statx_np; do
	s=$(find $LC/gen $LC/sys -name $f.c | head -1); [ -n "$s" ] || continue
	x=$(awk -v f=$f.c '$1 == f { $1 = ""; print; exit }' $B/flags)
	$CC $CFL $LCF $x -U__DARWIN_64_BIT_INO_T -D__DARWIN_64_BIT_INO_T=0 -DBUILDING_VARIANT -DVARIANT_INODE32 -c $s -o $B/cvar/ext_ino32_$f.o 2>$B/cvar/ext_ino32_$f.err && rm $B/cvar/ext_ino32_$f.err
done
s=$(find $LC/gen -name daemon.c | head -1)
$CC $CFL $LCF -U__DARWIN_VERS_1050 -D__DARWIN_VERS_1050=0 -DBUILDING_VARIANT -DVARIANT_PRE1050 -c $s -o $B/cvar/ext_pre1050_daemon.o 2>$B/cvar/ext_pre1050_daemon.err && rm $B/cvar/ext_pre1050_daemon.err
s=$(find $LC/gen -name popen.c | head -1)
$CC $CFL $LCF -DBUILDING_VARIANT -DVARIANT_DARWINEXTSN -c $s -o $B/cvar/ext_popen.o 2>$B/cvar/ext_popen.err && rm $B/cvar/ext_popen.err
for f in lockf:gen:LOCKF system:stdlib:SYSTEM sigcompat:compat-43:SIGPAUSE; do
	n=${f%%:*}; d=${f#*:}; d=${d%:*}; a=${f##*:}
	s=$(find $LC/$d -name $n.c | head -1); [ -n "$s" ] || continue
	$CC $CFL $LCF -DLIBC_ALIAS_$a -U__DARWIN_NON_CANCELABLE -D__DARWIN_NON_CANCELABLE=0 -DBUILDING_VARIANT -DVARIANT_CANCELABLE -c $s -o $B/cvar/nc_$n.o 2>$B/cvar/nc_$n.err && rm $B/cvar/nc_$n.err
done
for o in $B/cvar/ext_ino32_*.o $B/cvar/ext_pre1050_*.o $B/cvar/ext_popen.o; do
	[ -f $o ] || continue
	args=; for s in $($NM -g -U -j $o | sort | comm -12 - $B/cvar/base_all.syms); do args="$args --redefine-sym $s=_pear_dup$s"; done
	[ -z "$args" ] || /usr/local/llvm21/bin/llvm-objcopy $args $o || exit 1
done
# libsystem_c exports memcpy, strlen, bzero ... as aliases of libsystem_platform's __platform_* (Libc's xcodescripts/alias.list, linked with -alias_list on a Mac):
# one jump each, as an object, because the original lives in another dylib
awk 'NF == 2 { printf ".globl %s\n.p2align 4\n%s:\n\tjmp %s\n", $2, $2, $1 }' $LC/xcodescripts/alias.list > $B/cvar/alias_thunks.s
$CC -x assembler --target=x86_64-apple-macosx14.0 -c $B/cvar/alias_thunks.s -o $B/cvar/ext_alias_thunks.o || exit 1
