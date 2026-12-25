#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# The same test/closed_test.c in ROOT (the tree of tools/full.sh) on FreeBSD under darwinator, one library per NAME.
#   sh test/closed-freebsd.sh WORK ROOT [EXPECTED]      (as root, darwinator loaded; EXPECTED holds the Mac's NAME.apple files of test/closed.sh)
#   NAMES (environment) picks the libraries.
R=$(cd "$(dirname "$0")/.." && pwd); W=$1; ROOT=$2; E=$3
NAMES=${NAMES:-sandbox keymgr trial cache}
CC=${CC:-/usr/local/llvm21/bin/clang}; LD=${LD64:-/usr/local/llvm21/bin/ld64.lld}
mkdir -p $ROOT/tmp $ROOT/dev $ROOT/usr/local/bin
$CC --target=x86_64-apple-macosx14.0 -fblocks -nostdinc -isystem $($CC --print-resource-dir)/include -isystem $W/dyld-sdk/usr/include -DXNU_PLATFORM_MacOSX -fno-stack-protector -D_FORTIFY_SOURCE=0 -w -c $R/test/closed_test.c -o $ROOT/tmp/closed_test.o || exit 1
$LD -arch x86_64 -platform_version macos 14.0 14.0 -syslibroot $ROOT -e _main -o $ROOT/usr/local/bin/closed_test $ROOT/tmp/closed_test.o $ROOT/usr/lib/libSystem.B.dylib || exit 1
mounted=; mount | grep -q " $ROOT/dev " || { mount -t devfs devfs $ROOT/dev && mounted=1; }
old=$(sysctl -n kern.darwinator.use_cache)
sysctl kern.darwinator.dyld=1 kern.darwinator.use_cache=0 >/dev/null
bad=0
for n in $NAMES; do
	lib=libsystem_$n; [ $n != quarantine ] || lib=libquarantine; [ $n != keymgr ] || lib=libkeymgr; [ $n != cache ] || lib=libcache
	timeout 60 chroot $ROOT /usr/local/bin/closed_test $n /usr/lib/system/$lib.dylib > $ROOT/tmp/$n.ours 2>&1; st=$?
	echo "$n: status $st, $(wc -l < $ROOT/tmp/$n.ours | tr -d ' ') lines"
	[ $st = 0 ] || bad=1
	[ -z "$E" ] || [ ! -f $E/$n.apple ] || { echo "  differences from macOS: $(diff $E/$n.apple $ROOT/tmp/$n.ours | grep -c '^[<>]')"; diff $E/$n.apple $ROOT/tmp/$n.ours | head -20; }
done
sysctl kern.darwinator.use_cache=$old >/dev/null
[ -z "$mounted" ] || umount $ROOT/dev
exit $bad
