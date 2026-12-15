#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# builds test/libsystem_test.c and runs it in ROOT (the tree of tools/build.sh), where no file of Apple's exists.  As root, with darwinator.ko loaded:
#   sh test/run.sh WORK ROOT
R=$(cd "$(dirname "$0")/.." && pwd); W=$1; ROOT=$2
CC=${CC:-/usr/local/llvm21/bin/clang}; LD=${LD64:-/usr/local/llvm21/bin/ld64.lld}; NM=/usr/local/llvm21/bin/llvm-nm
mkdir -p $ROOT/tmp $ROOT/dev $ROOT/usr/local/bin $ROOT/etc $ROOT/private
# the files Libinfo's file module reads, as macOS lays them out
printf 'root:*:0:0:System Administrator:/var/root:/bin/sh\npear:*:501:20:Pear:/Users/pear:/bin/zsh\n' > $ROOT/etc/passwd
cp $ROOT/etc/passwd $ROOT/etc/master.passwd 2>/dev/null
awk -F: '{ printf "%s:%s:%s:%s::0:0:%s:%s:%s\n", $1, $2, $3, $4, $5, $6, $7 }' $ROOT/etc/passwd > $ROOT/etc/master.passwd
printf 'wheel:*:0:root\nstaff:*:20:pear\n' > $ROOT/etc/group
printf '127.0.0.1\tlocalhost\n192.0.2.7\tpearhost\n' > $ROOT/etc/hosts
$CC --target=x86_64-apple-macosx14.0 -nostdinc -isystem $($CC --print-resource-dir)/include -isystem $W/sdk/usr/include -DXNU_PLATFORM_MacOSX -fno-stack-protector -D_FORTIFY_SOURCE=0 -w -c $R/test/libsystem_test.c -o /tmp/libsystem_test.o || exit 1
$LD -arch x86_64 -platform_version macos 14.0 14.0 -syslibroot $ROOT -e _main -o $ROOT/usr/local/bin/libsystem_test /tmp/libsystem_test.o $ROOT/usr/lib/libSystem.B.dylib || exit 1
mounted=; mount | grep -q " $ROOT/dev " || { mount -t devfs devfs $ROOT/dev && mounted=1; }
old=$(sysctl -n kern.darwinator.use_cache)
sysctl kern.darwinator.dyld=1 kern.darwinator.use_cache=0 >/dev/null
timeout 60 chroot $ROOT /usr/local/bin/libsystem_test; st=$?
sysctl kern.darwinator.use_cache=$old >/dev/null
[ -z "$mounted" ] || umount $ROOT/dev
echo "status $st"; cat $W/libsystem-obj/split/coverage.txt 2>/dev/null; exit $st
