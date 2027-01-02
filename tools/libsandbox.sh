#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# /usr/lib/libsandbox.1.dylib (src/closed/libsandbox), in a tree that has libSystem.B (tools/full.sh):  sh tools/libsandbox.sh OUT WORK
R=$(cd "$(dirname "$0")/.." && pwd); OUT=$(cd "$1" && pwd) || exit 1; W=$(cd "$2" && pwd) || exit 1
. $R/tools/env.sh
mkdir -p $W/libsandbox-obj
sh $R/src/closed/libsandbox/gen-scm.sh $W/libsandbox-obj || exit 1
for f in libsandbox sbpl; do
	$CC $CFL -fblocks -I$R/src/libsystem/include -I$W/libsandbox-obj -c $R/src/closed/libsandbox/$f.c -o $W/libsandbox-obj/$f.o || exit 1
done
$CC $CFL -fvisibility=hidden -c $R/src/closed/libsandbox/tinyscheme/ts.c -o $W/libsandbox-obj/ts.o || exit 1
$LD -arch x86_64 -platform_version macos 14.0 14.0 -dylib -syslibroot $OUT -install_name /usr/lib/libsandbox.1.dylib -compatibility_version 1 -current_version 1 \
	-o $OUT/usr/lib/libsandbox.1.dylib $W/libsandbox-obj/libsandbox.o $W/libsandbox-obj/sbpl.o $W/libsandbox-obj/ts.o $OUT/usr/lib/libSystem.B.dylib || exit 1
echo "libsandbox: built"
