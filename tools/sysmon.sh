#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# /usr/lib/libsysmon.dylib (src/closed/sysmon), after build.sh and libxpc: sh tools/sysmon.sh DYLDREPO WORK OUT
R=$(cd "$(dirname "$0")/.." && pwd); D=$(cd "$1" && pwd) || exit 1; W=$(cd "$2" && pwd); mkdir -p "$3"; OUT=$(cd "$3" && pwd)
. $R/tools/env.sh
mkdir -p $W/sysmon-obj
$CC $CFL -fblocks -I$R/src/libsystem/include -c $R/src/closed/sysmon/libsysmon.c -o $W/sysmon-obj/libsysmon.o || exit 1
$LD -arch x86_64 -platform_version macos 14.0 14.0 -dylib -syslibroot $OUT -install_name /usr/lib/libsysmon.dylib -compatibility_version 1 -current_version 1 \
	-o $OUT/usr/lib/libsysmon.dylib $W/sysmon-obj/libsysmon.o $OUT/usr/lib/libSystem.B.dylib || exit 1
echo "libsysmon: built"
