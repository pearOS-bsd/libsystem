#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Re-links /usr/lib/libSystem.B.dylib of a finished build so that it also re-exports the libraries named in EXTRA
# (as Apple's umbrella re-exports libdispatch and libxpc), and recompiles init.c, which then starts them:
#   sh tools/umbrella.sh DYLDREPO WORK OUT "libdispatch libxpc"
# OUT/usr/lib/system must already hold those dylibs (libdispatch/tools/build.sh, libxpc/tools/build.sh).
# The first part is the variable block of build.sh (same flags as the first build).
R=$(cd "$(dirname "$0")/.." && pwd); D=$(cd "$1" && pwd) || exit 1; W=$2; OUT=$3; EXTRA=$4
[ -n "$OUT" ] || { echo "usage: $0 DYLDREPO WORK OUT \"libdispatch libxpc\""; exit 1; }
. $R/tools/env.sh
B=$W/libsystem-obj; S=$B/split; [ -d $S/libSystem.B ] || { echo "no finished build in $W"; exit 1; }
$CC $CFL -I$Y/wrappers -I$LC/darwin -I$X/libsyscall/os -c $R/src/libsystem/init.c -o $S/libSystem.B/init.o || exit 1
SYS=$OUT/usr/lib/system; RE=""
for l in libsystem_kernel libsystem_platform libsystem_pthread libsystem_malloc libsystem_c libsystem_blocks libsystem_info libsystem_m libdyld $EXTRA; do
	[ -f $SYS/$l.dylib ] || { echo "missing $SYS/$l.dylib"; exit 1; }
	RE="$RE -reexport_library $SYS/$l.dylib"
done
# the initializer's weak imports of libraries that may not be built yet: left to the run time (NULL there)
MAYBE="-U __sanitizers_init -U __libtrace_init -U __libtrace_fork_child -U __libsecinit_initializer -U __container_init -U __dirhelper"
$LD -arch x86_64 -platform_version macos 14.0 14.0 -dylib --error-limit=0 -install_name /usr/lib/libSystem.B.dylib -compatibility_version 1 -current_version 1356 \
	-o $OUT/usr/lib/libSystem.B.dylib $MAYBE $(ls $S/libSystem.B/*.o) $RE || exit 1
echo "libSystem.B.dylib re-exports: $EXTRA"
