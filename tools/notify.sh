#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause (our script; Libnotify is Apple's, APSL-2.0)
# /usr/lib/system/libsystem_notify.dylib from Libnotify (the client of notifyd: notify_post, notify_register_*, notify_check ...), called by small-libs.sh
#   sh tools/notify.sh DYLDREPO WORK OUT
R=$(cd "$(dirname "$0")/.." && pwd); D=$(cd "$1" && pwd) || exit 1; W=$(cd "$2" && pwd); OUT=$(cd "$3" && pwd)
. $R/tools/env.sh
N=$W/Libnotify; B=$W/small-obj/libsystem_notify; rm -rf $B; mkdir -p $B/mig $B/inc/os
[ -d $W/launchd ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/launchd $W/launchd || exit 1
cp $W/Libc/collections/PublicHeader/*.h $B/inc/os/
P=$W/libplatform
# notify_probes.h is made by dtrace from the .d on a Mac: here every probe does nothing
awk -F'[ \t(]+' '/probe /{ n=""; for (i=1;i<=NF;i++) if ($i=="probe") n=$(i+1); u=toupper(n); printf "#define NOTIFY_%s(...) ((void)0)\n#define NOTIFY_%s_ENABLED() 0\n", u, u }' $N/notify_probes.d > $B/inc/notify_probes.h
# the client side of the Mach interface to notifyd (the daemon's side is d/darwin/notifyd)
for m in notify_ipc notify_old_ipc; do
	$CC -E -x c -undef -D__MIGCOM__ -D__x86_64__ --target=x86_64-apple-macosx14.0 -nostdinc -I$W/libsystem-obj/inc -I$N -I$I -I$X/osfmk $N/$m.defs | $W/build/mig/migcom -novouchers \
		-header $B/mig/$m.h -user $B/mig/${m}User.c -server /dev/null -sheader /dev/null || exit 1
done
FL="$CFL -DPRIVATE=1 -DLIBNOTIFY_BUILD=1 -I$N -I$B/mig -I$B/inc -I$P/private -I$P/include -I$W/launchd/liblaunch -I$W/Libc -I$X/osfmk -include mach/notify.h -include servers/bootstrap.h -I$W/libsystem-obj/inc -I$W/libdispatch -I$W/libdispatch/private -I$Y/wrappers -I$Y/wrappers/libproc -I$G/include -I$W/dyld/include -I$X/libkern -I$R/src/libsystem/include -ffreestanding -include stdatomic.h"
for f in $N/libnotify.c $N/notify_client.c $N/table.c $B/mig/notify_ipcUser.c $B/mig/notify_old_ipcUser.c; do
	$CC $FL -c $f -o $B/$(basename $f).o 2>$B/$(basename $f).err && rm $B/$(basename $f).err
done
ls $B/*.err 2>/dev/null | while read e; do echo "== $e"; head -6 $e; done
ls $B/*.o >/dev/null 2>&1 || exit 1
$NM -g -U -j $B/*.o | sort -u > $B/defined.txt; sort -u $R/exports/libsystem_notify.exp > $B/apple.txt
comm -12 $B/defined.txt $B/apple.txt > $B/export.list
$LD -arch x86_64 -platform_version macos 14.0 14.0 -dylib --error-limit=0 -install_name /usr/lib/system/libsystem_notify.dylib -compatibility_version 1 -current_version 1 \
	-undefined dynamic_lookup -exported_symbols_list $B/export.list -o $OUT/usr/lib/system/libsystem_notify.dylib $B/*.o || exit 1
echo "libsystem_notify: exports $(wc -l < $B/export.list | tr -d ' ') of Apple's $(wc -l < $B/apple.txt | tr -d ' ')"
comm -13 $B/defined.txt $B/apple.txt | sed 's/^/libsystem_notify /' >> $W/small-obj/missing.txt
