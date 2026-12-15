#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# libresolv.9.dylib (install name, exports and versions of Apple's) from Apple's open libresolv (upstream/libresolv).
#   sh src/libresolv/build.sh OUT [HEADERS]
# HEADERS: a directory for the clones that hold the private headers Apple's public SDK does not ship (fetched when missing).
set -e
S=$(cd "$(dirname "$0")" && pwd); R=$(cd "$S/../.." && pwd); U=$R/upstream/libresolv; OUT=${1:?usage: $0 OUT [HEADERS]}
CC=${CC:-cc}; B=$OUT/obj-resolv; H=${2:-$OUT/headers}
mkdir -p "$B/inc/mach-o" "$OUT/usr/lib" "$H"
get() { [ -d "$H/$1" ] || git clone -q --depth 1 --branch "$2" "https://github.com/apple-oss-distributions/$1" "$H/$1"; }
get configd configd-1405.100.8
get Libnotify Libnotify-348.100.7
get Libinfo Libinfo-600
get dyld dyld-1378
cp "$H/configd/dnsinfo/dnsinfo.h" "$H/Libnotify/notify_private.h" "$H/Libinfo/lookup.subproj/si_module.h" \
	"$H/Libinfo/lookup.subproj/netdb_async.h" "$H/Libinfo/lookup.subproj/si_data.h" "$H/Libinfo/lookup.subproj/ils.h" \
	"$H/Libinfo/lookup.subproj/aliasdb.h" "$B/inc/"
cp "$H/dyld/include/mach-o/dyld_priv.h" "$B/inc/mach-o/"
objs=
for f in "$U"/*.c; do
	o=$B/$(basename "$f" .c).o
	$CC -Os -fno-common -w -I"$U" -I"$B/inc" -I"$S/include" -c "$f" -o "$o"
	objs="$objs $o"
done
$CC -dynamiclib -install_name /usr/lib/libresolv.9.dylib -compatibility_version 1 -current_version 96 -pthread \
	-Wl,-exported_symbols_list,"$R/exports/libresolv.9.exp" -o "$OUT/usr/lib/libresolv.9.dylib" $objs $LDFLAGS
rm -rf "$B"
echo "built $OUT/usr/lib/libresolv.9.dylib"
