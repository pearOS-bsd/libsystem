#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac: our libsystem_info (Apple's Libinfo sources, compiled with our shims for the private headers) as /usr/lib/system/libsystem_info.dylib, then
# test/libinfo_test.c with Apple's and with ours in its place (DYLD_LIBRARY_PATH): same answers from opendirectoryd, the files and the database lookups.
#   sh src/libinfo/mac.sh OUT
set -e
S=$(cd "$(dirname "$0")" && pwd); R=$(cd "$S/../.." && pwd); OUT=${1:?usage: $0 OUT}; mkdir -p "$OUT/usr/lib/system"; OUT=$(cd "$OUT" && pwd); W=$OUT/work; mkdir -p "$W/obj"
[ -d "$W/Libinfo" ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/Libinfo "$W/Libinfo"
[ -d "$W/dyld" ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/dyld "$W/dyld"
# private headers of other Apple projects, read at build time only (nothing is copied into this repository): libdispatch's private/, xnu's net/netsrc.h, libplatform's os/variant_private.h
[ -d "$W/libdispatch" ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/libdispatch "$W/libdispatch"
mkdir -p "$W/inc/dispatch" "$W/inc/net" "$W/inc/os"; cp "$W"/libdispatch/private/*.h "$W/inc/dispatch/"
[ -f "$W/inc/net/netsrc.h" ] || curl -fsSL -o "$W/inc/net/netsrc.h" https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/net/netsrc.h
[ -f "$W/inc/net/net_api_stats.h" ] || curl -fsSL -o "$W/inc/net/net_api_stats.h" https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/net/net_api_stats.h
mkdir -p "$W/inc/netinet"; [ -f "$W/inc/netinet/in_stat.h" ] || curl -fsSL -o "$W/inc/netinet/in_stat.h" https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/netinet/in_stat.h
[ -f "$W/inc/net/ntstat.h" ] || curl -fsSL -o "$W/inc/net/ntstat.h" https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/net/ntstat.h
[ -f "$W/inc/os/variant_private.h" ] || curl -fsSL -o "$W/inc/os/variant_private.h" https://raw.githubusercontent.com/apple-oss-distributions/Libc/main/os/variant_private.h
I=$W/Libinfo; L=$OUT/usr/lib/system/libsystem_info.dylib
FL="-arch x86_64 -O2 -w -DDS_AVAILABLE -include $S/compat.h -I$R/src/libsystem/include -I$W/inc -I$I/Libinfo -I$I/lookup.subproj -I$I/gen.subproj -I$I/membership.subproj -I$I/rpc.subproj -I$I/nis.subproj -I$I/dns.subproj -I$I/util.subproj -idirafter $W/dyld/include"
: > "$W/failed.txt"
# (the mDNS module needs libsystem_dnssd's headers and mDNSResponder: not built, a stub says there is no such module)
for f in $I/Libinfo/*.c $I/lookup.subproj/*.c $I/gen.subproj/*.c $I/membership.subproj/*.c $I/rpc.subproj/*.c $I/nis.subproj/*.c $I/dns.subproj/*.c $I/util.subproj/*.c; do
	case $f in *mdns_module.c|*/hton.c) continue ;; esac
	X=; case $f in */ip6opt.c|*/rthdr.c) X=-D__APPLE_USE_RFC_2292 ;; esac
	cc $FL $X -c "$f" -o "$W/obj/$(basename "$f").o" 2> "$W/obj/$(basename "$f").err" || { echo "$f" >> "$W/failed.txt"; grep -m3 error: "$W/obj/$(basename "$f").err"; }
done
echo "left out: $(wc -l < "$W/failed.txt" | tr -d ' ')"; cat "$W/failed.txt"
cat > "$W/mdns_stub.c" <<'END'
#include <stdint.h>
#include <netinet/in.h>
#include <libkern/OSByteOrder.h>
void *si_module_static_mdns(void) { return 0; }
/* util.subproj/hton.c: the same four functions; the SDK's <netinet/in.h> makes these names macros, so the file cannot be compiled as it is */
#undef ntohl
#undef htonl
#undef ntohs
#undef htons
uint32_t ntohl(uint32_t x) { return OSSwapBigToHostInt32(x); }
uint32_t htonl(uint32_t x) { return OSSwapHostToBigInt32(x); }
uint16_t ntohs(uint16_t x) { return OSSwapBigToHostInt16(x); }
uint16_t htons(uint16_t x) { return OSSwapHostToBigInt16(x); }
END
cc -arch x86_64 -c "$W/mdns_stub.c" -o "$W/obj/mdns_stub.o"
cc -arch x86_64 -dynamiclib -install_name /usr/local/lib/libsystem_info.dylib -compatibility_version 1 -current_version 600 -Wl,-undefined,dynamic_lookup \
	-o "$L" "$W"/obj/*.o
install_name_tool -id /usr/lib/system/libsystem_info.dylib "$L"
codesign -f -s - "$L"
nm -gUj "$L" | sort -u > "$OUT/have"
echo "exports of Apple's list present: $(sort -u "$R/exports/libsystem_info.exp" | comm -12 - "$OUT/have" | wc -l | tr -d ' ') of $(sort -u "$R/exports/libsystem_info.exp" | wc -l | tr -d ' ')"
cc -arch x86_64 -w -o "$OUT/libinfo_test" "$R/test/libinfo_test.c" -I"$I/membership.subproj" -include "$I/membership.subproj/membershipPriv.h"
"$OUT/libinfo_test" who | tee "$OUT/who-apple.txt"
DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/libinfo_test" who | tee "$OUT/who-ours.txt"
grep -q "getpwnam from $L" "$OUT/who-ours.txt" || { echo "FAIL: our libsystem_info was not loaded"; exit 1; }
"$OUT/libinfo_test" > "$OUT/apple.txt"
DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/libinfo_test" > "$OUT/ours.txt" || { echo "ours crashed after $(wc -l < "$OUT/ours.txt") lines"; DYLD_LIBRARY_PATH="$OUT/usr/lib/system" lldb -b -o run -o bt -o "image lookup -a \$pc" -- "$OUT/libinfo_test" 2>&1 | tail -25; exit 1; }
cat "$OUT/ours.txt"
diff "$OUT/apple.txt" "$OUT/ours.txt" && echo "identical: $(wc -l < "$OUT/ours.txt" | tr -d ' ') lines"
echo PASS
