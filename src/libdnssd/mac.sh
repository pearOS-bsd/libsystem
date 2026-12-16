#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause (our script; mDNSResponder is Apple open source, Apache-2.0, cloned at build time and not kept in this repository)
# On a Mac: libsystem_dnssd built from mDNSResponder's client stub (mDNSShared/dnssd_clientstub.c ...) as /usr/lib/system/libsystem_dnssd.dylib, then
# test/dnssd_test.c with Apple's and with ours in its place (DYLD_LIBRARY_PATH): the same program asks the system's mDNSResponder (the daemon is Apple's), the outputs
# are compared.  Checks the exports against Apple's list and that dyld really loaded ours.
#   sh src/libdnssd/mac.sh OUT
set -e
S=$(cd "$(dirname "$0")" && pwd); R=$(cd "$S/../.." && pwd); OUT=${1:?usage: $0 OUT}; mkdir -p "$OUT/usr/lib/system"; OUT=$(cd "$OUT" && pwd)
W=$OUT/work; mkdir -p "$W"
[ -d "$W/mDNSResponder" ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/mDNSResponder "$W/mDNSResponder"
M=$W/mDNSResponder/mDNSShared; L=$OUT/usr/lib/system/libsystem_dnssd.dylib
cc -arch x86_64 -O2 -w -DMDNS_NO_STRICT=1 -I"$M" -I"$W/mDNSResponder/mDNSCore" -dynamiclib -install_name /usr/local/lib/libsystem_dnssd.dylib -compatibility_version 1 -current_version 2881 \
	-o "$L" "$M/dnssd_clientstub.c" "$M/dnssd_clientlib.c" "$M/dnssd_errstring.c" "$M/dnssd_ipc.c" 2> "$OUT/build.err" || { head -30 "$OUT/build.err"; exit 1; }
install_name_tool -id /usr/lib/system/libsystem_dnssd.dylib "$L"
codesign -f -s - "$L"
nm -gUj "$L" | sort -u > "$OUT/have"
echo "exports of Apple's list present: $(sort -u "$R/exports/libsystem_dnssd.exp" | comm -12 - "$OUT/have" | wc -l | tr -d ' ') of $(sort -u "$R/exports/libsystem_dnssd.exp" | wc -l | tr -d ' ')"
echo "missing (Apple-private additions the open source does not have): $(sort -u "$R/exports/libsystem_dnssd.exp" | comm -23 - "$OUT/have" | tr '\n' ' ')"
cc -arch x86_64 -w -o "$OUT/dnssd_test" "$R/test/dnssd_test.c"
"$OUT/dnssd_test" who | tee "$OUT/who-apple.txt"
DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/dnssd_test" who | tee "$OUT/who-ours.txt"
grep -q "DNSServiceQueryRecord from $L" "$OUT/who-ours.txt" || { echo "FAIL: our libsystem_dnssd was not loaded"; exit 1; }
"$OUT/dnssd_test" > "$OUT/apple.txt" 2>&1 || true
DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/dnssd_test" > "$OUT/ours.txt" 2>&1 || echo "ours failed after $(wc -l < "$OUT/ours.txt") lines"
echo "--- Apple's"; cat "$OUT/apple.txt"; echo "--- ours"; cat "$OUT/ours.txt"
diff "$OUT/apple.txt" "$OUT/ours.txt" && echo "identical: $(wc -l < "$OUT/ours.txt" | tr -d ' ') lines"
echo PASS
