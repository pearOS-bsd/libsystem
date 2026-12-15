#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac: the test with Apple's libresolv, then the same binary with ours (DYLD_LIBRARY_PATH), and compare.
T=$(cd "$(dirname "$0")" && pwd); OUT=$(cd "${1:?usage: $0 OUT}" && pwd) || exit 1
W=$(mktemp -d "${TMPDIR:-/tmp}/resolvtest.XXXXXX") || exit 1
cc -w -o "$W/t" "$T/resolv_test.c" -lresolv -lpthread || exit 1
TZ=UTC "$W/t" > "$W/apple.txt" 2> "$W/apple.err" || { echo "Apple's run failed ($?)"; tail -5 "$W/apple.txt"; exit 1; }
st=0
TZ=UTC DYLD_LIBRARY_PATH="$OUT/usr/lib" "$W/t" > "$W/ours.txt" 2> "$W/ours.err" || { echo "our run failed ($?)"; st=1; }
cat "$W/ours.err"
grep -q "res_mkquery from $OUT/usr/lib/libresolv.9.dylib" "$W/ours.err" || { echo "FAIL: our libresolv was not loaded"; st=1; }
echo "lines: $(wc -l < "$W/apple.txt" | tr -d ' '), differing: $(diff "$W/apple.txt" "$W/ours.txt" | grep -c '^<')"
diff "$W/apple.txt" "$W/ours.txt" | head -40
cmp -s "$W/apple.txt" "$W/ours.txt" || st=1
grep -A3 '^mkquery\|^nquery' "$W/ours.txt" | head
nm -gUj "$OUT/usr/lib/libresolv.9.dylib" | sort > "$W/have"
m=$(sort "$T/../../../exports/libresolv.9.exp" | comm -23 - "$W/have")
[ -z "$m" ] || { echo "FAIL: libresolv misses: $m"; st=1; }
echo "exports: $(wc -l < "$W/have" | tr -d ' ')"
rm -rf "$W"
[ $st = 0 ] && echo PASS
exit $st
