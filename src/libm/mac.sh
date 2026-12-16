#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac (x86_64 or Rosetta): our libsystem_m as /usr/lib/system/libsystem_m.dylib, then test/libm_test.c with Apple's and with ours in its
# place (DYLD_LIBRARY_PATH).  Checks the exports against Apple's list, that dyld really loaded ours, and compares every result (test/ulpdiff.py).
#   sh src/libm/mac.sh OUT [MAXULP]
set -e
S=$(cd "$(dirname "$0")" && pwd); R=$(cd "$S/../.." && pwd); OUT=${1:?usage: $0 OUT [MAXULP]}; MAXULP=${2:-1}
mkdir -p "$OUT/usr/lib/system"; OUT=$(cd "$OUT" && pwd); W=$OUT/work; mkdir -p "$W"
[ -d "$W/Libm" ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/Libm "$W/Libm"
LC_ALL=C sh "$R/tools/build-m.sh" "$W"
cat "$W/libsystem-obj/m/failed.txt"; for f in $(cat "$W/libsystem-obj/m/failed.txt"); do grep -m3 error: "$W/libsystem-obj/m/$f"; done
B=$W/libsystem-obj; L=$OUT/usr/lib/system/libsystem_m.dylib; OUT_TAIL=$(basename "$OUT")/usr/lib/system/libsystem_m.dylib
# (an alias that an object defines itself, and one whose original is not here, are left out: split.py does the same)
nm -gUj "$B"/split/libsystem_m/*.o 2>/dev/null | sort -u > "$B/defined.txt"
ALIAS=$(while read o a; do grep -qx "$o" "$B/defined.txt" && ! grep -qx "$a" "$B/defined.txt" && printf ' -Wl,-alias,%s,%s' "$o" "$a"; done < "$B/split/libsystem_m.alias" || true)
cc -arch x86_64 -dynamiclib -install_name /usr/local/lib/libsystem_m.dylib -compatibility_version 1 -current_version 3000 $ALIAS \
	-o "$L" "$B"/split/libsystem_m/*.o
install_name_tool -id /usr/lib/system/libsystem_m.dylib "$L"
codesign -f -s - "$L"
nm -gUj "$L" | sort -u > "$OUT/have"
missing=$(sort -u "$R/exports/libsystem_m.exp" | comm -23 - "$OUT/have" | wc -l | tr -d ' ')
echo "exports of Apple's list missing: $missing of $(sort -u "$R/exports/libsystem_m.exp" | wc -l | tr -d ' ')"
cc -arch x86_64 -fno-builtin -w -O0 -o "$OUT/libm_test" "$R/test/libm_test.c"
"$OUT/libm_test" > "$OUT/apple.txt"
DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/libm_test" > "$OUT/ours.txt"
"$OUT/libm_test" who | tee "$OUT/who-apple.txt"
DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/libm_test" who | tee "$OUT/who-ours.txt"
! cmp -s "$OUT/who-apple.txt" "$OUT/who-ours.txt" && grep -q "sin from .*$OUT_TAIL" "$OUT/who-ours.txt" || { echo "FAIL: our libsystem_m was not loaded"; exit 1; }
wc -l "$OUT/apple.txt" "$OUT/ours.txt"
python3 "$R/test/ulpdiff.py" "$OUT/apple.txt" "$OUT/ours.txt" "$MAXULP"
echo PASS
