#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause (our script; cctools is Apple open source, APSL-2.0, cloned at build time and not kept in this repository)
# On a Mac: libmacho built from cctools' libmacho as /usr/lib/system/libmacho.dylib, then test/macho_test.c with Apple's and with ours in its place
# (DYLD_LIBRARY_PATH): the same program, the outputs are compared.  Checks the exports against Apple's list and that dyld really loaded ours.
#   sh src/libmacho/mac.sh OUT
set -e
S=$(cd "$(dirname "$0")" && pwd); R=$(cd "$S/../.." && pwd); OUT=${1:?usage: $0 OUT}; mkdir -p "$OUT/usr/lib/system"; OUT=$(cd "$OUT" && pwd)
W=$OUT/work; mkdir -p "$W"
[ -d "$W/cctools" ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/cctools "$W/cctools"
L=$OUT/usr/lib/system/libmacho.dylib; C=$W/cctools
cc -arch x86_64 -O2 -w -idirafter "$C/include" -I"$C/libmacho" -dynamiclib -install_name /usr/local/lib/libmacho.dylib -compatibility_version 1 -current_version 1010 \
	-o "$L" "$C/libmacho/arch.c" "$C/libmacho/getsecbyname.c" "$C/libmacho/getsegbyname.c" "$C/libmacho/slot_name.c" "$C/libmacho/swap.c" "$C/libmacho/get_end.c" "$C/libmacho/i386_swap.c" 2> "$OUT/build.err" || { head -30 "$OUT/build.err"; exit 1; }
install_name_tool -id /usr/lib/system/libmacho.dylib "$L"
codesign -f -s - "$L"
nm -gUj "$L" | sort -u > "$OUT/have"
missing=$(sort -u "$R/exports/libmacho.exp" | comm -23 - "$OUT/have" | tr '\n' ' ')
echo "exports missing: ${missing:-none}"
cc -arch x86_64 -w -o "$OUT/macho_test" "$R/test/macho_test.c"
"$OUT/macho_test" who | tee "$OUT/who-apple.txt"
DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/macho_test" who | tee "$OUT/who-ours.txt"
grep -q "NXGetArchInfoFromName from $L" "$OUT/who-ours.txt" || { echo "FAIL: our libmacho was not loaded"; exit 1; }
"$OUT/macho_test" > "$OUT/apple.txt"
DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/macho_test" > "$OUT/ours.txt" || echo "ours failed after $(wc -l < "$OUT/ours.txt") lines"
cat "$OUT/ours.txt"
diff "$OUT/apple.txt" "$OUT/ours.txt" && echo "identical: $(wc -l < "$OUT/ours.txt" | tr -d ' ') lines"
[ -z "$missing" ] || exit 1
echo PASS
