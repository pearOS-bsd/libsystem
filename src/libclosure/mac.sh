#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac: our Blocks runtime as /usr/lib/system/libsystem_blocks.dylib, then test/blocks_test.c with Apple's and with ours in
# its place (DYLD_LIBRARY_PATH).  Checks the exports against Apple's list and that dyld really loaded ours.
#   sh src/libclosure/mac.sh OUT
set -e
S=$(cd "$(dirname "$0")" && pwd); R=$(cd "$S/../.." && pwd); OUT=${1:?usage: $0 OUT}; mkdir -p "$OUT/usr/lib/system"; OUT=$(cd "$OUT" && pwd)
L=$OUT/usr/lib/system/libsystem_blocks.dylib
cc -Os -fblocks -w -I"$S" -I"$S/include" -dynamiclib -install_name /usr/local/lib/libsystem_blocks.dylib -compatibility_version 1 -current_version 96 \
	-o "$L" "$S/runtime.c" "$S/data.c"
# the name is set afterwards: given /usr/lib/system/ to link with, Apple's linker looks for sibling libraries the public SDK lacks
install_name_tool -id /usr/lib/system/libsystem_blocks.dylib "$L"
codesign -f -s - "$L"
nm -gUj "$L" | sort > "$OUT/have"
missing=$(sort "$R/exports/libsystem_blocks.exp" | comm -23 - "$OUT/have" | tr '\n' ' ')
echo "exports missing: ${missing:-none}"
cat > "$OUT/who.c" <<'END'
#include <dlfcn.h>
#include <stdio.h>
extern void *_Block_copy(const void *);
__attribute__((constructor)) static void who(void) { Dl_info d; if (dladdr((void *)_Block_copy, &d)) fprintf(stderr, "_Block_copy from %s\n", d.dli_fname); }
END
cc -w -fblocks -o "$OUT/blocks_test" "$R/test/blocks_test.c" "$OUT/who.c"
echo "Apple's:"; "$OUT/blocks_test"
echo "ours:"; DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/blocks_test" 2> "$OUT/who.txt"; cat "$OUT/who.txt"
grep -q "_Block_copy from $L" "$OUT/who.txt" || { echo "FAIL: our libsystem_blocks was not loaded"; exit 1; }
[ -z "$missing" ] || exit 1
echo PASS
