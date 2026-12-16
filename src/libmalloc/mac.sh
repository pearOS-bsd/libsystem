#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac: Apple's libmalloc sources built here as /usr/lib/system/libsystem_malloc.dylib, then test/malloc_test.c with Apple's and with ours in its
# place (DYLD_LIBRARY_PATH): size classes, alignment, zones, realloc, a randomised pattern, all must answer the same.
#   sh src/libmalloc/mac.sh OUT
set -e
S=$(cd "$(dirname "$0")" && pwd); R=$(cd "$S/../.." && pwd); OUT=${1:?usage: $0 OUT}; mkdir -p "$OUT/usr/lib/system"; OUT=$(cd "$OUT" && pwd); W=$OUT/work; mkdir -p "$W/obj" "$W/inc"
for p in libmalloc libplatform libpthread; do [ -d "$W/$p" ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/$p "$W/$p"; done
[ -d "$W/dyld" ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/dyld "$W/dyld"
[ -d "$W/xnu" ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/xnu "$W/xnu"
M=$W/libmalloc; P=$W/libplatform; T=$W/libpthread; X=$W/xnu; L=$OUT/usr/lib/system/libsystem_malloc.dylib
[ -f "$W/inc/thread_stack_pcs.h" ] || curl -fsSL -o "$W/inc/thread_stack_pcs.h" https://raw.githubusercontent.com/apple-oss-distributions/Libc/main/gen/thread_stack_pcs.h
# dtrace makes the probe header on a Mac; with the SDK's tool it is the same file as in Apple's build
(cd "$W/inc" && dtrace -h -s "$M/src/magmallocProvider.d" -o magmallocProvider.h)
FL="-arch x86_64 -O2 -w -DNOTE_MEMORYSTATUS_PRESSURE_NORMAL=0x1 -DNOTE_MEMORYSTATUS_PRESSURE_WARN=0x2 -DNOTE_MEMORYSTATUS_PRESSURE_CRITICAL=0x4 -DNOTE_MEMORYSTATUS_LOW_SWAP=0x8 -DNOTE_MEMORYSTATUS_PROC_LIMIT_WARN=0x10 -DNOTE_MEMORYSTATUS_MSL_STATUS=0xf0000000 -DNOTE_MEMORYSTATUS_PROC_LIMIT_CRITICAL=0x20 "-Ddyld_platform_version_macOS_13_0=((dyld_build_version_t){0xffffffff, 0x000D0000})" -ffreestanding -include stdatomic.h -D__API_AVAILABLE_PLATFORM_bridgeos(x)=bridgeos,introduced=x -D__API_UNAVAILABLE_PLATFORM_bridgeos=bridgeos,unavailable -D__API_AVAILABLE_PLATFORM_xros(x)=xros,introduced=x -D__API_UNAVAILABLE_PLATFORM_xros=xros,unavailable -DPRIVATE=1 -DOS_ATOMIC_CONFIG_MEMORY_ORDER_DEPENDENCY=1 -DMALLOC_TARGET_DRIVERKIT=0 -I$W/inc -I$M/src -I$M/include -I$M/include/malloc -I$M/private -I$M/resolver -I$P/private -I$P/include -I$P/internal -I$T/private -I$X/libkern -I$X/libsyscall/wrappers -idirafter $W/dyld/include -idirafter $X/osfmk -idirafter $X/bsd -idirafter $X/libsyscall -idirafter $X/EXTERNAL_HEADERS -idirafter $R/src/libsystem/include"
: > "$W/failed.txt"
for f in $(ls "$M"/src/*.c | grep -v -e exclaves -e malloc_type_stubs) "$M"/src/xzone_malloc/*.c; do
	cc $FL -c "$f" -o "$W/obj/$(basename "$f").o" 2> "$W/obj/$(basename "$f").err" || { echo "$f" >> "$W/failed.txt"; grep -m3 error: "$W/obj/$(basename "$f").err"; }
done
echo "left out: $(wc -l < "$W/failed.txt" | tr -d ' ')"; cat "$W/failed.txt"
cc -arch x86_64 -dynamiclib -install_name /usr/local/lib/libsystem_malloc.dylib -compatibility_version 1 -current_version 812 -Wl,-undefined,dynamic_lookup \
	-o "$L" "$W"/obj/*.o
install_name_tool -id /usr/lib/system/libsystem_malloc.dylib "$L"
codesign -f -s - "$L"
nm -gUj "$L" | sort -u > "$OUT/have"
echo "exports of Apple's list present: $(sort -u "$R/exports/libsystem_malloc.exp" | comm -12 - "$OUT/have" | wc -l | tr -d ' ') of $(sort -u "$R/exports/libsystem_malloc.exp" | wc -l | tr -d ' ')"
cc -arch x86_64 -w -O0 -o "$OUT/malloc_test" "$R/test/malloc_test.c"
"$OUT/malloc_test" who | tee "$OUT/who-apple.txt"
DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/malloc_test" who | tee "$OUT/who-ours.txt"
grep -q "malloc from $L" "$OUT/who-ours.txt" || { echo "FAIL: our libsystem_malloc was not loaded"; exit 1; }
"$OUT/malloc_test" > "$OUT/apple.txt"
DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/malloc_test" > "$OUT/ours.txt" || { echo "ours crashed after $(wc -l < "$OUT/ours.txt") lines"; exit 1; }
cat "$OUT/ours.txt" | head -60
diff "$OUT/apple.txt" "$OUT/ours.txt" && echo "identical: $(wc -l < "$OUT/ours.txt" | tr -d ' ') lines"
echo PASS
