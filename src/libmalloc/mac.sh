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
FL="-arch x86_64 -O2 -w -include $S/compat.h -ffreestanding -include stdatomic.h -D__API_AVAILABLE_PLATFORM_bridgeos(x)=bridgeos,introduced=x -D__API_UNAVAILABLE_PLATFORM_bridgeos=bridgeos,unavailable -D__API_AVAILABLE_PLATFORM_xros(x)=xros,introduced=x -D__API_UNAVAILABLE_PLATFORM_xros=xros,unavailable -DPRIVATE=1 -DOS_ATOMIC_CONFIG_MEMORY_ORDER_DEPENDENCY=1 -DMALLOC_TARGET_DRIVERKIT=0 -I$W/inc -I$M/src -I$M/include -I$M/include/malloc -I$M/private -I$M/resolver -I$P/private -I$P/include -I$P/internal -I$T/private -I$X/libkern -I$X/libsyscall/wrappers -idirafter $W/dyld/include -idirafter $X/osfmk -idirafter $X/bsd -idirafter $X/libsyscall -idirafter $X/EXTERNAL_HEADERS -idirafter $R/src/libsystem/include"
: > "$W/failed.txt"
for f in $(ls "$M"/src/*.c | grep -v -e exclaves -e malloc_type_stubs -e nanov2_malloc) "$M"/src/xzone_malloc/*.c; do
	cc $FL -c "$f" -o "$W/obj/$(basename "$f").o" 2> "$W/obj/$(basename "$f").err" || { echo "$f" >> "$W/failed.txt"; grep -m3 error: "$W/obj/$(basename "$f").err"; }
done
# nanov2_malloc.c is empty unless a variant is chosen (Apple's resolved/not-resolved split picks code per CPU); with both defined it is the whole allocator in one object
cc $FL -DOS_VARIANT_NOTRESOLVED=1 -DOS_VARIANT_RESOLVED=1 -c "$M/src/nanov2_malloc.c" -o "$W/obj/nanov2_malloc.c.o" 2> "$W/obj/nanov2_malloc.err" || { echo "$M/src/nanov2_malloc.c" >> "$W/failed.txt"; grep -m3 error: "$W/obj/nanov2_malloc.err"; }
echo "left out: $(wc -l < "$W/failed.txt" | tr -d ' ')"; cat "$W/failed.txt"
cc -arch x86_64 -dynamiclib -install_name /usr/local/lib/libsystem_malloc.dylib -compatibility_version 1 -current_version 812 -Wl,-undefined,dynamic_lookup \
	-o "$L" "$W"/obj/*.o
install_name_tool -id /usr/lib/system/libsystem_malloc.dylib "$L"
codesign -f -s - "$L"
nm -gUj "$L" | sort -u > "$OUT/have"
echo "exports of Apple's list present: $(sort -u "$R/exports/libsystem_malloc.exp" | comm -12 - "$OUT/have" | wc -l | tr -d ' ') of $(sort -u "$R/exports/libsystem_malloc.exp" | wc -l | tr -d ' ')"
cc -arch x86_64 -w -O0 -o "$OUT/malloc_test" "$R/test/malloc_test.c"
"$OUT/malloc_test" who | tee "$OUT/who-apple.txt"
# dyld keeps Apple's image for the install name, so ours goes in by interposing: same objects, entry points aliased as pear_*, a table that maps Apple's names to them
PL=$OUT/pear/interpose.dylib; LP=$OUT/pear/libpearmalloc.dylib; mkdir -p "$OUT/pear"; AL=""; for n in malloc free calloc realloc valloc posix_memalign aligned_alloc malloc_size malloc_good_size malloc_default_zone malloc_zone_malloc malloc_zone_calloc malloc_zone_free malloc_zone_realloc malloc_zone_valloc malloc_zone_memalign malloc_zone_from_ptr malloc_create_zone; do AL="$AL -Wl,-alias,_$n,_pear_$n"; done
cc -arch x86_64 -w -c -o "$W/pear_init.o" "$S/pear_init.c"
cc -arch x86_64 -dynamiclib -install_name "$OUT/pear/libpearmalloc.dylib" -Wl,-undefined,dynamic_lookup $AL -o "$OUT/pear/libpearmalloc.dylib" "$W"/obj/*.o "$W/pear_init.o"
codesign -f -s - "$OUT/pear/libpearmalloc.dylib"
# the table lives in a second image: in the first, _malloc would resolve to our own definition and replacee and replacement would be the same address
# link against a copy that exports only the pear_* names (same install name), so Apple's names bind to libSystem and not to ours
mkdir -p "$OUT/pear/link"; for n in malloc free calloc realloc valloc posix_memalign aligned_alloc malloc_size malloc_good_size malloc_default_zone malloc_zone_malloc malloc_zone_calloc malloc_zone_free malloc_zone_realloc malloc_zone_valloc malloc_zone_memalign malloc_zone_from_ptr malloc_create_zone; do echo "_pear_$n"; done > "$OUT/pear/link/exp.txt"
cc -arch x86_64 -dynamiclib -install_name "$LP" -Wl,-undefined,dynamic_lookup $AL -Wl,-exported_symbols_list,"$OUT/pear/link/exp.txt" -o "$OUT/pear/link/libpearmalloc.dylib" "$W"/obj/*.o "$W/pear_init.o"
cc -arch x86_64 -w -dynamiclib -install_name "$PL" -o "$PL" "$S/interpose.c" -lSystem "$OUT/pear/link/libpearmalloc.dylib"
# the linker leaves the __interpose section type 0 and dyld only takes S_INTERPOSING (0x0d): set it in the section header
python3 - "$PL" <<'PY'
import struct,sys
f=open(sys.argv[1],'r+b'); d=f.read(); n=0; o=32
ncmds=struct.unpack_from('<I',d,16)[0]
for _ in range(ncmds):
    cmd,size=struct.unpack_from('<II',d,o)
    if cmd==0x19:
        nsects=struct.unpack_from('<I',d,o+64)[0]
        for i in range(nsects):
            s=o+72+i*80
            if d[s:s+16].rstrip(b'\0')==b'__interpose':
                f.seek(s+64); f.write(struct.pack('<I',0x0d)); n+=1
    o+=size
print('interpose sections typed:',n)
PY
codesign -f -s - "$PL"
nm -gUj "$LP" | grep -c '^_pear_' || true
run_ours() { DYLD_INSERT_LIBRARIES="$PL" "$@"; }
if run_ours "$OUT/malloc_test" who | tee "$OUT/who-ours.txt" | grep -q "malloc from .*/pear/libpearmalloc.dylib"; then MODE=interposed; else
	echo "note: dyld did not take the interpose table (DYLD_PRINT_INTERPOSING shows $(DYLD_PRINT_INTERPOSING=1 DYLD_INSERT_LIBRARIES="$PL" "$OUT/malloc_test" who 2>&1 | grep -ci interpos) lines); the test program is linked against ours instead"
	# two-level namespace: ours listed before libSystem, so the program's malloc, free ... bind to our dylib
	cc -arch x86_64 -w -O0 -o "$OUT/malloc_test_ours" "$R/test/malloc_test.c" "$LP"
	run_ours() { shift; "$OUT/malloc_test_ours" "$@"; }
	MODE=linked; run_ours x who | tee "$OUT/who-ours.txt"
	grep -q "malloc from .*/pear/libpearmalloc.dylib" "$OUT/who-ours.txt" || { echo "FAIL: our malloc is not the one the program calls"; exit 1; }
fi
echo "mode: $MODE"
"$OUT/malloc_test" > "$OUT/apple.txt"
run_ours "$OUT/malloc_test" > "$OUT/ours.txt" || { echo "ours crashed after $(wc -l < "$OUT/ours.txt" | tr -d ' ') lines"
	# where: first the probe that tells whether dyld interposes at all on this runner (the documented DYLD_INTERPOSE form), then a backtrace
	printf '#include <unistd.h>\n#include <stdio.h>\nstatic pid_t my(void){return 4242;}\n__attribute__((used,section("__DATA,__interpose"))) static struct{void*a;void*b;} t[]={{(void*)my,(void*)getpid}};\n' > "$W/probe.c"
	printf '#include <unistd.h>\n#include <stdio.h>\nint main(){printf("getpid %%d\\n",(int)getpid());return 0;}\n' > "$W/probe_main.c"
	cc -w -arch x86_64 -dynamiclib -o "$OUT/probe.dylib" "$W/probe.c" && cc -w -arch x86_64 -o "$OUT/probe_main" "$W/probe_main.c" && { DYLD_INSERT_LIBRARIES="$OUT/probe.dylib" "$OUT/probe_main" 2>&1 || echo "probe exit $?"; DYLD_INSERT_LIBRARIES="$OUT/probe.dylib" lldb -b -o run -o bt -- "$OUT/probe_main" 2>&1 | grep -v "^$" | head -15; }
	lldb -b -o run -o bt -o "register read" -- "$OUT/malloc_test_ours" 2>&1 | grep -v '^$' | head -40
	exit 1; }
cat "$OUT/ours.txt" | head -60
diff "$OUT/apple.txt" "$OUT/ours.txt" && echo "identical: $(wc -l < "$OUT/ours.txt" | tr -d ' ') lines"
echo PASS
