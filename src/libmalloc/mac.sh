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
# dyld keeps Apple's image for the install name, so ours goes in by interposing: same objects, entry points aliased as pear_*, a table that maps Apple's names to them.
# Every function Apple's list exports is interposed (zones made by ours must be registered, destroyed, named by ours too); ___malloc_init and ___malloc_late_init are left to
# Apple's libSystem initialiser, ours is initialised by pear_init.c on first use.
PL=$OUT/pear/interpose.dylib; LP=$OUT/pear/libpearmalloc.dylib; mkdir -p "$OUT/pear/link"
sort -u "$R/exports/libsystem_malloc.exp" > "$OUT/exp.sorted"
nm -g "$L" | awk '$2 == "T" { print $3 }' | sort -u | comm -12 - "$OUT/exp.sorted" | grep -v -e '^___malloc_init$' -e '^___malloc_late_init$' > "$OUT/pear/funcs.txt"
# names newer than the running system (macOS 15 lacks the *_with_options calls of 26) cannot be interposed: keep only what the system exports
printf '#include <dlfcn.h>\n#include <stdio.h>\n#include <string.h>\nint main(void){char n[256];while(scanf("%%255s",n)==1)if(dlsym(RTLD_DEFAULT,n+1))puts(n);return 0;}\n' > "$W/have.c"
cc -arch x86_64 -w -o "$W/have" "$W/have.c" && "$W/have" < "$OUT/pear/funcs.txt" > "$OUT/pear/funcs.have" && mv "$OUT/pear/funcs.have" "$OUT/pear/funcs.txt"
echo "functions interposed: $(wc -l < "$OUT/pear/funcs.txt" | tr -d ' ')"
AL=""; for n in $(cat "$OUT/pear/funcs.txt"); do AL="$AL -Wl,-alias,$n,_pear$n"; done
cc -arch x86_64 -w -c -o "$W/pear_init.o" "$S/pear_init.c"
cc -arch x86_64 -dynamiclib -install_name "$OUT/pear/libpearmalloc.dylib" -Wl,-undefined,dynamic_lookup $AL -o "$OUT/pear/libpearmalloc.dylib" "$W"/obj/*.o "$W/pear_init.o"
codesign -f -s - "$OUT/pear/libpearmalloc.dylib"
# the table lives in a second image: in the first, _malloc would resolve to our own definition and replacee and replacement would be the same address
# link against a copy that exports only the pear_* names (same install name), so Apple's names bind to libSystem and not to ours
{ for n in $(cat "$OUT/pear/funcs.txt"); do echo "_pear$n"; done; echo _pear_malloc_init; } > "$OUT/pear/link/exp.txt"
cc -arch x86_64 -dynamiclib -install_name "$LP" -Wl,-undefined,dynamic_lookup $AL -Wl,-exported_symbols_list,"$OUT/pear/link/exp.txt" -o "$OUT/pear/link/libpearmalloc.dylib" "$W"/obj/*.o "$W/pear_init.o"
# the table: a local trampoline per function (dyld takes a tuple whose replacement is inside the interposing image and whose replacee is a bind; two binds are ignored)
# that makes sure ours is initialised (libSystem's initialiser calls malloc before any constructor of ours runs) and jumps to ours; the arguments stay as they are
{ echo ".text"; for n in $(cat "$OUT/pear/funcs.txt"); do printf '.globl _pear_t%s\n_pear_t%s:\n\tpushq %%rdi\n\tpushq %%rsi\n\tpushq %%rdx\n\tpushq %%rcx\n\tpushq %%r8\n\tpushq %%r9\n\tpushq %%rax\n\tcallq _pear_malloc_init\n\tpopq %%rax\n\tpopq %%r9\n\tpopq %%r8\n\tpopq %%rcx\n\tpopq %%rdx\n\tpopq %%rsi\n\tpopq %%rdi\n\tjmpq *_pear%s@GOTPCREL(%%rip)\n' "$n" "$n" "$n"; done
	echo ".section __DATA,__interpose,interposing"; echo ".p2align 3"; for n in $(cat "$OUT/pear/funcs.txt"); do echo "	.quad _pear_t$n, $n"; done; echo ".text"; } > "$W/interpose.s"
cc -arch x86_64 -w -dynamiclib -install_name "$PL" -o "$PL" "$W/interpose.s" -lSystem "$OUT/pear/link/libpearmalloc.dylib"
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
nm -gUj "$LP" | grep -c '^_pear' || true
run_ours() { DYLD_INSERT_LIBRARIES="$PL" "$@"; }
if run_ours "$OUT/malloc_test" who | tee "$OUT/who-ours.txt" | grep -q "malloc from .*/pear/"; then MODE=interposed; else
	echo "note: dyld did not take the interpose table (DYLD_PRINT_INTERPOSING shows $(DYLD_PRINT_INTERPOSING=1 DYLD_INSERT_LIBRARIES="$PL" "$OUT/malloc_test" who 2>&1 | grep -ci interpos) lines); the test program is linked against ours instead"
	# two-level namespace: ours listed before libSystem, so the program's malloc, free ... bind to our dylib
	cc -arch x86_64 -w -O0 -o "$OUT/malloc_test_ours" "$R/test/malloc_test.c" "$LP"
	run_ours() { shift; "$OUT/malloc_test_ours" "$@"; }
	MODE=linked; run_ours x who | tee "$OUT/who-ours.txt"
	grep -q "malloc from .*/pear/" "$OUT/who-ours.txt" || { echo "FAIL: our malloc is not the one the program calls"; exit 1; }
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
