#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause (our script; the sources are LLVM's compiler-rt builtins, Apache-2.0 with LLVM exceptions)
# /usr/lib/system/libcompiler_rt.dylib (Apple's umbrella re-exports it: __udivti3, __divti3, __muloti4, __atomic_*, the float conversions ...), no file of Apple's:
#   sh tools/compiler-rt.sh LLVMDIR OUT [HDRS]   LLVMDIR: llvm-project with compiler-rt/lib/builtins (sparse); OUT: the root (usr/lib/system/libcompiler_rt.dylib);
#   HDRS: the work directory of dyld/tools/sdk/build-dyld.sh (libkern/OSAtomic.h for atomic.c, OSCacheControl.h for clear_cache.c)
# Not built: os_version_check.c (needs CoreFoundation; the availability check is in libdyld), apple_versioning.c, emutls.c, eprintf.c.
L=$(cd "$1" && pwd) || exit 1; mkdir -p "$2" && OUT=$(cd "$2" && pwd)
CC=${CC:-/usr/local/llvm21/bin/clang}; LD=${LD64:-/usr/local/llvm21/bin/ld64.lld}; NM=${NM:-/usr/local/llvm21/bin/llvm-nm}
BI=$L/compiler-rt/lib/builtins; B=$OUT/obj-rt; rm -rf $B; mkdir -p $B $OUT/usr/lib/system
SDK=""; [ -n "$3" ] && SDK="-isystem $3/dyld-sdk/usr/include -DXNU_PLATFORM_MacOSX"
FL="$SDK --target=x86_64-apple-macosx14.0 -ffreestanding -fPIC -O2 -g0 -w -fno-builtin -I$BI -I$L/compiler-rt/include -DVISIBILITY_HIDDEN= -fvisibility=default"
cat > $B/cc.sh <<CC1
o=$B/\$(echo \$1 | sed "s|^$BI/||; s|/|_|g").o
case \$1 in *.S) $CC $(echo "$FL" | sed "s/-DVISIBILITY_HIDDEN= //") -x assembler-with-cpp -c \$1 -o \$o ;; *) $CC $FL -std=gnu11 -c \$1 -o \$o ;; esac 2>\$o.err && rm \$o.err
CC1
# generic sources, each replaced by the x86_64 one of the same name
( cd $BI && ls *.c | grep -v -E "^(os_version_check|apple_versioning|emutls|eprintf|clear_cache|int_util|crtbegin|crtend)\\.c$" | while read f; do
	b=${f%.c}; if [ -f x86_64/$b.c ]; then echo $BI/x86_64/$b.c; elif [ -f x86_64/$b.S ]; then echo $BI/x86_64/$b.S; else echo $BI/$f; fi
done; ls x86_64/*.S | sed "s|^|$BI/|"; echo $BI/int_util.c; echo $BI/clear_cache.c; echo $BI/cpu_model/x86.c ) | sort -u | xargs -n 1 -P $(sysctl -n hw.ncpu 2>/dev/null || nproc) sh $B/cc.sh
n=$(ls $B/*.err 2>/dev/null | wc -l | tr -d ' '); echo "libcompiler_rt: $(ls $B/*.o | wc -l | tr -d ' ') objects, $n failed"
[ "$n" = 0 ] || { for e in $B/*.err; do echo "== $e"; head -5 $e; done; }
rm -f $B/*.err
# ___chkstk_darwin: Apple's library hands out libsystem_pthread's ____chkstk_darwin under this name; ld64.lld cannot rename what it
# re-exports, so a jump (the routine takes its argument in %rax and keeps every register, and so does this)
printf '.text\n.globl ___chkstk_darwin\n___chkstk_darwin:\n\tjmp ____chkstk_darwin\n' > $B/chkstk.s
$CC --target=x86_64-apple-macosx14.0 -c $B/chkstk.s -o $B/chkstk_darwin.o || exit 1
$LD -arch x86_64 -platform_version macos 14.0 14.0 -dylib --error-limit=0 -install_name /usr/lib/system/libcompiler_rt.dylib -compatibility_version 1 -current_version 103 \
	-undefined dynamic_lookup -o $OUT/usr/lib/system/libcompiler_rt.dylib $B/*.o || exit 1
echo "built: libcompiler_rt.dylib, $($NM -gU $OUT/usr/lib/system/libcompiler_rt.dylib | wc -l | tr -d ' ') exports"
