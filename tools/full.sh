#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# The whole of /usr/lib/system that pearOS has, with dyld and a libSystem.B that re-exports all of it, as one root (FreeBSD, llvm21):
#   sh tools/full.sh DYLDREPO WORK OUT LIBDISPATCH LIBXPC LIBCXX LLVMDIR LIBOBJC
#   DYLDREPO..OUT as in tools/build.sh; LIBDISPATCH, LIBXPC, LIBCXX, LIBOBJC: the repositories of those names; LLVMDIR: llvm-project of the
#   compiler's release (libcxx, libcxxabi, libunwind, compiler-rt/lib/builtins)
# Every dylib that ends up in OUT/usr/lib/system is re-exported by libSystem.B, so a new library only has to be built into that folder.
# OUT/usr/lib/system/imports-missing.txt: names a Mach-O of the root imports strongly and nothing in the root exports (must be empty).
R=$(cd "$(dirname "$0")/.." && pwd)
[ $# = 8 ] || { sed -n 4,6p "$0"; exit 1; }
D=$(cd "$1" && pwd) || exit 1; W=$2; mkdir -p "$3"; OUT=$(cd "$3" && pwd); DISP=$4; XPC=$5; CXXR=$6; LLVM=$7; OBJC=$8
case $W in /*) ;; *) W=$PWD/$W ;; esac
NM=/usr/local/llvm21/bin/llvm-nm
S=$OUT/usr/lib/system; T=$W/full-obj; rm -rf $T; mkdir -p $T
PEAR_EXTERNAL=1 sh $R/tools/build.sh $D $W $OUT || exit 1
sh $R/tools/compiler-rt.sh $LLVM $OUT $W || exit 1
rm -rf $OUT/obj-rt
sh $OBJC/tools/build.sh $D $W $T/objc || exit 1
mkdir -p $OUT/usr/lib; cp $T/objc/usr/lib/libobjc.A.dylib $T/objc/usr/lib/libobjc-trampolines.dylib $OUT/usr/lib/
# libdispatch calls libobjc's autorelease pool: it has to load it, as Apple's does
printf '#!/bin/sh\nexec %s "$@" -needed_library %s\n' "${LD64:-/usr/local/llvm21/bin/ld64.lld}" $OUT/usr/lib/libobjc.A.dylib > $T/ld-objc; chmod +x $T/ld-objc
LD64=$T/ld-objc sh $DISP/tools/build.sh $W $T/dispatch || exit 1
cp $T/dispatch/usr/lib/system/libdispatch.dylib $S/
sh $XPC/tools/build.sh $T/xpc $W || exit 1
cp $T/xpc/libxpc.dylib $S/
printf '#!/bin/sh\nexec %s "$@" %s\n' "${LD64:-/usr/local/llvm21/bin/ld64.lld}" $S/libcompiler_rt.dylib > $T/ld64; chmod +x $T/ld64
LD64=$T/ld64 sh $CXXR/tools/build.sh $LLVM $W $OUT || exit 1
sh $R/tools/small-libs.sh $D $W $OUT || exit 1
extra=$(cd $S && ls *.dylib | sed 's/\.dylib$//' | grep -v -x -E 'libsystem_(kernel|platform|pthread|malloc|c|blocks|info|m)|libdyld' | tr '\n' ' ')
sh $R/tools/umbrella.sh $D $W $OUT "$extra" || exit 1
# the libraries of /usr/lib that are not part of libSystem
sh $R/tools/sysmon.sh $D $W $OUT || exit 1
sh $R/tools/libsandbox.sh $OUT $W || exit 1
# closure: every strong import of the root is exported by something in it
find $OUT/usr/lib -name '*.dylib' -type f -exec $NM -gU -j {} + 2>/dev/null | grep -v ':$' | sort -u > $T/exports.txt
: > $S/imports-missing.txt
for f in $(find $OUT/usr/lib -name '*.dylib' -type f); do
	$NM -m -u $f 2>/dev/null | awk '$2 == "external" { print $3 }' | sort -u | comm -23 - $T/exports.txt | sed "s|^|${f##*/} |" >> $S/imports-missing.txt
done
echo "full root: $(ls $S/*.dylib | wc -l | tr -d ' ') libraries under usr/lib/system, $(wc -l < $S/imports-missing.txt | tr -d ' ') strong imports unresolved"
