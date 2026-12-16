#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause (our script; the sources it compiles are Apple open source, APSL-2.0 and others, fetched by dyld/tools/sdk)
# Recompiles stubs.c and links the split layout again from the objects of the last tools/build.sh (a short way to try a change in stubs.c or tools/split.py): sh tools/resplit.sh DYLDREPO WORK OUT
#   sh tools/build.sh DYLDREPO WORK OUT
#   DYLDREPO: pearOS-bsd/dyld; WORK: the sources and header tree of dyld/tools/sdk/build-dyld.sh (it is run when WORK has no dyld yet);
#   OUT: a root directory that gets usr/lib/dyld, usr/lib/libSystem.B.dylib, usr/lib/system/libdyld.dylib
R=$(cd "$(dirname "$0")/.." && pwd); D=$(cd "$1" && pwd) || exit 1; W=$2; OUT=$3
[ -n "$OUT" ] || { echo "usage: $0 DYLDREPO WORK OUT"; exit 1; }

# one source dyld does not need: Libsystem (init order, alloc_once_private.h)
[ -d $W/Libsystem ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/Libsystem $W/Libsystem || exit 1
CC=${CC:-/usr/local/llvm21/bin/clang}; CXX=${CXX:-/usr/local/llvm21/bin/clang++}; LD=${LD64:-/usr/local/llvm21/bin/ld64.lld}
AR=/usr/local/llvm21/bin/llvm-ar; NM=/usr/local/llvm21/bin/llvm-nm
I=$W/dyld-sdk/usr/include; C=$W/libcxx-cfg; RES=$($CC --print-resource-dir)/include
B=$W/libsystem-obj; S=$B/split; mkdir -p $OUT/usr/lib/system
P=$W/libplatform; T=$W/libpthread; X=$W/xnu; Y=$X/libsyscall; LC=$W/Libc; M=$W/libmalloc; G=$W/dyld-obj/libs/gen; FEAT=$W/dyld-obj/libs/features/x86_64
PI="-I$R/src/libsystem/include"; DD="-DDYLD_EXCLAVEKIT_UNAVAILABLE= -DDYLD_DRIVERKIT_UNAVAILABLE="
COMMON="$PI $DD -I$W/Libsystem -I$Y/wrappers/spawn -DPTHREAD_DESTRUCTOR_ITERATIONS=4 --target=x86_64-apple-macosx14.0 -nostdinc -isystem $C/avail -isystem $C -isystem $RES -isystem $I -DXNU_PLATFORM_MacOSX -D_DONT_USE_CTYPE_INLINE_ -D_FORTIFY_SOURCE=0 -DLONG_BIT=64 -Os -fno-stack-protector -fno-unwind-tables -w -Wno-int-conversion -Wno-implicit-function-declaration -Wno-implicit-int -Wno-incompatible-pointer-types -Wno-incompatible-function-pointer-types"
CFL="$COMMON -std=gnu11 -include $C/dyld_prelude.h"
for l in kernel platform c malloc info; do
	$CC $CFL -DPEAR_$(echo $l | tr a-z A-Z) ${PEAR_EXTERNAL:+-DPEAR_EXTERNAL} -c $R/src/libsystem/stubs.c -o $S/libsystem_$l/pear_stubs.o || exit 1
done
cp $B/init.o $S/libSystem.B/
cp $W/dyld-obj/pear_digest.o $W/dyld-obj/pear_sha1.o $W/dyld-obj/pear_sha256c.o $W/dyld-obj/pear_sha512c.o $S/libsystem_malloc/
sh $R/tools/build-m.sh $W || exit 1
python3 $R/tools/split.py $LD $NM $OUT $B $R/exports $B/libdyld/*.o $B/libdsup.a || exit 1
echo "relinked: $(ls $OUT/usr/lib/system | wc -l | tr -d ' ') libraries"
