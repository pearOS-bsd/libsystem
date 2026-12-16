#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause (our script; Libm is Apple open source, APSL-2.0)
# libsystem_m: Apple's Libm (x86_64: Source/Intel) as objects, for tools/split.py.   sh tools/build-m.sh WORK
#   WORK: the tree of tools/build.sh (Libm cloned by dyld/tools/sdk/fetch-sources.sh, header tree dyld-sdk).
#   Result: WORK/libsystem-obj/m/*.o, WORK/libsystem-obj/split/libsystem_m/*.o, WORK/libsystem-obj/m/failed.txt
R=$(cd "$(dirname "$0")/.." && pwd); W=$(cd "$1" && pwd); [ -d "$W/Libm" ] || { echo "usage: $0 WORK"; exit 1; }
if [ "$(uname)" = Darwin ]; then	# a Mac (src/libm/mac.sh): the SDK's headers, the system's tools
	CC=${CC:-cc}; NM=nm; SYS="-isysroot $(xcrun --show-sdk-path)"
else	# FreeBSD: no system headers of a Mac, the tree of tools/build.sh
	CC=${CC:-/usr/local/llvm21/bin/clang}; NM=/usr/local/llvm21/bin/llvm-nm; SYS="-nostdinc -isystem $($CC --print-resource-dir)/include -isystem $W/dyld-sdk/usr/include"
fi
LM=$W/Libm/Source; B=$W/libsystem-obj; O=$B/m
rm -rf $O $B/split/libsystem_m; mkdir -p $O/inc/architecture/i386 $O/src $B/split/libsystem_m
# Apple's include layout: <architecture/i386/math.h> is Source/Intel/math.h; the Intel files include xmmLibm_Prefix.h (the file is
# xmmLibm_prefix.h) and the PowerPC copies of math_private.h and fenv_private.h (the Intel directory has none: fdlibm's, arch independent)
ln -sf $LM/Intel/math.h $LM/Intel/fenv.h $O/inc/architecture/i386/
ln -sf $LM/Intel/xmmLibm_prefix.h $O/inc/xmmLibm_Prefix.h
ln -sf $LM/PowerPC/math_private.h $LM/PowerPC/fenv_private.h $O/inc/
# LLVM's assembler spells Apple's `movsxw` as `movswl`
sed 's/movsxw/movswl/' $LM/Intel/frexp.s > $O/src/frexp.s
# flags of Libm.xcodeproj (x86_64): -O3 -std=gnu99 -fno-builtin -ftrapping-math -D_APPLE_C_SOURCE -msse3 -mssse3
FL="--target=x86_64-apple-macosx14.0 $SYS -I$R/src/libm/include -I$O/inc -I$LM/Intel -I$LM -DXNU_PLATFORM_MacOSX -D_APPLE_C_SOURCE -D_DONT_USE_CTYPE_INLINE_ -D_FORTIFY_SOURCE=0 -fno-builtin -ftrapping-math -msse3 -mssse3 -std=gnu99 -O3 -fno-stack-protector -w"
# Libm builds twice what libm.a and libmathCommon are made of: a file that says BUILDING_FOR_CARBONCORE_LEGACY has two halves (fenv.c: most of
# <fenv.h> is in the legacy half, fesetexceptflag in the other; fmax in the legacy half of fmaxfminfdim.s, remainderf in the other)
cat > $O/cc.sh <<CC1
for v in "" -DBUILDING_FOR_CARBONCORE_LEGACY; do
	o=$O/\$(basename \$1)\${v:+.legacy}.o
	[ -z "\$v" ] || grep -q BUILDING_FOR_CARBONCORE_LEGACY \$1 || continue
	case \$1 in *.s) $CC -x assembler-with-cpp $FL -D__ASSEMBLER__ \$v -c \$1 -o \$o 2>\$o.err ;; *) $CC $FL \$v -c \$1 -o \$o 2>\$o.err ;; esac && rm \$o.err
done
CC1
# the files of the Sources phase of Libm.xcodeproj's target "Libm.a" that live in Source/Intel (src/libm/files.txt; the project builds
# Source/Intel for both Intel architectures, so the files that only do something on i386 are not in it, and no symbol is defined twice)
for f in $(cat $R/src/libm/files.txt); do [ $f = frexp.s ] && echo $O/src/frexp.s || echo $LM/Intel/$f; done > $O/files.txt
xargs -n 1 -P $(sysctl -n hw.ncpu) sh $O/cc.sh < $O/files.txt
# a legacy half that defines nothing the other half does not already define is the same code twice
$NM -g -U -j $O/*.c.o $O/*.s.o 2>/dev/null | grep -v '^[^_]' | sort -u > $O/base.syms
for o in $O/*.legacy.o; do [ -z "$($NM -g -U -j $o | sort -u | comm -13 $O/base.syms -)" ] && rm $o; done
$CC $FL -c $R/src/libm/extra.c -o $O/extra.c.o || exit 1
$CC $FL -c $R/src/libm/matrix.c -o $O/matrix.c.o || exit 1
$CC $FL -c $R/src/libm/predicates.c -o $O/predicates.c.o || exit 1
# the vector functions: one object per register width (the wide ones need the CPU feature to be passed in ymm / zmm registers)
$CC $FL -DSIMD_WIDTH=0 -c $R/src/libm/simd.c -o $O/simd0.c.o || exit 1
$CC $FL -mavx -DSIMD_WIDTH=1 -c $R/src/libm/simd.c -o $O/simd1.c.o || exit 1
$CC $FL -mavx512f -DSIMD_WIDTH=2 -c $R/src/libm/simd.c -o $O/simd2.c.o || exit 1
$CC $FL -DLIBM_VERSION_STRING='"Libm-2026"' -c $LM/version_info.c -o $O/version_info.c.o || exit 1
# Apple's -alias_list (Exports/*.alias: "original alias" per line, mostly x$fenv_access_off for x): split.py passes them to the linker as -alias
cat $W/Libm/Exports/libm_Intel.a.alias $W/Libm/Exports/libmathCommonIntel.alias | awk '$1 ~ /^_/ && NF == 2 { print $1, $2 }' | sort -u > $B/split/libsystem_m.alias
# (and every x$fenv_access_off of macOS 26's list that the old alias files miss)
awk '/\$fenv_access_off$/ { b = $0; sub(/\$fenv_access_off$/, "", b); print b, $0 }' $R/exports/libsystem_m.exp >> $B/split/libsystem_m.alias; sort -u -o $B/split/libsystem_m.alias $B/split/libsystem_m.alias
cp $O/*.o $B/split/libsystem_m/
(cd $O && ls *.err 2>/dev/null) > $O/failed.txt
echo "libm: $(ls $O/*.o | wc -l | tr -d ' ') objects, $(wc -l < $O/failed.txt | tr -d ' ') left out"
