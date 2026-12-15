#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Compiler variables shared with build.sh (same flags): sourced by umbrella.sh and small-libs.sh after R, D, W and OUT are set.
CC=${CC:-/usr/local/llvm21/bin/clang}; CXX=${CXX:-/usr/local/llvm21/bin/clang++}; LD=${LD64:-/usr/local/llvm21/bin/ld64.lld}
AR=/usr/local/llvm21/bin/llvm-ar; NM=/usr/local/llvm21/bin/llvm-nm
I=$W/dyld-sdk/usr/include; C=$W/libcxx-cfg; RES=$($CC --print-resource-dir)/include
P=$W/libplatform; T=$W/libpthread; X=$W/xnu; Y=$X/libsyscall; LC=$W/Libc; M=$W/libmalloc; G=$W/dyld-obj/libs/gen; FEAT=$W/dyld-obj/libs/features/x86_64
PI="-I$R/src/libsystem/include"; DD="-DDYLD_EXCLAVEKIT_UNAVAILABLE= -DDYLD_DRIVERKIT_UNAVAILABLE="
COMMON="$PI $DD -I$W/Libsystem -I$Y/wrappers/spawn -DPTHREAD_DESTRUCTOR_ITERATIONS=4 --target=x86_64-apple-macosx14.0 -nostdinc -isystem $C/avail -isystem $C -isystem $RES -isystem $I -DXNU_PLATFORM_MacOSX -D_DONT_USE_CTYPE_INLINE_ -D_FORTIFY_SOURCE=0 -DLONG_BIT=64 -Os -fno-stack-protector -fno-unwind-tables -w -Wno-int-conversion -Wno-implicit-function-declaration -Wno-implicit-int -Wno-incompatible-pointer-types -Wno-incompatible-function-pointer-types"
CFL="$COMMON -std=gnu11 -include $C/dyld_prelude.h"
