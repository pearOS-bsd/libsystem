#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause (our script; the sources it compiles are Apple open source, APSL-2.0 and others, fetched by dyld/tools/sdk)
# libSystem.B.dylib, libdyld.dylib and dyld as Mach-O, on FreeBSD, with no file of Apple's binaries:
#   sh tools/build.sh DYLDREPO WORK OUT
#   DYLDREPO: pearOS-bsd/dyld; WORK: the sources and header tree of dyld/tools/sdk/build-dyld.sh (it is run when WORK has no dyld yet);
#   OUT: a root directory that gets usr/lib/dyld, usr/lib/libSystem.B.dylib, usr/lib/system/libdyld.dylib
R=$(cd "$(dirname "$0")/.." && pwd); D=$(cd "$1" && pwd) || exit 1; W=$2; OUT=$3
[ -n "$OUT" ] || { echo "usage: $0 DYLDREPO WORK OUT"; exit 1; }
[ -f $W/dyld-obj/dyld ] || sh $D/tools/sdk/build-dyld.sh $W || exit 1
# one source dyld does not need: Libsystem (init order, alloc_once_private.h)
[ -d $W/Libsystem ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/Libsystem $W/Libsystem || exit 1
CC=${CC:-/usr/local/llvm21/bin/clang}; CXX=${CXX:-/usr/local/llvm21/bin/clang++}; LD=${LD64:-/usr/local/llvm21/bin/ld64.lld}
AR=/usr/local/llvm21/bin/llvm-ar; NM=/usr/local/llvm21/bin/llvm-nm
I=$W/dyld-sdk/usr/include; C=$W/libcxx-cfg; RES=$($CC --print-resource-dir)/include
B=$W/libsystem-obj; rm -rf $B; mkdir -p $B/inc/os $OUT/usr/lib/system
P=$W/libplatform; T=$W/libpthread; X=$W/xnu; Y=$X/libsyscall; LC=$W/Libc; M=$W/libmalloc; G=$W/dyld-obj/libs/gen; FEAT=$W/dyld-obj/libs/features/x86_64
PI="-I$R/src/libsystem/include"; DD="-DDYLD_EXCLAVEKIT_UNAVAILABLE= -DDYLD_DRIVERKIT_UNAVAILABLE="
COMMON="$PI $DD -I$W/Libsystem -I$Y/wrappers/spawn -DPTHREAD_DESTRUCTOR_ITERATIONS=4 --target=x86_64-apple-macosx14.0 -nostdinc -isystem $C/avail -isystem $C -isystem $RES -isystem $I -DXNU_PLATFORM_MacOSX -D_DONT_USE_CTYPE_INLINE_ -D_FORTIFY_SOURCE=0 -DLONG_BIT=64 -Os -fno-stack-protector -fno-unwind-tables -w -Wno-int-conversion -Wno-implicit-function-declaration -Wno-implicit-int -Wno-incompatible-pointer-types -Wno-incompatible-function-pointer-types"
CFL="$COMMON -std=gnu11 -include $C/dyld_prelude.h"

lib() {	# name "flags" files...: a static archive; files that do not compile are left out (the link says if one was needed)
	n=$1; fl=$2; shift 2; mkdir -p $B/$n
	cat > $B/$n/cc.sh <<CC1
o=$B/$n/\$(echo \${1#$W/} | tr / _).o
case \$1 in *.s) $CC -x assembler-with-cpp $COMMON -D__ASSEMBLER__ $(echo "$fl" | sed "s/-include [^ ]*//g") -c \$1 -o \$o 2>\$o.err ;; *) $CC $CFL $fl -c \$1 -o \$o 2>\$o.err ;; esac && rm \$o.err
CC1
	ls "$@" 2>/dev/null | xargs -n 1 -P $(sysctl -n hw.ncpu) sh $B/$n/cc.sh
	$AR rcs $B/lib$n.a $B/$n/*.o
	echo "lib$n: $(ls $B/$n/*.o 2>/dev/null | wc -l | tr -d ' ') objects, $(ls $B/$n/*.err 2>/dev/null | wc -l | tr -d ' ') left out"
}

PF="-I$P/private -I$P/include -I$P/internal -I$P/src -I$P/src/os -I$P/src/os/resolver -DPRIVATE=1 -ffreestanding -include stdatomic.h"
cp $W/Libsystem/alloc_once_private.h $B/inc/os/
lib platform "-DVARIANT_STATIC=1 -DVARIANT_NO_RESOLVERS=1 -I$B/inc -I$Y/wrappers -I$Y/wrappers/libproc -I$T/private -include mach/sync_policy.h $PF" $P/src/string/generic/*.c $P/src/string/x86_64/* $P/src/simple/*.c $P/src/os/*.c $P/src/atomics/*.c $P/src/atomics/x86_64/* $P/src/setjmp/x86_64/* $P/src/setjmp/generic/*.c $P/src/cachecontrol/generic/*.c $P/src/ucontext/x86_64/*.s $P/src/ucontext/generic/*.c $P/src/timingsafe/x86_64/*

# libplatform's init.c is empty under VARIANT_STATIC, the string aliases exist only with it
$CC $CFL -DVARIANT_NO_RESOLVERS=1 -I$B/inc -I$Y/wrappers -I$T/private -include mach/sync_policy.h $PF -c $P/src/init.c -o $B/platform_init.o || exit 1
$CC $CFL -DVARIANT_NO_RESOLVERS=1 -I$B/inc -I$Y/wrappers $PF -c $P/src/os/alloc_once.c -o $B/platform_alloc_once.o || exit 1
for f in $(cd $P/src/string/generic && ls ff*.c fl*.c | sed "s/\.c$//"); do $CC $CFL -DVARIANT_NO_RESOLVERS=1 $PF -c $P/src/string/generic/$f.c -o $B/platform_$f.o || exit 1; done
YF="-I$Y/wrappers/string -I$G/include -I$Y/os -I$Y/wrappers/spawn -I$G/include/mach -DPRIVATE=1 -DLIBSYSCALL_INTERFACE=1 -I$G/sys -I$Y/mach -I$Y/wrappers -I$Y -I$Y/custom -I$Y/wrappers/libproc -I$X/osfmk -I$X/bsd -I$P/private -I$P/include -I$T/private -ffreestanding -include stdatomic.h"
lib syscall "$YF" $G/sys/*.s $Y/mach/mach_traps.s $Y/wrappers/*.s $Y/custom/*.s $Y/wrappers/unix03/*.c $Y/wrappers/libproc/libproc.c $(ls $Y/wrappers/cancelable/*.c | grep -v -e "-base.c") $(ls $Y/mach/*.c $Y/wrappers/*.c $Y/custom/*.c $Y/os/alloc_once.c $G/mig/*User.c | grep -v -e exclaves -e _libc_funcptr -e _libc_weak_funcptr)

# pthread.c carries its own memset/bzero/memcpy for a libpthread that is a dylib of its own; here libplatform's are in the same image
# and mach_init() calls _pthread_set_self(NULL) before __pthread_init, which only the dyld variant of the function accepts
sed -E -e 's/^(memset|bzero|memcpy)\(/pear_unused_\1(/' -e 's/^([[:space:]]*)_pthread_set_self_internal\(p\);$/\1if (!p) return; _pthread_set_self_internal(p);/' $T/src/pthread.c > $B/pthread.c
lib pthread "-I$T/src -D_os_xbs_chrooted=0 -DVARIANT_STATIC=1 -I$D/src/include/shim -DPTHREAD_STACK_MIN=8192 -D__POSIX_LIB__ -DBSDTHREAD_CTL_WORKQ_ALLOW_KILL=0x1000 -D__PTHREAD_EXPOSE_INTERNALS__ -include $T/private/pthread/posix_sched.h -DVARIANT_NO_RESOLVERS=1 -DPRIVATE=1 -D__PTHREAD_BUILDING_PTHREAD__=1 -DPTHREAD_LAYOUT_SPI=1 -I$T/private -I$T/src -I$T/include -I$T/include/pthread -I$M/private -I$T -I$P/private -I$P/include -I$P/internal -I$P/src/os -I$P/src/os/resolver -I$G/include -I$Y/os -ffreestanding -include stdatomic.h" $(ls $T/src/*.c | grep -v "/pthread\.c$") $B/pthread.c $T/src/pthread_asm.s $T/src/resolver/*.c

LCF="-I$LC/stdio -I$LC/stdio/FreeBSD -U_DONT_USE_CTYPE_INLINE_ -I$LC/gdtoa -I$LC/gdtoa/FreeBSD -ffreestanding -include stdatomic.h -D__LIBC__ -include $R/src/libsystem/include/pear_libc.h -I$B/inc -I$LC/gen -I$Y/wrappers/libproc -I$Y/wrappers -I$T/private/pthread -I$W/dyld/include -I$X/libkern -DLIBC_NO_LIBCRASHREPORTERCLIENT -DPRIVATE=1 -D_LIBC_NO_FEATURE_VERIFICATION -Ddd_fd=__dd_fd -Ddd_loc=__dd_loc -Ddd_size=__dd_size -Ddd_buf=__dd_buf -Ddd_len=__dd_len -Ddd_seek=__dd_seek -Ddd_flags=__dd_flags -Ddd_lock=__dd_lock -Ddd_td=__dd_td -I$FEAT -I$LC/include -I$LC -I$LC/fbsdcompat -include $LC/fbsdcompat/_fbsd_compat_.h -I$W/libdispatch/src/BlocksRuntime -I$LC/gen -I$LC/gen/FreeBSD -I$LC/stdlib/FreeBSD -I$LC/darwin -I$LC/locale -I$LC/locale/FreeBSD -I$LC/stdio/FreeBSD -I$P/private -I$T/private -I$M/private -I$M/include -I$LC/stdtime/FreeBSD -include mach/sync_policy.h"
lib c "$LCF" $(find $LC/gen $LC/stdio $LC/stdlib $LC/string $LC/locale $LC/stdtime $LC/sys $LC/darwin $LC/secure $LC/compat-43 $LC/util $LC/x86_64 $LC/uuid $LC/os $LC/gdtoa -name '*.c' -o -name '*.s' | grep -v -e /arm -e /i386 -e tests -e forceLibc -e /exclave)

# magmallocProvider.h is made by dtrace from the .d on a Mac: here every probe does nothing
awk -F'[ \t(]+' '/probe /{ n=""; for (i=1;i<=NF;i++) if ($i=="probe") n=$(i+1); u=toupper(n); printf "#define MAGMALLOC_%s(...) ((void)0)\n#define MAGMALLOC_%s_ENABLED() 0\n", u, u }' $M/src/magmallocProvider.d > $B/inc/magmallocProvider.h
mkdir -p $B/inc/mach-o; cp $W/cctools/include/mach-o/getsect.h $B/inc/mach-o/
lib malloc "-I$B/inc -include $R/src/libsystem/include/pear_libc.h -DPRIVATE=1 -DOS_ATOMIC_CONFIG_MEMORY_ORDER_DEPENDENCY=1 -I$M/src -I$M/include -I$M/include/malloc -I$M/private -I$M/resolver -I$P/private -I$P/include -I$T/private -I$G/include -I$W/dyld/include -DMALLOC_TARGET_DRIVERKIT=0 -I$B/inc -I$Y/wrappers -I$Y/wrappers/libproc -I$X/libkern -ffreestanding -include stdatomic.h -I$LC/gen -DTARGET_CPU_ARM64=0" $(ls $M/src/*.c | grep -v -e exclaves) $M/src/xzone_malloc/*.c

# the Blocks runtime (src/libclosure)
lib blocks "-fblocks -I$R/src/libclosure -I$R/src/libclosure/include" $R/src/libclosure/*.c $R/src/libclosure/*.cpp

# what is closed or not built yet: ours
$CC $CFL -I$Y/wrappers -I$LC/darwin -I$X/libsyscall/os -c $R/src/libsystem/init.c -o $B/init.o || exit 1
$CC $CFL -c $R/src/libsystem/stubs.c -o $B/stubs.o || exit 1

# libdyld: the user side of dyld (open source, dyld/upstream/dyld/libdyld)
L=$W/llvm-libcxx/libcxx
XFL="$PI --target=x86_64-apple-macosx14.0 -std=c++20 -nostdinc -nostdinc++ -isystem $C/avail -isystem $C -isystem $L/include -isystem $W/llvm-libcxx/libcxxabi/include -isystem $RES -isystem $I -DXNU_PLATFORM_MacOSX -D_DONT_USE_CTYPE_INLINE_ -D_FORTIFY_SOURCE=0 -Os -fno-unwind-tables -w -include $C/dyld_prelude.h -I$W/dyld -I$W/dyld/lsl -I$W/dyld/dyld -I$W/dyld/common -I$W/dyld/include -I$W/dyld/include/mach-o -I$W/dyld/mach_o -I$W/dyld/mach_o_writer -I$W/dyld/libdyld -I$W/dyld/cache_builder -I$W/dyld/other-tools -I$D/src/include -I$P/private -I$Y/wrappers/libproc -DBUILDING_LIBDYLD=1 -DSUPPORT_VM_LAYOUT=1 -DDYLD_EXCLAVEKIT_UNAVAILABLE= -DDYLD_DRIVERKIT_UNAVAILABLE= -fno-exceptions -fno-rtti -fno-threadsafe-statics -D_LIBCPP_NO_EXCEPTIONS=1"
mkdir -p $B/libdyld
for f in $W/dyld/libdyld/libdyldGlue.cpp $W/dyld/libdyld/LibSystemHelpers.cpp $W/dyld/libdyld/ThreadLocalVariables.cpp; do
	$CXX $XFL -c $f -o $B/libdyld/$(basename $f .cpp).o 2>$B/libdyld/$(basename $f).err && rm $B/libdyld/$(basename $f).err || { echo "== $f"; grep -m5 error: $B/libdyld/$(basename $f).err; }
done
$CC $COMMON -c $W/dyld/libdyld/threadLocalHelpers.s -I$W/dyld/libdyld -I$W/dyld/common -I$W/dyld/include -o $B/libdyld/tlh.o
# the parts of dyld that Apple's libdyld links as well (lsl allocator, mach_o, common)
mkdir -p $B/dsup
cat > $B/dsup/cc.sh <<CC2
o=$B/dsup/\$(basename \$1 .cpp).o
$CXX $XFL -c \$1 -o \$o 2>\$o.err && rm \$o.err
CC2
ls $W/dyld/lsl/*.cpp $W/dyld/mach_o/*.cpp $W/dyld/common/*.cpp | xargs -n 1 -P $(sysctl -n hw.ncpu) sh $B/dsup/cc.sh
$AR rcs $B/libdsup.a $B/dsup/*.o
$LD -arch x86_64 -platform_version macos 14.0 14.0 -dylib -install_name /usr/lib/system/libdyld.dylib -undefined dynamic_lookup -o $OUT/usr/lib/system/libdyld.dylib $B/libdyld/*.o $B/libdsup.a || exit 1

# libSystem: the initializer, plus what exports.txt and libdyld ask for, taken from the archives
ARCH="$B/libsyscall.a $B/libplatform.a $B/libpthread.a $B/libc.a $B/libmalloc.a $B/libblocks.a"
{ grep -v '^#' $R/src/libsystem/exports.txt; $NM -u $OUT/usr/lib/system/libdyld.dylib | sed 's/.* U //;s/^ *//'; } | sort -u | grep . > $B/want
UFLAGS=$(sed 's/^/-u /' $B/want | tr '\n' ' ')
$LD --error-limit=0 -arch x86_64 -platform_version macos 14.0 14.0 -dylib -install_name /usr/lib/libSystem.B.dylib -compatibility_version 1 -current_version 1356 \
	-o $OUT/usr/lib/libSystem.B.dylib $B/init.o $B/stubs.o $B/platform_init.o $B/platform_f[fl]*.o $B/platform_alloc_once.o $W/dyld-obj/pear_digest.o $W/dyld-obj/pear_sha1.o $W/dyld-obj/pear_sha256c.o $W/dyld-obj/pear_sha512c.o $UFLAGS $ARCH -reexport_library $OUT/usr/lib/system/libdyld.dylib > $B/link.txt 2>&1 || {
	grep "undefined symbol" $B/link.txt | sed 's/.*undefined symbol: //' | sort -u > $B/undefined.txt; echo "undefined: $(wc -l < $B/undefined.txt) (see $B/undefined.txt)"; grep -v "undefined symbol\|>>>" $B/link.txt | head; exit 1; }
cp $W/dyld-obj/dyld $OUT/usr/lib/dyld; chmod 755 $OUT/usr/lib/dyld
echo "built: $(ls -l $OUT/usr/lib/libSystem.B.dylib | awk '{print $5}') bytes libSystem, $($NM -g --defined-only $OUT/usr/lib/libSystem.B.dylib | wc -l | tr -d ' ') exports"
