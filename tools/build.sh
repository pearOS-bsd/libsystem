#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause (our script; the sources it compiles are Apple open source, APSL-2.0 and others, fetched by dyld/tools/sdk)
# libSystem.B.dylib, libdyld.dylib and dyld as Mach-O, on FreeBSD, with no file of Apple's binaries:
#   sh tools/build.sh DYLDREPO WORK OUT
#   DYLDREPO: pearOS-bsd/dyld; WORK: the sources and header tree of dyld/tools/sdk/build-dyld.sh (it is run when WORK has no dyld yet);
#   OUT: a root directory that gets usr/lib/dyld, usr/lib/libSystem.B.dylib, usr/lib/system/libdyld.dylib
R=$(cd "$(dirname "$0")/.." && pwd); D=$(cd "$1" && pwd) || exit 1; W=$2; OUT=$3
case $W in /*) ;; *) W=$PWD/$W ;; esac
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

# the flags Apple's Xcode projects give single files (variants such as psort_b, the alias names such as fopen$DARWIN_EXTSN)
for p in $W/Libc/*.xcodeproj $W/libpthread/*.xcodeproj $W/xnu/libsyscall/*.xcodeproj; do
	sed -n 's|.*/\* \([^ ]*\) in [A-Za-z ]* \*/ = .*COMPILER_FLAGS = "\(.*\)"; }; };.*|\1 \2|p' $p/project.pbxproj
done | sed -e 's/\$(FreeBSD_CFLAGS)//g' -e "s|\$(SRCROOT)|$W/Libc|g" -e 's/\$([A-Z_]*)//g' -e 's/  */ /g' | tee $B/allflags | grep -v __DARWIN_NON_CANCELABLE=0 | awk 'BEGIN { for (i = split("tre-ast.c tre-compile.c tre-match-backtrack.c tre-match-parallel.c tre-mem.c tre-parse.c tre-stack.c regerror.c regexec.c regfree.c", a, " "); i; i--) print a[i] " -DHAVE_CONFIG_H -I'"$LC"'/regex/TRE -I'"$LC"'/regex/TRE/lib -I'"$LC"'/regex/FreeBSD"; print "arc4random.c -include string.h"; print "si_compare.c -include pear_netsrc.h"; print "si_getaddrinfo.c -include pear_netsrc.h"; }
	NF > 1' | awk '!seen[$1]++' > $B/flags

lib() {	# name "flags" files...: a static archive; files that do not compile are left out (the link says if one was needed)
	n=$1; fl=$2; shift 2; mkdir -p $B/$n
	cat > $B/$n/cc.sh <<CC1
o=$B/$n/\$(echo \${1#$W/} | tr / _).o
x=\$(awk -v f=\$(basename \$1) '\$1 == f { \$1 = ""; print; exit }' $B/flags)
case \$1 in *.s) $CC -x assembler-with-cpp $COMMON -D__ASSEMBLER__ $(echo "$fl" | sed "s/-include [^ ]*//g") -c \$1 -o \$o 2>\$o.err ;; *) $CC $CFL $fl \$x -c \$1 -o \$o 2>\$o.err ;; esac && rm \$o.err
CC1
	ls "$@" 2>/dev/null | xargs -n 1 -P $(sysctl -n hw.ncpu) sh $B/$n/cc.sh
	$AR rcs $B/lib$n.a $B/$n/*.o
	echo "lib$n: $(ls $B/$n/*.o 2>/dev/null | wc -l | tr -d ' ') objects, $(ls $B/$n/*.err 2>/dev/null | wc -l | tr -d ' ') left out"
}

PF="-I$P/private -I$P/include -I$P/internal -I$P/src -I$P/src/os -I$P/src/os/resolver -DPRIVATE=1 -ffreestanding -include stdatomic.h"
cp $W/Libsystem/alloc_once_private.h $B/inc/os/
[ -d $W/mDNSResponder ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/mDNSResponder $W/mDNSResponder || exit 1
[ -d $W/Libnotify ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/Libnotify $W/Libnotify || exit 1
mkdir -p $B/inc/mach-o $B/inc/System/sys; cp $W/cctools/include/mach-o/getsect.h $B/inc/mach-o/
[ -d $W/syslog ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/syslog $W/syslog || exit 1
cp $W/syslog/libsystem_asl.tproj/include/*.h $B/inc/	# <asl.h> and what it includes: Libc's utmpx stores its records through the ASL object API
mkdir -p $B/inc/corecrypto; cp $X/EXTERNAL_HEADERS/corecrypto/*.h $B/inc/corecrypto/	# ccrng.h for arc4random.c (a directory of its own: the rest of EXTERNAL_HEADERS has Availability.h of xnu)
cp $W/xnu/bsd/sys/fsctl.h $B/inc/System/sys/; cp $W/Libnotify/notify.h $W/Libnotify/notify_keys.h $B/inc/
lib platform "-DVARIANT_STATIC=1 -DVARIANT_NO_RESOLVERS=1 -I$B/inc -I$Y/wrappers -I$Y/wrappers/libproc -I$T/private -include mach/sync_policy.h $PF" $P/src/string/generic/*.c $P/src/string/x86_64/* $P/src/simple/*.c $P/src/os/*.c $P/src/atomics/*.c $P/src/atomics/x86_64/* $P/src/setjmp/x86_64/* $P/src/setjmp/generic/*.c $P/src/cachecontrol/generic/*.c $P/src/cachecontrol/x86_64/* $P/src/ucontext/x86_64/*.s $P/src/ucontext/generic/*.c $P/src/timingsafe/x86_64/*

# libplatform's init.c is empty under VARIANT_STATIC, the string aliases exist only with it
$CC $CFL -DVARIANT_NO_RESOLVERS=1 -I$B/inc -I$Y/wrappers -I$T/private -include mach/sync_policy.h $PF -c $P/src/init.c -o $B/platform_init.o || exit 1
$CC $CFL -DVARIANT_NO_RESOLVERS=1 -I$B/inc -I$Y/wrappers $PF -c $P/src/os/alloc_once.c -o $B/platform_alloc_once.o || exit 1
for f in $(cd $P/src/string/generic && ls ff*.c fl*.c | sed "s/\.c$//"); do $CC $CFL -DVARIANT_NO_RESOLVERS=1 $PF -c $P/src/string/generic/$f.c -o $B/platform_$f.o || exit 1; done
YF="-I$Y/wrappers/string -I$G/include -I$Y/os -I$Y/wrappers/spawn -I$G/include/mach -DPRIVATE=1 -DLIBSYSCALL_INTERFACE=1 -I$G/sys -I$Y/mach -I$Y/wrappers -I$Y -I$Y/custom -I$Y/wrappers/libproc -I$X/osfmk -I$X/bsd -I$X/iokit -I$P/private -I$P/include -I$T/private -ffreestanding -include stdatomic.h"
# (made here: the flags of a file are found by its name, and these two need __DARWIN_UNIX03=0 (set before <sys/cdefs.h> is read by the prelude) where the files of the same name in cancelable/ do not)
# vm_reclaim.c reads the MIG header of the vm_map routines (mach_vm_internal.h) after <mach/mach.h> has read the SDK one: the two declare mach_make_memory_entry differently
echo "vm_reclaim.c -D_vm_map_user_" >> $B/flags
for f in select getaudit; do printf '#include "%s/wrappers/legacy/%s.c"\n' $Y $f > $B/legacy_$f.c; echo "legacy_$f.c -D__DARWIN_UNIX03=0 -D__DARWIN_VERS_1050=0" >> $B/flags; done
# legacy/select.c and legacy/getaudit.c: the plain _select, _pselect, _getaudit, _setaudit that Apple exports besides the $1050 / $DARWIN_EXTSN names
# the MIG interfaces libsyscall builds as its own Xcode project does (exc.defs client and server with catch_ = internal_catch_, host_priv.defs without
# KERNEL_USER, which would name the client routines r_*, and servers/netname.defs): made here with the migcom of WORK, not taken from the dyld tree
mkdir -p $B/mig
for d in mach/exc.defs mach/host_priv.defs mach/servers/netname.defs mach/mach_host.defs; do
	n=$(basename $d .defs)
	cc -E -x c -undef -D__MIGCOM__ -D__x86_64__ -D__LP64__ -DLIBSYSCALL_INTERFACE=1 -DPRIVATE=1 -DMACH_KERNEL_PRIVATE=0 -nostdinc -I$I -I$X/osfmk -I$Y $Y/$d 2>/dev/null | (cd $B/mig && $W/build/mig/migcom -novouchers -header $n.h -user ${n}User.c -server ${n}Server.c -sheader ${n}_server.h) || exit 1
done
# the voucher half of wrappers/_libc_funcptr.c (__libkernel_voucher_init and the voucher_mach_msg_* that go through the table libdispatch registers); the other half,
# the hidden string-function indirection, needs the platform table set up at start and is not used here: cut at build time from Apple's file
{ sed -n '1,/^#include "strings.h"/p' $Y/wrappers/_libc_funcptr.c; echo '/*'; sed -n '/mach\/mach.h voucher_mach_msg API/,$p' $Y/wrappers/_libc_funcptr.c; } > $B/libc_voucher_funcptr.c
# skywalk (os_packet, os_channel, os_nexus): xnu keeps the headers in subdirectories and installs them flat as <skywalk/...>
mkdir -p $B/skyinc/skywalk; for d in $X/bsd/skywalk $X/bsd/skywalk/core $X/bsd/skywalk/packet $X/bsd/skywalk/channel $X/bsd/skywalk/nexus; do cp $d/*.h $B/skyinc/skywalk/ 2>/dev/null; done
lib syscall "$YF -I$B/mig -I$B/skyinc -idirafter $R/src/libsystem/iokit-shim -idirafter $X/iokit -idirafter $X/libkern" $G/sys/*.s $Y/mach/mach_traps.s $Y/wrappers/*.s $Y/custom/*.s $Y/wrappers/unix03/*.c $B/legacy_select.c $B/legacy_getaudit.c $Y/wrappers/libproc/libproc.c $Y/wrappers/libproc/proc_listpidspath.c $Y/wrappers/skywalk/*.c $Y/wrappers/skywalk/*.s $Y/os/log_data.c $Y/os/os_log_coprocessor.c $R/src/libsystem/kernel_uexc.s $R/src/libsystem/kernel_extra.c $B/libc_voucher_funcptr.c $Y/wrappers/spawn/posix_spawn.c $(ls $Y/wrappers/cancelable/*.c | grep -v -e "-base.c") $(ls $Y/mach/*.c $Y/wrappers/*.c $Y/custom/*.c $Y/os/alloc_once.c $G/mig/*User.c $B/mig/*.c | grep -v -e "/mig/host_privServer.c" -e "/mig/mach_hostServer.c" -e "/mig/netnameServer.c" -e "/gen/mig/excUser.c" -e "/gen/mig/host_privUser.c" -e "/gen/mig/mach_hostUser.c" -e "-base.c" -e _libc_funcptr -e _libc_weak_funcptr)

# pthread.c carries its own memset/bzero/memcpy for a libpthread that is a dylib of its own; here libplatform's are in the same image
# and mach_init() calls _pthread_set_self(NULL) before __pthread_init, which only the dyld variant of the function accepts
sed -E -e 's/^(memset|bzero|memcpy)\(/pear_unused_\1(/' -e 's/^([[:space:]]*)_pthread_set_self_internal\(p\);$/\1if (!p) return; _pthread_set_self_internal(p);/' $T/src/pthread.c > $B/pthread.c
# libpthread builds pthread_cancelable.c twice: with __DARWIN_NON_CANCELABLE=1 (pthread_join$NOCANCEL, pthread_cond_wait$NOCANCEL, pthread_cond_timedwait$NOCANCEL, sigwait$NOCANCEL)
# and as variants/pthread_cancelable_cancel.c (the plain names, cancelation points); the prelude has read <sys/cdefs.h> already, so the second one gets the macro on the command line
printf '#include "%s/src/variants/pthread_cancelable_cancel.c"\n' $T > $B/pthread_cancelable_cancel.c
echo "pthread_cancelable_cancel.c -U__DARWIN_NON_CANCELABLE -D__DARWIN_NON_CANCELABLE=0" >> $B/flags
lib pthread "-DOS_ALLOC_ONCE_KEY_LIBSYSTEM_PTHREAD=16 -D__DARWIN_NON_CANCELABLE=1 -I$T/src -D_os_xbs_chrooted=0 -DVARIANT_STATIC=1 -I$D/src/include/shim -DPTHREAD_STACK_MIN=8192 -D__POSIX_LIB__ -DBSDTHREAD_CTL_WORKQ_ALLOW_KILL=0x1000 -D__PTHREAD_EXPOSE_INTERNALS__ -include $T/private/pthread/posix_sched.h -DVARIANT_NO_RESOLVERS=1 -DPRIVATE=1 -D__PTHREAD_BUILDING_PTHREAD__=1 -DPTHREAD_LAYOUT_SPI=1 -I$T/private -I$T/src -I$T/include -I$T/include/pthread -I$M/private -I$T -I$P/private -I$P/include -I$P/internal -I$P/src/os -I$P/src/os/resolver -I$G/include -I$Y/os -ffreestanding -include stdatomic.h" $(ls $T/src/*.c | grep -v "/pthread\.c$") $B/pthread_cancelable_cancel.c $B/pthread.c $T/src/pthread_asm.s $T/src/resolver/*.c

# Libinfo: <membership.h> is needed by Libc (acl_translate), the sources are libsystem_info (below)
[ -d $W/Libinfo ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/Libinfo $W/Libinfo || exit 1
LCF="-I$W/Libinfo/membership.subproj -idirafter $W/Libinfo/gen.subproj -idirafter $R/upstream/libresolv -I$LC/stdio -I$LC/stdio/FreeBSD -U_DONT_USE_CTYPE_INLINE_ -I$LC/gdtoa -I$LC/gdtoa/FreeBSD -ffreestanding -include stdatomic.h -D__LIBC__ -D__DARWIN_UNIX03=1 -D__DARWIN_64_BIT_INO_T=1 -D__DARWIN_NON_CANCELABLE=1 -D__DARWIN_VERS_1050=1 -I$LC/include/NetBSD -include $R/src/libsystem/include/pear_libc.h -I$B/inc -I$LC/gen -I$Y/wrappers/libproc -I$Y/wrappers -I$T/private/pthread -I$W/dyld/include -I$X/libkern -DLIBC_NO_LIBCRASHREPORTERCLIENT -DUNIFDEF_LEGACY_RUNE_APIS=1 -DUNIFDEF_LEGACY_UTMP_APIS=1 -D__APPLE_PR3417676_HACK__=1 -DPRIVATE=1 -D_LIBC_NO_FEATURE_VERIFICATION -Ddd_fd=__dd_fd -Ddd_loc=__dd_loc -Ddd_size=__dd_size -Ddd_buf=__dd_buf -Ddd_len=__dd_len -Ddd_seek=__dd_seek -Ddd_flags=__dd_flags -Ddd_lock=__dd_lock -Ddd_td=__dd_td -I$FEAT -I$LC/include -I$LC -I$LC/fbsdcompat -include $LC/fbsdcompat/_fbsd_compat_.h -I$W/libdispatch/src/BlocksRuntime -I$LC/gen -I$LC/gen/FreeBSD -I$LC/stdlib/FreeBSD -I$LC/darwin -I$LC/locale -I$LC/locale/FreeBSD -I$LC/stdio/FreeBSD -I$P/private -I$T/private -I$M/private -I$M/include -I$LC/stdtime/FreeBSD -include mach/sync_policy.h"
# exit(): Apple's 26.7.2 exit() first calls _maybe_call_atexit_receipt_handler() when the status is 0xad (not in the open source Libc; src/libsystem/atexit_receipt.c)
awk '{ print } /^exit\(int status\)$/ { f = 1 } f && /^\{$/ { print "\tif (status == 0xad) _maybe_call_atexit_receipt_handler();"; f = 0 }' $LC/stdlib/FreeBSD/exit.c | sed 's|^extern void __exit(int)|extern void _maybe_call_atexit_receipt_handler(void);\nextern void __exit(int)|' > $B/exit.c
lib c "$LCF" $(find $LC/gen $LC/stdio $LC/stdlib $LC/string $LC/locale $LC/stdtime $LC/sys $LC/darwin $LC/secure $LC/compat-43 $LC/util $LC/db $LC/regex $LC/posix1e $LC/gmon $LC/inet $LC/net $LC/nls $LC/x86_64 $LC/uuid $LC/os $LC/gdtoa -name '*.c' -o -name '*.s' | grep -v -e /arm -e /i386 -e tests -e forceLibc -e /exclave -e /gdtoa/_ldbl_util.c -e /gen/FreeBSD/timezone.c -e /darwin/atexit_receipt.c -e /stdlib/FreeBSD/exit.c) $B/exit.c $R/src/libsystem/atexit_receipt.c $LC/emulated/*.c $R/src/libsystem/ccrng.c	#(emulated: statvfs, brk, bsd_signal, lchflags, lchmod, lutimes, tcgetsid; ccrng.c: ours) # (_ldbl_util.c is the PowerPC long double, timezone() the function is not in 64-bit Libc)

# the same file again, as Apple's variant targets build it: the cancellable entry points (the base build is $NOCANCEL) and $DARWIN_EXTSN streams
mkdir -p $B/cvar
awk '/__DARWIN_NON_CANCELABLE=0/ { print }' $B/allflags | awk '!seen[$1]++' | while read f x; do
	s=$(find $LC -name $f -not -path '*/tests/*' | head -1); [ -n "$s" ] || continue
	$CC $CFL $LCF $x -c $s -o $B/cvar/nc_${f%.c}.o 2>$B/cvar/nc_${f%.c}.err && rm $B/cvar/nc_${f%.c}.err
done
s=$LC/gen/nanosleep.c
$CC $CFL $LCF -U__DARWIN_NON_CANCELABLE -D__DARWIN_NON_CANCELABLE=0 -DVARIANT_CANCELABLE -DBUILDING_VARIANT -DLIBC_ALIAS_NANOSLEEP -c $s -o $B/cvar/nc_nanosleep.o 2>$B/cvar/nc_nanosleep.err && rm $B/cvar/nc_nanosleep.err
for f in fopen fdopen; do
	s=$(find $LC/stdio -name $f.c | head -1)
	$CC $CFL $LCF -DLIBC_ALIAS_$(echo $f | tr a-z A-Z) -D_DARWIN_UNLIMITED_STREAMS -c $s -o $B/cvar/ext_$f.o 2>$B/cvar/ext_$f.err && rm $B/cvar/ext_$f.err
done
# realpath$DARWIN_EXTSN: the file without LIBC_ALIAS_REALPATH (Libc/include/_stdlib.h declares the plain name with the suffix then)
s=$(find $LC/stdlib -name realpath.c | head -1)
$CC $CFL $LCF -c $s -o $B/cvar/ext_realpath.o 2>$B/cvar/ext_realpath.err && rm $B/cvar/ext_realpath.err
# (what the base object has too, _rp_alist, gets a private name)
args=; for x in $($NM -g -U -j $B/cvar/ext_realpath.o | grep -v 'DARWIN_EXTSN'); do args="$args --redefine-sym $x=_pear_dup$x"; done
[ -z "$args" ] || /usr/local/llvm21/bin/llvm-objcopy $args $B/cvar/ext_realpath.o || exit 1
. $R/tools/libc-variants.sh || exit 1
# (where the header tree still gives a cancellable variant the $NOCANCEL name, the name is set in the object)
for o in $B/cvar/nc_*.o; do
	args=; for s in $($NM -g -U -j $o | grep 'NOCANCEL'); do args="$args --redefine-sym $s=$(echo "$s" | sed 's/\$NOCANCEL//')"; done
	[ -z "$args" ] || /usr/local/llvm21/bin/llvm-objcopy $args $o || exit 1
done
# what the base object of the same file has too (tcgetattr next to tcdrain) gets a private name
for o in $B/cvar/nc_*.o; do
	n=$(basename $o .o); n=${n#nc_}; args=
	$NM -g -U -j $B/c/*_$n.c.o | sort > $B/cvar/base.syms
	for s in $($NM -g -U -j $o | sort | comm -12 - $B/cvar/base.syms); do args="$args --redefine-sym $s=_pear_dup$s"; done
	[ -z "$args" ] || /usr/local/llvm21/bin/llvm-objcopy $args $o || exit 1
done
# open$NOCANCEL and openat$NOCANCEL: open-base.c without VARIANT_CANCELABLE
$CC $CFL $YF -c $Y/wrappers/open-base.c -o $B/cvar/open_nc.o 2>$B/cvar/open_nc.err && rm $B/cvar/open_nc.err &&
	/usr/local/llvm21/bin/llvm-objcopy --redefine-sym _open=_open\$NOCANCEL --redefine-sym _openat=_openat\$NOCANCEL $B/cvar/open_nc.o
echo "variants: $(ls $B/cvar/*.o 2>/dev/null | wc -l | tr -d ' ') objects, $(ls $B/cvar/*.err 2>/dev/null | wc -l | tr -d ' ') left out"
# libsyscall's wrappers/cancelable: the files without -cancel are the $NOCANCEL entry points; the open header tree gives them the
# plain name, so the name is set in the object
for f in fcntl:_fcntl select:_select,_pselect pselect-darwinext:_pselect\$DARWIN_EXTSN sigsuspend:_sigsuspend; do
	o=$(ls $B/syscall/*wrappers_cancelable_${f%%:*}.c.o); args=
	for s in $(echo ${f#*:} | tr , ' '); do args="$args --redefine-sym $s=$s\$NOCANCEL"; done
	/usr/local/llvm21/bin/llvm-objcopy $args $o || exit 1
done

# Mach calls that mach/mach_host.c (and friends) wrap: Apple's MIG build names the generated routine _kernelrpc_*
for f in $B/syscall/*gen_mig_mach_hostUser.c.o $B/syscall/*_mig_mach_hostUser.c.o $B/syscall/*gen_mig_mach_voucherUser.c.o; do
	[ -f $f ] || continue
	args=; for s in host_create_mach_voucher host_get_atm_diagnostic_flag host_get_multiuser_config_flags host_check_multiuser_mode mach_voucher_extract_attr_recipe; do args="$args --redefine-sym _$s=__kernelrpc_$s"; done
	/usr/local/llvm21/bin/llvm-objcopy $args $f || exit 1
done

# magmallocProvider.h is made by dtrace from the .d on a Mac: here every probe does nothing
awk -F'[ \t(]+' '/probe /{ n=""; for (i=1;i<=NF;i++) if ($i=="probe") n=$(i+1); u=toupper(n); printf "#define MAGMALLOC_%s(...) ((void)0)\n#define MAGMALLOC_%s_ENABLED() 0\n", u, u }' $M/src/magmallocProvider.d > $B/inc/magmallocProvider.h
lib malloc "-I$B/inc -include $R/src/libsystem/include/pear_libc.h -DPRIVATE=1 -DOS_ATOMIC_CONFIG_MEMORY_ORDER_DEPENDENCY=1 -I$M/src -I$M/include -I$M/include/malloc -I$M/private -I$M/resolver -I$P/private -I$P/include -I$T/private -I$G/include -I$W/dyld/include -DMALLOC_TARGET_DRIVERKIT=0 -I$B/inc -I$Y/wrappers -I$Y/wrappers/libproc -I$X/libkern -ffreestanding -include stdatomic.h -I$LC/gen -DTARGET_CPU_ARM64=0" $(ls $M/src/*.c | grep -v -e exclaves) $M/src/xzone_malloc/*.c

# libsystem_info: Libinfo (the user, group, host and service databases)
I_=$W/Libinfo
mkdir -p $B/inc/dispatch; cp $W/libdispatch/private/*.h $B/inc/dispatch/
# Apple installs the headers of rpc.subproj as <rpc/...> and those of nis.subproj as <rpcsvc/...>; res_query.c only needs <dns_sd.h> (mDNSResponder, a header) and asks the "mdns" module, which stubs.c leaves out: res_query and res_search then fail with NO_RECOVERY
mkdir -p $B/inc/rpc $B/inc/rpcsvc; cp $I_/rpc.subproj/*.h $B/inc/rpc/; cp $I_/nis.subproj/*.h $B/inc/rpcsvc/; cp $I_/nis.subproj/yp_prot.h $B/inc/rpcsvc/yp.h
# <rpcsvc/yp.h> and <rpcsvc/yppasswd.h> of Apple's SDK are what rpcgen makes of the YP protocol (yp.x, Sun RPC): the files of nis.subproj need that form, the build
# host's headers are the same (read here at build time, nothing is copied into the repository); without them those NIS objects are left out
for h in yp.h yppasswd.h; do [ -f /usr/include/rpcsvc/$h ] && cp /usr/include/rpcsvc/$h $B/inc/rpcsvc/$h; done
lib info "-I$I_/Libinfo -I$I_/lookup.subproj -I$I_/gen.subproj -I$I_/membership.subproj -I$I_/rpc.subproj -I$I_/nis.subproj -I$I_/dns.subproj -I$I_/util.subproj -I$W/libdispatch/private -I$W/libdispatch -idirafter $R/upstream/libresolv -idirafter $LC/include -idirafter $W/mDNSResponder/mDNSShared -I$B/inc -DDS_AVAILABLE -I$LC -I$Y/wrappers -I$Y/wrappers/libproc -ffreestanding -include stdatomic.h" $I_/Libinfo/*.c $I_/lookup.subproj/*.c $I_/gen.subproj/*.c $I_/membership.subproj/*.c $I_/rpc.subproj/*.c $I_/nis.subproj/*.c $I_/dns.subproj/*.c $I_/util.subproj/*.c

# the Blocks runtime (src/libclosure)
lib blocks "-fblocks -I$R/src/libclosure -I$R/src/libclosure/include" $R/src/libclosure/*.c $R/src/libclosure/*.cpp

# what is closed or not built yet: ours
$CC $CFL -I$Y/wrappers -I$LC/darwin -I$X/libsyscall/os -c $R/src/libsystem/init.c -o $B/init.o || exit 1

# libdyld: the user side of dyld (open source, dyld/upstream/dyld/libdyld)
L=$W/llvm-libcxx/libcxx
XFL="$PI --target=x86_64-apple-macosx14.0 -std=c++20 -nostdinc -nostdinc++ -isystem $C/avail -isystem $C -isystem $L/include -isystem $W/llvm-libcxx/libcxxabi/include -isystem $RES -isystem $I -DXNU_PLATFORM_MacOSX -D_DONT_USE_CTYPE_INLINE_ -D_FORTIFY_SOURCE=0 -Os -fno-unwind-tables -w -include $C/dyld_prelude.h -I$W/dyld -I$W/dyld/lsl -I$W/dyld/dyld -I$W/dyld/common -I$W/dyld/include -I$W/dyld/include/mach-o -I$W/dyld/mach_o -I$W/dyld/mach_o_writer -I$W/dyld/libdyld -I$W/dyld/cache_builder -I$W/dyld/other-tools -I$D/src/include -I$P/private -I$Y/wrappers/libproc -DBUILDING_LIBDYLD=1 -DSUPPORT_VM_LAYOUT=1 -DDYLD_EXCLAVEKIT_UNAVAILABLE= -DDYLD_DRIVERKIT_UNAVAILABLE= -fno-exceptions -fno-rtti -fno-threadsafe-statics -D_LIBCPP_NO_EXCEPTIONS=1 -DMACH_NOTIFY_NO_SENDERS=0106"
mkdir -p $B/libdyld
# (dyld-1378's utils.cpp includes the old name of mach_o/Fixups.h; the header is the same)
sed 's/#include "Fixup.h"/#include "Fixups.h"/' $W/dyld/libdyld/utils.cpp > $B/libdyld/utils.cpp
# Apple's libdyld takes its process introspection from Dyld.framework, which we do not have: without it the code of this file's
# callers (dyld's own, for a boot argument that turns the framework off) is used
sed 's|void\* handle = dlopen("/System/Library/PrivateFrameworks/Dyld.framework/Dyld", RTLD_LOCAL);|&\n        if (!handle) return;|' $W/dyld/libdyld_introspection/dyld_introspection.cpp > $B/libdyld/dyld_introspection.cpp
grep -q "if (!handle) return;" $B/libdyld/dyld_introspection.cpp || { echo "libdyld: dyld_introspection.cpp not patched"; exit 1; }
# Apple's libdyld answers _dyld_process_info_create() about the caller itself (through Dyld.framework, which we do not have); the open code
# gives up on a task that is not suspended and not a corpse, and the caller cannot be either
sed 's/if (ti.suspend_count == 0) {/if (ti.suspend_count == 0 \&\& task != mach_task_self()) {/' $W/dyld/libdyld/dyld_process_info.cpp > $B/libdyld/dyld_process_info.cpp
grep -q "task != mach_task_self()" $B/libdyld/dyld_process_info.cpp || { echo "libdyld: dyld_process_info.cpp not patched"; exit 1; }
for f in $R/src/libsystem/dyld_extra.cpp $W/dyld/libdyld/libdyldGlue.cpp $W/dyld/libdyld/LibSystemHelpers.cpp $W/dyld/libdyld/ThreadLocalVariables.cpp $B/libdyld/dyld_process_info.cpp $W/dyld/libdyld/dyld_process_info_notify.cpp $B/libdyld/utils.cpp $B/libdyld/dyld_introspection.cpp; do
	$CXX $XFL -c $f -o $B/libdyld/$(basename $f .cpp).o 2>$B/libdyld/$(basename $f).err && rm $B/libdyld/$(basename $f).err || { echo "== $f"; grep -m5 error: $B/libdyld/$(basename $f).err; }
done
$CC $CFL -c $R/src/libsystem/dyld_version.c -o $B/libdyld/dyld_version.o || exit 1
$CC $COMMON -c $W/dyld/libdyld/threadLocalHelpers.s -I$W/dyld/libdyld -I$W/dyld/common -I$W/dyld/include -o $B/libdyld/tlh.o
# the parts of dyld that Apple's libdyld links as well (lsl allocator, mach_o, common)
mkdir -p $B/dsup
cat > $B/dsup/cc.sh <<CC2
o=$B/dsup/\$(basename \$1 .cpp).o
$CXX $XFL -c \$1 -o \$o 2>\$o.err && rm \$o.err
CC2
# the archive of the atlas: the published common/AAREncoder.cpp is emptied, dyld's repository has ours (it also unwraps: Apple's ProcessAtlas asks the
# closed Dyld.framework for unwrapCompactInfo)
sed -e 's|void\* dyldFrameworkHandle = dlopen("/System/Library/PrivateFrameworks/Dyld.framework/Dyld", RTLD_NOW);||' \
	-e 's|(__typeof__(unwrapCompactInfo)\*)dlsym(dyldFrameworkHandle, "unwrapCompactInfo");|\&unwrapCompactInfo;|' $W/dyld/common/ProcessAtlas.cpp > $B/dsup/ProcessAtlas.cpp
grep -q "unwrapCompactInfoPtr = &unwrapCompactInfo;" $B/dsup/ProcessAtlas.cpp || { echo "libdyld: ProcessAtlas.cpp not patched"; exit 1; }
{ ls $W/dyld/lsl/*.cpp $W/dyld/mach_o/*.cpp $W/dyld/common/*.cpp | grep -v -e /common/AAREncoder.cpp -e /common/ProcessAtlas.cpp; echo $B/dsup/ProcessAtlas.cpp; echo $D/src/AAREncoder.cpp; } | xargs -n 1 -P $(sysctl -n hw.ncpu) sh $B/dsup/cc.sh
$AR rcs $B/libdsup.a $B/dsup/*.o
# the objects of each library of the split layout; where Apple's build takes only one of two files with the same symbols, so here
S=$B/split; mkdir -p $S/libSystem.B
for l in kernel:syscall platform:platform pthread:pthread malloc:malloc c:c blocks:blocks info:info; do
	mkdir -p $S/libsystem_${l%:*}; cp $B/${l#*:}/*.o $S/libsystem_${l%:*}/
done
cp $B/cvar/[ne]*.o $S/libsystem_c/; cp $B/cvar/open_nc.o $S/libsystem_kernel/ 2>/dev/null
[ -f $S/libsystem_kernel/dyld-obj_libs_gen_sys_custom.s.o ] && rm $S/libsystem_kernel/xnu_libsyscall_custom_custom.s.o
# (dyld's generator writes some of custom/*.s again into its sys/ directory, with the public alias added)
for f in $S/libsystem_kernel/xnu_libsyscall_custom_*.s.o; do [ -f $S/libsystem_kernel/dyld-obj_libs_gen_sys__${f#$S/libsystem_kernel/xnu_libsyscall_custom_} ] && rm $f; done
rm -f $S/libsystem_platform/*_string_generic_f[fl]*.c.o $S/libsystem_platform/*_os_alloc_once.c.o $S/libsystem_malloc/libmalloc_src_malloc_type_stubs.c.o
cp $B/platform_init.o $B/platform_f[fl]*.o $B/platform_alloc_once.o $S/libsystem_platform/
for l in kernel platform c malloc info; do
	$CC $CFL -DPEAR_$(echo $l | tr a-z A-Z) ${PEAR_EXTERNAL:+-DPEAR_EXTERNAL} -c $R/src/libsystem/stubs.c -o $S/libsystem_$l/pear_stubs.o || exit 1
done
# what Apple's libplatform and libpthread projects export under a second name (-alias_list files of the projects, applied by tools/split.py)
{ cat $P/xcodeconfig/libplatform.aliases; echo "_ffsll _ffsl"; } > $S/libsystem_platform.alias	# (_ffsl is the code of _ffsll in the 26.7.2 library)
{ cat $T/xcodescripts/pthread.aliases; echo "_pthread_prefer_alternate_cluster_self _pthread_prefer_alternate_amx_self"; } | awk '$1 ~ /^_/ && NF == 2' > $S/libsystem_pthread.alias	# (the last: one address in the 26.7.2 library)
# the exports the open sources lack (written from the 26.7.2 library, src/libsystem/*_extra.c): platform and pthread; kernel's go in with libsyscall above
$CC $CFL -c $R/src/libsystem/platform_extra.c -o $S/libsystem_platform/pear_platform_extra.o || exit 1
$CC $CFL -c $R/src/libsystem/pthread_extra.c -o $S/libsystem_pthread/pear_pthread_extra.o || exit 1
cp $B/init.o $S/libSystem.B/
# dyld's own digests, under corecrypto's names, for libmalloc and libdyld: each has its copy and neither exports it, or those would be found before
# libcorecrypto's (they are other functions: a context made by one breaks in the other)
for d in $S/libsystem_malloc $B/libdyld; do cp $W/dyld-obj/pear_digest.o $W/dyld-obj/pear_sha1.o $W/dyld-obj/pear_sha256c.o $W/dyld-obj/pear_sha512c.o $d/; done
sh $R/tools/build-m.sh $W || exit 1
python3 $R/tools/split.py $LD $NM $OUT $B $R/exports $B/libdyld/*.o $B/libdsup.a || exit 1
cp $W/dyld-obj/dyld $OUT/usr/lib/dyld; chmod 755 $OUT/usr/lib/dyld
echo "built: $(ls $OUT/usr/lib/system | wc -l | tr -d ' ') libraries under usr/lib/system"
