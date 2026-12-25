#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause (our script; the sources are Apple's open projects, APSL-2.0, fetched by git, and ours in src/small)
# The small libraries (libremovefile, libcommonCrypto digests among them) that Apple's libSystem re-exports and that our libraries and daemons import from, as Mach-O dylibs under OUT/usr/lib/system:
#   libmacho (cctools), libsystem_collections (Libc/collections), libcopyfile (copyfile), libsystem_notify (Libnotify), libsystem_dnssd (mDNSResponder's client stub), and ours: libsystem_darwin (os_variant_*), libsystem_asl (Apple's syslog, unmodified), libsystem_configuration (configd's client side), and of the closed ones written from their behaviour (src/closed): libsystem_sandbox, libsystem_eligibility, libsystem_darwindirectory, libsystem_symptoms, libsystem_networkextension, libquarantine, libsystem_coreservices, libsystem_secinit, libsystem_containermanager, libsystem_featureflags, libsystem_sanitizers, libsystem_trace (os_log), libkeymgr, libsystem_trial, libcache, libunc, and libkxld (xnu)
#   sh tools/small-libs.sh DYLDREPO WORK OUT [NAME...]      (same WORK and OUT as build.sh; run after it)
# Each exports what it defines of Apple's list for that library (exports/NAME.exp).  Names that Apple's library has and ours does not are listed in OUT/small-libs-missing.txt.
R=$(cd "$(dirname "$0")/.." && pwd); D=$(cd "$1" && pwd) || exit 1; W=$(cd "$2" && pwd); mkdir -p "$3"; OUT=$(cd "$3" && pwd); shift 3
. $R/tools/env.sh
B=$W/small-obj; mkdir -p $B $OUT/usr/lib/system
for r in copyfile Libnotify mDNSResponder; do [ -d $W/$r ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/$r $W/$r || exit 1; done
[ -d $W/cctools/libmacho ] || { echo "no $W/cctools/libmacho"; exit 1; }
mkdir -p $B/inc/os; cp $W/Libc/collections/PublicHeader/*.h $B/inc/os/
cp $W/Libc/libdarwin/h/*.h $W/Libc/os/*.h $B/inc/os/
mkdir -p $B/inc/Kernel/sys; cp $X/bsd/sys/decmpfs.h $B/inc/Kernel/sys/
build() {	# name install-name-version "flags" files...
	n=$1; ver=$2; fl=$3; shift 3; mkdir -p $B/$n; rm -f $B/$n/*.o $B/$n/*.err
	cat > $B/$n/cc.sh <<CC1
o=$B/$n/\$(basename \$1).o
$CC $CFL -DPRIVATE=1 -I$Y/wrappers -I$Y/wrappers/libproc -I$G/include -I$W/dyld/include -I$X/libkern $fl -c \$1 -o \$o 2>\$o.err && rm \$o.err
CC1
	ls "$@" | xargs -n 1 -P 8 sh $B/$n/cc.sh
	echo "$n: $(ls $B/$n/*.o 2>/dev/null | wc -l | tr -d ' ') objects, $(ls $B/$n/*.err 2>/dev/null | wc -l | tr -d ' ') failed"
	for e in $B/$n/*.err; do [ -f $e ] && { echo "== $e"; head -4 $e; }; done
	# exports: what this library defines of Apple's list for it
	$NM -g -U -j $B/$n/*.o | sort -u > $B/$n/defined.txt
	sort -u $R/exports/$n.exp > $B/$n/apple.txt 2>/dev/null || : > $B/$n/apple.txt
	comm -12 $B/$n/defined.txt $B/$n/apple.txt > $B/$n/export.list
	$LD -arch x86_64 -platform_version macos 14.0 14.0 -dylib --error-limit=0 -install_name /usr/lib/system/$n.dylib -compatibility_version 1 -current_version $ver \
		-undefined dynamic_lookup -exported_symbols_list $B/$n/export.list -o $OUT/usr/lib/system/$n.dylib $B/$n/*.o $LD_EXTRA || return 1
	echo "$n: exports $(wc -l < $B/$n/export.list | tr -d ' ') of Apple's $(wc -l < $B/$n/apple.txt | tr -d ' ')"
	comm -13 $B/$n/defined.txt $B/$n/apple.txt | sed "s/^/$n /" >> $B/missing.txt
}
variant() {	# name of-which: the same objects under another install name, exporting what they define of Apple's list for NAME
	mkdir -p $B/$1
	sort -u $R/exports/$1.exp > $B/$1/apple.txt
	comm -12 $B/$2/defined.txt $B/$1/apple.txt > $B/$1/export.list
	$LD -arch x86_64 -platform_version macos 14.0 14.0 -dylib --error-limit=0 -install_name /usr/lib/system/$1.dylib -compatibility_version 1 -current_version 1 \
		-undefined dynamic_lookup -exported_symbols_list $B/$1/export.list -o $OUT/usr/lib/system/$1.dylib $B/$2/*.o $LD_EXTRA || return 1
	echo "$1: exports $(wc -l < $B/$1/export.list | tr -d ' ') of Apple's $(wc -l < $B/$1/apple.txt | tr -d ' ')"
}
: > $B/missing.txt
NAMES="$*"
for n in libcorecrypto libmacho libsystem_collections libquarantine libcopyfile libremovefile libcommonCrypto libsystem_notify libsystem_dnssd libsystem_coreservices libsystem_sandbox libsystem_darwin libsystem_asl libsystem_configuration libsystem_secinit libsystem_eligibility libsystem_darwindirectory libsystem_symptoms libsystem_networkextension libsystem_containermanager libsystem_featureflags libsystem_sanitizers libsystem_trace libkeymgr libsystem_trial libcache libunc libkxld; do
	[ -z "$NAMES" ] || case " $NAMES " in *" $n "*) ;; *) continue;; esac
	case $n in
	libcorecrypto) O=$R/upstream/openbsd-crypto; U=$R/upstream/bearssl; S0=$R/src/corecrypto
		sh $R/src/commoncrypto/openssl.sh $W "$CC" "$CFL" $AR /usr/local/llvm21/bin/llvm-ranlib || exit 1
		LD_EXTRA=$W/openssl/libcrypto.a build libcorecrypto 1 "-I$S0 -I$S0/shim -I$U/inc -I$U/src -I$W/openssl/include -DBR_USE_GETENTROPY=0" $S0/*.c $O/blf.c $O/cast.c $(for f in $(sh $S0/build.sh --bearssl); do echo $U/src/$f.c; done)
		for v in trace noasm; do LD_EXTRA=$W/openssl/libcrypto.a variant libcorecrypto_$v libcorecrypto; done ;;
	libmacho) build libmacho 1010 "-idirafter $W/cctools/include" $W/cctools/libmacho/arch.c $W/cctools/libmacho/getsecbyname.c $W/cctools/libmacho/getsegbyname.c $W/cctools/libmacho/slot_name.c $W/cctools/libmacho/swap.c $W/cctools/libmacho/get_end.c $W/cctools/libmacho/i386_swap.c ;;
	libcopyfile) build libcopyfile 223 "-I$R/src/libsystem/include -I$W/copyfile -I$W/Libinfo/membership.subproj -I$W/libsystem-obj/inc -I$B/inc" $W/copyfile/copyfile.c $W/copyfile/xattr_flags.c ;;
	libremovefile) U=$R/upstream/removefile; build libremovefile 85 "-D__DARWIN_NON_CANCELABLE=1 -I$R/src/libsystem/include -I$R/src/copyfile-removefile/shim -idirafter $X/bsd -I$B/inc -I$U" $U/removefile.c $U/removefile_random.c $U/removefile_rename_unlink.c $U/removefile_sunlink.c $U/removefile_tree_walker.c ;;
	libcommonCrypto) # ours over OpenSSL's libcrypto, with Apple's headers and libcn (CNEncoder, CNCRC) from Apple's CommonCrypto
		S3=$D/upstream/freebsd-sha; CCR=$W/CommonCrypto
		[ -d $CCR ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/CommonCrypto $CCR || exit 1
		rm -rf $B/cc-inc; mkdir -p $B/cc-inc/CommonCrypto $B/cc-inc/CommonNumerics
		cp $CCR/include/*.h $CCR/include/Private/*.h $B/cc-inc/CommonCrypto/; cp $CCR/include/Private/CommonNumerics.h $CCR/include/Private/CommonCRC.h $CCR/include/Private/CommonBaseXX.h $B/cc-inc/CommonNumerics/
		sh $R/src/commoncrypto/openssl.sh $W "$CC" "$CFL" $AR /usr/local/llvm21/bin/llvm-ranlib || exit 1
		LD_EXTRA=$W/openssl/libcrypto.a build libcommonCrypto 600 "-I$B/cc-inc -I$W/openssl/include -I$R/src/commoncrypto/shim-cn -I$CCR/libcn -idirafter $CCR/lib -I$R/src/commoncrypto/shim -I$D/src/include/shim -I$S3 -I$W/libplatform/private -Wno-implicit-function-declaration" $R/src/commoncrypto/*.c $CCR/libcn/*.c $R/upstream/freebsd-md/md4c.c $R/upstream/freebsd-md/md5c.c $S3/sha1.c $S3/sha256c.c $S3/sha512c.c ;;
	libsystem_notify) sh $R/tools/notify.sh $D $W $OUT || echo "libsystem_notify: not built" ;;
	libsystem_dnssd) M=$W/mDNSResponder/mDNSShared; rm -rf $B/dnssd-src; mkdir -p $B/dnssd-src
		# Apple's client stub with the SPI of 26.7.2 added (src/libdnssd)
		python3 $R/src/libdnssd/patch.py $M/dnssd_clientstub.c $B/dnssd-src/dnssd_clientstub.c || exit 1
		build libsystem_dnssd 2881 "-I$M -I$W/mDNSResponder/mDNSCore -I$W/mDNSResponder/mDNSMacOSX -DMDNS_NO_STRICT=1 -DMDNS_DEBUGMSGS=0 -fblocks -I$R/src/libdnssd -idirafter $W/libsystem-obj/inc" $B/dnssd-src/dnssd_clientstub.c $M/dnssd_clientlib.c $M/dnssd_errstring.c $M/dnssd_ipc.c ;;
	libsystem_collections) build libsystem_collections 1 "-I$B/inc -I$W/Libc/collections/Source" $W/Libc/collections/Source/collections_map.c $W/Libc/collections/Source/collections_set.c ;;
	libquarantine) build libquarantine 1 "-fblocks -I$R/src/closed/include" $R/src/closed/quarantine/*.c ;;
	libsystem_coreservices) build libsystem_coreservices 129 "-I$R/src/closed/coreservices" $R/src/closed/coreservices/*.c ;;
	libunc) build libunc 31 "" $R/src/closed/unc/unc.c ;;
	libkxld) # xnu's kernel extension linker built for user space, as libkern/kxld/Makefile does
		build libkxld 1 "-DPRIVATE -I$X/libkern -idirafter $X/libkern/libkern -idirafter $W/cctools/include -idirafter $X/libkern/kxld -idirafter $X/osfmk -idirafter $X/bsd -idirafter $X/EXTERNAL_HEADERS" $X/libkern/kxld/kxld*.c ;;
	libcache) build libcache 95 "-fblocks -I$R/src/libsystem/include -idirafter $W/libsystem-obj/inc -idirafter $X/libkern" $R/src/closed/cache/cache.c ;;
	libkeymgr) build libkeymgr 31 "" $R/src/closed/keymgr/keymgr.c ;;
	libsystem_trial) build libsystem_trial 1 "" $R/src/closed/trial/trial.c ;;
	libsystem_sandbox) build libsystem_sandbox 1 "-I$R/src/closed/sandbox" $R/src/closed/sandbox/*.c ;;
	libsystem_darwin) # Libc's libdarwin, unmodified; only dirstat.c is taken without its APFS fast path (<apfs/apfs_fsctl.h> is closed; the walk of the directory gives the same counts)
		rm -rf $B/darwin-src; mkdir -p $B/darwin-src; cp $LC/libdarwin/*.c $B/darwin-src/; grep -v '^#define HAS_APFS' $LC/libdarwin/dirstat.c > $B/darwin-src/dirstat.c
		build libsystem_darwin 1 "-fblocks -include $R/src/small/darwin-shim/xbs.h -ffreestanding -DOS_CRASH_ENABLE_EXPERIMENTAL_LIBTRACE=1 -DPEAR_DARWIN=1 -iquote $LC/libdarwin/h -iquote $LC/libdarwin -I$R/src/small/darwin-shim -I$B/inc -idirafter $W/libsystem-obj/inc -I$R/src/libsystem/include -I$LC -I$LC/darwin -idirafter $X/bsd -idirafter $X/libkern -idirafter $X/osfmk -idirafter $P/private -idirafter $P/include -idirafter $T/private" $B/darwin-src/*.c ;;
	libsystem_asl) # Apple's libsystem_asl (syslog), unmodified, with the client stubs of its asl_ipc.defs
		A=$R/upstream/syslog; AL=$A/libsystem_asl.tproj; rm -rf $B/asl-mig; mkdir -p $B/asl-mig
		$CC -E -x c -undef -D__MIGCOM__ -D__x86_64__ -D__LP64__ --target=x86_64-apple-macosx14.0 -nostdinc -I$W/libsystem-obj/inc -I$I -I$X/osfmk $A/aslcommon/asl_ipc.defs | (cd $B/asl-mig && $W/build/mig/migcom -novouchers -header asl_ipc.h -user asl_ipcUser.c -server /dev/null -sheader /dev/null) || exit 1
		build libsystem_asl 397 "-fblocks -include stdatomic.h -include errno.h -ffreestanding -DNL_TEXTMAX=2048 -DMACH_NOTIFY_SEND_ONCE=0107 -Dos_activity_id_t=uint64_t -I$AL/include -I$A/aslcommon -I$B/asl-mig -I$B/inc -I$R/src/libsystem/include -I$W/libdispatch -I$W/libdispatch/private -I$W/Libnotify -I$W/launchd/liblaunch -I$W/Libinfo/membership.subproj -I$LC -I$LC/darwin -idirafter $W/libsystem-obj/inc -idirafter $X/bsd -idirafter $X/libkern -idirafter $X/osfmk -idirafter $P/private -idirafter $P/include -idirafter $T/private" $AL/src/*.c $B/asl-mig/asl_ipcUser.c ;;
	libsystem_secinit) build libsystem_secinit 1 "-fblocks -I$R/src/closed/include" $R/src/closed/secinit/*.c ;;
	libsystem_eligibility) build libsystem_eligibility 1 "-fblocks -I$R/src/closed/include -idirafter $W/libsystem-obj/inc" $R/src/closed/eligibility/*.c ;;
	libsystem_darwindirectory) build libsystem_darwindirectory 1 "-fblocks -I$R/src/closed/include -idirafter $W/libsystem-obj/inc" $R/src/closed/darwindirectory/*.c ;;
	libsystem_symptoms) build libsystem_symptoms 1 "-fblocks -I$R/src/closed/include -I$R/src/closed/symptoms -idirafter $W/libsystem-obj/inc -idirafter $X/bsd" $R/src/closed/symptoms/*.c ;;
	libsystem_networkextension) build libsystem_networkextension 1 "-fblocks -I$R/src/closed/include -I$R/src/closed/networkextension -idirafter $W/libsystem-obj/inc -idirafter $X/bsd" $R/src/closed/networkextension/*.c ;;
	libsystem_containermanager) build libsystem_containermanager 1 "-fblocks -I$R/src/closed/include" $R/src/closed/containermanager/*.c ;;
	libsystem_featureflags) build libsystem_featureflags 1 "-fblocks" $R/src/closed/featureflags/*.c ;;
	libsystem_sanitizers) build libsystem_sanitizers 1 "" $R/src/closed/sanitizers/*.c ;;
	libsystem_configuration) # configd's client side (the DNS and network state configd publishes): what libresolv asks
		S=$W/configd; [ -d $S ] || git clone -q --depth 1 --branch configd-1405.100.8 https://github.com/apple-oss-distributions/configd $S || exit 1
		build libsystem_configuration 1405 "-fblocks -I$S/libSystemConfiguration -I$S/dnsinfo -I$S/nwi -I$S/config-agent-info -I$S/Plugins/IPMonitor -I$R/src/configuration/shim -include $R/src/configuration/shim/xpc_more.h -I$B/inc -idirafter $W/libsystem-obj/inc -I$R/src/libsystem/include -idirafter $X/bsd -idirafter $X/libkern -idirafter $X/osfmk" $S/libSystemConfiguration/libSystemConfiguration_client.c $S/dnsinfo/dnsinfo_copy.c $S/nwi/network_information.c $S/config-agent-info/config_agent_info.c ;;
	libsystem_trace) build libsystem_trace 1861 "-fblocks -fobjc-runtime=macosx -I$R/src/closed/trace" $R/src/closed/trace/*.c $R/src/closed/trace/*.m ;;
	esac
	LD_EXTRA=
done
cp $B/missing.txt $OUT/small-libs-missing.txt
