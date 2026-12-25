#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# The programs test/expected.sh built on a Mac, run unchanged in ROOT (the tree of tools/full.sh) on FreeBSD under darwinator,
# compared with what they printed with Apple's libraries.      sh test/expected-freebsd.sh ROOT EXPECTED
# The programs write their files in the current directory, the root's /.
# (as root, darwinator loaded, dyld=1 use_cache=0).  NAMES (environment) picks the tests.  Several depend on the machine
# (users, files, daemons; base_test needs the time zones and the ro_RO locale of the Mac in ROOT): read their differences, they are not all bugs.
R=$(cd "$(dirname "$0")/.." && pwd); ROOT=$1; E=$2
. $R/test/nocache.sh
nocache_require || exit 1
[ -d "$E" ] || { echo "usage: $0 ROOT EXPECTED"; exit 1; }
mkdir -p $ROOT/tmp $ROOT/dev $ROOT/usr/local/bin
mounted=; mount | grep -q " $ROOT/dev " || { mount -t devfs devfs $ROOT/dev && mounted=1; }
TRACE="formats packs enablement hooks activities signposts helpers rtlog backtrace misc blobs"
NAMES=${NAMES:-base_test darwin_test dyld_test macho_test copyfile_test sysdir_test blocks_test dnssd_test dnssd_spi_test asl_test commoncrypto_test commoncrypto_full_test malloc_test libm_test libinfo_test $(for s in $TRACE; do echo trace_$s; done)}
bad=0
for n in $NAMES; do
	t=$n; args=; ins=
	case $n in
	trace_test) continue ;;
	trace_*) t=trace_test; args="/usr/lib/system/libsystem_trace.dylib ${n#trace_}" ;;
	dnssd_spi_test) args=/usr/lib/system/libsystem_dnssd.dylib; ins=/tmp/dnssd_spi_interpose.dylib; cp $E/dnssd_spi_interpose.dylib $ROOT/tmp/ ;;
	esac
	[ -f $E/$n.apple.txt ] && cp $E/$t $ROOT/usr/local/bin/ || { echo "$n: no expected output"; bad=1; continue; }
	rm -f $ROOT/tmp/loaded.log
	DYLD_PRINT_LIBRARIES=1 DYLD_PRINT_TO_FILE=/tmp/loaded.log DYLD_INSERT_LIBRARIES=$ins timeout 180 chroot $ROOT /usr/local/bin/$t $args > $ROOT/tmp/$n.ours 2>$ROOT/tmp/$n.err; st=$?
	echo "$n: status $st, $(wc -l < $ROOT/tmp/$n.ours | tr -d ' ') lines"
	[ $st = 0 ] || { bad=1; head -5 $ROOT/tmp/$n.err; }
	loaded_ours $ROOT $ROOT/tmp/loaded.log || bad=1
	if cmp -s $E/$n.apple.txt $ROOT/tmp/$n.ours; then echo "  same as macOS"; else
		bad=1; echo "  differences from macOS: $(diff $E/$n.apple.txt $ROOT/tmp/$n.ours | grep -c '^[<>]')"; diff $E/$n.apple.txt $ROOT/tmp/$n.ours | head -12 | cut -c1-200
	fi
done
nocache_require || bad=1
[ -z "$mounted" ] || umount $ROOT/dev
exit $bad
