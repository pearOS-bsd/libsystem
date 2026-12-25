#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# The same test/closed_test.c in ROOT (the tree of tools/full.sh) on FreeBSD under darwinator, one library per NAME.
#   sh test/closed-freebsd.sh WORK ROOT EXPECTED      (as root, darwinator loaded, dyld=1 use_cache=0; EXPECTED is the OUT folder of test/closed.sh
#   on the Mac: NAME.apple and the programs, which run here unchanged)
#   NAMES (environment) picks the libraries.
# A NAME passes when the program exits 0, every library it loaded is the file of ROOT and the output is the Mac's.
R=$(cd "$(dirname "$0")/.." && pwd); W=$1; ROOT=$2; E=$3
. $R/test/nocache.sh
nocache_require || exit 1
[ -x "$E/closed_test" ] || { echo "usage: $0 WORK ROOT EXPECTED"; exit 1; }
NAMES=${NAMES:-featureflags secinit sanitizers coreservices quarantine sandbox keymgr trial cache containermanager eligibility darwindirectory symptoms networkextension unc compiler_rt kxld}
mkdir -p $ROOT/tmp $ROOT/dev $ROOT/usr/local/bin
cp $E/policy_test $E/closed_test $E/symptoms_test $E/networkextension_test $E/compiler_rt_test $E/kxld_test $E/kxld_dep.kext $E/kxld_test.kext $ROOT/usr/local/bin/
cp $E/symptoms_interpose.dylib $E/networkextension_interpose.dylib $ROOT/tmp/
mounted=; mount | grep -q " $ROOT/dev " || { mount -t devfs devfs $ROOT/dev && mounted=1; }
bad=0
for n in $NAMES; do
	lib=libsystem_$n; [ $n != quarantine ] || lib=libquarantine; [ $n != keymgr ] || lib=libkeymgr; [ $n != cache ] || lib=libcache; [ $n != unc ] || lib=libunc
	[ $n != compiler_rt ] || lib=libcompiler_rt; [ $n != kxld ] || lib=libkxld
	t=closed_test; ins=; sec=$n
	[ $n != symptoms ] || { t=symptoms_test; ins=/tmp/symptoms_interpose.dylib; }
	[ $n != networkextension ] || { t=networkextension_test; ins=/tmp/networkextension_interpose.dylib; sec=all; }
	case $n in compiler_rt|kxld) t=${n}_test; sec=all ;; esac
	rm -f $ROOT/tmp/loaded.log
	DYLD_PRINT_LIBRARIES=1 DYLD_PRINT_TO_FILE=/tmp/loaded.log DYLD_INSERT_LIBRARIES=$ins timeout 120 chroot $ROOT /usr/local/bin/$t $sec /usr/lib/system/$lib.dylib > $ROOT/tmp/$n.ours 2>&1; st=$?
	echo "$n: status $st, $(wc -l < $ROOT/tmp/$n.ours | tr -d ' ') lines"
	[ $st = 0 ] || bad=1
	grep -q " /usr/lib/system/$lib.dylib\$" $ROOT/tmp/loaded.log 2>/dev/null || { echo "  INVALID: $lib not in the list of loaded libraries"; bad=1; }
	loaded_ours $ROOT $ROOT/tmp/loaded.log || bad=1
	if cmp -s $E/$n.apple $ROOT/tmp/$n.ours; then echo "  same as macOS"; else
		bad=1; echo "  differences from macOS: $(diff $E/$n.apple $ROOT/tmp/$n.ours | grep -c '^[<>]')"; diff $E/$n.apple $ROOT/tmp/$n.ours | head -20
	fi
done
# the Quarantine and Sandbox policies of darwinator and our libsandbox
for s in compile quarantine apply; do
	rm -f $ROOT/tmp/loaded.log
	DYLD_PRINT_LIBRARIES=1 DYLD_PRINT_TO_FILE=/tmp/loaded.log timeout 120 chroot $ROOT /usr/local/bin/policy_test $s > $ROOT/tmp/policy_$s.ours 2>/dev/null; st=$?
	echo "policy $s: status $st, $(wc -l < $ROOT/tmp/policy_$s.ours | tr -d ' ') lines"
	[ $st = 0 ] || bad=1
	loaded_ours $ROOT $ROOT/tmp/loaded.log || bad=1
	if cmp -s $E/policy_$s.apple $ROOT/tmp/policy_$s.ours; then echo "  same as macOS"; else
		bad=1; echo "  differences from macOS: $(diff $E/policy_$s.apple $ROOT/tmp/policy_$s.ours | grep -c '^[<>]')"; diff $E/policy_$s.apple $ROOT/tmp/policy_$s.ours | head -40
	fi
done
nocache_require || bad=1
[ -z "$mounted" ] || umount $ROOT/dev
exit $bad
