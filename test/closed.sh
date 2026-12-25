#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac: builds our closed libraries under other install names, runs test/closed_test.c with Apple's library and
# with ours and compares the output.      sh test/closed.sh OUT [NAME...]
R=$(cd "$(dirname "$0")/.." && pwd); mkdir -p "$1"; OUT=$(cd "$1" && pwd); shift
CC=${CC:-cc}; A="-arch x86_64"
NAMES=${*:-featureflags secinit sanitizers coreservices quarantine sandbox keymgr trial cache containermanager eligibility darwindirectory symptoms networkextension unc compiler_rt kxld}
$CC $A -w -fblocks -o $OUT/closed_test $R/test/closed_test.c || exit 1
# containermanagerd answers only programs with a code signing identifier
codesign -s - -f -i org.pearos.closed-test $OUT/closed_test 2>/dev/null
$CC $A -w -fblocks -dynamiclib -o $OUT/symptoms_interpose.dylib $R/test/symptoms_interpose.c || exit 1
$CC $A -w -fblocks -o $OUT/symptoms_test $R/test/symptoms_test.c || exit 1
codesign -s - -f -i org.pearos.closed-test $OUT/symptoms_test 2>/dev/null
$CC $A -w -fblocks -o $OUT/networkextension_test $R/test/networkextension_test.c || exit 1
codesign -s - -f -i org.pearos.closed-test $OUT/networkextension_test 2>/dev/null
$CC $A -w -fblocks -dynamiclib -o $OUT/networkextension_interpose.dylib $R/test/networkextension_interpose.c || exit 1
$CC $A -w -o $OUT/compiler_rt_test $R/test/compiler_rt_test.c || exit 1
$CC $A -w -o $OUT/kxld_test $R/test/kxld_test.c || exit 1
K="$A -mkernel -fno-builtin -static -nostdlib -Wl,-kext -I$(xcrun --show-sdk-path)/usr/include"
$CC $K -DDEPENDENCY -o $OUT/kxld_dep.kext $R/test/kxld_kext.c && $CC $K -o $OUT/kxld_test.kext $R/test/kxld_kext.c || exit 1
bad=0
for n in $NAMES; do
	# libcompiler_rt and libkxld are upstream code that tools/full.sh builds on FreeBSD: here only Apple's lines are recorded
	case $n in compiler_rt|kxld)
		$OUT/${n}_test all /usr/lib/system/lib$n.dylib > $OUT/$n.apple 2>&1 && echo "$n: recorded $(wc -l < $OUT/$n.apple | tr -d ' ') lines of Apple's" || { echo "$n: FAILED"; bad=1; }
		continue;;
	esac
	src=$R/src/closed/$n
	apple=libsystem_$n; [ $n != quarantine ] || apple=libquarantine; [ $n != keymgr ] || apple=libkeymgr; [ $n != cache ] || apple=libcache; [ $n != unc ] || apple=libunc
	$CC $A -w -fblocks -dynamiclib -undefined dynamic_lookup -I$R/src/closed/include -I$src -install_name $OUT/ours_$n.dylib -o $OUT/ours_$n.dylib $src/*.c || { bad=1; continue; }
	ins=; t=$OUT/closed_test; [ $n != symptoms ] || { ins=$OUT/symptoms_interpose.dylib; t=$OUT/symptoms_test; }
	sec=$n; [ $n != networkextension ] || { ins=$OUT/networkextension_interpose.dylib; t=$OUT/networkextension_test; sec=all; }
	DYLD_INSERT_LIBRARIES=$ins $t $sec /usr/lib/system/$apple.dylib > $OUT/$n.apple 2>&1; a=$?
	DYLD_INSERT_LIBRARIES=$ins $t $sec $OUT/ours_$n.dylib > $OUT/$n.ours 2>&1; o=$?
	if cmp -s $OUT/$n.apple $OUT/$n.ours && [ $a = $o ]; then
		echo "$n: the same $(wc -l < $OUT/$n.apple | tr -d ' ') lines (status $a)"
	else
		echo "$n: DIFFERENT (status $a / $o)"; diff $OUT/$n.apple $OUT/$n.ours | head -60; bad=1
	fi
done
exit $bad
