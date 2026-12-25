#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# libcorecrypto, libcommonCrypto and libsystem_asl of ROOT (the tree of tools/full.sh) on FreeBSD under darwinator against macOS.
#   sh test/full-freebsd.sh ROOT EXPECTED      (as root, darwinator loaded, dyld=1 use_cache=0)
# EXPECTED holds programs built on the Mac and what they printed there with Apple's libraries, as NAME and NAME.apple.txt:
#   corecrypto_test, corecrypto_{pk,z,m,q}_test (test/corecrypto.sh: its "apple" program of each), commoncrypto_full_test, asl_test.
# The programs run here unchanged, so the libraries are the only difference.
R=$(cd "$(dirname "$0")/.." && pwd); ROOT=$1; E=$2
. $R/test/nocache.sh
nocache_require || exit 1
mkdir -p $ROOT/tmp $ROOT/dev $ROOT/usr/local/bin
mounted=; mount | grep -q " $ROOT/dev " || { mount -t devfs devfs $ROOT/dev && mounted=1; }
bad=0
for n in ${NAMES:-corecrypto_test corecrypto_pk_test corecrypto_z_test corecrypto_m_test corecrypto_q_test commoncrypto_full_test asl_test}; do
	case $n in corecrypto*) lib=libcorecrypto ;; commoncrypto*) lib=libcommonCrypto ;; asl*) lib=libsystem_asl ;; esac
	cp $E/$n $ROOT/usr/local/bin/ || { bad=1; continue; }
	rm -f $ROOT/tmp/loaded.log
	DYLD_PRINT_LIBRARIES=1 DYLD_PRINT_TO_FILE=/tmp/loaded.log timeout 600 chroot $ROOT /usr/local/bin/$n > $ROOT/tmp/$n.ours 2>$ROOT/tmp/$n.err; st=$?
	echo "$n: status $st, $(wc -l < $ROOT/tmp/$n.ours | tr -d ' ') lines"
	[ $st = 0 ] || { bad=1; head -5 $ROOT/tmp/$n.err; }
	grep -q " /usr/lib/system/$lib.dylib\$" $ROOT/tmp/loaded.log 2>/dev/null || { echo "  INVALID: $lib not in the list of loaded libraries"; bad=1; }
	loaded_ours $ROOT $ROOT/tmp/loaded.log || bad=1
	if cmp -s $E/$n.apple.txt $ROOT/tmp/$n.ours; then echo "  same as macOS"; else
		bad=1; echo "  differences from macOS: $(diff $E/$n.apple.txt $ROOT/tmp/$n.ours | grep -c '^[<>]')"; diff $E/$n.apple.txt $ROOT/tmp/$n.ours | head -20 | cut -c1-200
	fi
done
nocache_require || bad=1
[ -z "$mounted" ] || umount $ROOT/dev
exit $bad
