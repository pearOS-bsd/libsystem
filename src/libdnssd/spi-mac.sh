#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac: test/dnssd_spi_test.c with Apple's libsystem_dnssd and with ours (the published client stub patched by patch.py); the
# bytes sent to the daemon and the answers must be the same.      sh src/libdnssd/spi-mac.sh OUT [MDNSRESPONDER_SOURCE]
R=$(cd "$(dirname "$0")/../.." && pwd); mkdir -p "$1"; OUT=$(cd "$1" && pwd); M=${2:-$OUT/mDNSResponder}
[ -d $M ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/mDNSResponder $M || exit 1
S=$M/mDNSShared
python3 $R/src/libdnssd/patch.py $S/dnssd_clientstub.c $OUT/dnssd_clientstub.c || exit 1
cc -w -fblocks -dynamiclib -I$S -I$M/mDNSCore -I$M/mDNSMacOSX -I$R/src/libdnssd -DMDNS_NO_STRICT=1 -DMDNS_DEBUGMSGS=0 \
	-install_name $OUT/ours_dnssd.dylib -o $OUT/ours_dnssd.dylib $OUT/dnssd_clientstub.c $S/dnssd_clientlib.c $S/dnssd_errstring.c $S/dnssd_ipc.c || exit 1
cc -w -o $OUT/dnssd_spi_test $R/test/dnssd_spi_test.c || exit 1
cc -w -dynamiclib -DINTERPOSE -o $OUT/dnssd_interpose.dylib $R/test/dnssd_spi_test.c || exit 1
DYLD_INSERT_LIBRARIES=$OUT/dnssd_interpose.dylib perl -e 'alarm 60; exec @ARGV' $OUT/dnssd_spi_test > $OUT/dnssd.apple 2>/dev/null; a=$?
DYLD_INSERT_LIBRARIES=$OUT/dnssd_interpose.dylib perl -e 'alarm 60; exec @ARGV' $OUT/dnssd_spi_test $OUT/ours_dnssd.dylib > $OUT/dnssd.ours 2>/dev/null; o=$?
if cmp -s $OUT/dnssd.apple $OUT/dnssd.ours && [ $a = $o ]; then
	echo "libsystem_dnssd SPI: the same $(wc -l < $OUT/dnssd.apple | tr -d ' ') lines (status $a)"
else
	echo "libsystem_dnssd SPI: DIFFERENT (status $a / $o)"; diff $OUT/dnssd.apple $OUT/dnssd.ours | head -60; exit 1
fi
