#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac: builds the test programs of test/ against Apple's libraries and records what they print.
#   sh test/expected.sh OUT        then copy OUT to FreeBSD: sh test/expected-freebsd.sh ROOT OUT
R=$(cd "$(dirname "$0")/.." && pwd); mkdir -p "$1"; OUT=$(cd "$1" && pwd)
CC=${CC:-cc}; A="-arch x86_64 -w"
b() { n=$1; shift; $CC $A -o $OUT/$n $R/test/$n.c "$@" || { echo "$n: did not build"; return 1; }; codesign -s - -f -i org.pearos.closed-test $OUT/$n 2>/dev/null; }
rec() { n=$1; shift; ( cd $OUT/work && rm -rf ./* && "$OUT/$n" "$@" > $OUT/$n.apple.txt 2>&1 ); echo "$n: status $?, $(wc -l < $OUT/$n.apple.txt | tr -d ' ') lines"; }
mkdir -p $OUT/work
b darwin_test && rec darwin_test
b dyld_test && rec dyld_test
b macho_test && rec macho_test
b copyfile_test && rec copyfile_test
b sysdir_test && rec sysdir_test
b blocks_test -fblocks && rec blocks_test
b base_test && rec base_test
b dnssd_test && rec dnssd_test
b asl_test -fblocks && rec asl_test
[ -d $OUT/CommonCrypto ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/CommonCrypto $OUT/CommonCrypto
mkdir -p $OUT/cc/CommonCrypto $OUT/cc/CommonNumerics; C=$OUT/CommonCrypto
find $C/include $C/lib -name '*.h' -exec cp {} $OUT/cc/CommonCrypto/ \;
find $C/include $C/lib $C/libcn -name '*.h' -exec cp {} $OUT/cc/CommonNumerics/ \;
b commoncrypto_full_test -I$OUT/cc && rec commoncrypto_full_test
b commoncrypto_test && rec commoncrypto_test
b malloc_test -O0 && rec malloc_test
b libm_test -fno-builtin -O0 && rec libm_test
b trace_test -fblocks -Wl,-export_dynamic && for s in formats packs enablement hooks activities signposts helpers rtlog backtrace misc blobs; do
	(cd $OUT/work && rm -rf ./* && $OUT/trace_test /usr/lib/system/libsystem_trace.dylib $s > $OUT/trace_$s.apple.txt 2>/dev/null); echo "trace_test $s: status $?, $(wc -l < $OUT/trace_$s.apple.txt | tr -d ' ') lines"; done
b dnssd_spi_test && $CC $A -dynamiclib -DINTERPOSE -o $OUT/dnssd_spi_interpose.dylib $R/test/dnssd_spi_test.c && { (cd $OUT/work && DYLD_INSERT_LIBRARIES=$OUT/dnssd_spi_interpose.dylib $OUT/dnssd_spi_test /usr/lib/system/libsystem_dnssd.dylib > $OUT/dnssd_spi_test.apple.txt 2>&1); echo "dnssd_spi_test: status $?, $(wc -l < $OUT/dnssd_spi_test.apple.txt | tr -d ' ') lines"; }
[ -d $OUT/Libinfo ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/Libinfo $OUT/Libinfo
b libinfo_test -I$OUT/Libinfo/membership.subproj -include $OUT/Libinfo/membership.subproj/membershipPriv.h && rec libinfo_test
