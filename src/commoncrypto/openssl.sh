#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause (our script; OpenSSL is Apache-2.0, fetched as its release tarball, not stored here)
# libcrypto.a of OpenSSL for libcommonCrypto (static, no assembler; only Apple's names are exported by the dylib that links it):
#   sh src/commoncrypto/openssl.sh WORK [CC CFLAGS AR RANLIB]	-> WORK/openssl/{include,libcrypto.a}
# Without CC: the host compiler (the differential tests on a Mac).
V=3.5.4
SUM=967311f84955316969bdb1d8d4b983718ef42338639c621ec4c34fddef355e99
mkdir -p "$1"; W=$(cd "$1" && pwd); S=$W/openssl
[ -f $S/libcrypto.a ] && exit 0
T=$W/openssl-$V.tar.gz
[ -f $T ] || { command -v fetch >/dev/null && fetch -q -o $T https://github.com/openssl/openssl/releases/download/openssl-$V/openssl-$V.tar.gz || curl -fsSL -o $T https://github.com/openssl/openssl/releases/download/openssl-$V/openssl-$V.tar.gz; } || exit 1
got=$( (command -v sha256sum >/dev/null && sha256sum $T || shasum -a 256 $T) | cut -d' ' -f1)
[ "$got" = $SUM ] || { echo "openssl-$V.tar.gz: checksum $got, expected $SUM"; rm -f $T; exit 1; }
rm -rf $S; mkdir -p $S; tar -xzf $T -C $S --strip-components 1 || exit 1
cd $S || exit 1
OPT="-DOPENSSL_NO_APPLE_CRYPTO_RANDOM darwin64-x86_64-cc no-asm no-shared no-apps no-tests no-docs no-engine no-dso no-module no-async enable-md2 --prefix=/usr --openssldir=/private/etc/ssl"
if [ -n "$2" ]; then
	CC="$2" CFLAGS="$3" AR="$4" RANLIB="$5" perl Configure $OPT > configure.log 2>&1 || { tail -20 configure.log; exit 1; }
else
	perl Configure $OPT > configure.log 2>&1 || { tail -20 configure.log; exit 1; }
fi
make -j 8 build_libs > make.log 2>&1 || { grep -m 20 -B3 'error' make.log; exit 1; }
[ -f libcrypto.a ]
