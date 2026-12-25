#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# The objects of libcorecrypto (ours and the BearSSL and OpenBSD files it uses): sh src/corecrypto/build.sh OBJDIR CC [CFLAGS...]
BEAR="codec/dec32be codec/dec32le codec/dec64be codec/dec64le codec/enc32be codec/enc32le codec/enc64be codec/ccopy
 hash/md5 hash/sha1 hash/sha2small hash/sha2big hash/ghash_ctmul64 hash/ghash_pclmul
 symcipher/aes_ct64 symcipher/aes_ct64_enc symcipher/aes_ct64_dec symcipher/aes_ct64_cbcenc symcipher/aes_ct64_cbcdec
 symcipher/aes_x86ni symcipher/aes_x86ni_cbcenc symcipher/aes_x86ni_cbcdec symcipher/des_support symcipher/des_ct symcipher/chacha20_ct"
if [ "$1" = --bearssl ]; then echo $BEAR; exit 0; fi	# the BearSSL files we use
R=$(cd "$(dirname "$0")/../.." && pwd); B=$1; CC=$2; shift 2
S=$R/src/corecrypto; O=$R/upstream/openbsd-crypto; U=$R/upstream/bearssl
mkdir -p "$B"; rm -f "$B"/*.o
# OpenSSL's libcrypto for the public key files: OPENSSL=DIR (made by src/commoncrypto/openssl.sh), linked by the caller
[ -n "$OPENSSL" ] || { echo "set OPENSSL to the directory of libcrypto.a and its include/"; exit 1; }
FILES="$O/blf.c $O/cast.c"
for f in $BEAR; do FILES="$FILES $U/src/$f.c"; done
rc=0
for f in "$S"/*.c $FILES; do
	$CC "$@" -I"$S" -I"$S/shim" -I"$U/inc" -I"$U/src" -I"$OPENSSL/include" -c "$f" -o "$B/$(basename "$f" .c).o" || rc=1
done
exit $rc
