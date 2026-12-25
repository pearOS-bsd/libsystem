#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac: test/commoncrypto_test.c with Apple's libcommonCrypto and with ours linked into the program (dyld does not let a file replace the
# library of the cache; the program's own definitions come first), the outputs must be the same.
#   sh src/commoncrypto/mac.sh DYLDREPO OUT
R=$(cd "$(dirname "$0")/../.." && pwd); D=$(cd "$1" && pwd) || exit 1; OUT=$2; mkdir -p $OUT
INC="-include $R/src/commoncrypto/mac-compat.h -I$R/src/commoncrypto/shim -I$D/src/include/shim -I$D/upstream/freebsd-sha"
sh $R/src/commoncrypto/openssl.sh $OUT || exit 1
cc -w -o $OUT/apple $R/test/commoncrypto_test.c || exit 1
cc -w -Wno-implicit-function-declaration $INC -o $OUT/ours $R/test/commoncrypto_test.c $R/src/commoncrypto/commoncrypto.c $R/upstream/freebsd-md/md4c.c $R/upstream/freebsd-md/md5c.c $D/upstream/freebsd-sha/sha1.c $D/upstream/freebsd-sha/sha256c.c $D/upstream/freebsd-sha/sha512c.c $OUT/openssl/libcrypto.a || exit 1
$OUT/apple > $OUT/apple.txt || exit 1
$OUT/ours > $OUT/ours.txt || exit 1
wc -l $OUT/apple.txt
diff $OUT/apple.txt $OUT/ours.txt > $OUT/diff.txt || { head -20 $OUT/diff.txt; echo "DIFFERENT"; exit 1; }
echo "libcommonCrypto digests, HMAC, PBKDF2: same output as Apple's"

# everything else of the library (the SPI headers are not in the SDK: Apple's CommonCrypto source)
[ -d $OUT/CommonCrypto ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/CommonCrypto $OUT/CommonCrypto || exit 1
CCR=$OUT/CommonCrypto; H=$OUT/inc; mkdir -p $H/CommonCrypto $H/CommonNumerics
cp $CCR/include/*.h $CCR/include/Private/*.h $H/CommonCrypto/
cp $CCR/include/Private/CommonNumerics.h $CCR/include/Private/CommonCRC.h $CCR/include/Private/CommonBaseXX.h $H/CommonNumerics/
cc -w -I$H -o $OUT/apple-full $R/test/commoncrypto_full_test.c || exit 1
mkdir -p $OUT/obj
for f in $R/src/commoncrypto/*.c $CCR/libcn/*.c $R/upstream/freebsd-md/md4c.c $R/upstream/freebsd-md/md5c.c $D/upstream/freebsd-sha/sha1.c $D/upstream/freebsd-sha/sha256c.c $D/upstream/freebsd-sha/sha512c.c; do
	cc -c -w -Wno-implicit-function-declaration -I$H -I$OUT/openssl/include -I$R/src/commoncrypto/shim-cn -I$CCR/libcn -idirafter $CCR/lib -idirafter $R/src/commoncrypto/mac-inc $INC -o $OUT/obj/$(basename $f .c).o $f || exit 1
done
cc -w -I$H -o $OUT/ours-full $R/test/commoncrypto_full_test.c $OUT/obj/*.o $OUT/openssl/libcrypto.a || exit 1
$OUT/apple-full > $OUT/apple-full.txt; echo "apple: $?"
$OUT/ours-full > $OUT/ours-full.txt; echo "ours: $?"
wc -l $OUT/apple-full.txt $OUT/ours-full.txt
diff $OUT/apple-full.txt $OUT/ours-full.txt > $OUT/diff-full.txt || { echo "DIFFERENT: $(grep -c '^<' $OUT/diff-full.txt) lines"; grep '^[<>]' $OUT/diff-full.txt | cut -c1-200 | head -40; exit 1; }
echo "libcommonCrypto, the rest: same output as Apple's"
