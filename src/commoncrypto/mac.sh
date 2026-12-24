#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac: test/commoncrypto_test.c with Apple's libcommonCrypto and with ours linked into the program (dyld does not let a file replace the
# library of the cache; the program's own definitions come first), the outputs must be the same.
#   sh src/commoncrypto/mac.sh DYLDREPO OUT
R=$(cd "$(dirname "$0")/../.." && pwd); D=$(cd "$1" && pwd) || exit 1; OUT=$2; mkdir -p $OUT
INC="-I$R/src/commoncrypto/shim -I$D/src/include/shim -I$D/upstream/freebsd-sha"
cc -w -o $OUT/apple $R/test/commoncrypto_test.c || exit 1
cc -w $INC -o $OUT/ours $R/test/commoncrypto_test.c $R/src/commoncrypto/commoncrypto.c $R/upstream/freebsd-md/md4c.c $R/upstream/freebsd-md/md5c.c $D/upstream/freebsd-sha/sha1.c $D/upstream/freebsd-sha/sha256c.c $D/upstream/freebsd-sha/sha512c.c || exit 1
$OUT/apple > $OUT/apple.txt || exit 1
$OUT/ours > $OUT/ours.txt || exit 1
wc -l $OUT/apple.txt
diff $OUT/apple.txt $OUT/ours.txt > $OUT/diff.txt || { head -20 $OUT/diff.txt; echo "DIFFERENT"; exit 1; }
echo "libcommonCrypto digests, HMAC, PBKDF2: same output as Apple's"
