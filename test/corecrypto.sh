#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On macOS: the test program linked with Apple's libcorecrypto and with our objects must print the same.  sh test/corecrypto.sh [WORKDIR]
R=$(cd "$(dirname "$0")/.." && pwd); W=${1:-$(mktemp -d)}; mkdir -p "$W"
F="-O1 -w -I$R/src/corecrypto -I$R/test"
sh "$R/src/corecrypto/build.sh" "$W/obj" clang -O2 -w -fPIC || exit 1
clang $F -o "$W/apple" "$R/test/corecrypto_test.c" -Wl,-undefined,dynamic_lookup || exit 1
clang $F -o "$W/ours" "$R/test/corecrypto_test.c" "$W"/obj/*.o || exit 1
# nothing of corecrypto may come from the system into "ours"
if nm -u "$W/ours" | grep -i '^_cc'; then echo "corecrypto: the names above are not in our objects"; exit 1; fi
"$W/apple" > "$W/apple.txt"; a=$?
"$W/ours" > "$W/ours.txt"; o=$?
echo "apple rc=$a lines=$(wc -l < "$W/apple.txt" | tr -d ' ')  ours rc=$o lines=$(wc -l < "$W/ours.txt" | tr -d ' ')"
if [ $a = 0 ] && cmp -s "$W/apple.txt" "$W/ours.txt"; then echo "corecrypto: identical"; exit 0; fi
echo "corecrypto: $(diff "$W/apple.txt" "$W/ours.txt" | grep -c '^>') lines differ"
diff "$W/apple.txt" "$W/ours.txt" | head -40
exit 1
