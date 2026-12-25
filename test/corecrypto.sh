#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On macOS: the test program linked with Apple's libcorecrypto and with our objects must print the same.  sh test/corecrypto.sh [WORKDIR]
R=$(cd "$(dirname "$0")/.." && pwd); W=${1:-$(mktemp -d)}; mkdir -p "$W"
F="-O1 -w -I$R/src/corecrypto -I$R/test"
sh "$R/src/commoncrypto/openssl.sh" "$W" || exit 1
export OPENSSL="$W/openssl"
sh "$R/src/corecrypto/build.sh" "$W/obj" clang -O2 -w -fPIC || exit 1
rc=0
for t in corecrypto_test corecrypto_pk_test corecrypto_z_test corecrypto_m_test corecrypto_q_test corecrypto_r_test corecrypto_d_test corecrypto_s_test corecrypto_t_test corecrypto_u_test corecrypto_v_test corecrypto_w_test corecrypto_x_test corecrypto_y_test corecrypto_z2_test corecrypto_z3_test corecrypto_h_test corecrypto_n_test corecrypto_o_test corecrypto_p_test corecrypto_i_test corecrypto_j_test corecrypto_k_test corecrypto_l_test corecrypto_sigma_test corecrypto_he_test; do
	clang $F -o "$W/apple" "$R/test/$t.c" -Wl,-undefined,dynamic_lookup || exit 1
	clang $F -o "$W/ours" "$R/test/$t.c" "$W"/obj/*.o "$OPENSSL/libcrypto.a" || exit 1
	# nothing of corecrypto may come from the system into "ours"
	if nm -u "$W/ours" | grep -i '^_cc'; then echo "$t: the names above are not in our objects"; exit 1; fi
	"$W/apple" > "$W/$t.apple.txt"; a=$?
	"$W/ours" > "$W/$t.ours.txt"; o=$?
	echo "$t: apple rc=$a lines=$(wc -l < "$W/$t.apple.txt" | tr -d ' ')  ours rc=$o lines=$(wc -l < "$W/$t.ours.txt" | tr -d ' ')"
	if [ $a = 0 ] && cmp -s "$W/$t.apple.txt" "$W/$t.ours.txt"; then echo "$t: identical"; continue; fi
	echo "$t: $(diff "$W/$t.apple.txt" "$W/$t.ours.txt" | grep -c '^>') lines differ"
	diff "$W/$t.apple.txt" "$W/$t.ours.txt" | head -30 | cut -c1-200
	rc=1
done
exit $rc
