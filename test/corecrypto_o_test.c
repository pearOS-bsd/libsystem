/* SPDX-License-Identifier: BSD-2-Clause */
/* SPAKE2+, both sides, every curve and MAC, RFC and draft: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include "spake.h"
#include "corecrypto_show.h"

static uint64_t pc[256], vc[256];
static uint8_t in[200], w0[80], w1[80], L[140], X[140], Y[140], tp[64], tv[64], k1[64], k2[64], ctx[64];

static void run(const struct ccspake_cp *cp, const struct ccspake_mac *mac, unsigned s0, size_t aad)
{
	struct ccspake_ctx *p = (void *)pc, *v = (void *)vc;
	size_t wl = ccspake_sizeof_w(cp), pl = ccspake_sizeof_point(cp);
	int r, rfc = wl * 2 + 1 == pl;
	printf("-- seed %u sizes %zu %zu %zu\n", s0, wl, pl, ccspake_sizeof_ctx(cp));
	seed = s0;
	rng.generate(&rng, sizeof in, in);
	r = ccspake_reduce_w(cp, wl + 8, in, wl, w0);
	show("reduce w0", r, w0, r ? 0 : wl);
	r = ccspake_reduce_w_RFC9383(cp, wl + 8 + s0 % 9, in + 90, wl, w1);
	show("reduce w1", r, w1, r ? 0 : wl);
	printf("reduce bad %d %d %d\n", ccspake_reduce_w(cp, wl + 7, in, wl, w0 + 0), ccspake_reduce_w_RFC9383(cp, wl + 7, in, wl, w1), ccspake_reduce_w(cp, wl + 8, in, wl - 1, w0));
	seed = s0 + 1;
	rng.generate(&rng, wl, w0);
	rng.generate(&rng, wl, w1);
	w0[0] = 0; w1[0] = 0;
	r = ccspake_generate_L(cp, wl, w1, pl, L, &rng);
	show("L", r, L, r ? 0 : pl);
	if (r) return;
	if (aad <= 20) {
		r = ccspake_prover_init(p, cp, mac, &rng, aad, in, wl, w0, w1);
		int q = ccspake_verifier_init(v, cp, mac, &rng, aad, in, wl, w0, pl, L);
		printf("init %d %d\n", r, q);
	}
	r = ccspake_prover_initialize(p, cp, mac, &rng, aad, in, s0 % 7, s0 % 7 ? in + 3 : NULL, s0 % 5, s0 % 5 ? in + 9 : NULL, wl, w0, w1);
	int q = ccspake_verifier_initialize(v, cp, mac, &rng, aad, in, s0 % 7, s0 % 7 ? in + 3 : NULL, s0 % 5, s0 % 5 ? in + 9 : NULL, wl, w0, pl, L);
	printf("initialize %d %d\n", r, q);
	if (r || q) {
		r = ccspake_prover_initialize(p, cp, mac, &rng, aad, in, 0, NULL, 0, NULL, wl, w0, w1);
		q = ccspake_verifier_initialize(v, cp, mac, &rng, aad, in, 0, NULL, 0, NULL, wl, w0, pl, L);
		printf("initialize plain %d %d\n", r, q);
		if (r || q) return;
	}
	size_t tl = 0, sk = 0;
	printf("early %d %d %d\n", ccspake_mac_compute(p, 32, tp), ccspake_get_session_key(p, 16, k1), ccspake_mac_verify_and_get_session_key(p, 32, tp, 16, k1));
	seed = s0 + 2;
	r = ccspake_kex_generate(p, pl, X);
	show("X", r, X, pl);
	printf("again %d short %d\n", ccspake_kex_generate(p, pl, X), ccspake_kex_generate(v, pl - 1, Y));
	seed = s0 + 3;
	r = ccspake_kex_generate(v, pl, Y);
	show("Y", r, Y, pl);
	Y[pl - 1] ^= 1;
	printf("bad point %d\n", ccspake_kex_process(p, pl, Y) != 0);
	Y[pl - 1] ^= 1;
	seed = s0 + 4;
	r = ccspake_kex_process(p, pl, Y);
	q = ccspake_kex_process(v, pl, X);
	printf("process %d %d\n", r, q);
	for (tl = 0; tl <= 64; tl += 16)
		if (!(r = ccspake_mac_compute(p, tl, tp))) break;
	show("tag p", r, tp, r ? 0 : tl);
	r = ccspake_mac_compute(v, tl, tv);
	show("tag v", r, tv, r ? 0 : tl);
	sk = rfc ? 32 : 0;
	if (!rfc) {
		for (sk = 1; sk <= 64; sk++)
			if (!(r = ccspake_get_session_key(p, sk, k1))) break;
	}
	memset(k1, 0, sizeof k1);
	r = ccspake_get_session_key(p, sk, k1);
	show("key p", r, k1, sk);
	tv[0] ^= 1;
	memset(k2, 0, sizeof k2);
	printf("forged %d\n", ccspake_mac_verify_and_get_session_key(p, tl, tv, sk, k2));
	tv[0] ^= 1;
	r = ccspake_mac_verify_and_get_session_key(p, tl, tv, sk, k2);
	show("verified p", r, k2, sk);
	printf("sizes %d %d\n", ccspake_mac_verify_and_get_session_key(v, tl - 1, tp, sk, k2), ccspake_mac_verify_and_get_session_key(v, tl, tp, 0, k2));
	r = ccspake_mac_verify_and_get_session_key(v, tl, tp, sk, k2);
	show("verified v", r, k2, sk);
	printf("after %d %d %d %d\n", ccspake_get_session_key(p, sk, k1), ccspake_get_session_key(v, sk, k1), ccspake_mac_compute(p, tl, tp), ccspake_kex_generate(p, pl, X));
}

int main(void)
{
	start();
	const struct ccspake_cp *cp[] = { ccspake_cp_256(), ccspake_cp_384(), ccspake_cp_521(), ccspake_cp_256_rfc(), ccspake_cp_384_rfc(), ccspake_cp_521_rfc() };
	const struct ccspake_mac *mac[] = { ccspake_mac_hkdf_hmac_sha256(), ccspake_mac_hkdf_hmac_sha512(), ccspake_mac_hkdf_cmac_aes128_sha256() };
	static const size_t aad[] = { 0, 13, 20, 21, 40 };
	for (int i = 0; i < 6; i++)
		for (int m = 0; m < 3; m++)
			for (int a = 0; a < 5; a++)
				run(cp[i], mac[m], 1000 * i + 100 * m + 10 * a + 1, aad[a]);
	return 0;
}
