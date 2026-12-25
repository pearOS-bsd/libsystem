/* SPDX-License-Identifier: BSD-2-Clause */
/* SPAKE2+: part of corecrypto_pk_test.c */

static void spake(void)
{
	static uint8_t in[100], w[32], l[65];
	const struct ccspake_cp *cp = ccspake_cp_256_rfc();
	printf("spake sizes %zu %zu\n", ccspake_sizeof_w(cp), ccspake_sizeof_point(cp));
	for (int i = 0; i < 6; i++) {
		static const size_t il[] = { 40, 48, 64, 39, 65, 32 };
		fill(in, sizeof in, 41 + i);
		memset(w, 0, sizeof w);
		int r = ccspake_reduce_w_RFC9383(cp, il[i], in, 32, w);
		hex("spake w", r, w, r ? 0 : 32);
		if (r) continue;
		det_seed = 1300;
		r = ccspake_generate_L(cp, 32, w, 65, l, &det);
		hex("spake L", r, l, r ? 0 : 65);
	}
	memset(in, 0, sizeof in);
	int a = ccspake_reduce_w_RFC9383(cp, 40, in, 32, w), b = ccspake_reduce_w_RFC9383(cp, 40, in, 31, w);
	int c = ccspake_generate_L(cp, 32, in, 65, l, &det);
	memset(in, 0xff, sizeof in);
	printf("spake bad %d %d %d %d %d %d\n", a, b, c, ccspake_generate_L(cp, 32, in, 65, l, &det), ccspake_generate_L(cp, 31, in, 65, l, &det),
	    ccspake_generate_L(cp, 32, in, 64, l, &det));
}
