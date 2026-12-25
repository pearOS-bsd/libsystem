/* SPDX-License-Identifier: BSD-2-Clause */
/* SRP: part of corecrypto_pk_test.c */

static void srp(void)
{
	static uint64_t ctx[1200];
	static uint8_t v[1024], in[80];
	fill(in, sizeof in, 31);
	for (int g = 0; g < 3; g++) {
		ccdh_const_gp_t gp = g == 0 ? ccsrp_gp_rfc5054_1024() : g == 1 ? ccsrp_gp_rfc5054_4096() : ccsrp_gp_rfc5054_8192();
		for (int d = 0; d < 3; d++) {
			const struct ccdigest_info *di = d == 0 ? ccsha1_di() : d == 1 ? ccsha256_di() : ccsha512_di();
			static const char *const users[] = { "", "alice", "uid=somebody,dc=example,dc=org" };
			ccsrp_ctx_init((void *)ctx, di, gp);
			int r = ccsrp_generate_verifier((void *)ctx, users[d], d * 11 + g, in, 16 + g, in + 40, v);
			hex("srp v", r, v, ccdh_ccn_size(gp));
		}
	}
}
