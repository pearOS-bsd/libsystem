/* SPDX-License-Identifier: BSD-2-Clause */
/* SAE: part of corecrypto_pk_test.c */

static void sae(void)
{
	static uint64_t a[128], b[128];
	static uint8_t pt[97], ca[144], cb[144], bad[144], kck[64], pmk[32], id[16], conf[64];
	static const uint8_t A[] = { 0, 9, 0x5b, 0x66, 0xec, 0x1e }, B[] = { 0, 11, 0x6b, 0xd9, 2, 0x46 };
	for (int k = 0; k < 2; k++) {
		const struct cch2c_info *h = k ? &cch2c_p384_sha384_sae_compat_info : &cch2c_p256_sha256_sae_compat_info;
		size_t pl = ccsae_sizeof_pt(h);
		for (int t = 0; t < 4; t++) {
			det_seed = 1400 + 10 * k + t;
			int (*init)(struct ccsae_ctx *, struct ccrng_state *) = k ? ccsae_init_p384_sha384 : ccsae_init_p256_sha256;
			init((void *)a, &det);
			init((void *)b, &det);
			size_t cl = ccsae_sizeof_commitment((void *)a), kl = ccsae_sizeof_kck_h2c((void *)a);
			printf("sae sizes %zu %zu %zu %zu %zu\n", ccsae_sizeof_ctx(k ? ccec_cp_384() : ccec_cp_256()), pl, cl, ccsae_sizeof_confirmation((void *)a), kl);
			int r = ccsae_generate_h2c_pt(h, "byteme", 6, "mekmitasdigoat", 14 - t, "psk4internet", t * 4, pt);
			hex("sae pt", r, pt, r ? 0 : pl);
			printf("sae early %d %d %d\n", ccsae_verify_commitment((void *)a, ca), ccsae_generate_confirmation((void *)a, "\1\0", conf), ccsae_get_keys((void *)a, kck, pmk, id));
			r = ccsae_generate_h2c_commit((void *)a, A, 6, B, 6, pt, pl, ca);
			hex("sae ca", r, ca, r ? 0 : cl);
			r = ccsae_generate_h2c_commit((void *)b, B, 6, A, 6, pt, pl, cb);
			hex("sae cb", r, cb, r ? 0 : cl);
			printf("sae again %d refl %d", ccsae_generate_h2c_commit((void *)a, A, 6, B, 6, pt, pl, bad), ccsae_verify_commitment((void *)a, ca));
			memcpy(bad, cb, cl);
			bad[cl - 1] ^= 1;	/* off the curve */
			printf(" point %d", ccsae_verify_commitment((void *)a, bad));
			memcpy(bad, cb, cl);
			memset(bad, 0, cl / 3);
			printf(" zero %d", ccsae_verify_commitment((void *)a, bad));
			memset(bad, 0xff, cl / 3);
			printf(" big %d\n", ccsae_verify_commitment((void *)a, bad));
			printf("sae verify %d %d", ccsae_verify_commitment((void *)a, cb), ccsae_verify_commitment((void *)b, ca));
			printf(" again %d\n", ccsae_verify_commitment((void *)a, cb));
			r = ccsae_generate_confirmation((void *)a, "\1\0", conf);
			hex("sae confa", r, conf, r ? 0 : kl);
			printf("sae vconf %d", ccsae_verify_confirmation((void *)b, "\1\0", conf));
			printf(" again %d\n", ccsae_verify_confirmation((void *)b, "\1\0", conf));
			r = ccsae_generate_confirmation((void *)b, "\2\0", conf);
			hex("sae confb", r, conf, r ? 0 : kl);
			printf("sae vbad %d\n", ccsae_verify_confirmation((void *)a, "\1\0", conf));
			r = ccsae_get_keys((void *)a, kck, pmk, id);
			hex("sae kck", r, kck, r ? 0 : kl);
			hex("sae pmk", r, pmk, r ? 0 : 32);
			hex("sae pmkid", r, id, r ? 0 : 16);
			printf("sae draws %u\n", det_seed);
		}
	}
}
