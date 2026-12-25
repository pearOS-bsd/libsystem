/* SPDX-License-Identifier: BSD-2-Clause */
/* RFC 6637 wrapping: part of corecrypto_pk_test.c */

static void rfc6637(void)
{
	static uint64_t key[64];
	static uint8_t w[512], k[64], u[64], fp[20];
	struct ccec_rfc6637_wrap *wr[] = { &ccec_rfc6637_wrap_sha256_kek_aes128, &ccec_rfc6637_wrap_sha512_kek_aes256 },
		*un[] = { &ccec_rfc6637_unwrap_sha256_kek_aes128, &ccec_rfc6637_unwrap_sha512_kek_aes256 };
	struct ccec_rfc6637_curve *cv[] = { &ccec_rfc6637_dh_curve_p256, &ccec_rfc6637_dh_curve_p521 };
	static const size_t lens[] = { 0, 16, 32, 36, 37 };
	fill(fp, sizeof fp, 9);
	fill(k, sizeof k, 10);
	for (int c = 0; c < 2; c++) {
		ccec_const_cp_t cp = ccec_get_cp(c ? 521 : 256);
		det_seed = 900 + c;
		ccec_generate_key(cp, &det, (void *)key);
		for (int a = 0; a < 2; a++)
			for (unsigned long flags = 0; flags < 4; flags++)
				for (int l = 0; l < 5; l++) {
					size_t n = ccec_rfc6637_wrap_key_size((void *)key, flags, lens[l]);
					printf("6637 size %zu\n", n);
					memset(w, 0x55, sizeof w);
					det_seed = 950 + l;
					int e = ccec_rfc6637_wrap_key((void *)key, w, flags, 9, lens[l], k, cv[c], wr[a], fp, &det);
					hex("6637 wrap", e, w, e ? 0 : n);
					if (e) continue;
					size_t len = sizeof u;
					uint8_t alg = 0;
					memset(u, 0, sizeof u);
					e = ccec_rfc6637_unwrap_key((void *)key, &len, u, flags, &alg, cv[c], un[a], fp, n, w);
					printf("6637 unwrap %d %zu %d", e, len, alg);
					hex(" key", 0, u, e ? 0 : len);
					len = lens[l] ? lens[l] - 1 : 0;
					e = ccec_rfc6637_unwrap_key((void *)key, &len, u, flags, &alg, cv[c], un[a], fp, n, w);
					printf("6637 small %d\n", e);
					len = sizeof u;
					printf("6637 short %d", ccec_rfc6637_unwrap_key((void *)key, &len, u, flags, &alg, cv[c], un[a], fp, n - 1, w));
					printf(" %d", ccec_rfc6637_unwrap_key((void *)key, &len, u, flags, &alg, cv[c], un[a], fp, 4, w));
					w[n - 1 - (flags & 2 ? lens[l] + 2 + (c ? 66 : 32) : 0)] ^= 1;
					len = sizeof u;
					printf(" %d", ccec_rfc6637_unwrap_key((void *)key, &len, u, flags, &alg, cv[c], un[a], fp, n, w));
					len = sizeof u;
					printf(" %d\n", ccec_rfc6637_unwrap_key((void *)key, &len, u, flags, &alg, cv[c], un[!a], fp, n, w));
				}
	}
}
