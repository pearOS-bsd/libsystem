/* SPDX-License-Identifier: BSD-2-Clause */
/* Diffie-Hellman: part of corecrypto_pk_test.c */

static void show_gp(const char *tag, int rc, const struct ccdh_gp *g)
{
	printf("%s %d", tag, rc);
	if (!rc) {
		cc_size n = g->n;
		printf(" n=%zu bits=%zu l=%llu", n, g->bitlen, (unsigned long long)dh_l(g));
		hex(" p", 0, dh_p(g), 8 * n);
		hex(" inv r2", 0, dh_p(g) + n, 8 * (n + 1));
		hex(" g q", 0, dh_g(g), 16 * n);
	} else
		printf("\n");
}

static void dh(void)
{
	static uint64_t store[600], a[300], b[300];
	static uint8_t p[1100], gbuf[1100], q[1100], z[1100], pubbuf[1100];
	static ccdh_const_gp_t (*const named[])(void) = { ccdh_gp_rfc2409group02, ccdh_gp_rfc3526group05, ccdh_gp_rfc3526group14, ccdh_gp_rfc3526group15,
		ccdh_gp_rfc3526group16, ccdh_gp_rfc5114_MODP_1024_160, ccdh_gp_rfc5114_MODP_2048_224, ccdh_gp_rfc5114_MODP_2048_256, ccsrp_gp_rfc5054_1024,
		ccsrp_gp_rfc5054_2048, ccsrp_gp_rfc5054_3072, ccsrp_gp_rfc5054_4096 };
	for (size_t i = 0; i < 200; i += 3) printf("gpsize %zu %zu\n", i, ccdh_gp_size(i));
	for (int i = 0; i < 12; i++) {
		ccdh_const_gp_t gp = named[i]();
		show_gp("named", 0, gp);
		cc_size n = ccdh_gp_n(gp);
		printf("ccnsize %zu\n", ccdh_ccn_size(gp));
		det_seed = 300 + i;
		memset(a, 0, sizeof a);
		memset(b, 0, sizeof b);
		int ea = ccdh_generate_key(gp, &det, (void *)a), eb = ccdh_generate_key(gp, &det, (void *)b);
		printf("dhgen %d %d\n", ea, eb);
		if (ea || eb) continue;
		printf("dh seed %u\n", det_seed);
		hex("dh a", 0, (uint64_t *)a + 2, 16 * n);
		hex("dh b", 0, (uint64_t *)b + 2, 16 * n);
		size_t len = sizeof z;
		int e = ccdh_compute_shared_secret((void *)a, (void *)b, &len, z, &det);
		hex("dh shared", e, z, e ? 0 : len);
		len = 8 * n - 1;
		printf("dh shortlen %d\n", ccdh_compute_shared_secret((void *)a, (void *)b, &len, z, &det));
		/* a named group built again from its bytes, with and without l */
		size_t pl = ccn_write_uint_size(n, dh_p(gp)), gl = ccn_write_uint_size(n, dh_g(gp));
		ccn_write_uint(n, dh_p(gp), pl, p);
		ccn_write_uint(n, dh_g(gp), gl, gbuf);
		for (size_t l = 0; l <= 400; l += 200) {
			memset(store, 0, sizeof store);
			show_gp("from bytes", ccdh_init_gp_from_bytes((void *)store, n, pl, p, gl, gbuf, 0, NULL, l), (void *)store);
		}
		/* public values at the edges */
		size_t yl = ccn_write_uint_size(n, (uint64_t *)b + 2);
		ccn_write_uint(n, (uint64_t *)b + 2, yl, pubbuf);
		static uint64_t edge[300];
		for (int k = 0; k < 6; k++) {
			memcpy(z, p, pl);
			if (k == 0) z[0] = 0, z[pl - 1] = 0, memset(z, 0, pl);
			if (k == 1) memset(z, 0, pl), z[pl - 1] = 1;
			if (k == 2) z[pl - 1] -= 1;
			if (k == 4) memset(z, 0, pl), z[pl - 1] = 2;
			if (k == 5) z[pl - 1] -= 2;
			int ei = ccdh_import_pub(gp, pl, z, (void *)edge);
			len = sizeof z;
			printf("dh edge %d import %d shared %d\n", k, ei, ccdh_compute_shared_secret((void *)a, (void *)edge, &len, z, &det));
		}
		printf("dh longpub %d\n", ccdh_import_pub(gp, pl + 9, p, (void *)edge));
	}
	/* groups nobody named: 23 = 2*11+1 is safe, 29 is not, 21 is composite; with q */
	static const struct { uint8_t p, g, q, l; } small[] = { { 23, 5, 0, 0 }, { 23, 5, 0, 7 }, { 29, 2, 0, 0 }, { 21, 2, 0, 0 }, { 29, 2, 7, 0 }, { 29, 2, 6, 0 }, { 2, 1, 0, 0 } };
	for (int i = 0; i < 7; i++) {
		memset(store, 0, sizeof store);
		p[0] = small[i].p, gbuf[0] = small[i].g, q[0] = small[i].q;
		show_gp("small", ccdh_init_gp_from_bytes((void *)store, 1, 1, p, 1, gbuf, small[i].q ? 1 : 0, small[i].q ? q : NULL, small[i].l), (void *)store);
	}
}
