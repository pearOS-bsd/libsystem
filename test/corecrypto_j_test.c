/* SPDX-License-Identifier: BSD-2-Clause */
/* ccckg and ccckg2: the same lines from Apple's library and from ours. */
#include "ckg.h"
#include "corecrypto_show.h"

static uint64_t a[128], b[128], p[64], q[64];
static uint8_t com[128], sh[300], op[300], sk[64], sk2[64];
static int (*real)(struct ccrng_state *, size_t, void *);
static int logged(struct ccrng_state *r, size_t n, void *o) { printf("draw %zu\n", n); return real(r, n, o); }
static void key(const char *name, void *k, int priv)
{
	ccec_full_ctx_t f = k;
	size_t n = f->cp->n;
	show(name, 0, f->ccn, 16 * n);
	if (priv) show("priv", 0, f->ccn + 3 * n, 8 * n);
}

int main(void)
{
	start();
	real = rng.generate;
	rng.generate = logged;
	ccec_const_cp_t cps[] = { ccec_cp_256(), ccec_cp_384(), ccec_cp_521(), ccec_cp_224(), ccec_cp_192() };
	const struct ccdigest_info *dis[] = { ccsha256_di(), ccsha384_di(), ccsha512_di(), ccsha1_di() };
	for (int t = 0; t < 40; t++) {
		int v2 = t >= 24;
		ccec_const_cp_t cp = v2 ? ccec_cp_224() : cps[t % 5];
		const struct ccdigest_info *di = v2 ? ccsha256_di() : dis[t % 4];
		const struct ccckg2_params *pp = ccckg2_params_p224_sha256_v2();
		printf("-- %d\n", t);
		seed = 3000 + t;
		size_t cl, sl, ol, kl = 16 + t % 33;
		int r;
		if (v2) {
			cl = ccckg2_sizeof_commitment(pp), sl = ccckg2_sizeof_share(pp), ol = ccckg2_sizeof_opening(pp);
			printf("sizes %zu %zu %zu %zu\n", ccckg2_sizeof_ctx(pp), cl, sl, ol);
			printf("init %d %d\n", ccckg2_init((void *)a, pp), ccckg2_init((void *)b, pp));
			printf("same %d %d\n", ccckg2_ctx_cp((void *)a) == cp, ccckg2_ctx_di((void *)a)->output_size == 32);
		} else {
			cl = ccckg_sizeof_commitment(cp, di), sl = ccckg_sizeof_share(cp, di), ol = ccckg_sizeof_opening(cp, di);
			printf("sizes %zu %zu %zu %zu\n", ccckg_sizeof_ctx(cp, di), cl, sl, ol);
			printf("init %d %d\n", ccckg_init((void *)a, cp, di, &rng), ccckg_init((void *)b, cp, di, &rng));
			printf("same %d %d\n", ccckg_ctx_cp((void *)a) == cp, ccckg_ctx_di((void *)a) == di);
		}
		((ccec_full_ctx_t)p)->cp = cp;
		((ccec_full_ctx_t)q)->cp = cp;
#define FIN_C(sl_, ol_) (v2 ? ccckg2_contributor_finish((void *)a, sl_, sh, ol_, op, (void *)p, kl, sk, &rng) : ccckg_contributor_finish((void *)a, sl_, sh, ol_, op, (void *)p, kl, sk))
#define FIN_O(ol_) (v2 ? ccckg2_owner_finish((void *)b, ol_, op, (void *)q, kl, sk2, &rng) : ccckg_owner_finish((void *)b, ol_, op, (void *)q, kl, sk2))
#define COMMIT(l) (v2 ? ccckg2_contributor_commit((void *)a, l, com, &rng) : ccckg_contributor_commit((void *)a, l, com))
#define SHARE(l, m) (v2 ? ccckg2_owner_generate_share((void *)b, l, com, m, sh, &rng) : ccckg_owner_generate_share((void *)b, l, com, m, sh))
		printf("early %d %d\n", FIN_C(sl, ol), FIN_O(ol));
		printf("short %d\n", COMMIT(cl - 1));
		r = COMMIT(cl);
		show("com", r, com, cl);
		printf("twice %d\n", COMMIT(cl));
		printf("short %d %d\n", SHARE(cl - 1, sl), SHARE(cl, sl - 1));
		r = SHARE(cl, sl);
		show("share", r, sh, sl);
		printf("short %d %d\n", FIN_C(sl - 1, ol), FIN_C(sl, ol + 1));
		memset(p + 2, 0, 200);
		r = FIN_C(sl, ol);
		show("open", r, op, ol);
		show("sk", r, sk, kl);
		key("P", p, 0);
		printf("short %d\n", FIN_O(ol - 1));
		if (t % 7 == 3) {
			op[1] ^= 1;
			printf("forged %d\n", FIN_O(ol));
			op[1] ^= 1;
		}
		memset(q + 2, 0, 200);
		r = FIN_O(ol);
		show("sk2", r, sk2, kl);
		key("Q", q, 1);
	}
	return 0;
}
