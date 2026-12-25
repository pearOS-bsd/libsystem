/* SPDX-License-Identifier: BSD-2-Clause */
/* ccapsic: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include "apsic.h"
#include "corecrypto_show.h"

static uint64_t k[64], x[64], q[64], want[64], c[256], s[256];
static int (*real)(struct ccrng_state *, size_t, void *);
static int logged(struct ccrng_state *r, size_t n, void *o) { printf("draw %zu\n", n); return real(r, n, o); }
static void point(const char *name, int rc, void *p)
{
	ccec_pub_ctx_t f = p;
	show(name, rc, f->ccn, 24 * f->cp->n);
}

int main(void)
{
	start();
	real = rng.generate;
	rng.generate = logged;
	ccec_const_cp_t cps[] = { ccec_cp_256(), ccec_cp_384(), ccec_cp_521() };
	uint8_t info[200], elem[64];
	for (size_t i = 0; i < sizeof info; i++) info[i] = i * 5 + 1;
	for (size_t i = 0; i < sizeof elem; i++) elem[i] = i * 3 + 2;
	for (int t = 0; t < 24; t++) {
		ccec_const_cp_t cp = cps[t % 3];
		size_t il = t % 4 == 3 ? 128 : 1 + t, el = t % 5 ? t + 3 : 0;
		printf("-- %d\n", t);
		seed = 4000 + t;
		ccec_generate_key(cp, &rng, (void *)k);
		printf("sizes %zu %zu\n", ccapsic_client_state_sizeof((void *)k), ccapsic_server_state_sizeof((void *)k));
		printf("bad %d %d\n", ccapsic_client_init((void *)c, (void *)k, &rng, 0, info), ccapsic_client_init((void *)c, (void *)k, &rng, 129, info));
		printf("init %d\n", ccapsic_client_init((void *)c, (void *)k, &rng, il, info));
		printf("init %d\n", ccapsic_server_init((void *)s, (void *)k, &rng, il, info));
		((ccec_pub_ctx_t)x)->cp = ((ccec_pub_ctx_t)q)->cp = ((ccec_pub_ctx_t)want)->cp = cp;
		point("x", ccapsic_server_encode_element((void *)s, (void *)x, el, elem), x);
		int same = t % 2 == 0;
		int r = ccapsic_client_check_intersect_response((void *)c, (void *)q, (void *)want, el, same ? elem : elem + 1, (void *)x);
		point("q", r, q);
		point("want", r, want);
		bool m = false;
		r = ccapsic_server_determine_intersection((void *)s, &m, (void *)q, (void *)want);
		printf("match %d %d\n", r, m);
		show("kq", r, ((ccec_pub_ctx_t)q)->ccn, 16 * cp->n);	/* macOS leaves z as the multiplication had it */
		r = ccapsic_client_generate_match_response((void *)c, (void *)q, (void *)want);
		point("q", r, q);
		point("want", r, want);
		m = false;
		r = ccapsic_server_determine_intersection((void *)s, &m, (void *)q, (void *)want);
		printf("made up %d %d\n", r, m);
		if (t % 7 == 0) printf("key as element %d\n", ccapsic_client_check_intersect_response((void *)c, (void *)q, (void *)want, el, elem, (void *)k));
		((ccec_pub_ctx_t)want)->cp = cps[(t + 1) % 3];
		printf("curve %d %d\n", ccapsic_client_generate_match_response((void *)c, (void *)q, (void *)want),
		    ccapsic_client_check_intersect_response((void *)c, (void *)q, (void *)want, el, elem, (void *)x));
	}
	return 0;
}
