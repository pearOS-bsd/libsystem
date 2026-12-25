/* SPDX-License-Identifier: BSD-2-Clause */
/* EC blinding, compact keys in steps and RFC 6637 on another base point: the same lines from Apple's library and from ours. */
#include "ec.h"
#include "rfc6637.h"
#include "corecrypto_show.h"

static uint64_t a[64], b[64], c[64], d[64], st[128];
static cc_unit R[40], S[40];
static int (*real)(struct ccrng_state *, size_t, void *);
static int logged(struct ccrng_state *r, size_t n, void *p) { printf("draw %zu\n", n); return real(r, n, p); }

/* r = x y mod p by doubling and adding */
static void add(cc_unit *r, const cc_unit *x, const cc_unit *p, size_t n)
{
	cc_unit t[10], u[10];
	unsigned __int128 carry = 0;
	for (size_t i = 0; i < n; i++) carry += (unsigned __int128)r[i] + x[i], t[i] = (cc_unit)carry, carry >>= 64;
	int borrow = 0;
	for (size_t i = 0; i < n; i++) {
		unsigned __int128 v = (unsigned __int128)t[i] - p[i] - borrow;
		u[i] = (cc_unit)v, borrow = (v >> 64) != 0;
	}
	memcpy(r, carry || !borrow ? u : t, 8 * n);
}
static void mul(cc_unit *r, const cc_unit *x, const cc_unit *y, const cc_unit *p, size_t n)
{
	cc_unit t[10] = { 0 }, u[10];
	for (size_t i = 64 * n; i-- > 0;) {
		memcpy(u, t, 8 * n);
		add(t, u, p, n);
		if (y[i / 64] >> (i % 64) & 1) add(t, x, p, n);
	}
	memcpy(r, t, 8 * n);
}
/* to or from the residues macOS computes in: times 2^(64n) on P-224, P-256 and P-384 */
static void residues(ccec_const_cp_t cp, cc_unit *P, int count, int decode)
{
	size_t n = cp->n;
	const cc_unit *p = cp->ccn;
	if (cp->bitlen == 192 || cp->bitlen == 521) return;
	cc_unit r[10] = { 1 }, u[10], e[10], f[10] = { 1 };
	for (size_t i = 0; i < 64 * n; i++) memcpy(u, r, 8 * n), add(r, u, p, n);
	if (decode) {
		memcpy(e, p, 8 * n);
		for (size_t i = 0, b = 2; i < n && b; i++) { cc_unit v = e[i]; e[i] = v - b; b = v < b; }
		for (size_t i = 64 * n; i-- > 0;) {
			mul(f, f, f, p, n);
			if (e[i / 64] >> (i % 64) & 1) mul(f, f, r, p, n);
		}
		memcpy(r, f, 8 * n);
	}
	for (int i = 0; i < count; i++) mul(P + i * n, P + i * n, r, p, n);
}
/* a Jacobian point as affine x, y */
static void affine(const char *name, ccec_const_cp_t cp, const cc_unit *Q)
{
	size_t n = cp->n;
	cc_unit P[30];
	memcpy(P, Q, 24 * n);
	residues(cp, P, 3, 1);
	const cc_unit *p = cp->ccn;
	cc_unit e[10], inv[10] = { 1 }, z2[10], out[20];
	memcpy(e, p, 8 * n);
	for (size_t i = 0, b = 2; i < n && b; i++) { cc_unit v = e[i]; e[i] = v - b; b = v < b; }
	for (size_t i = 64 * n; i-- > 0;) {
		mul(inv, inv, inv, p, n);
		if (e[i / 64] >> (i % 64) & 1) mul(inv, inv, P + 2 * n, p, n);
	}
	mul(z2, inv, inv, p, n);
	mul(out, P, z2, p, n);
	mul(z2, z2, inv, p, n);
	mul(out + n, P + n, z2, p, n);
	show(name, 0, out, 16 * n);
}
static void key(const char *name, int rc, void *k)
{
	ccec_full_ctx_t f = k;
	size_t n = f->cp->n;
	cc_unit w[4 * 9];
	memcpy(w, f->ccn, 32 * n);
	memset(w + 2 * n, 0, 8 * n);	/* z is not kept */
	show(name, rc, w, 32 * n);
}

int main(void)
{
	start();
	real = rng.generate;
	rng.generate = logged;
	ccec_const_cp_t cps[] = { ccec_cp_256(), ccec_cp_384(), ccec_cp_521(), ccec_cp_224(), ccec_cp_192() };
	for (int t = 0; t < 30; t++) {
		ccec_const_cp_t cp = cps[t % 5];
		size_t n = cp->n;
		printf("-- %d\n", t);
		seed = 900 + t;
		ccec_generate_key(cp, &rng, (void *)a);
		ccec_generate_key(cp, &rng, (void *)b);
		cc_unit mb[30] = { 0 };
		memcpy(mb, ((ccec_full_ctx_t)b)->ccn, 16 * n);
		mb[2 * n] = 1;
		residues(cp, mb, 3, 0);
		puts("mult");
		int r = ccec_mult_blinded(cp, R, ((ccec_full_ctx_t)a)->ccn + 3 * n, mb, &rng);
		printf("rc %d\n", r);
		affine("R", cp, R);
		r = ccec_mult_blinded(cp, S, ((ccec_full_ctx_t)b)->ccn + 3 * n, R, &rng);
		printf("rc %d\n", r);
		affine("S", cp, S);
		puts("blinding");
		r = ccec_generate_blinding_keys(cp, &rng, (void *)c, (void *)d);
		key("c", r, c);
		key("d", r, d);
		uint64_t out[64] = { (uintptr_t)cp }, back[64] = { (uintptr_t)cp };
		puts("blind");
		r = ccec_blind(&rng, (void *)c, (void *)a, (void *)out);
		printf("rc %d\n", r);
		show("out", 0, ((ccec_full_ctx_t)out)->ccn, 16 * n);
		puts("unblind");
		r = ccec_unblind(&rng, (void *)d, (void *)out, (void *)back);
		printf("rc %d\n", r);
		show("back", 0, ((ccec_full_ctx_t)back)->ccn, 16 * n);
		puts("transform");
		r = ccec_compact_transform_key((void *)a);
		key("a", r, a);
		if (t % 5 != 4) {
			puts("init");
			r = ccec_compact_generate_key_init(cp, &rng, (void *)st);
			printf("rc %d\n", r);
			ccec_full_ctx_t k = NULL;
			for (int s = 0; s < 4; s++) {
				k = (void *)1;
				r = ccec_compact_generate_key_step(&rng, (void *)st, &k);
				printf("step %d %d %d\n", s, r, !!k);
				if (k) key("k", r, k);
			}
		}
	}
	const struct ccec_rfc6637_wrap *w[] = { &ccec_rfc6637_wrap_sha256_kek_aes128, &ccec_rfc6637_wrap_sha512_kek_aes256 };
	uint8_t fp[20] = { 1, 2, 3 }, secret[32] = { 9, 8, 7 }, wrapped[400];
	for (int t = 0; t < 8; t++) {
		ccec_const_cp_t cp = t & 1 ? ccec_cp_521() : ccec_cp_256();
		printf("-- w %d\n", t);
		seed = 1200 + t;
		ccec_generate_key(cp, &rng, (void *)a);
		ccec_generate_key(cp, &rng, (void *)b);
		unsigned long flags = t / 2 % 4 == 1 ? 1 : t / 2 % 4 == 2 ? 2 : 0;
		size_t len = ccec_rfc6637_wrap_key_size((void *)a, flags, 32);
		memset(wrapped, 0, sizeof wrapped);
		puts("wrap");
		int r = ccec_rfc6637_wrap_key_diversified((void *)b, (void *)a, wrapped, flags, 9, 32, secret,
		    t & 1 ? &ccec_rfc6637_dh_curve_p521 : &ccec_rfc6637_dh_curve_p256, w[t & 1], fp, &rng);
		show("wrapped", r, wrapped, len);
	}
	return 0;
}
