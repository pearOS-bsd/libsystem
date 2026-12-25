/* SPDX-License-Identifier: BSD-2-Clause */
/* SAE by hunting and pecking and the split hash-to-element calls: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include "sae.h"
#include "corecrypto_show.h"

static uint64_t a[256], b[256];
static uint8_t ca[200], cb[200], kck[64], pmk[32], id[16], conf[64], pt[140], key[40], in[200];
static int (*real)(struct ccrng_state *, size_t, void *);
static int logged(struct ccrng_state *r, size_t n, void *p) { printf("draw %zu\n", n); return real(r, n, p); }
#define A "\x00\x09\x5b\x66\xec\x1e"
#define B "\x00\x0b\x6b\xd9\x02\x46"

static void finish(size_t cl, const void *rejected, size_t rl)
{
	int r = rl ? ccsae_verify_commitment_with_rejected_groups((void *)a, cb, rl, rejected) : ccsae_verify_commitment((void *)a, cb);
	int q = rl ? ccsae_verify_commitment_with_rejected_groups((void *)b, ca, rl, rejected) : ccsae_verify_commitment((void *)b, ca);
	printf("verify %d %d\n", r, q);
	size_t kl = ccsae_sizeof_kck((void *)a);
	r = ccsae_generate_confirmation((void *)a, "\1\0", conf);
	show("confirm", r, conf, ccsae_sizeof_confirmation((void *)a));
	printf("vconf %d kck %zu\n", ccsae_verify_confirmation((void *)b, "\1\0", conf), kl);
	memset(kck, 0, sizeof kck);
	r = ccsae_get_keys((void *)a, kck, pmk, id);
	show("kck", r, kck, 64);
	show("pmk", r, pmk, 32);
	show("pmkid", r, id, 16);
}

int main(void)
{
	start();
	real = rng.generate;
	rng.generate = logged;
	for (size_t i = 0; i < sizeof in; i++) in[i] = i * 7 + 3;
	ccsae_lexographic_order_key(A, 6, B, 6, key); show("key", 0, key, 12);
	ccsae_lexographic_order_key(B, 6, A, 5, key); show("key", 0, key, 11);
	ccsae_lexographic_order_key(A, 3, A, 5, key); show("key", 0, key, 8);
	ccec_const_cp_t cp[] = { ccec_cp_256(), ccec_cp_384(), ccec_cp_521(), ccec_cp_224() };
	const struct ccdigest_info *di[] = { ccsha256_di(), ccsha384_di(), ccsha512_di(), ccsha256_di() };
	for (int t = 0; t < 40; t++) {
		int k = t % 4;
		printf("-- %d\n", t);
		seed = 100 + t;
		ccsae_init((void *)a, cp[k], &rng, di[k]);
		ccsae_init((void *)b, cp[k], &rng, di[k]);
		size_t cl = ccsae_sizeof_commitment((void *)a), pl = t % 13 + 1, il = t % 3 ? t % 11 : 0;
		const void *ident = t % 3 ? in + 100 : NULL;
		printf("sizes %zu %zu\n", cl, ccsae_sizeof_kck((void *)a));
		int r = ccsae_generate_commitment((void *)a, A, 6, B, 6, in + t, pl, ident, il, ca);
		show("ca", r, ca, cl);
		printf("again %d\n", ccsae_generate_commitment((void *)a, A, 6, B, 6, in + t, pl, ident, il, ca));
		/* the other side in steps */
		printf("early %d %d\n", ccsae_generate_commitment_partial((void *)b, B, 6, A, 6, in + t, pl, ident, il, 3), ccsae_generate_commitment_finalize((void *)b, cb));
		printf("init %d %d\n", ccsae_generate_commitment_init((void *)b), ccsae_generate_commitment_init((void *)b));
		printf("final0 %d zero %d\n", ccsae_generate_commitment_finalize((void *)b, cb), ccsae_generate_commitment_partial((void *)b, B, 6, A, 6, in + t, pl, ident, il, 0));
		printf("bad %d %d\n", ccsae_generate_commitment_partial((void *)b, B, 17, A, 6, in + t, pl, ident, il, 3), ccsae_generate_commitment_partial((void *)b, B, 6, A, 6, in + t, 65, ident, il, 3));
		for (int s = 0; s < 6; s++) {
			r = ccsae_generate_commitment_partial((void *)b, B, 6, A, 6, in + t, pl, ident, il, 1 + (t + s) % 17);
			printf("partial %d\n", r);
			if (!r) break;
			printf("final early %d\n", ccsae_generate_commitment_finalize((void *)b, cb));
		}
		if (r) r = ccsae_generate_commitment_partial((void *)b, B, 6, A, 6, in + t, pl, ident, il, 255);
		printf("last %d over %d\n", r, ccsae_generate_commitment_partial((void *)b, B, 6, A, 6, in + t, pl, ident, il, 1));
		r = ccsae_generate_commitment_finalize((void *)b, cb);
		show("cb", r, cb, cl);
		printf("final again %d\n", ccsae_generate_commitment_finalize((void *)b, cb));
		finish(cl, in + 50, t % 5 == 4 ? 4 : 0);
	}
	for (int t = 0; t < 8; t++) {
		const struct cch2c_info *h = t & 1 ? &cch2c_p384_sha384_sae_compat_info : &cch2c_p256_sha256_sae_compat_info;
		printf("-- h2c %d\n", t);
		seed = 500 + t;
		(t & 1 ? ccsae_init_p384_sha384 : ccsae_init_p256_sha256)((void *)a, &rng);
		(t & 1 ? ccsae_init_p384_sha384 : ccsae_init_p256_sha256)((void *)b, &rng);
		size_t cl = ccsae_sizeof_commitment((void *)a), pl = ccsae_sizeof_pt(h);
		ccsae_generate_h2c_pt(h, "ssid", 4, in, 8 + t, NULL, 0, pt);
		printf("final early %d\n", ccsae_generate_h2c_commit_finalize((void *)a, ca));
		int r = ccsae_generate_h2c_commit_init((void *)a, A, 6, B, 6, pt, pl);
		printf("init %d %d %d\n", r, ccsae_generate_h2c_commit_init((void *)a, A, 6, B, 6, pt, pl), ccsae_generate_commitment_finalize((void *)a, ca));
		r = ccsae_generate_h2c_commit_finalize((void *)a, ca);
		show("ca", r, ca, cl);
		ccsae_generate_h2c_commit_init((void *)b, B, 6, A, 6, pt, pl);
		r = ccsae_generate_h2c_commit_finalize((void *)b, cb);
		show("cb", r, cb, cl);
		finish(cl, in + 60, t % 3 == 2 ? 6 : 0);
	}
	return 0;
}
