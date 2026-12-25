/* SPDX-License-Identifier: BSD-2-Clause */
/* HPKE (every parameter set, both sides), the Apple 768-bit group, DH parameters from DER: the same lines from Apple's library and from ours. */
#include "hpke.h"
#include "dh.h"
#include "corecrypto_show.h"
size_t ccder_encode_dhparams_size(ccdh_const_gp_t);
uint8_t *ccder_encode_dhparams(ccdh_const_gp_t, uint8_t *, uint8_t *);

static int (*real)(struct ccrng_state *, size_t, void *);
static int logged(struct ccrng_state *r, size_t n, void *p) { printf("draw %zu\n", n); return real(r, n, p); }
static void fill(void *p, size_t n, uint32_t s)
{
	for (size_t i = 0; i < n; i++) ((uint8_t *)p)[i] = (uint8_t)(i * 37 + s * 101 + 3);
}
static uint8_t in[300], pk[1300], sk[64], enc[1300], m[200], ct[200], pt[200], tag[16], x[100];

static void hpke(const struct cchpke_params *p, unsigned s0)
{
	size_t npk = cchpke_params_sizeof_kem_pk(p), nsk = cchpke_params_sizeof_kem_sk(p), nenc = cchpke_params_sizeof_kem_enc(p);
	printf("sizes %zu %zu %zu %zu %zu %zu %zu %zu %zu\n", npk, cchpke_params_sizeof_kem_pk_marshalled(p), nsk, nenc, cchpke_params_sizeof_kem_shared_secret(p),
	    cchpke_params_sizeof_kdf_hash(p), cchpke_params_sizeof_aead_key(p), cchpke_params_sizeof_aead_tag(p), cchpke_params_sizeof_aead_nonce(p));
	seed = s0;
	int r = cchpke_kem_generate_key_pair(p, &rng, nsk, sk, npk, pk);
	show("key sk", r, sk, nsk);
	show("key pk", r, pk, npk);
	printf("key draws %u bad %d %d\n", (unsigned)(seed & 0xffff), cchpke_kem_generate_key_pair(p, &rng, nsk - 1, sk, npk, pk), cchpke_kem_generate_key_pair(p, &rng, nsk, sk, npk + 1, pk));
	for (int i = 0; i < 4; i++) {
		static const size_t il[] = { 0, 16, 64, 65 };
		static struct cchpke_ctx s, rc;
		seed = s0 + 10 + i;
		memset(enc, 0, nenc);
		r = cchpke_initiator_setup(&s, p, &rng, npk, pk, il[i], m, nenc, enc);
		show("setup", r, enc, r ? 0 : nenc);
		printf("setup draws %llu\n", (unsigned long long)seed);
		if (r) continue;
		int q = cchpke_responder_setup(&rc, p, nsk, sk, il[i], m, nenc, enc);
		printf("responder %d\n", q);
		for (int n = 0; n < 3; n++) {
			size_t len = n * 31;
			r = cchpke_initiator_encrypt(&s, n * 5, m + 3, len, m, ct, 16, tag);
			show("ct", r, ct, len);
			show("tag", r, tag, 16);
			memset(pt, 0xee, sizeof pt);
			q = cchpke_responder_decrypt(&rc, n * 5, m + 3, len, ct, 16, tag, pt);
			show("pt", q, pt, len);
			r = cchpke_initiator_export(&s, 16, m + 1, 40, x);
			show("iexport", r, x, 40);
			r = cchpke_responder_export(&rc, 64, m + 1, 33, x);
			show("rexport", r, x, 33);
		}
		tag[0] ^= 1;
		memset(pt, 0xee, sizeof pt);
		q = cchpke_responder_decrypt(&rc, 0, m, 31, ct, 16, tag, pt);
		show("forged", q, pt, 31);
		printf("export long %d\n", cchpke_responder_export(&rc, 65, m, 16, x));
		seed = s0 + 50 + i;
		r = cchpke_initiator_seal(p, &rng, npk, pk, il[i], m, 7, m + 1, 50, m, ct, 16, tag, nenc, enc);
		show("seal enc", r, enc, nenc);
		show("seal ct", r, ct, 50);
		show("seal tag", r, tag, 16);
		memset(pt, 0, sizeof pt);
		q = cchpke_responder_open(p, nsk, sk, il[i], m, 7, m + 1, 50, ct, 16, tag, nenc, enc, pt);
		show("open", q, pt, 50);
		ct[3] ^= 1;
		printf("open forged %d\n", cchpke_responder_open(p, nsk, sk, il[i], m, 7, m + 1, 50, ct, 16, tag, nenc, enc, pt) != 0);
		printf("open bad %d %d\n", cchpke_responder_open(p, nsk - 1, sk, il[i], m, 0, m, 0, ct, 16, tag, nenc, enc, pt),
		    cchpke_responder_setup(&rc, p, nsk, sk, 0, m, nenc - 1, enc));
	}
}

int cccurve25519_make_key_pair(struct ccrng_state *, uint8_t *, uint8_t *);
static void gp_show(const char *what, ccdh_const_gp_t gp)
{
	printf("%s n=%zu bits=%zu l=%llu\n", what, (size_t)gp->n, gp->bitlen, (unsigned long long)dh_l(gp));
	show("p", 0, dh_p(gp), 8 * gp->n);
	show("recip", 0, dh_p(gp) + gp->n, 8 * (gp->n + 1));
	show("g", 0, dh_g(gp), 8 * gp->n);
	show("q", 0, dh_q(gp), 8 * gp->n);
}

static void dhparams(void)
{
	static uint64_t b[800];
	static uint8_t der[1200];
	struct ccdh_gp *d = (struct ccdh_gp *)b;
	gp_show("apple768", ccdh_gp_apple768());
	/* known group, known group with more words than it needs, unknown group, with and without l, a small l, an even prime */
	ccdh_const_gp_t g[] = { ccdh_gp_apple768(), ccdh_gp_rfc3526group05(), ccdh_gp_rfc5114_MODP_1024_160() };
	for (int i = 0; i < 12; i++) {
		ccdh_const_gp_t k = g[i % 3];
		size_t n = ccder_encode_dhparams_size(k);
		ccder_encode_dhparams(k, der, der + n);
		if (i / 3 == 1) der[n - 1] ^= 1;	/* l */
		if (i / 3 == 2) der[40] ^= 2;	/* prime */
		if (i / 3 == 3) n -= 5;
		memset(b, 0, sizeof b);
		d->n = k->n + (i & 1);
		const uint8_t *r = ccder_decode_dhparams(d, der, der + n);
		printf("decode %d %ld\n", i, r ? (long)(r - der) : -1);
		if (r) gp_show("decoded", d);
	}
	for (int l = 0; l < 3; l++) {
		static const uint8_t small[][20] = { { 0x30, 6, 2, 1, 23, 2, 1, 5 }, { 0x30, 9, 2, 1, 23, 2, 1, 5, 2, 1, 7 }, { 0x30, 6, 2, 1, 22, 2, 1, 5 } };
		memset(b, 0, sizeof b);
		d->n = 1;
		const uint8_t *r = ccder_decode_dhparams(d, small[l], small[l] + small[l][1] + 2);
		printf("small %d %ld\n", l, r ? (long)(r - small[l]) : -1);
		if (r) gp_show("small", d);
	}
}

int main(void)
{
	start();
	setvbuf(stdout, NULL, _IONBF, 0);
	real = rng.generate;
	rng.generate = logged;
	fill(in, sizeof in, 5);
	fill(m, sizeof m, 6);
	hpke(cchpke_params_x25519_AESGCM128_HKDF_SHA256(), 100);
	hpke(cchpke_params_x25519_AESGCM256_HKDF_SHA256(), 200);
	hpke(cchpke_params_xwing_AESGCM128_HKDF_SHA256(), 300);
	dhparams();
	static uint8_t k1[32], k2[32];
	seed = 9;
	int r = cccurve25519_make_key_pair(&rng, k1, k2);
	show("x pk", r, k1, 32);
	show("x sk", r, k2, 32);
	return 0;
}
