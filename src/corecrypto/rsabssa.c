/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * RSA blind signatures (RFC 9474) as macOS 26.7.2 has them: RSABSSA with SHA-384 and PSS, the message not prepared.  The blinding factor is
 * r = x * 2^(-64n) with x = (n + 1 words of the caller's generator mod N - 1) + 1, as macOS draws it in Montgomery form.
 */
#include <openssl/bn.h>
#include "rsa.h"

struct ccrsabssa_ciphersuite { size_t modbits; const struct ccdigest_info *(*di)(void); size_t saltlen; };
/* data symbols, as macOS */
const struct ccrsabssa_ciphersuite ccrsabssa_ciphersuite_rsa2048_sha384 = { 2048, ccsha384_di, 48 };
const struct ccrsabssa_ciphersuite ccrsabssa_ciphersuite_rsa3072_sha384 = { 3072, ccsha384_di, 48 };
const struct ccrsabssa_ciphersuite ccrsabssa_ciphersuite_rsa4096_sha384 = { 4096, ccsha384_di, 48 };

static BIGNUM *get(BN_CTX *c, const cc_unit *w, cc_size n)
{
	BIGNUM *x = BN_CTX_get(c);
	return x && BN_lebin2bn((const uint8_t *)w, (int)(n * 8), x) ? x : NULL;
}
static int put(const BIGNUM *x, uint8_t *out, size_t len) { return BN_bn2binpad(x, out, (int)len) < 0 ? CCERR_PARAMETER : 0; }
static int fits(const struct ccrsabssa_ciphersuite *s, ccrsa_pub_ctx_t k) { return k->bitlen == s->modbits; }

int ccrsabssa_blind_message(const struct ccrsabssa_ciphersuite *s, ccrsa_pub_ctx_t k, const void *msg, size_t msglen, uint8_t *inv, size_t invlen,
	uint8_t *blinded, size_t blindedlen, struct ccrng_state *rng)
{
	size_t bs = (s->modbits + 7) / 8, embits = k->bitlen - 1, emlen = (embits + 7) / 8;
	cc_size n = k->n;
	if (!fits(s, k) || invlen != bs || blindedlen != bs) return CCERR_PARAMETER;
	const struct ccdigest_info *di = s->di();
	uint8_t md[64], salt[64], *em = calloc(1, emlen);
	cc_unit *draw = calloc(n + 1, 8), *m = calloc(n, 8);
	BN_CTX *c = BN_CTX_new();
	int e = em && draw && m && c ? 0 : CCERR_INTERNAL;
	if (c) BN_CTX_start(c);
	if (!e) {
		ccdigest(di, msglen, msg, md);
		e = rng->generate(rng, s->saltlen, salt);
	}
	if (!e) e = ccrsa_emsa_pss_encode(di, di, s->saltlen, salt, di->output_size, md, embits, em);
	if (!e) e = ccn_read_uint(n, m, emlen, em);
	if (!e) e = ccrsa_emsa_pss_decode(di, di, s->saltlen, di->output_size, md, embits, em);	/* a fault check; it unmasks em in place */
	if (!e) e = rng->generate(rng, (n + 1) * 8, draw);
	if (!e) {
		BIGNUM *N = get(c, rsa_N(k), n), *E = get(c, rsa_e(k), n), *M = get(c, m, n), *x = get(c, draw, n + 1), *r = BN_CTX_get(c), *t = BN_CTX_get(c);
		e = CCERR_INTERNAL;
		if (t && N && E && M && x && BN_sub(t, N, BN_value_one()) && BN_nnmod(x, x, t, c) && BN_add_word(x, 1) &&
		    BN_set_bit((BN_zero(t), t), (int)(64 * n)) && BN_mod_inverse(t, t, N, c) && BN_mod_mul(r, x, t, N, c) &&
		    BN_mod_inverse(t, r, N, c) && !put(t, inv, invlen) && BN_mod_exp_mont_consttime(t, r, E, N, c, NULL) && BN_mod_mul(t, t, M, N, c))
			e = put(t, blinded, blindedlen);
		if (x) BN_clear(x);
		if (r) BN_clear(r);
	}
	if (c) { BN_CTX_end(c); BN_CTX_free(c); }
	cc_clear(sizeof salt, salt);
	if (draw) cc_clear((n + 1) * 8, draw);
	free(em);
	free(draw);
	free(m);
	return e;
}

int ccrsabssa_sign_blinded_message(const struct ccrsabssa_ciphersuite *s, ccrsa_full_ctx_t k, const uint8_t *blinded, size_t blindedlen, uint8_t *sig,
	size_t siglen, struct ccrng_state *rng)
{
	size_t bs = (s->modbits + 7) / 8;
	cc_size n = k->n;
	(void)rng;	/* ours is blinded by OpenSSL */
	if (!fits(s, k) || blindedlen != bs || siglen != bs) return CCERR_PARAMETER;
	cc_unit *in = calloc(2 * n, 8), *out = in + n;
	int e = in ? ccn_read_uint(n, in, blindedlen, blinded) : CCERR_INTERNAL;
	if (!e && ccn_cmpn(n, in, n, rsa_N(k)) >= 0) e = CCERR_PARAMETER;
	if (!e) e = ccrsa_priv_crypt(k, out, in);
	if (!e) ccn_write_uint_padded(n, out, siglen, sig);
	free(in);
	return e;
}

int ccrsabssa_unblind_signature(const struct ccrsabssa_ciphersuite *s, ccrsa_pub_ctx_t k, const uint8_t *blind, size_t blindlen, const uint8_t *inv,
	size_t invlen, const void *msg, size_t msglen, uint8_t *sig, size_t siglen)
{
	size_t bs = (s->modbits + 7) / 8, embits = k->bitlen - 1, emlen = (embits + 7) / 8;
	cc_size n = k->n;
	if (!fits(s, k) || blindlen != bs || invlen != bs || siglen != bs) return CCERR_PARAMETER;
	const struct ccdigest_info *di = s->di();
	uint8_t md[64], *em = calloc(1, emlen);
	cc_unit *w = calloc(4 * n, 8), *a = w, *b = w + n, *sm = w + 2 * n, *m = w + 3 * n;
	BN_CTX *c = BN_CTX_new();
	int e = em && w && c ? 0 : CCERR_INTERNAL;
	if (c) BN_CTX_start(c);
	if (!e) e = ccn_read_uint(n, a, blindlen, blind);
	if (!e) e = ccn_read_uint(n, b, invlen, inv);
	if (!e) {
		BIGNUM *N = get(c, rsa_N(k), n), *A = get(c, a, n), *B = get(c, b, n), *t = BN_CTX_get(c);
		e = t && N && A && B && BN_mod_mul(t, A, B, N, c) && !put(t, sig, siglen) ? 0 : CCERR_INTERNAL;
	}
	if (!e) e = ccn_read_uint(n, sm, siglen, sig);
	if (!e) e = ccrsa_pub_crypt(k, m, sm);
	if (!e) {
		ccdigest(di, msglen, msg, md);
		ccn_write_uint_padded(n, m, emlen, em);
		e = ccrsa_emsa_pss_decode(di, di, s->saltlen, di->output_size, md, embits, em) ? -146 : 0;
	}
	if (c) { BN_CTX_end(c); BN_CTX_free(c); }
	free(em);
	free(w);
	return e;
}
