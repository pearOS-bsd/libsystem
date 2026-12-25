/* SPDX-License-Identifier: BSD-2-Clause */
/* RSA keys and the raw operations, with OpenSSL's libcrypto underneath. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include "rsa.h"

static BIGNUM *bn_of(const cc_unit *s, cc_size n) { return BN_lebin2bn((const unsigned char *)s, (int)(8 * n), NULL); }
static void words_of(cc_unit *r, cc_size n, const BIGNUM *v) { BN_bn2lebinpad(v, (unsigned char *)r, (int)(8 * n)); }
static cc_size words(const BIGNUM *v) { return (BN_num_bits(v) + 63) / 64; }

size_t ccrsa_block_size(ccrsa_pub_ctx_t k) { return ccn_write_uint_size(k->n, rsa_N(k)); }
ccrsa_pub_ctx_t ccrsa_ctx_public(ccrsa_full_ctx_t k) { return k; }
struct cczp *ccrsa_ctx_private_zp(ccrsa_full_ctx_t k) { return rsa_zp(k); }

/* RSAPublicKey (PKCS #1) or SubjectPublicKeyInfo */
static RSA *parse_pub(size_t len, const uint8_t *der)
{
	const unsigned char *p = der;
	RSA *r = d2i_RSA_PUBKEY(NULL, &p, (long)len);
	if (!r) {
		p = der;
		r = d2i_RSAPublicKey(NULL, &p, (long)len);
	}
	return r;
}

static void set_public(ccrsa_pub_ctx_t k, const BIGNUM *m, const BIGNUM *e)
{
	BN_CTX *c = BN_CTX_new();
	pear_cc_field(rsa_words(k), k->n, m, c);
	words_of(rsa_e(k), k->n, e);
	BN_CTX_free(c);
}

size_t ccrsa_import_pub_n(size_t len, const uint8_t *der)
{
	RSA *r = parse_pub(len, der);
	size_t n = r ? words(RSA_get0_n(r)) : 0;
	RSA_free(r);
	return n;
}

int ccrsa_import_pub(ccrsa_pub_ctx_t k, size_t len, const uint8_t *der)
{
	RSA *r = parse_pub(len, der);
	int e = CCERR_PARAMETER;
	if (r && words(RSA_get0_n(r)) <= k->n && words(RSA_get0_e(r)) <= k->n && BN_is_odd(RSA_get0_n(r))) {
		set_public(k, RSA_get0_n(r), RSA_get0_e(r));
		e = 0;
	}
	RSA_free(r);
	return e;
}

int ccrsa_make_pub(ccrsa_pub_ctx_t k, size_t elen, const uint8_t *e, size_t mlen, const uint8_t *m)
{
	BIGNUM *bm = BN_bin2bn(m, (int)mlen, NULL), *be = BN_bin2bn(e, (int)elen, NULL);
	int rc = -23;
	if (words(bm) <= k->n && words(be) <= k->n) {
		rc = CCERR_PARAMETER;
		if (BN_is_odd(bm) && !BN_is_one(bm)) {
			set_public(k, bm, be);
			rc = 0;
		}
	}
	BN_free(bm);
	BN_free(be);
	return rc;
}

/* writes the private block from an OpenSSL key; k->n is set */
static int set_private(ccrsa_full_ctx_t k, const RSA *r)
{
	const BIGNUM *m, *e, *d, *p, *q, *dp, *dq, *qi;
	RSA_get0_key(r, &m, &e, &d);
	RSA_get0_factors(r, &p, &q);
	RSA_get0_crt_params(r, &dp, &dq, &qi);
	if (!m || !e || !d || !p || !q || !dp || !dq || !qi || words(m) > k->n || words(p) + words(q) > k->n + 1) return CCERR_PARAMETER;
	cc_size np = words(p), nq = words(q);
	BN_CTX *c = BN_CTX_new();
	set_public(k, m, e);
	words_of(rsa_d(k), k->n, d);
	cc_unit *zp = (cc_unit *)rsa_zp(k), *zq = zp + 4 + 2 * np, *rest = zq + 4 + 2 * nq;
	pear_cc_field(zp, np, p, c);
	pear_cc_field(zq, nq, q, c);
	words_of(rest, np, dp);
	words_of(rest + np, nq, dq);
	words_of(rest + np + nq, np, qi);
	BN_CTX_free(c);
	return 0;
}

static RSA *parse_priv(size_t len, const uint8_t *der)
{
	const unsigned char *p = der;
	return d2i_RSAPrivateKey(NULL, &p, (long)len);
}

size_t ccrsa_import_priv_n(size_t len, const uint8_t *der)
{
	RSA *r = parse_priv(len, der);
	size_t n = r ? words(RSA_get0_n(r)) : 0;
	RSA_free(r);
	return n;
}

int ccrsa_import_priv(ccrsa_full_ctx_t k, size_t len, const uint8_t *der)
{
	RSA *r = parse_priv(len, der);
	int e = r && !set_private(k, r) ? 0 : 1;
	RSA_free(r);
	return e;
}

static RSA *public_of(ccrsa_pub_ctx_t k)
{
	RSA *r = RSA_new();
	RSA_set0_key(r, bn_of(rsa_N(k), k->n), bn_of(rsa_e(k), k->n), NULL);
	return r;
}

static RSA *private_of(ccrsa_full_ctx_t k)
{
	const struct cczp *zp = rsa_zp(k), *zq = (const struct cczp *)((const cc_unit *)zp + 4 + 2 * zp->n);
	const cc_unit *rest = (const cc_unit *)zq + 4 + 2 * zq->n;
	RSA *r = RSA_new();
	RSA_set0_key(r, bn_of(rsa_N(k), k->n), bn_of(rsa_e(k), k->n), bn_of(rsa_d(k), k->n));
	RSA_set0_factors(r, bn_of(zp->ccn, zp->n), bn_of(zq->ccn, zq->n));
	RSA_set0_crt_params(r, bn_of(rest, zp->n), bn_of(rest + zp->n, zq->n), bn_of(rest + zp->n + zq->n, zp->n));
	return r;
}

size_t ccrsa_export_priv_size(ccrsa_full_ctx_t k)
{
	RSA *r = private_of(k);
	int n = i2d_RSAPrivateKey(r, NULL);
	RSA_free(r);
	return n > 0 ? n : 0;
}

int ccrsa_export_priv(ccrsa_full_ctx_t k, size_t len, uint8_t *out)
{
	RSA *r = private_of(k);
	int n = i2d_RSAPrivateKey(r, NULL), e = 1;
	if (n > 0 && (size_t)n == len) {
		unsigned char *p = out;
		e = i2d_RSAPrivateKey(r, &p) != n;
	}
	RSA_free(r);
	return e;
}

size_t ccrsa_export_pub_size(ccrsa_pub_ctx_t k)
{
	RSA *r = public_of(k);
	int n = i2d_RSAPublicKey(r, NULL);
	RSA_free(r);
	return n > 0 ? n : 0;
}

int ccrsa_export_pub(ccrsa_pub_ctx_t k, size_t len, uint8_t *out)
{
	RSA *r = public_of(k);
	int n = i2d_RSAPublicKey(r, NULL), e = CCERR_PARAMETER;
	if (n > 0 && (size_t)n <= len) {
		unsigned char *p = out;
		e = i2d_RSAPublicKey(r, &p) == n ? 0 : CCERR_INTERNAL;
	}
	RSA_free(r);
	return e;
}

/* the generators are not the caller's: OpenSSL draws the primes from its own (the kernel's entropy) */
int ccrsa_generate_fips186_key(size_t bits, ccrsa_full_ctx_t k, size_t elen, const void *e, struct ccrng_state *mr, struct ccrng_state *rng)
{
	BIGNUM *be = BN_bin2bn(e, (int)elen, NULL);
	RSA *r = RSA_new();
	int rc = CCERR_PARAMETER;
	(void)mr, (void)rng;
	if (BN_is_odd(be) && !BN_is_one(be) && RSA_generate_key_ex(r, (int)bits, be, NULL)) {
		k->n = (bits + 63) / 64;
		rc = set_private(k, r);
	}
	RSA_free(r);
	BN_free(be);
	return rc;
}

static int crypt_with(RSA *r, int private, ccrsa_pub_ctx_t k, cc_unit *out, const cc_unit *in)
{
	size_t len = ccrsa_block_size(k);
	uint8_t *a = OPENSSL_zalloc(len), *b = OPENSSL_zalloc(len);
	int e = CCERR_PARAMETER;
	{	/* macOS takes a value above the modulus too (reduced) */
		BN_CTX *c = BN_CTX_new();
		BIGNUM *v = bn_of(in, k->n), *m = bn_of(rsa_N(k), k->n);
		BN_mod(v, v, m, c);
		BN_bn2binpad(v, a, (int)len);
		BN_clear_free(v);
		BN_free(m);
		BN_CTX_free(c);
		int n = private ? RSA_private_encrypt((int)len, a, b, r, RSA_NO_PADDING) : RSA_public_encrypt((int)len, a, b, r, RSA_NO_PADDING);
		e = n == (int)len ? ccn_read_uint(k->n, out, len, b) : CCERR_INTERNAL;
	}
	OPENSSL_clear_free(a, len);
	OPENSSL_clear_free(b, len);
	RSA_free(r);
	return e;
}

int ccrsa_pub_crypt(ccrsa_pub_ctx_t k, cc_unit *out, const cc_unit *in) { return crypt_with(public_of(k), 0, k, out, in); }
int ccrsa_priv_crypt(ccrsa_full_ctx_t k, cc_unit *out, const cc_unit *in) { return crypt_with(private_of(k), 1, k, out, in); }
