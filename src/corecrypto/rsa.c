/* SPDX-License-Identifier: BSD-2-Clause */
/* RSA keys and the raw operations, with OpenSSL's libcrypto underneath. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/err.h>
#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <stdio.h>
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

/* the private block from two primes and e, as macOS: the greater prime first, d = 1/e mod lcm(p-1, q-1) */
static int from_factors(ccrsa_full_ctx_t k, const BIGNUM *e, const BIGNUM *a, const BIGNUM *b)
{
	if (BN_cmp(a, b) < 0) { const BIGNUM *t = a; a = b; b = t; }
	if (!BN_cmp(a, b) || BN_is_zero(b)) return -23;
	int hi = BN_num_bits(a), lo = BN_num_bits(b);
	if (hi - lo > 2) return -39;
	if ((size_t)(hi + lo) > 64 * k->n || words(e) > k->n || BN_is_zero(e) || BN_is_one(e)) return -23;
	BN_CTX *c = BN_CTX_new();
	BN_CTX_start(c);
	BIGNUM *a1 = BN_CTX_get(c), *b1 = BN_CTX_get(c), *g = BN_CTX_get(c), *l = BN_CTX_get(c);
	RSA *r = RSA_new();
	BIGNUM *n = BN_new(), *d = BN_new(), *dp = BN_new(), *dq = BN_new(), *qi = BN_new();
	int rc = -23;
	if (l && r && qi && BN_mul(n, a, b, c) && BN_sub(a1, a, BN_value_one()) && BN_sub(b1, b, BN_value_one()) && BN_gcd(g, a1, b1, c) &&
	    BN_div(l, NULL, a1, g, c) && BN_mul(l, l, b1, c) && BN_mod_inverse(d, e, l, c) && BN_mod(dp, d, a1, c) && BN_mod(dq, d, b1, c) &&
	    BN_mod_inverse(qi, b, a, c)) {
		RSA_set0_key(r, n, BN_dup(e), d);
		RSA_set0_factors(r, BN_dup(a), BN_dup(b));
		RSA_set0_crt_params(r, dp, dq, qi);
		n = d = dp = dq = qi = NULL;
		rc = set_private(k, r);
	}
	ERR_clear_error();
	BN_free(n);
	BN_clear_free(d);
	BN_clear_free(dp);
	BN_clear_free(dq);
	BN_clear_free(qi);
	RSA_free(r);
	BN_CTX_end(c);
	BN_CTX_free(c);
	return rc;
}

int ccrsa_make_priv(ccrsa_full_ctx_t k, size_t elen, const uint8_t *e, size_t plen, const uint8_t *p, size_t qlen, const uint8_t *q)
{
	BIGNUM *be = BN_bin2bn(e, (int)elen, NULL), *bp = BN_bin2bn(p, (int)plen, NULL), *bq = BN_bin2bn(q, (int)qlen, NULL);
	int rc = be && bp && bq ? from_factors(k, be, bp, bq) : CCERR_INTERNAL;
	BN_free(be);
	BN_clear_free(bp);
	BN_clear_free(bq);
	return rc;
}

/* the factors of N from e and d (NIST SP 800-56B appendix C), with bases 2, 3, ...: the key does not depend on which finds them */
int ccrsa_recover_priv(ccrsa_full_ctx_t k, size_t mlen, const uint8_t *m, size_t elen, const uint8_t *e, size_t dlen, const uint8_t *d, struct ccrng_state *rng)
{
	(void)rng;
	BN_CTX *c = BN_CTX_new();
	BN_CTX_start(c);
	BIGNUM *n = BN_CTX_get(c), *be = BN_CTX_get(c), *bd = BN_CTX_get(c), *t = BN_CTX_get(c), *r = BN_CTX_get(c), *g = BN_CTX_get(c), *x = BN_CTX_get(c),
		*y = BN_CTX_get(c), *n1 = BN_CTX_get(c);
	int rc = -23;
	if (!n1 || !BN_bin2bn(m, (int)mlen, n) || !BN_bin2bn(e, (int)elen, be) || !BN_bin2bn(d, (int)dlen, bd)) goto out;
	if (!BN_is_odd(n) || words(n) > k->n || words(be) > k->n || words(bd) > k->n) goto out;
	if (!BN_mul(t, be, bd, c) || !BN_sub_word(t, 1) || BN_is_zero(t) || BN_is_odd(t) || !BN_sub(n1, n, BN_value_one())) goto out;
	int s = 0;
	BN_copy(r, t);
	while (!BN_is_odd(r)) { BN_rshift1(r, r); s++; }
	for (unsigned base = 2; base < 200; base++) {
		if (!BN_set_word(g, base) || !BN_mod_exp(x, g, r, n, c)) goto out;
		if (BN_is_one(x) || !BN_cmp(x, n1)) continue;
		for (int i = 0; i < s; i++) {
			BN_mod_sqr(y, x, n, c);
			if (BN_is_one(y)) {
				BN_sub_word(x, 1);
				if (!BN_gcd(g, x, n, c) || !BN_div(y, NULL, n, g, c)) goto out;
				rc = from_factors(k, be, g, y);
				goto out;
			}
			if (!BN_cmp(y, n1)) break;
			BN_copy(x, y);
		}
	}
out:
	ERR_clear_error();
	BN_CTX_end(c);
	BN_CTX_free(c);
	return rc;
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

/* printing, to stderr as macOS */
static void lprint(const char *label, cc_size n, const cc_unit *x)
{
	fprintf(stderr, "%s{ %zu, ", label, (size_t)n);
	while (n--) fprintf(stderr, "%016llx", (unsigned long long)x[n]);
	fprintf(stderr, "}\n");
}
void ccrsa_dump_public_key(ccrsa_pub_ctx_t k)
{
	fprintf(stderr, "%zu bit rsa key\n", k->bitlen);
	lprint("m  = 0x ", k->n, rsa_N(k));
	lprint("e  = 0x ", k->n, rsa_e(k));
}
void ccrsa_dump_full_key(ccrsa_full_ctx_t k)
{
	const struct cczp *zp = rsa_zp(k), *zq = (const struct cczp *)((const cc_unit *)zp + 4 + 2 * zp->n);
	const cc_unit *rest = (const cc_unit *)zq + 4 + 2 * zq->n;
	ccrsa_dump_public_key(k);
	lprint("d  = 0x ", k->n, rsa_d(k));
	lprint("p  = 0x ", zp->n, zp->ccn);
	lprint("q  = 0x ", zq->n, zq->ccn);
	lprint("dp = 0x ", zp->n, rest);
	lprint("dq = 0x ", zq->n, rest + zp->n);
	lprint("qinv=0x ", zp->n, rest + zp->n + zq->n);
	fprintf(stderr, "\n");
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

/* ---- the key from a seed ---- */
int ccdrbg_init(const void *, void *, size_t, const void *, size_t, const void *, size_t, const void *);
void ccdrbg_factory_nistctr(void *, const void *);
int ccdrbg_df_bc_init(void *, const struct ccmode_cbc *, size_t);
int ccrng_drbg_init_withdrbg(void *, const void *, void *);

/* a prime of the given size as macOS looks for it: whole words from the generator, cut to the size, the two highest bits and the lowest set, until one
 * is prime with p - 1 prime to e */
static int draw_prime(BIGNUM *p, size_t bits, const BIGNUM *e, struct ccrng_state *rng, BN_CTX *c)
{
	uint8_t b[520];
	size_t len = (bits + 63) / 64 * 8;
	BIGNUM *m = BN_new(), *g = BN_new();
	int rc = CCERR_PARAMETER;
	while (m && g && bits >= 64 && len <= sizeof b) {
		if ((rc = rng->generate(rng, len, b))) break;
		rc = CCERR_PARAMETER;
		if (!BN_lebin2bn(b, (int)len, p) || (BN_num_bits(p) > (int)bits && !BN_mask_bits(p, (int)bits))) break;
		if (!BN_set_bit(p, (int)bits - 1) || !BN_set_bit(p, (int)bits - 2) || !BN_set_bit(p, 0) || !BN_sub(m, p, BN_value_one()) || !BN_gcd(g, m, e, c)) break;
		if (BN_is_one(g) && BN_check_prime(p, c, NULL) == 1) { rc = 0; break; }
	}
	cc_clear(sizeof b, b);
	BN_free(m); BN_free(g);
	return rc;
}

/* the primes from a CTR-DRBG (AES-128) over the entropy and the nonce; the other generator only picks Miller-Rabin bases, which change nothing */
int ccrsa_generate_key_deterministic(size_t bits, ccrsa_full_ctx_t k, size_t elen, const void *e, size_t entropy_len, const void *entropy, size_t nonce_len,
    const void *nonce, unsigned version, struct ccrng_state *mr)
{
	(void)mr;
	if (version != 1) return CCERR_PARAMETER;
	uint64_t df[8] = { 0 }, info[8] = { 0 }, state[16] = { 0 };
	struct { const void *ctr; size_t keylen; uint64_t strict; const void *df; } custom = { ccaes_ctr_crypt_mode(), 16, 0, df };
	struct { uint64_t w[4]; } r;
	int rc = ccdrbg_df_bc_init(df, ccaes_cbc_encrypt_mode(), 16);
	if (rc) return rc;
	ccdrbg_factory_nistctr(info, &custom);
	if (bits > 8192) return -23;
	if ((rc = ccdrbg_init(info, state, entropy_len, entropy, nonce_len, nonce, 0, NULL))) return rc;
	ccrng_drbg_init_withdrbg(&r, info, state);

	BIGNUM *be = BN_bin2bn(e, (int)elen, NULL), *p = BN_new(), *q = BN_new();
	BN_CTX *c = BN_CTX_new();
	rc = -23;
	if (be && p && q && c && BN_is_odd(be) && !BN_is_one(be)) {
		k->n = (bits + 63) / 64;
		rc = draw_prime(p, bits / 2 + 1, be, (struct ccrng_state *)&r, c);
		if (!rc) rc = draw_prime(q, bits - bits / 2 - 1, be, (struct ccrng_state *)&r, c);
		if (!rc) rc = from_factors(k, be, p, q);
	}
	cc_clear(sizeof state, state);
	BN_free(be); BN_clear_free(p); BN_clear_free(q);
	BN_CTX_free(c);
	return rc;
}
