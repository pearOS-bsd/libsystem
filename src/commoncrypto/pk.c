/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The asymmetric half of libcommonCrypto: CCRSACryptor, CCECCryptor, CCDH and CCBigNum over OpenSSL's RSA, EC, DH and BIGNUM.
 * Key formats, argument checks and error numbers follow CommonRSACryptor.c, CommonECCryptor.c, CommonDH.c and CommonBigNum.c of
 * Apple's CommonCrypto (test/commoncrypto_pk_test.c compares).
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <CommonCrypto/CommonRSACryptor.h>
#include <CommonCrypto/CommonRSACryptorSPI.h>
#include <CommonCrypto/CommonECCryptor.h>
#include <CommonCrypto/CommonDH.h>
#include <CommonCrypto/CommonBigNum.h>
#include <CommonCrypto/CommonDigestSPI.h>
#include <openssl/hmac.h>
#include <openssl/bn.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/ecdh.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include "pear_cc.h"

enum { kCCNotVerifiedSPI = -4350 };	/* CommonCryptoErrorSPI.h, kCCNotVerified */

/* ======== RSA ======== */
struct _CCRSACryptor {
	RSA *r;
	CCRSAKeyType type;
};

static CCRSACryptorRef
rsa_wrap(RSA *r, CCRSAKeyType type)
{
	struct _CCRSACryptor *k = r ? malloc(sizeof *k) : NULL;
	if (!k) { RSA_free(r); return NULL; }
	k->r = r;
	k->type = type;
	return k;
}

void CCRSACryptorRelease(CCRSACryptorRef k) { if (k) { RSA_free(k->r); free(k); } }
CCRSAKeyType CCRSAGetKeyType(CCRSACryptorRef k) { return !k || (k->type != ccRSAKeyPublic && k->type != ccRSAKeyPrivate) ? ccRSABadKey : k->type; }
int CCRSAGetKeySize(CCRSACryptorRef k) { return k ? RSA_bits(k->r) : kCCParamError; }

CCRSACryptorRef
CCRSACryptorCreatePublicKeyFromPrivateKey(CCRSACryptorRef k)
{
	return k ? rsa_wrap(RSAPublicKey_dup(k->r), ccRSAKeyPublic) : NULL;
}
CCRSACryptorRef CCRSACryptorGetPublicKeyFromPrivateKey(CCRSACryptorRef k) { return CCRSACryptorCreatePublicKeyFromPrivateKey(k); }

CCCryptorStatus
CCRSACryptorGeneratePair(size_t keysize, uint32_t e, CCRSACryptorRef *pub, CCRSACryptorRef *priv)
{
	CCCryptorStatus rv = kCCDecodeError;
	*pub = *priv = NULL;
	if (keysize > 4096) return kCCParamError;
	BIGNUM *be = BN_new();
	RSA *r = RSA_new();
	if (be && r && (e & 1) && e > 1 && BN_set_word(be, e) && RSA_generate_key_ex(r, (int)keysize, be, NULL)) {
		*priv = rsa_wrap(r, ccRSAKeyPrivate);
		r = NULL;
		*pub = CCRSACryptorCreatePublicKeyFromPrivateKey(*priv);
		rv = *pub && *priv ? kCCSuccess : kCCMemoryFailure;
		if (rv) { CCRSACryptorRelease(*priv); CCRSACryptorRelease(*pub); *pub = *priv = NULL; }
	}
	RSA_free(r);
	BN_free(be);
	return rv;
}

CCCryptorStatus
CCRSACryptorImport(const void *package, size_t len, CCRSACryptorRef *key)
{
	const unsigned char *p = package;
	RSA *r;
	CCRSAKeyType type = ccRSAKeyPrivate;
	if (!package || !key) return kCCParamError;
	if (!(r = d2i_RSAPrivateKey(NULL, &p, (long)len))) {
		type = ccRSAKeyPublic;
		p = package;
		if (!(r = d2i_RSAPublicKey(NULL, &p, (long)len))) { p = package; r = d2i_RSA_PUBKEY(NULL, &p, (long)len); }
	}
	if (!r) return kCCDecodeError;
	if (RSA_bits(r) > 4096) { RSA_free(r); return kCCMemoryFailure; }
	*key = rsa_wrap(r, type);
	return *key ? kCCSuccess : kCCMemoryFailure;
}

CCCryptorStatus
CCRSACryptorExport(CCRSACryptorRef k, void *out, size_t *outLen)
{
	if (!k || !out) return kCCParamError;
	if (k->type != ccRSAKeyPublic && k->type != ccRSAKeyPrivate) return kCCParamError;
	int pub = k->type == ccRSAKeyPublic;
	int n = pub ? i2d_RSAPublicKey(k->r, NULL) : i2d_RSAPrivateKey(k->r, NULL);
	if (n <= 0) return kCCDecodeError;
	if (*outLen < (size_t)n) { *outLen = (size_t)n; return kCCBufferTooSmall; }
	unsigned char *p = out;
	*outLen = (size_t)n;
	if (pub) i2d_RSAPublicKey(k->r, &p); else i2d_RSAPrivateKey(k->r, &p);
	return kCCSuccess;
}

CCCryptorStatus
CCRSACryptorCrypt(CCRSACryptorRef k, const void *in, size_t inLen, void *out, size_t *outLen)
{
	size_t len = *outLen;
	*outLen = 0;
	if (!k || !in || !out || !len) return kCCParamError;
	size_t size = (size_t)RSA_size(k->r);
	if (inLen != size || len < size) return kCCMemoryFailure;
	unsigned char *to = (unsigned char *)out + (len - size);	/* as Apple: the number fills *outLen bytes */
	int n = k->type == ccRSAKeyPublic ? RSA_public_encrypt((int)inLen, in, to, k->r, RSA_NO_PADDING)
	    : RSA_private_encrypt((int)inLen, in, to, k->r, RSA_NO_PADDING);
	if (n != (int)size) return kCCParamError;
	memset(out, 0, len - size);
	*outLen = size;
	return kCCSuccess;
}

CCCryptorStatus
CCRSACryptorEncrypt(CCRSACryptorRef k, CCAsymmetricPadding padding, const void *in, size_t n, void *out, size_t *outLen,
    const void *tag, size_t tagLen, CCDigestAlgorithm digest)
{
	if (!k || !out || !in || !outLen || (padding != ccPKCS1Padding && padding != ccOAEPPadding)) return kCCParamError;
	size_t size = (size_t)RSA_size(k->r);
	if (*outLen < size) return kCCDecodeError;
	int r = -1;
	if (padding == ccPKCS1Padding)
		r = RSA_public_encrypt((int)n, in, out, k->r, RSA_PKCS1_PADDING);
	else {
		const EVP_MD *md = pear_md(digest);
		unsigned char *em = malloc(size);
		if (md && em && RSA_padding_add_PKCS1_OAEP_mgf1(em, (int)size, in, (int)n, tag, (int)tagLen, md, md) == 1)
			r = RSA_public_encrypt((int)size, em, out, k->r, RSA_NO_PADDING);
		free(em);
	}
	*outLen = size;
	if (r < 0) return kCCDecodeError;
	*outLen = (size_t)r;
	return kCCSuccess;
}

CCCryptorStatus
CCRSACryptorDecrypt(CCRSACryptorRef k, CCAsymmetricPadding padding, const void *in, size_t n, void *out, size_t *outLen,
    const void *tag, size_t tagLen, CCDigestAlgorithm digest)
{
	if (!k || !in || !out || !outLen) return kCCParamError;
	if (padding != ccPKCS1Padding && padding != ccOAEPPadding) return kCCSuccess;	/* as Apple's */
	size_t size = (size_t)RSA_size(k->r);
	if (k->type != ccRSAKeyPrivate || n != size) return kCCDecodeError;
	unsigned char *m = malloc(size), *em = malloc(size);
	int r = -1;
	if (m && em) {
		if (padding == ccPKCS1Padding)
			r = RSA_private_decrypt((int)n, in, m, k->r, RSA_PKCS1_PADDING);
		else if (pear_md(digest) && RSA_private_decrypt((int)n, in, em, k->r, RSA_NO_PADDING) == (int)size)
			r = RSA_padding_check_PKCS1_OAEP_mgf1(m, (int)size, em, (int)size, (int)size, tag, (int)tagLen, pear_md(digest), pear_md(digest));
	}
	CCCryptorStatus rv = r < 0 || (size_t)r > *outLen ? kCCDecodeError : kCCSuccess;
	if (!rv) { memcpy(out, m, (size_t)r); *outLen = (size_t)r; }
	free(m); free(em);
	return rv;
}

static const EVP_MD *
sign_md(CCDigestAlgorithm digest)
{
	return digest == kCCDigestSHA1 || (digest >= kCCDigestSHA224 && digest <= kCCDigestSHA512) ? pear_md(digest) : NULL;
}

/* EMSA-PKCS1-v1_5 for any digest length, as corecrypto does it */
static unsigned char *
pkcs1_digest_info(const EVP_MD *md, const void *hash, size_t n, int *len)
{
	X509_SIG *sig = X509_SIG_new();
	X509_ALGOR *a;
	ASN1_OCTET_STRING *o;
	unsigned char *der = NULL;
	*len = -1;
	if (!sig) return NULL;
	X509_SIG_getm(sig, &a, &o);
	if (X509_ALGOR_set0(a, OBJ_nid2obj(EVP_MD_get_type(md)), V_ASN1_NULL, NULL) && ASN1_OCTET_STRING_set(o, hash, (int)n))
		*len = i2d_X509_SIG(sig, &der);
	X509_SIG_free(sig);
	return der;
}

CCCryptorStatus
CCRSACryptorSign(CCRSACryptorRef k, CCAsymmetricPadding padding, const void *hash, size_t hashLen, CCDigestAlgorithm digest, size_t saltLen,
    void *sig, size_t *sigLen)
{
	const EVP_MD *md = sign_md(digest);
	if (!md || !k || !hash || !sig || !sigLen || (padding != ccPKCS1Padding && padding != ccRSAPSSPadding)) return kCCParamError;
	size_t size = (size_t)RSA_size(k->r);
	if (k->type != ccRSAKeyPrivate || *sigLen < size) return kCCDecodeError;
	int r = -1, len = 0;
	if (padding == ccPKCS1Padding) {
		unsigned char *der = pkcs1_digest_info(md, hash, hashLen, &len);
		if (der && len > 0) r = RSA_private_encrypt(len, der, sig, k->r, RSA_PKCS1_PADDING);
		OPENSSL_free(der);
	} else {
		unsigned char *em = malloc(size);
		if (em && hashLen == (size_t)EVP_MD_get_size(md) && saltLen <= size
		    && RSA_padding_add_PKCS1_PSS_mgf1(k->r, em, hash, md, md, (int)saltLen) == 1)
			r = RSA_private_encrypt((int)size, em, sig, k->r, RSA_NO_PADDING);
		free(em);
	}
	if (r < 0) return kCCDecodeError;
	*sigLen = (size_t)r;
	return kCCSuccess;
}

CCCryptorStatus
CCRSACryptorVerify(CCRSACryptorRef k, CCAsymmetricPadding padding, const void *hash, size_t hashLen, CCDigestAlgorithm digest, size_t saltLen,
    const void *sig, size_t sigLen)
{
	const EVP_MD *md = sign_md(digest);
	if (!md || !k || !hash || !sig || (padding != ccPKCS1Padding && padding != ccRSAPSSPadding)) return kCCParamError;
	size_t size = (size_t)RSA_size(k->r);
	unsigned char *m = malloc(size);
	int ok = 0, len = 0;
	if (m && sigLen == size) {
		if (padding == ccPKCS1Padding) {
			int r = RSA_public_decrypt((int)sigLen, sig, m, k->r, RSA_PKCS1_PADDING);
			unsigned char *der = pkcs1_digest_info(md, hash, hashLen, &len);
			ok = der && r == len && !memcmp(m, der, (size_t)len);
			OPENSSL_free(der);
		} else
			ok = hashLen == (size_t)EVP_MD_get_size(md) && saltLen <= size
			    && RSA_public_decrypt((int)sigLen, sig, m, k->r, RSA_NO_PADDING) == (int)size
			    && RSA_verify_PKCS1_PSS_mgf1(k->r, hash, md, md, m, (int)saltLen) == 1;
	}
	free(m);
	return ok ? kCCSuccess : kCCDecodeError;
}

static BIGNUM *bn(const void *p, size_t n) { return BN_bin2bn(p, (int)n, NULL); }

/* a private key from its primes and public exponent: d over lambda(n), and the CRT values, p the larger prime */
static RSA *
rsa_from_primes(const BIGNUM *e, BIGNUM *p, BIGNUM *q)
{
	BN_CTX *c = BN_CTX_new();
	if (BN_cmp(p, q) < 0) { BIGNUM *t = p; p = q; q = t; }
	BIGNUM *n = BN_new(), *d = NULL, *p1 = BN_dup(p), *q1 = BN_dup(q), *g = BN_new(), *l = BN_new(), *dp = BN_new(), *dq = BN_new(), *qi = NULL;
	RSA *r = RSA_new();
	int ok = c && n && p1 && q1 && g && l && dp && dq && r && BN_mul(n, p, q, c) && BN_sub_word(p1, 1) && BN_sub_word(q1, 1)
	    && BN_gcd(g, p1, q1, c) && BN_div(l, NULL, p1, g, c) && BN_mul(l, l, q1, c)
	    && (d = BN_mod_inverse(NULL, e, l, c)) && BN_mod(dp, d, p1, c) && BN_mod(dq, d, q1, c) && (qi = BN_mod_inverse(NULL, q, p, c));
	if (ok) {
		RSA_set0_key(r, n, BN_dup(e), d);
		RSA_set0_factors(r, p, q);
		RSA_set0_crt_params(r, dp, dq, qi);
	} else {
		RSA_free(r); r = NULL;
		BN_free(n); BN_free(d); BN_free(dp); BN_free(dq); BN_free(qi); BN_free(p); BN_free(q);
	}
	BN_free(p1); BN_free(q1); BN_free(g); BN_free(l); BN_CTX_free(c);
	return r;
}

CCCryptorStatus
CCRSACryptorCreateFromData(CCRSAKeyType type, const uint8_t *mod, size_t modLen, const uint8_t *exp, size_t expLen,
    const uint8_t *p, size_t pLen, const uint8_t *q, size_t qLen, CCRSACryptorRef *ref)
{
	if (type == ccRSAKeyPublic) {
		if (!mod || !exp || !modLen || !expLen || !ref) return kCCParamError;
		RSA *r = RSA_new();
		if (!r || modLen > 512) { RSA_free(r); return kCCMemoryFailure; }
		RSA_set0_key(r, bn(mod, modLen), bn(exp, expLen), NULL);
		if (!(*ref = rsa_wrap(r, type))) return kCCMemoryFailure;
		return kCCSuccess;
	}
	if (type != ccRSAKeyPrivate || !exp || !expLen || !p || !pLen || !q || !qLen || !ref || pLen + qLen > 512) return kCCParamError;
	BIGNUM *e = bn(exp, expLen);
	RSA *r = rsa_from_primes(e, bn(p, pLen), bn(q, qLen));
	BN_free(e);
	if (!r) return kCCParamError;
	return (*ref = rsa_wrap(r, type)) ? kCCSuccess : kCCMemoryFailure;
}

/* the primes of (n, e, d): NIST SP 800-56B appendix C */
CCCryptorStatus
CCRSACryptorRecoverPrivateKey(const uint8_t *mod, size_t modLen, const uint8_t *exp, size_t expLen, const uint8_t *priv, size_t privLen,
    CCRSACryptorRef *ref)
{
	if (!mod || !modLen || !exp || !expLen || !priv || !privLen || !ref) return kCCParamError;
	BN_CTX *c = BN_CTX_new();
	BN_CTX_start(c);
	BIGNUM *n = BN_CTX_get(c), *e = BN_CTX_get(c), *d = BN_CTX_get(c), *k = BN_CTX_get(c), *g = BN_CTX_get(c), *x = BN_CTX_get(c),
	    *y = BN_CTX_get(c), *n1 = BN_CTX_get(c), *t = BN_CTX_get(c);
	RSA *r = NULL;
	BN_bin2bn(mod, (int)modLen, n); BN_bin2bn(exp, (int)expLen, e); BN_bin2bn(priv, (int)privLen, d);
	BN_mul(k, d, e, c); BN_sub_word(k, 1);
	BN_sub(n1, n, BN_value_one());
	int twos = 0;
	while (!BN_is_zero(k) && !BN_is_odd(k)) { BN_rshift1(k, k); twos++; }
	for (int tries = 0; twos && !r && tries < 200; tries++) {
		BN_rand_range(g, n);
		BN_mod_exp(x, g, k, n, c);
		for (int i = 0; i < twos && !r; i++) {
			BN_mod_sqr(y, x, n, c);
			if (BN_is_one(y) && !BN_is_one(x) && BN_cmp(x, n1)) {
				BIGNUM *p = BN_new(), *q = BN_new();
				BN_sub(t, x, BN_value_one());
				BN_gcd(p, t, n, c);
				BN_div(q, NULL, n, p, c);
				r = rsa_from_primes(e, p, q);
				if (!r) tries = 200;
			}
			BN_copy(x, y);
		}
	}
	BN_CTX_end(c); BN_CTX_free(c);
	if (!r) return kCCParamError;
	return (*ref = rsa_wrap(r, ccRSAKeyPrivate)) ? kCCSuccess : kCCMemoryFailure;
}

static void
put(const BIGNUM *v, uint8_t *out, size_t *len)
{
	*len = (size_t)BN_bn2bin(v, out);
}

CCCryptorStatus
CCRSAGetKeyComponents(CCRSACryptorRef k, uint8_t *mod, size_t *modLen, uint8_t *exp, size_t *expLen, uint8_t *p, size_t *pLen,
    uint8_t *q, size_t *qLen)
{
	const BIGNUM *n, *e, *d, *bp, *bq;
	if (!k || (k->type != ccRSAKeyPublic && k->type != ccRSAKeyPrivate)) return kCCParamError;
	int priv = k->type == ccRSAKeyPrivate;
	RSA_get0_key(k->r, &n, &e, &d);
	const BIGNUM *x = priv ? d : e;
	if (*modLen < (size_t)BN_num_bytes(n) || *expLen < (size_t)BN_num_bytes(x)) return kCCParamError;
	put(n, mod, modLen);
	put(x, exp, expLen);
	if (priv) {
		RSA_get0_factors(k->r, &bp, &bq);
		if (*pLen < (size_t)BN_num_bytes(bp) || *qLen < (size_t)BN_num_bytes(bq)) return kCCParamError;
		put(bp, p, pLen);
		put(bq, q, qLen);
	}
	return kCCSuccess;
}

CCCryptorStatus
CCRSAGetCRTComponentsSizes(CCRSACryptorRef k, size_t *dpSize, size_t *dqSize, size_t *qinvSize)
{
	const BIGNUM *dp, *dq, *qi;
	if (!k || k->type != ccRSAKeyPrivate) return kCCParamError;
	RSA_get0_crt_params(k->r, &dp, &dq, &qi);
	if (!dp || !dq || !qi) return kCCParamError;
	*dpSize = (size_t)BN_num_bytes(dp);
	*dqSize = (size_t)BN_num_bytes(dq);
	*qinvSize = (size_t)BN_num_bytes(qi);
	return kCCSuccess;
}

CCCryptorStatus
CCRSAGetCRTComponents(CCRSACryptorRef k, void *dp, size_t dpSize, void *dq, size_t dqSize, void *qinv, size_t qinvSize)
{
	const BIGNUM *a, *b, *c, *p, *q;
	size_t x, y, z;
	if (CCRSAGetCRTComponentsSizes(k, &x, &y, &z)) return kCCParamError;
	RSA_get0_factors(k->r, &p, &q);
	if (BN_cmp(p, q) <= 0 || dpSize < x || dqSize < y || qinvSize < z) return kCCParamError;
	RSA_get0_crt_params(k->r, &a, &b, &c);
	BN_bn2bin(a, dp); BN_bn2bin(b, dq); BN_bn2bin(c, qinv);
	return kCCSuccess;
}

/* ======== elliptic curves ======== */
struct _CCECCryptor {
	EC_KEY *k;
	size_t bits;
	CCECKeyType type;
};

static int
curve_nid(size_t bits)
{
	switch (bits) {
	case 192: return NID_X9_62_prime192v1;
	case 224: return NID_secp224r1;
	case 256: return NID_X9_62_prime256v1;
	case 384: return NID_secp384r1;
	case 521: return NID_secp521r1;
	}
	return 0;
}
static size_t field_len(size_t bits) { return (bits + 7) / 8; }

static CCECCryptorRef
ec_new(size_t bits, CCECKeyType type)
{
	struct _CCECCryptor *c = curve_nid(bits) ? malloc(sizeof *c) : NULL;
	if (!c) return NULL;
	c->bits = bits;
	c->type = type;
	if (!(c->k = EC_KEY_new_by_curve_name(curve_nid(bits)))) { free(c); return NULL; }
	return c;
}

void CCECCryptorRelease(CCECCryptorRef c) { if (c) { EC_KEY_free(c->k); free(c); } }

CCECKeyType
CCECGetKeyType(CCECCryptorRef c)
{
	if (!c) return ccECBlankPublicKey;
	return c->type == ccECKeyPublic || c->type == ccECKeyPrivate ? c->type : ccECBadKey;
}
int CCECGetKeySize(CCECCryptorRef c) { return c ? (int)c->bits : kCCParamError; }

CCECCryptorRef
CCECCryptorGetPublicKeyFromPrivateKey(CCECCryptorRef priv)
{
	CCECCryptorRef p = priv ? ec_new(priv->bits, ccECKeyPublic) : NULL;
	if (p && !EC_KEY_set_public_key(p->k, EC_KEY_get0_public_key(priv->k))) { CCECCryptorRelease(p); return NULL; }
	return p;
}

CCCryptorStatus
CCECCryptorGeneratePair(size_t bits, CCECCryptorRef *pub, CCECCryptorRef *priv)
{
	if (!curve_nid(bits)) return kCCParamError;
	*pub = NULL;
	*priv = ec_new(bits, ccECKeyPrivate);
	if (*priv && EC_KEY_generate_key((*priv)->k) && (*pub = CCECCryptorGetPublicKeyFromPrivateKey(*priv))) return kCCSuccess;
	CCECCryptorRelease(*priv);
	*priv = NULL;
	return kCCDecodeError;
}

static int
ec_set_point(EC_KEY *k, const unsigned char *x, size_t xn, const unsigned char *y, size_t yn)
{
	BIGNUM *bx = bn(x, xn), *by = bn(y, yn);
	int ok = bx && by && EC_KEY_set_public_key_affine_coordinates(k, bx, by);
	BN_free(bx); BN_free(by);
	return ok;
}

static int
ec_get_point(CCECCryptorRef c, BIGNUM *x, BIGNUM *y)
{
	return EC_POINT_get_affine_coordinates(EC_KEY_get0_group(c->k), EC_KEY_get0_public_key(c->k), x, y, NULL);
}

CCCryptorStatus
CCECCryptorGetKeyComponents(CCECCryptorRef c, size_t *bits, uint8_t *qx, size_t *qxLen, uint8_t *qy, size_t *qyLen, uint8_t *d, size_t *dLen)
{
	if (!c || (c->type != ccECKeyPublic && c->type != ccECKeyPrivate)) return kCCParamError;
	BIGNUM *x = BN_new(), *y = BN_new();
	CCCryptorStatus rv = kCCMemoryFailure;
	if (x && y && ec_get_point(c, x, y) && *qxLen >= (size_t)BN_num_bytes(x) && *qyLen >= (size_t)BN_num_bytes(y)) {
		put(x, qx, qxLen);
		put(y, qy, qyLen);
		*bits = c->bits;
		rv = kCCSuccess;
		if (c->type == ccECKeyPrivate) {
			const BIGNUM *k = EC_KEY_get0_private_key(c->k);
			if (*dLen >= (size_t)BN_num_bytes(k)) put(k, d, dLen);
			else rv = kCCMemoryFailure;
		}
	}
	BN_free(x); BN_free(y);
	return rv;
}

CCCryptorStatus
CCECCryptorCreateFromData(size_t bits, uint8_t *qx, size_t qxLen, uint8_t *qy, size_t qyLen, CCECCryptorRef *ref)
{
	*ref = NULL;
	CCECCryptorRef c = ec_new(bits, ccECKeyPublic);
	if (!c) return kCCMemoryFailure;
	if (!ec_set_point(c->k, qx, qxLen, qy, qyLen)) { CCECCryptorRelease(c); return kCCDecodeError; }
	*ref = c;
	return kCCSuccess;
}

/* X9.63: 04 X Y [K]; the curve is told by the length */
static size_t
bits_of_package(size_t len, size_t parts)
{
	static const size_t bits[] = { 192, 224, 256, 384, 521 };
	for (int i = 0; i < 5; i++)
		if (len == 1 + parts * field_len(bits[i])) return bits[i];
	return 0;
}

/* compact points (draft-jivsov-ecc-compact): X alone, y the smaller of y and p - y */
static int
ec_set_compact(EC_KEY *k, const unsigned char *x, size_t n)
{
	const EC_GROUP *g = EC_KEY_get0_group(k);
	EC_POINT *pt = EC_POINT_new(g);
	BIGNUM *bx = bn(x, n), *y = BN_new(), *p = BN_new(), *o = BN_new();
	BN_CTX *c = BN_CTX_new();
	int ok = pt && bx && y && p && o && c && EC_GROUP_get_curve(g, p, NULL, NULL, c) && EC_POINT_set_compressed_coordinates(g, pt, bx, 0, c)
	    && EC_POINT_get_affine_coordinates(g, pt, NULL, y, c) && BN_sub(o, p, y);
	if (ok) ok = EC_KEY_set_public_key_affine_coordinates(k, bx, BN_cmp(y, o) <= 0 ? y : o);
	EC_POINT_free(pt); BN_free(bx); BN_free(y); BN_free(p); BN_free(o); BN_CTX_free(c);
	return ok;
}

CCCryptorStatus
CCECCryptorImportKey(CCECKeyExternalFormat format, const void *package, size_t len, CCECKeyType type, CCECCryptorRef *key)
{
	const unsigned char *p = package;
	CCECCryptorRef c = NULL;
	if (!package) return kCCParamError;
	if (format == kCCImportKeyDER) { *key = NULL; return kCCUnimplemented; }
	if (format == kCCImportKeyCompact) {
		if (type != ccECKeyPublic) return kCCParamError;
		size_t bits = len ? bits_of_package(len + 1, 1) : 0;
		if (!(c = ec_new(bits, type))) return kCCMemoryFailure;
		if (ec_set_compact(c->k, p, len)) { *key = c; return kCCSuccess; }
	} else if (format == kCCImportKeyBinary) {
		if (type != ccECKeyPublic && type != ccECKeyPrivate) return kCCParamError;
		int priv = type == ccECKeyPrivate;
		size_t bits = bits_of_package(len, priv ? 3 : 2), f = field_len(bits);
		if (!(c = ec_new(bits, type))) return kCCMemoryFailure;
		int ok = (p[0] == 4 || p[0] == 6 || p[0] == 7) && ec_set_point(c->k, p + 1, f, p + 1 + f, f);
		if (ok && priv) {
			BIGNUM *d = bn(p + 1 + 2 * f, f);
			ok = d && EC_KEY_set_private_key(c->k, d) && EC_KEY_check_key(c->k);
			BN_clear_free(d);
		}
		if (ok) { *key = c; return kCCSuccess; }
	} else
		return kCCParamError;
	CCECCryptorRelease(c);
	*key = NULL;
	return kCCInvalidKey;
}

CCCryptorStatus
CCECCryptorImportPublicKey(const void *package, size_t len, CCECCryptorRef *key)
{
	return CCECCryptorImportKey(kCCImportKeyBinary, package, len, ccECKeyPublic, key);
}

CCCryptorStatus
CCECCryptorExportKey(CCECKeyExternalFormat format, void *package, size_t *len, CCECKeyType type, CCECCryptorRef c)
{
	if (!c || !package) return kCCParamError;
	if (format == kCCImportKeyDER) return kCCUnimplemented;
	if (format != kCCImportKeyBinary && format != kCCImportKeyCompact) return kCCParamError;
	int compact = format == kCCImportKeyCompact, priv = type == ccECKeyPrivate;
	if (compact && priv) return kCCUnimplemented;
	if (priv && c->type != ccECKeyPrivate) return kCCParamError;
	size_t f = field_len(c->bits), need = compact ? f : 1 + f * (priv ? 3 : 2);
	if (need > *len) { *len = need; return kCCMemoryFailure; }
	*len = need;
	BIGNUM *x = BN_new(), *y = BN_new();
	unsigned char *o = package;
	CCCryptorStatus rv = kCCDecodeError;
	if (x && y && ec_get_point(c, x, y)) {
		if (compact)
			BN_bn2binpad(x, o, (int)f);
		else {
			o[0] = 4;
			BN_bn2binpad(x, o + 1, (int)f);
			BN_bn2binpad(y, o + 1 + f, (int)f);
			if (priv) BN_bn2binpad(EC_KEY_get0_private_key(c->k), o + 1 + 2 * f, (int)f);
		}
		rv = kCCSuccess;
	}
	BN_free(x); BN_free(y);
	return rv;
}

CCCryptorStatus
CCECCryptorExportPublicKey(CCECCryptorRef c, void *out, size_t *len)
{
	return !c || !out ? kCCParamError : CCECCryptorExportKey(kCCImportKeyBinary, out, len, ccECKeyPublic, c);
}

CCCryptorStatus
CCECCryptorSignHash(CCECCryptorRef c, const void *hash, size_t hashLen, void *sig, size_t *sigLen)
{
	if (!c || !hash || !sig || !sigLen) return kCCParamError;
	if (c->type != ccECKeyPrivate) return kCCDecodeError;
	ECDSA_SIG *s = ECDSA_do_sign(hash, (int)hashLen, c->k);
	CCCryptorStatus rv = kCCDecodeError;
	int n = s ? i2d_ECDSA_SIG(s, NULL) : -1;
	if (n > 0 && *sigLen >= (size_t)n) {
		unsigned char *p = sig;
		i2d_ECDSA_SIG(s, &p);
		*sigLen = (size_t)n;
		rv = kCCSuccess;
	}
	ECDSA_SIG_free(s);
	return rv;
}

CCCryptorStatus
CCECCryptorVerifyHash(CCECCryptorRef c, const void *hash, size_t hashLen, const void *sig, size_t sigLen, uint32_t *valid)
{
	if (!c || !hash || !sig) return kCCParamError;
	const unsigned char *p = sig;
	ECDSA_SIG *s = d2i_ECDSA_SIG(NULL, &p, (long)sigLen);
	int r = s && p == (const unsigned char *)sig + sigLen ? ECDSA_do_verify(hash, (int)hashLen, s, c->k) : -1;
	ECDSA_SIG_free(s);
	*valid = r == 1;
	return r < 0 ? kCCNotVerifiedSPI : kCCSuccess;
}

CCCryptorStatus
CCECCryptorComputeSharedSecret(CCECCryptorRef priv, CCECCryptorRef pub, void *out, size_t *outLen)
{
	if (!priv || !pub || !out) return kCCParamError;
	size_t f = field_len(priv->bits);
	if (priv->type != ccECKeyPrivate || priv->bits != pub->bits || *outLen < f
	    || ECDH_compute_key(out, f, EC_KEY_get0_public_key(pub->k), priv->k, NULL) != (int)f) return kCCDecodeError;
	*outLen = f;
	return kCCSuccess;
}

/* Apple's own calls answer kCCUnimplemented */
CCCryptorStatus CCECCryptorWrapKey(CCECCryptorRef k, const void *in, size_t n, void *out, size_t *outLen, CCDigestAlg d) { return kCCUnimplemented; }
CCCryptorStatus CCECCryptorUnwrapKey(CCECCryptorRef k, const void *in, size_t n, void *out, size_t *outLen) { return kCCUnimplemented; }

/* out = a P + b G, as a public key of the same curve */
static CCECCryptorRef
ec_combine(size_t bits, const EC_POINT *P, const BIGNUM *a, const BIGNUM *b)
{
	CCECCryptorRef r = ec_new(bits, ccECKeyPublic);
	if (!r) return NULL;
	const EC_GROUP *g = EC_KEY_get0_group(r->k);
	EC_POINT *pt = EC_POINT_new(g);
	if (!pt || !EC_POINT_mul(g, pt, b, P, a, NULL) || !EC_KEY_set_public_key(r->k, pt)) { CCECCryptorRelease(r); r = NULL; }
	EC_POINT_free(pt);
	return r;
}

/* ---- twin diversification: entropy halves u, v, each (e mod (q - 1)) + 1; P' = u P + v G, d' = d u + v ---- */
size_t
CCECCryptorTwinDiversifyEntropySize(CCECCryptorRef k)
{
	return 2 * ((size_t)BN_num_bytes(EC_GROUP_get0_order(EC_KEY_get0_group(k->k))) + 8);
}

CCCryptorStatus
CCECCryptorTwinDiversifyKey(CCECKeyType type, CCECCryptorRef in, void *entropy, size_t len, CCECCryptorRef *out)
{
	if (type != ccECKeyPublic && type != ccECKeyPrivate) return kCCParamError;
	*out = NULL;
	if (len < CCECCryptorTwinDiversifyEntropySize(in) || (len & 1)) return kCCParamError;
	if (type == ccECKeyPrivate && in->type != ccECKeyPrivate) return kCCInvalidKey;
	const BIGNUM *q = EC_GROUP_get0_order(EC_KEY_get0_group(in->k));
	BN_CTX *c = BN_CTX_new();
	BIGNUM *q1 = BN_dup(q), *u = bn(entropy, len / 2), *v = bn((char *)entropy + len / 2, len / 2), *d = BN_new();
	CCECCryptorRef r = NULL;
	BN_sub_word(q1, 1);
	BN_mod(u, u, q1, c); BN_add_word(u, 1);
	BN_mod(v, v, q1, c); BN_add_word(v, 1);
	if (type == ccECKeyPublic)
		r = ec_combine(in->bits, EC_KEY_get0_public_key(in->k), u, v);
	else if (BN_mod_mul(d, EC_KEY_get0_private_key(in->k), u, q, c) && BN_mod_add(d, d, v, q, c)) {
		r = ec_combine(in->bits, NULL, NULL, d);
		if (r) { r->type = ccECKeyPrivate; EC_KEY_set_private_key(r->k, d); }
	}
	BN_free(q1); BN_free(u); BN_free(v); BN_clear_free(d); BN_CTX_free(c);
	if (!r) return kCCInvalidKey;
	*out = r;
	return kCCSuccess;
}

/* ---- blinding ---- */
CCBlindingKeysRef
CCECCryptorGenerateBlindingKeys(CCECCurveParams bits)
{
	CCECCryptorRef pub = NULL, k = NULL, kinv = NULL;
	CCBlindingKeysRef b = malloc(sizeof *b);
	if (!b || CCECCryptorGeneratePair(bits, &pub, &k)) goto fail;
	CCECCryptorRelease(pub);
	if (!(kinv = ec_new(bits, ccECKeyPrivate))) goto fail;
	BN_CTX *c = BN_CTX_new();
	BIGNUM *i = BN_mod_inverse(NULL, EC_KEY_get0_private_key(k->k), EC_GROUP_get0_order(EC_KEY_get0_group(k->k)), c);
	int ok = i && EC_KEY_set_private_key(kinv->k, i);
	BN_clear_free(i); BN_CTX_free(c);
	if (!ok) goto fail;
	*b = (CCBlindingKeys){ .curve_params = bits, .k = k, .kinv = kinv };
	return b;
fail:
	CCECCryptorRelease(k);
	CCECCryptorRelease(kinv);
	free(b);
	return NULL;
}

void
CCECCryptorBlindingKeysRelease(CCBlindingKeysRef b)
{
	if (b) { CCECCryptorRelease(b->k); CCECCryptorRelease(b->kinv); free(b); }
}
CCECCryptorRef CCECCryptorBlind(CCBlindingKeysRef b, CCECCryptorRef p)
{ return ec_combine(p->bits, EC_KEY_get0_public_key(p->k), EC_KEY_get0_private_key(b->k->k), NULL); }
CCECCryptorRef CCECCryptorUnblind(CCBlindingKeysRef b, CCECCryptorRef p)
{ return ec_combine(p->bits, EC_KEY_get0_public_key(p->k), EC_KEY_get0_private_key(b->kinv->k), NULL); }

/* ---- hash to curve: simplified SWU of the hash-to-curve drafts before RFC 9380, as macOS (26.7) answers:
 * prk = HKDF-Extract(dst, data || 00), u_j = HKDF-Expand(prk, "H2C" || j || 01, L) mod p, sign of y = parity of u,
 * P-384 with SHA-512. All three curves measured against Apple's. ---- */
CCECCryptorRef
CCECCryptorH2C(CCH2CParams params, size_t dstLen, const void *dst, size_t dataLen, const void *data)
{
	static const struct { size_t bits, L; int Z; } suite[] = { { 256, 48, -10 }, { 384, 72, -12 }, { 521, 96, -4 } };
	if (params > CCH2C_P521_SHA512 || !dstLen) return NULL;
	const EVP_MD *md = params == CCH2C_P256_SHA256 ? EVP_sha256() : EVP_sha512();
	size_t bits = suite[params].bits, L = suite[params].L, h = (size_t)EVP_MD_get_size(md);
	unsigned char prk[64], uni[192], *ikm = malloc(dataLen + 1);
	unsigned int n = 0;
	if (!ikm) return NULL;
	if (dataLen) memcpy(ikm, data, dataLen);
	ikm[dataLen] = 0;
	HMAC(md, dst, (int)dstLen, ikm, dataLen + 1, prk, &n);
	free(ikm);
	for (int j = 0; j < 2; j++) {
		unsigned char t[64 + 6], okm[96];
		size_t tl = 0;
		for (size_t off = 0, i = 1; off < L; off += h, i++) {	/* HKDF-Expand */
			memcpy(t + tl, (unsigned char[]){ 'H', '2', 'C', (unsigned char)j, 1, (unsigned char)i }, 6);
			HMAC(md, prk, (int)h, t, tl + 6, t, &n);
			tl = h;
			memcpy(okm + off, t, L - off < h ? L - off : h);
		}
		memcpy(uni + j * L, okm, L);
	}

	CCECCryptorRef r = ec_new(bits, ccECKeyPublic);
	if (!r) return NULL;
	const EC_GROUP *g = EC_KEY_get0_group(r->k);
	BN_CTX *c = BN_CTX_new();
	BN_CTX_start(c);
	BIGNUM *p = BN_CTX_get(c), *a = BN_CTX_get(c), *b = BN_CTX_get(c), *Z = BN_CTX_get(c), *u = BN_CTX_get(c), *tv = BN_CTX_get(c),
	    *x1 = BN_CTX_get(c), *gx = BN_CTX_get(c), *y = BN_CTX_get(c), *t = BN_CTX_get(c), *ex = BN_CTX_get(c), *zu = BN_CTX_get(c);
	EC_POINT *Q[2] = { EC_POINT_new(g), EC_POINT_new(g) };
	EC_GROUP_get_curve(g, p, a, b, c);
	BN_copy(Z, p); BN_sub_word(Z, (BN_ULONG)-suite[params].Z);
	for (int i = 0; i < 2; i++) {
		BN_bin2bn(uni + i * L, (int)L, u);
		BN_nnmod(u, u, p, c);
		BN_mod_sqr(zu, u, p, c); BN_mod_mul(zu, zu, Z, p, c);		/* Z u^2 */
		BN_mod_sqr(tv, zu, p, c); BN_mod_add(tv, tv, zu, p, c);	/* Z^2 u^4 + Z u^2 */
		if (BN_is_zero(tv)) {
			BN_mod_mul(t, Z, a, p, c);
			BN_mod_inverse(t, t, p, c);
			BN_mod_mul(x1, b, t, p, c);
		} else {
			BN_mod_inverse(t, tv, p, c); BN_add_word(t, 1);		/* 1 + 1/tv */
			BN_mod_inverse(ex, a, p, c);
			BN_mod_mul(x1, b, ex, p, c);
			BN_sub(x1, p, x1);
			BN_mod_mul(x1, x1, t, p, c);
		}
		for (int k = 0; k < 2; k++) {
			BN_mod_sqr(gx, x1, p, c); BN_mod_add(gx, gx, a, p, c); BN_mod_mul(gx, gx, x1, p, c); BN_mod_add(gx, gx, b, p, c);
			BN_copy(ex, p); BN_add_word(ex, 1); BN_rshift(ex, ex, 2);	/* p = 3 mod 4 */
			BN_mod_exp(y, gx, ex, p, c);
			BN_mod_sqr(t, y, p, c);
			if (!BN_cmp(t, gx)) break;
			BN_mod_mul(x1, x1, zu, p, c);
		}
		if (BN_is_odd(u) != BN_is_odd(y) && !BN_is_zero(y)) BN_sub(y, p, y);
		EC_POINT_set_affine_coordinates(g, Q[i], x1, y, c);
	}
	EC_POINT_add(g, Q[0], Q[0], Q[1], c);
	if (!EC_KEY_set_public_key(r->k, Q[0])) { CCECCryptorRelease(r); r = NULL; }
	EC_POINT_free(Q[0]); EC_POINT_free(Q[1]);
	BN_CTX_end(c); BN_CTX_free(c);
	return r;
}

/* ======== Diffie-Hellman (only the 1536 bit group of RFC 3526) ======== */
struct CCDHRef_s { DH *dh; };

CCDHRef
CCDHCreate(CCDHParameters which)
{
	if (which != kCCDHRFC3526Group5) return NULL;
	struct CCDHRef_s *r = malloc(sizeof *r);
	BIGNUM *g = BN_new();
	if (r && g && (r->dh = DH_new()) && BN_set_word(g, 2) && DH_set0_pqg(r->dh, BN_get_rfc3526_prime_1536(NULL), NULL, g)) return r;
	free(r);
	BN_free(g);
	return NULL;
}
void CCDHRelease(CCDHRef r) { if (r) { DH_free(r->dh); free(r); } }

int
CCDHGenerateKey(CCDHRef r, void *out, size_t *outLen)
{
	const BIGNUM *pub;
	if (!r || !out || !outLen) return kCCParamError;
	if (!DH_generate_key(r->dh)) return -1;
	DH_get0_key(r->dh, &pub, NULL);
	size_t n = (size_t)BN_num_bytes(pub);
	if (n > *outLen) { *outLen = n; return -1; }
	*outLen = (size_t)BN_bn2bin(pub, out);
	return 0;
}

int
CCDHComputeKey(unsigned char *key, size_t *keyLen, const void *peer, size_t peerLen, CCDHRef r)
{
	if (!key || !keyLen || !peer || !r) return kCCParamError;
	size_t need = (size_t)DH_size(r->dh);
	if (need > *keyLen) { *keyLen = need; return -1; }
	BIGNUM *y = bn(peer, peerLen);
	int codes = 0, n = -1;
	if (!y || !DH_check_pub_key(r->dh, y, &codes) || codes) { BN_free(y); *keyLen = need; return -2; }
	n = DH_compute_key(key, y, r->dh);	/* leading zeros removed */
	BN_free(y);
	if (n < 0) return -3;
	*keyLen = (size_t)n;
	return 0;
}

/* ======== big numbers: CCBigNumRef is a BIGNUM ======== */
#define B(x) ((BIGNUM *)(x))
static void set(CCStatus *s, CCStatus v) { if (s) *s = v; }

static CCBigNumRef
made(CCStatus *s, BIGNUM *b)
{
	set(s, b ? kCCSuccess : kCCMemoryFailure);
	return (CCBigNumRef)b;
}

CCBigNumRef CCCreateBigNum(CCStatus *s) { return made(s, BN_new()); }
CCStatus CCBigNumClear(CCBigNumRef n) { BN_clear(B(n)); return kCCSuccess; }
void CCBigNumFree(CCBigNumRef n) { BN_clear_free(B(n)); }
CCBigNumRef CCBigNumCopy(CCStatus *s, const CCBigNumRef n) { return made(s, BN_dup(B(n))); }
uint32_t CCBigNumBitCount(const CCBigNumRef n) { return (uint32_t)BN_num_bits(B(n)); }
uint32_t CCBigNumByteCount(const CCBigNumRef n) { return (uint32_t)BN_num_bytes(B(n)); }
uint32_t
CCBigNumZeroLSBCount(const CCBigNumRef n)
{
	uint32_t i = 0;
	if (BN_is_zero(B(n))) return 0;
	while (!BN_is_bit_set(B(n), (int)i)) i++;
	return i;
}
CCBigNumRef CCBigNumFromData(CCStatus *s, const void *p, size_t n) { return made(s, bn(p, n)); }
size_t CCBigNumToData(CCStatus *s, const CCBigNumRef n, void *to) { set(s, kCCSuccess); return (size_t)BN_bn2bin(B(n), to); }

CCBigNumRef
CCBigNumFromHexString(CCStatus *s, const char *in)
{
	BIGNUM *b = NULL;
	if (!BN_hex2bn(&b, in)) { BN_free(b); b = NULL; }
	return made(s, b);
}
CCBigNumRef
CCBigNumFromDecimalString(CCStatus *s, const char *in)
{
	BIGNUM *b = NULL;
	if (!BN_dec2bn(&b, in)) { BN_free(b); b = NULL; }
	return made(s, b);
}

/* the strings are the caller's, freed with free() */
static char *
own_string(CCStatus *s, char *t)
{
	char *r = t ? strdup(t) : NULL;
	OPENSSL_free(t);
	set(s, r ? kCCSuccess : kCCMemoryFailure);
	return r;
}
char *
CCBigNumToHexString(CCStatus *s, const CCBigNumRef n)
{
	char *h = BN_bn2hex(B(n));	/* pads to whole bytes; Apple's has no leading zero digit */
	if (h) { char *p = h + (*h == '-'); if (p[0] == '0' && p[1]) memmove(p, p + 1, strlen(p)); }
	return own_string(s, h);
}
char *CCBigNumToDecimalString(CCStatus *s, const CCBigNumRef n) { return own_string(s, BN_bn2dec(B(n))); }

int CCBigNumCompare(const CCBigNumRef a, const CCBigNumRef b) { return BN_cmp(B(a), B(b)); }
int
CCBigNumCompareI(const CCBigNumRef a, const uint32_t v)
{
	BIGNUM *b = BN_new();
	BN_set_word(b, v);
	int r = BN_cmp(B(a), b);
	BN_free(b);
	return r;
}
CCStatus CCBigNumSetNegative(CCBigNumRef n) { BN_set_negative(B(n), 1); return kCCSuccess; }
CCStatus CCBigNumSetI(CCBigNumRef n, uint64_t v) { return BN_set_word(B(n), v) ? kCCSuccess : kCCUnspecifiedError; }
uint32_t
CCBigNumGetI(CCStatus *s, const CCBigNumRef n)
{
	int ok = BN_num_bits(B(n)) <= 32;
	set(s, ok ? kCCSuccess : kCCOverflow);
	return ok ? (uint32_t)BN_get_word(B(n)) : 0;
}

static CCStatus done(int ok) { return ok ? kCCSuccess : kCCUnspecifiedError; }
#define WITH_CTX(expr) BN_CTX *c = BN_CTX_new(); int ok = c && (expr); BN_CTX_free(c); return done(ok)
#define WITH_WORD(v, call) BIGNUM *w = BN_new(); CCStatus r = w && BN_set_word(w, v) ? call : kCCMemoryFailure; BN_free(w); return r

CCStatus CCBigNumAdd(CCBigNumRef r, const CCBigNumRef a, const CCBigNumRef b) { return done(BN_add(B(r), B(a), B(b))); }
CCStatus CCBigNumSub(CCBigNumRef r, const CCBigNumRef a, const CCBigNumRef b) { return done(BN_sub(B(r), B(a), B(b))); }
CCStatus CCBigNumMul(CCBigNumRef r, const CCBigNumRef a, const CCBigNumRef b) { WITH_CTX(BN_mul(B(r), B(a), B(b), c)); }
CCStatus CCBigNumAddI(CCBigNumRef o, const CCBigNumRef a, const uint32_t v) { WITH_WORD(v, CCBigNumAdd(o, a, (CCBigNumRef)w)); }
CCStatus CCBigNumSubI(CCBigNumRef o, const CCBigNumRef a, const uint32_t v) { WITH_WORD(v, CCBigNumSub(o, a, (CCBigNumRef)w)); }
CCStatus CCBigNumMulI(CCBigNumRef o, const CCBigNumRef a, const uint32_t v) { WITH_WORD(v, CCBigNumMul(o, a, (CCBigNumRef)w)); }
CCStatus CCBigNumDiv(CCBigNumRef q, CCBigNumRef m, const CCBigNumRef a, const CCBigNumRef b) { WITH_CTX(BN_div(B(q), B(m), B(a), B(b), c)); }
CCStatus CCBigNumMod(CCBigNumRef r, CCBigNumRef a, CCBigNumRef m) { WITH_CTX(BN_nnmod(B(r), B(a), B(m), c)); }
CCStatus
CCBigNumModI(uint32_t *r, CCBigNumRef a, uint32_t m)
{
	BN_ULONG v = m ? BN_mod_word(B(a), m) : (BN_ULONG)-1;
	if (v == (BN_ULONG)-1) return kCCUnspecifiedError;
	*r = (uint32_t)v;
	return kCCSuccess;
}
CCStatus CCBigNumMulMod(CCBigNumRef r, const CCBigNumRef a, const CCBigNumRef b, const CCBigNumRef m) { WITH_CTX(BN_mod_mul(B(r), B(a), B(b), B(m), c)); }
CCStatus CCBigNumModExp(CCBigNumRef r, const CCBigNumRef a, const CCBigNumRef p, const CCBigNumRef m) { WITH_CTX(BN_mod_exp(B(r), B(a), B(p), B(m), c)); }
CCStatus CCBigNumLeftShift(CCBigNumRef r, const CCBigNumRef a, const uint32_t n) { return done(BN_lshift(B(r), B(a), (int)n)); }
CCStatus CCBigNumRightShift(CCBigNumRef r, const CCBigNumRef a, const uint32_t n) { return done(BN_rshift(B(r), B(a), (int)n)); }

CCBigNumRef
CCBigNumCreateRandom(CCStatus *s, int bits, int top, int bottom)
{
	(void)bits;	/* as Apple: `top` is the number of random bits, `bottom` the least number of significant ones */
	BIGNUM *b = BN_new();
	while (b && top > 0) {
		if (!BN_rand(b, top, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY)) { BN_free(b); b = NULL; break; }
		int low = 0;
		while (low < BN_num_bits(b) && !BN_is_bit_set(b, low)) low++;
		if (BN_num_bits(b) - low >= bottom || bottom > top) break;
	}
	return made(s, b);
}
bool CCBigNumIsPrime(CCStatus *s, const CCBigNumRef n) { set(s, kCCSuccess); return BN_check_prime(B(n), NULL, NULL) == 1; }
bool CCBigNumIsZero(CCStatus *s, const CCBigNumRef n) { set(s, kCCSuccess); return BN_is_zero(B(n)); }
bool CCBigNumIsNegative(CCStatus *s, const CCBigNumRef n) { set(s, kCCSuccess); return BN_is_negative(B(n)); }
