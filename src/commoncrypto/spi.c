/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libcommonCrypto: the SPI around digests and HMAC (MD2, the OIDs, HMAC contexts), the random calls, PBKDF2 calibration and the
 * key derivation functions of CommonKeyDerivationSPI.h.  The hashes of the KDFs are OpenSSL's.  Behaviour after CommonDigest.c,
 * CommonHMAC.c, CommonRandom.c, CommonKeyDerivation.c and CommonKeyDerivationSPI.c of Apple's CommonCrypto.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonDigestSPI.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonHMacSPI.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <CommonCrypto/CommonKeyDerivationSPI.h>
#include <CommonCrypto/CommonRandomSPI.h>
#include <CommonCrypto/CommonCryptorSPI.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/md2.h>
#include "pear_cc.h"

/* ---- MD2 (CC_MD2_CTX has the layout of OpenSSL's MD2_CTX) ---- */
_Static_assert(sizeof(MD2_CTX) <= sizeof(CC_MD2_CTX), "MD2 context");
#undef CC_MD2
int CC_MD2_Init(CC_MD2_CTX *c) { return MD2_Init((MD2_CTX *)c); }
int CC_MD2_Update(CC_MD2_CTX *c, const void *d, CC_LONG n) { return n ? MD2_Update((MD2_CTX *)c, d, n) : 1; }
int CC_MD2_Final(unsigned char *md, CC_MD2_CTX *c) { return MD2_Final(md, (MD2_CTX *)c); }
unsigned char *CC_MD2(const void *d, CC_LONG n, unsigned char *md) { return md ? MD2(d, n, md) : NULL; }

const EVP_MD *
pear_md(uint32_t alg)
{
	switch (alg) {
	case kCCDigestMD4: return EVP_md4();
	case kCCDigestMD5: return EVP_md5();
	case kCCDigestSHA1: return EVP_sha1();
	case kCCDigestSHA224: return EVP_sha224();
	case kCCDigestSHA256: return EVP_sha256();
	case kCCDigestSHA384: return EVP_sha384();
	case kCCDigestSHA512: return EVP_sha512();
	}
	return NULL;
}

/* ---- random ---- */
static const int random_default;
const CCRandomRef kCCRandomDefault = &random_default;
const CCRandomRef kCCRandomDevRandom = &random_default;

/* corecrypto's struct ccrng_state (xnu EXTERNAL_HEADERS/corecrypto/ccrng.h): one function pointer */
#include <corecrypto/ccrng.h>
static int rng_generate(struct ccrng_state *r, size_t n, void *out) { arc4random_buf(out, n); return 0; }
static struct ccrng_state rng = { rng_generate };
struct ccrng_state *ccDRBGGetRngState(void) { return &rng; }
struct ccrng_state *ccDevRandomGetRngState(void) { return &rng; }

CCRNGStatus
CCRandomUniform(uint64_t bound, uint64_t *out)
{
	if (!out) return kCCParamError;
	if (bound < 2) { *out = 0; return kCCSuccess; }
	uint64_t limit = -bound % bound, v;
	do arc4random_buf(&v, sizeof v); while (v < limit);
	*out = v % bound;
	return kCCSuccess;
}

/* ---- PBKDF2 calibration ---- */
unsigned
CCCalibratePBKDF(CCPBKDFAlgorithm algorithm, size_t passwordLen, size_t saltLen, CCPseudoRandomAlgorithm prf, size_t keyLen, uint32_t msec)
{
	enum { MEASURE = 100000, LEAST = 10000 };
	if (!keyLen || saltLen > 1024 || algorithm != kCCPBKDF2) return (unsigned)-1;
	if (!passwordLen) passwordLen = 1;
	char *pw = malloc(passwordLen);
	uint8_t *salt = calloc(1, saltLen ? saltLen : 1), *key = malloc(keyLen);
	unsigned r = (unsigned)-1;
	if (pw && salt && key) {
		struct timespec a, b;
		memset(pw, 'a', passwordLen);
		clock_gettime(CLOCK_MONOTONIC, &a);
		if (!CCKeyDerivationPBKDF(algorithm, pw, passwordLen, salt, saltLen, prf, MEASURE, key, keyLen)) {
			clock_gettime(CLOCK_MONOTONIC, &b);
			double ms = (b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6;
			double n = ms > 0 ? msec * (double)MEASURE / ms : LEAST;
			r = n < LEAST ? LEAST : n > 4e9 ? 4000000000u : (unsigned)n;
		}
	}
	free(pw); free(salt); free(key);
	return r;
}

/* ---- HMAC SPI: CCHmacContext on the heap, numbered by CCDigestAlgorithm ---- */
static int
hmac_number(CCDigestAlgorithm alg)
{
	switch (alg) {
	case kCCDigestSHA1: return kCCHmacAlgSHA1;
	case kCCDigestMD5: return kCCHmacAlgMD5;
	case kCCDigestSHA224: return kCCHmacAlgSHA224;
	case kCCDigestSHA256: return kCCHmacAlgSHA256;
	case kCCDigestSHA384: return kCCHmacAlgSHA384;
	case kCCDigestSHA512: return kCCHmacAlgSHA512;
	}
	return -1;
}

/* the context and, after it, the digest number */
struct hmac_ref { CCHmacContext c; CCDigestAlgorithm alg; };

CCHmacContextRef
CCHmacCreate(CCDigestAlg alg, const void *key, size_t keyLength)
{
	int h = hmac_number(alg);
	struct hmac_ref *r = h < 0 ? NULL : malloc(sizeof *r);
	if (!r) return NULL;
	CCHmacInit(&r->c, (CCHmacAlgorithm)h, key, keyLength);
	r->alg = alg;
	return &r->c;
}

CCHmacContextRef
CCHmacClone(CCHmacContextRef c)
{
	struct hmac_ref *r = malloc(sizeof *r);
	if (r) memcpy(r, c, sizeof *r);
	return r ? &r->c : NULL;
}

void CCHmacDestroy(CCHmacContextRef c) { if (c) { memset_s(c, sizeof(struct hmac_ref), 0, sizeof(struct hmac_ref)); free(c); } }
size_t CCHmacOutputSize(CCDigestAlg alg) { return CCDigestGetOutputSize(alg); }
size_t CCHmacOutputSizeFromRef(CCHmacContextRef c) { return CCDigestGetOutputSize(((struct hmac_ref *)c)->alg); }
void
CCHmacOneShot(CCDigestAlg alg, const void *key, size_t keyLength, const void *data, size_t n, void *out)
{
	int h = hmac_number(alg);
	if (h >= 0) CCHmac((CCHmacAlgorithm)h, key, keyLength, data, n, out);
}

/* ---- key derivation ---- */
struct CCKDFParameters {
	CCKDFAlgorithm algorithm;
	unsigned rounds;
	const void *a, *b;	/* salt or label or shared info; context */
	size_t an, bn;
};

static CCStatus
params_new(CCKDFParametersRef *out, CCKDFAlgorithm alg, unsigned rounds, const void *a, size_t an, const void *b, size_t bn)
{
	if ((!a && an) || (!b && bn)) return kCCParamError;
	struct CCKDFParameters *p = malloc(sizeof *p);
	if (!p) return kCCMemoryFailure;
	*p = (struct CCKDFParameters){ alg, rounds, a, b, an, bn };
	*out = p;
	return kCCSuccess;
}

CCStatus CCKDFParametersCreatePbkdf2(CCKDFParametersRef *p, unsigned rounds, const void *salt, size_t n)
{ return rounds ? params_new(p, kCCKDFAlgorithmPBKDF2_HMAC, rounds, salt, n, NULL, 0) : kCCParamError; }
CCStatus CCKDFParametersCreateCtrHmac(CCKDFParametersRef *p, const void *label, size_t ln, const void *ctx, size_t cn)
{ return params_new(p, kCCKDFAlgorithmCTR_HMAC, 0, label, ln, ctx, cn); }
CCStatus CCKDFParametersCreateCtrHmacFixed(CCKDFParametersRef *p, const void *ctx, size_t cn)
{ return params_new(p, kCCKDFAlgorithmCTR_HMAC_FIXED, 0, NULL, 0, ctx, cn); }
CCStatus CCKDFParametersCreateHkdf(CCKDFParametersRef *p, const void *salt, size_t sn, const void *ctx, size_t cn)
{ return params_new(p, kCCKDFAlgorithmHKDF, 0, salt, sn, ctx, cn); }
CCStatus CCKDFParametersCreateAnsiX963(CCKDFParametersRef *p, const void *info, size_t n)
{ return params_new(p, kCCKDFAlgorithmAnsiX963, 0, info, n, NULL, 0); }
void CCKDFParametersDestroy(CCKDFParametersRef p) { if (p) { memset_s(p, sizeof *p, 0, sizeof *p); free(p); } }

struct part { const void *p; size_t n; };

static int
mac(const EVP_MD *md, const void *key, size_t keylen, const struct part *part, int parts, unsigned char *out)
{
	HMAC_CTX *h = HMAC_CTX_new();
	int ok = h && HMAC_Init_ex(h, key ? key : "", (int)keylen, md, NULL);
	for (int i = 0; ok && i < parts; i++)
		if (part[i].n) ok = HMAC_Update(h, part[i].p, part[i].n);
	ok = ok && HMAC_Final(h, out, NULL);
	HMAC_CTX_free(h);
	return ok ? 0 : -1;
}

static void be32(unsigned char *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

/* HKDF expand (RFC 5869) */
static int
expand(const EVP_MD *md, const void *prk, size_t prklen, const void *info, size_t infolen, uint8_t *out, size_t n)
{
	size_t h = (size_t)EVP_MD_get_size(md), tn = 0;
	unsigned char t[64], i = 0;
	if (n > 255 * h) return -1;
	while (n) {
		i++;
		struct part p[] = { { t, tn }, { info, infolen }, { &i, 1 } };
		if (mac(md, prk, prklen, p, 3, t)) return -1;
		tn = h;
		size_t k = n < h ? n : h;
		memcpy(out, t, k);
		out += k; n -= k;
	}
	return 0;
}

CCStatus
CCDeriveKey(const CCKDFParametersRef p, CCDigestAlgorithm digest, const void *key, size_t keylen, void *out, size_t n)
{
	const EVP_MD *md = pear_md(digest);
	unsigned char t[64], c[4], l[4], zero = 0;
	uint8_t *o = out;
	int rv = 0;

	if (!md || !p || !out || !n || (!key && keylen)) return kCCParamError;
	if (p->algorithm != kCCKDFAlgorithmHKDF && (!key || !keylen)) return kCCParamError;
	size_t h = (size_t)EVP_MD_get_size(md);
	switch (p->algorithm) {
	case kCCKDFAlgorithmPBKDF2_HMAC:
		rv = !PKCS5_PBKDF2_HMAC(key, (int)keylen, p->a, (int)p->an, (int)p->rounds, md, (int)n, out);
		break;
	case kCCKDFAlgorithmHKDF: {
		struct part ikm = { key, keylen };
		rv = mac(md, p->a, p->an, &ikm, 1, t) || expand(md, t, h, p->b, p->bn, out, n);
		break;
	}
	case kCCKDFAlgorithmCTR_HMAC:		/* SP 800-108: [i] || label || 0 || context || [L] */
	case kCCKDFAlgorithmCTR_HMAC_FIXED:	/* [i] || fixed data */
	case kCCKDFAlgorithmAnsiX963:		/* Z || [i] || shared info */
		if (n > 0x1fffffff) return kCCParamError;
		be32(l, (uint32_t)n * 8);
		for (uint32_t i = 1; n && !rv; i++) {
			be32(c, i);
			if (p->algorithm == kCCKDFAlgorithmAnsiX963) {
				EVP_MD_CTX *x = EVP_MD_CTX_new();
				rv = !(x && EVP_DigestInit_ex(x, md, NULL) && EVP_DigestUpdate(x, key, keylen) && EVP_DigestUpdate(x, c, 4)
				    && EVP_DigestUpdate(x, p->a, p->an) && EVP_DigestFinal_ex(x, t, NULL));
				EVP_MD_CTX_free(x);
			} else if (p->algorithm == kCCKDFAlgorithmCTR_HMAC) {
				struct part q[] = { { c, 4 }, { p->a, p->an }, { &zero, 1 }, { p->b, p->bn }, { l, 4 } };
				rv = mac(md, key, keylen, q, 5, t);
			} else {
				struct part q[] = { { c, 4 }, { p->b, p->bn } };
				rv = mac(md, key, keylen, q, 2, t);
			}
			size_t k = n < h ? n : h;
			memcpy(o, t, k);
			o += k; n -= k;
		}
		break;
	default:
		return kCCUnimplemented;
	}
	memset_s(t, sizeof t, 0, sizeof t);
	return rv ? kCCParamError : kCCSuccess;
}

CCStatus
CCKeyDerivationHMac(CCKDFAlgorithm algorithm, CCDigestAlgorithm digest, unsigned rounds, const void *key, size_t keylen,
    const void *label, size_t labelLen, const void *context, size_t contextLen, const void *iv, size_t ivLen,
    const void *salt, size_t saltLen, void *out, size_t outLen)
{
	CCKDFParametersRef p = NULL;
	CCStatus rv = kCCUnimplemented;
	switch (algorithm) {
	case kCCKDFAlgorithmPBKDF2_HMAC: rv = CCKDFParametersCreatePbkdf2(&p, rounds, salt, saltLen); break;
	case kCCKDFAlgorithmCTR_HMAC: rv = CCKDFParametersCreateCtrHmac(&p, label, labelLen, context, contextLen); break;
	case kCCKDFAlgorithmCTR_HMAC_FIXED: rv = CCKDFParametersCreateCtrHmacFixed(&p, context, contextLen); break;
	case kCCKDFAlgorithmHKDF: rv = CCKDFParametersCreateHkdf(&p, salt, saltLen, context, contextLen); break;
	}
	if (rv) return rv;
	rv = CCDeriveKey(p, digest, key, keylen, out, outLen);
	CCKDFParametersDestroy(p);
	return rv;
}

CCStatus
CCHKDFExtract(const CCKDFParametersRef p, CCDigestAlgorithm digest, const void *key, size_t keylen, void *prk, size_t prkLen)
{
	const EVP_MD *md = pear_md(digest);
	if (!md || !p || !prk || prkLen != (size_t)EVP_MD_get_size(md) || (!key && keylen) || p->algorithm != kCCKDFAlgorithmHKDF) return kCCParamError;
	struct part ikm = { key, keylen };
	return mac(md, p->a, p->an, &ikm, 1, prk) ? kCCUnspecifiedError : kCCSuccess;
}

CCStatus
CCHKDFExpand(const CCKDFParametersRef p, CCDigestAlgorithm digest, const void *prk, size_t prkLen, void *out, size_t n)
{
	const EVP_MD *md = pear_md(digest);
	if (!md || !p || !out || !n || !prk || prkLen != (size_t)EVP_MD_get_size(md) || p->algorithm != kCCKDFAlgorithmHKDF) return kCCParamError;
	return expand(md, prk, prkLen, p->b, p->bn, out, n) ? kCCUnspecifiedError : kCCSuccess;
}
