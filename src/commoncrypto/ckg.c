/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Collaborative key generation (CCCKG, CCCKG2) over OpenSSL.  The CommonCrypto layer (argument checks, error numbers) follows Apple's
 * published lib/CommonCollabKeyGen.c; the protocols live in corecrypto (ccckg, ccckg2), which is not published, and are written here
 * from the behaviour of the macOS 26.7.2 library.  test/ckg_test.c runs each role against Apple's.
 *
 * Owner and contributor agree on an EC key d, P = dG (only the owner learns d) and on a symmetric key SK.  Numbers are big-endian,
 * scalars have the length of the group order, points are X9.63 uncompressed.  H is the digest.
 *
 * Version 1 (contributor s, r; owner d_o, r_o):
 *   commitment = H(s || r)                 r: one digest length of random bytes
 *   share      = d_o G || r_o
 *   opening    = s || r
 *   P = d_o G + s G, d = d_o + s, SK = X9.63 KDF(Z = x(P), info = r || r_o)
 *
 * Version 2 (P-224, SHA-256; contributor s, x; owner d_o, y):
 *   commitment = H(s || xG)
 *   share      = d_o G || yG
 *   opening    = s || xG
 *   P and d as above, SK = X9.63 KDF(Z = x(P), info = x y G)
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <CommonCrypto/CommonCryptoError.h>
#include <CommonCrypto/CommonDigestSPI.h>
#include <CommonCrypto/CommonECCryptor.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include "pear_cc.h"

typedef int32_t CCStatus;
enum { E_PARAM = -4300, E_MEMORY = -4301, E_DECODE = -4304, E_UNSPECIFIED = -4308, E_SEQUENCE = -4309 };
enum { MD = 64, FIELD = 66, POINT = 2 * FIELD + 1 };	/* the largest digest, P-521 field element and point */
enum { FRESH, COMMITTED, SHARED, DONE };

typedef struct pear_ckg {
	int version, state;
	size_t bits, pb, qb, hb;	/* curve, bytes of a field element, of a scalar, of a digest */
	const EVP_MD *md;
	EC_GROUP *g;
	BN_CTX *bn;
	BIGNUM *k;			/* contributor: s; owner: d_o */
	BIGNUM *eph;			/* version 2: x or y */
	uint8_t r[MD];			/* version 1: the contributor's r, or the owner's r_o */
	uint8_t com[MD];		/* owner: the commitment */
	uint8_t x[POINT];		/* version 2 contributor: xG */
} ckg;

/* the four opaque types of the API are all the context above */
typedef ckg *CCCollabKeyGenContributorRef, *CCCollabKeyGenOwnerRef, *CCCKG2ContributorRef, *CCCKG2OwnerRef;
typedef const struct pear_ckg_params { int version; size_t bits; uint32_t alg; } *CCCKG2Params;

static size_t point_len(const ckg *c) { return 2 * c->pb + 1; }

static void
ckg_free(ckg *c)
{
	if (!c) return;
	EC_GROUP_free(c->g);
	BN_CTX_free(c->bn);
	BN_clear_free(c->k);
	BN_clear_free(c->eph);
	OPENSSL_cleanse(c, sizeof *c);
	free(c);
}

static CCStatus
ckg_new(int version, size_t bits, uint32_t alg, ckg **out)
{
	int nid = bits == 192 ? NID_X9_62_prime192v1 : bits == 224 ? NID_secp224r1 : bits == 256 ? NID_X9_62_prime256v1
	    : bits == 384 ? NID_secp384r1 : bits == 521 ? NID_secp521r1 : 0;
	const EVP_MD *md = pear_md(alg);
	if (!nid || !md) return E_PARAM;
	ckg *c = calloc(1, sizeof *c);
	if (!c) return E_MEMORY;
	c->version = version;
	c->bits = bits;
	c->md = md;
	c->hb = (size_t)EVP_MD_size(md);
	c->g = EC_GROUP_new_by_curve_name(nid);
	c->bn = BN_CTX_new();
	c->k = BN_new();
	c->eph = BN_new();
	if (!c->g || !c->bn || !c->k || !c->eph) { ckg_free(c); return E_MEMORY; }
	c->pb = (bits + 7) / 8;
	c->qb = (size_t)(EC_GROUP_order_bits(c->g) + 7) / 8;
	*out = c;
	return kCCSuccess;
}

/* a scalar in [1, q-1] */
static int
scalar(ckg *c, BIGNUM *k)
{
	do {
		if (!BN_priv_rand_range(k, EC_GROUP_get0_order(c->g))) return 0;
	} while (BN_is_zero(k));
	return 1;
}

/* out = k * p (p == NULL: the generator) as X9.63 bytes */
static int
mul(ckg *c, const EC_POINT *p, const BIGNUM *k, uint8_t *out)
{
	EC_POINT *r = EC_POINT_new(c->g);
	int ok = r && EC_POINT_mul(c->g, r, p ? NULL : k, p, p ? k : NULL, c->bn)
	    && EC_POINT_point2oct(c->g, r, POINT_CONVERSION_UNCOMPRESSED, out, point_len(c), c->bn) == point_len(c);
	EC_POINT_free(r);
	return ok;
}

static EC_POINT *
point(ckg *c, const uint8_t *in)
{
	EC_POINT *p = in[0] == 4 ? EC_POINT_new(c->g) : NULL;
	if (p && !EC_POINT_oct2point(c->g, p, in, point_len(c), c->bn)) { EC_POINT_free(p); p = NULL; }
	return p;
}

/* H(a || b) */
static int
hash(const ckg *c, const void *a, size_t an, const void *b, size_t bn, uint8_t *out)
{
	EVP_MD_CTX *m = EVP_MD_CTX_new();
	int ok = m && EVP_DigestInit_ex(m, c->md, NULL) && EVP_DigestUpdate(m, a, an) && EVP_DigestUpdate(m, b, bn)
	    && EVP_DigestFinal_ex(m, out, NULL);
	EVP_MD_CTX_free(m);
	return ok;
}

/* ANSI X9.63 KDF */
static int
kdf(const ckg *c, const uint8_t *z, size_t zn, const uint8_t *info, size_t in, void *out, size_t n)
{
	uint8_t block[MD], *o = out;
	EVP_MD_CTX *m = EVP_MD_CTX_new();
	int ok = m != NULL;
	for (uint32_t i = 1; ok && n; i++) {
		uint8_t ctr[4] = { (uint8_t)(i >> 24), (uint8_t)(i >> 16), (uint8_t)(i >> 8), (uint8_t)i };
		ok = EVP_DigestInit_ex(m, c->md, NULL) && EVP_DigestUpdate(m, z, zn) && EVP_DigestUpdate(m, ctr, 4)
		    && EVP_DigestUpdate(m, info, in) && EVP_DigestFinal_ex(m, block, NULL);
		size_t l = n < c->hb ? n : c->hb;
		if (ok) memcpy(o, block, l);
		o += l;
		n -= l;
	}
	EVP_MD_CTX_free(m);
	OPENSSL_cleanse(block, sizeof block);
	return ok;
}

/* the CCECCryptor of P (and d for the owner) */
static CCStatus
cryptor(const ckg *c, const uint8_t *p, const BIGNUM *d, CCECCryptorRef *key)
{
	uint8_t b[POINT + FIELD];
	size_t n = point_len(c);
	memcpy(b, p, n);
	if (d) {
		if (BN_bn2binpad(d, b + n, (int)c->pb) < 0) return E_UNSPECIFIED;
		n += c->pb;
	}
	CCStatus e = CCECCryptorImportKey(kCCImportKeyBinary, b, n, d ? ccECKeyPrivate : ccECKeyPublic, key);
	OPENSSL_cleanse(b, sizeof b);
	return e;
}

/* sizes: s: the commitment, share and opening of this version */
static size_t share_len(const ckg *c) { return c->version == 1 ? point_len(c) + c->hb : 2 * point_len(c); }
static size_t opening_len(const ckg *c) { return c->qb + (c->version == 1 ? c->hb : point_len(c)); }

static CCStatus
commit(ckg *c, void *commitment, size_t len)
{
	uint8_t s[FIELD];
	if (c->state != FRESH) return E_SEQUENCE;
	if (len != c->hb) return E_PARAM;
	if (!scalar(c, c->k) || BN_bn2binpad(c->k, s, (int)c->qb) < 0) return E_UNSPECIFIED;
	if (c->version == 1) {
		if (RAND_bytes(c->r, (int)c->hb) != 1 || !hash(c, s, c->qb, c->r, c->hb, commitment)) return E_UNSPECIFIED;
	} else if (!scalar(c, c->eph) || !mul(c, NULL, c->eph, c->x) || !hash(c, s, c->qb, c->x, point_len(c), commitment))
		return E_UNSPECIFIED;
	c->state = COMMITTED;
	return kCCSuccess;
}

static CCStatus
generate_share(ckg *c, const void *commitment, size_t clen, void *share, size_t slen)
{
	uint8_t *o = share;
	if (c->state != FRESH) return E_SEQUENCE;
	if (clen != c->hb || slen != share_len(c)) return E_PARAM;
	memcpy(c->com, commitment, c->hb);
	if (!scalar(c, c->k) || !mul(c, NULL, c->k, o)) return E_UNSPECIFIED;
	if (c->version == 1) {
		if (RAND_bytes(c->r, (int)c->hb) != 1) return E_UNSPECIFIED;
		memcpy(o + point_len(c), c->r, c->hb);
	} else if (!scalar(c, c->eph) || !mul(c, NULL, c->eph, o + point_len(c)))
		return E_UNSPECIFIED;
	c->state = SHARED;
	return kCCSuccess;
}

/* SK from P; contributor's r and owner's r_o (version 1), or the other side's ephemeral point (version 2) */
static int
derive(ckg *c, const uint8_t *p, const uint8_t *rc, const uint8_t *ro, const uint8_t *other, void *sk, size_t n)
{
	uint8_t info[POINT > 2 * MD ? POINT : 2 * MD];
	size_t l;
	if (c->version == 1) {
		memcpy(info, rc, c->hb);
		memcpy(info + c->hb, ro, c->hb);
		l = 2 * c->hb;
	} else {
		EC_POINT *q = point(c, other);
		int ok = q && mul(c, q, c->eph, info);
		EC_POINT_free(q);
		if (!ok) return 0;
		l = point_len(c);
	}
	int ok = kdf(c, p + 1, c->pb, info, l, sk, n);
	OPENSSL_cleanse(info, sizeof info);
	return ok;
}

static CCStatus
contributor_finish(ckg *c, const void *share, size_t slen, void *opening, size_t olen, void *sk, size_t sklen, CCECCryptorRef *key)
{
	const uint8_t *in = share;
	uint8_t *o = opening, p[POINT], s[FIELD];
	if (c->state != COMMITTED) return E_SEQUENCE;
	if (slen != share_len(c) || olen != opening_len(c) || in[0] != 4) return E_PARAM;
	EC_POINT *q = point(c, in), *r = EC_POINT_new(c->g);
	/* P = d_o G + s G */
	if (!q) { EC_POINT_free(r); return E_PARAM; }	/* not a point of the curve */
	int ok = r && EC_POINT_mul(c->g, r, c->k, NULL, NULL, c->bn) && EC_POINT_add(c->g, r, r, q, c->bn)
	    && EC_POINT_point2oct(c->g, r, POINT_CONVERSION_UNCOMPRESSED, p, point_len(c), c->bn) == point_len(c);
	EC_POINT_free(q);
	EC_POINT_free(r);
	if (!ok || !derive(c, p, c->r, in + point_len(c), in + point_len(c), sk, sklen) || BN_bn2binpad(c->k, s, (int)c->qb) < 0)
		return E_UNSPECIFIED;
	memcpy(o, s, c->qb);
	if (c->version == 1) memcpy(o + c->qb, c->r, c->hb);
	else memcpy(o + c->qb, c->x, point_len(c));
	c->state = DONE;
	return cryptor(c, p, NULL, key);
}

static CCStatus
owner_finish(ckg *c, const void *opening, size_t olen, void *sk, size_t sklen, CCECCryptorRef *key)
{
	const uint8_t *o = opening;
	uint8_t h[MD], p[POINT];
	if (c->state != SHARED) return E_SEQUENCE;
	if (olen != opening_len(c)) return E_PARAM;
	if (!hash(c, o, olen, o, 0, h)) return E_UNSPECIFIED;
	if (CRYPTO_memcmp(h, c->com, c->hb)) return E_DECODE;
	BIGNUM *s = BN_bin2bn(o, (int)c->qb, NULL), *d = BN_new();
	CCStatus e = E_UNSPECIFIED;
	if (s && d) {
		if (BN_is_zero(s) || BN_cmp(s, EC_GROUP_get0_order(c->g)) >= 0) e = E_PARAM;
		else if (BN_mod_add(d, s, c->k, EC_GROUP_get0_order(c->g), c->bn) && mul(c, NULL, d, p)
		    && derive(c, p, o + c->qb, c->r, o + c->qb, sk, sklen)) {
			c->state = DONE;
			e = cryptor(c, p, d, key);
		}
	}
	BN_free(s);
	BN_clear_free(d);
	return e;
}

/* ======== the API ======== */

static int
size_of(size_t bits, uint32_t alg, int what)
{
	ckg *c;
	if (ckg_new(1, bits, alg, &c)) return E_PARAM;
	size_t n = what == 0 ? c->hb : what == 1 ? share_len(c) : opening_len(c);
	ckg_free(c);
	return (int)n;
}

int CCCKGGetCommitmentSize(size_t bits, uint32_t alg) { return size_of(bits, alg, 0); }
int CCCKGGetShareSize(size_t bits, uint32_t alg) { return size_of(bits, alg, 1); }
int CCCKGGetOpeningSize(size_t bits, uint32_t alg) { return size_of(bits, alg, 2); }

CCStatus CCCKGContributorCreate(size_t bits, uint32_t alg, CCCollabKeyGenContributorRef *out) { return out ? ckg_new(1, bits, alg, out) : E_PARAM; }
CCStatus CCCKGOwnerCreate(size_t bits, uint32_t alg, CCCollabKeyGenOwnerRef *out) { return out ? ckg_new(1, bits, alg, out) : E_PARAM; }
void CCCKGContributorDestroy(CCCollabKeyGenContributorRef c) { ckg_free(c); }
void CCCKGOwnerDestroy(CCCollabKeyGenOwnerRef c) { ckg_free(c); }

CCStatus
CCCKGContributorCommit(CCCollabKeyGenContributorRef c, void *commitment, size_t len)
{
	return c && commitment ? commit(c, commitment, len) : E_PARAM;
}

CCStatus
CCCKGOwnerGenerateShare(CCCollabKeyGenOwnerRef c, const void *commitment, size_t clen, void *share, size_t slen)
{
	return c && commitment && share ? generate_share(c, commitment, clen, share, slen) : E_PARAM;
}

CCStatus
CCCKGContributorFinish(CCCollabKeyGenContributorRef c, const void *share, size_t slen, void *opening, size_t olen, void *sk, size_t sklen,
    CCECCryptorRef *key)
{
	return c && share && opening && sk && key ? contributor_finish(c, share, slen, opening, olen, sk, sklen, key) : E_PARAM;
}

CCStatus
CCCKGOwnerFinish(CCCollabKeyGenOwnerRef c, const void *opening, size_t olen, void *sk, size_t sklen, CCECCryptorRef *key)
{
	return c && opening && sk && key ? owner_finish(c, opening, olen, sk, sklen, key) : E_PARAM;
}

CCCKG2Params
CCCKG2ParamsP224Sha256Version2(void)
{
	static const struct pear_ckg_params p = { 2, 224, kCCDigestSHA256 };
	return &p;
}

static int
size2(CCCKG2Params p, int what)
{
	size_t pb = (p->bits + 7) / 8, point = 2 * pb + 1;	/* the order of P-224 is as long as the field */
	return (int)(what == 0 ? 32 : what == 1 ? 2 * point : pb + point);
}

int CCCKG2GetCommitmentSize(CCCKG2Params p) { return size2(p, 0); }
int CCCKG2GetShareSize(CCCKG2Params p) { return size2(p, 1); }
int CCCKG2GetOpeningSize(CCCKG2Params p) { return size2(p, 2); }

CCStatus CCCKG2ContributorCreate(CCCKG2Params p, CCCKG2ContributorRef *out) { return out ? ckg_new(p->version, p->bits, p->alg, out) : E_PARAM; }
CCStatus CCCKG2OwnerCreate(CCCKG2Params p, CCCKG2OwnerRef *out) { return out ? ckg_new(p->version, p->bits, p->alg, out) : E_PARAM; }
void CCCKG2ContributorDestroy(CCCKG2ContributorRef c) { ckg_free(c); }
void CCCKG2OwnerDestroy(CCCKG2OwnerRef c) { ckg_free(c); }

CCStatus
CCCKG2ContributorCommit(CCCKG2ContributorRef c, void *commitment, size_t len)
{
	return c && commitment ? commit(c, commitment, len) : E_PARAM;
}

CCStatus
CCCKG2OwnerGenerateShare(CCCKG2OwnerRef c, const void *commitment, size_t clen, void *share, size_t slen)
{
	return c && commitment && share ? generate_share(c, commitment, clen, share, slen) : E_PARAM;
}

CCStatus
CCCKG2ContributorFinish(CCCKG2ContributorRef c, const void *share, size_t slen, void *opening, size_t olen, void *sk, size_t sklen,
    CCECCryptorRef *key)
{
	return c && share && opening && sk && key ? contributor_finish(c, share, slen, opening, olen, sk, sklen, key) : E_PARAM;
}

CCStatus
CCCKG2OwnerFinish(CCCKG2OwnerRef c, const void *opening, size_t olen, void *sk, size_t sklen, CCECCryptorRef *key)
{
	return c && opening && sk && key ? owner_finish(c, opening, olen, sk, sklen, key) : E_PARAM;
}
