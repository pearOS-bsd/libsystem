/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The digest, HMAC, PBKDF2 and random calls of libcommonCrypto, written from the public headers (CommonDigest.h, CommonHMAC.h,
 * CommonKeyDerivation.h, CommonRandom.h) and CommonDigestSPI.h of Apple's CommonCrypto.  Apple's CommonCrypto sits on corecrypto, whose licence
 * does not allow its use; the hashes here are FreeBSD's (dyld/upstream/freebsd-sha and upstream/freebsd-md).  The context structures have Apple's
 * size, so a program's CC_*_CTX holds FreeBSD's state.  MD2 here is OpenSSL's.  CCCryptor is in cryptor.c, RSA, EC, DH and big numbers in pk.c, the rest of the SPI in spi.c.  Not here: SHA-3, RIPEMD.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <crypto/sha1.h>
#include "sha224.h"
#include "sha256.h"
#include "sha384.h"
#include "sha512.h"
#include <sys/md4.h>
#include <sys/md5.h>

enum { kCCSuccess = 0, kCCParamError = -4300, kCCMemoryFailure = -4302, kCCUnimplemented = -4305 };
typedef uint32_t CC_LONG;

/* Apple's structure sizes (CommonDigest.h): FreeBSD's state has to fit */
_Static_assert(sizeof(MD4_CTX) <= 92 && sizeof(MD5_CTX) <= 92, "MD context");
_Static_assert(sizeof(SHA256_CTX) <= 104 && sizeof(SHA224_CTX) <= 104, "SHA256 context");
_Static_assert(sizeof(SHA512_CTX) <= 208 && sizeof(SHA384_CTX) <= 208, "SHA512 context");

#define CHUNK 0x40000000u	/* MD4/MD5 take an unsigned length */

/* FreeBSD's struct sha1_ctxt (104 bytes) does not fit CC_SHA1_CTX (96): kept there in Apple's size, unpacked for each call */
struct sha1_apple { uint32_t h[5], count[2], m[16], used; };
_Static_assert(sizeof(struct sha1_apple) == 96, "SHA1 context");
static void a1_load(struct sha1_ctxt *s, const struct sha1_apple *c)
{ memcpy(s->h.b32, c->h, 20); memcpy(s->c.b8, c->count, 8); memcpy(s->m.b8, c->m, 64); s->count = (uint8_t)c->used; }
static void a1_store(struct sha1_apple *c, const struct sha1_ctxt *s)
{ memcpy(c->h, s->h.b32, 20); memcpy(c->count, s->c.b8, 8); memcpy(c->m, s->m.b8, 64); c->used = s->count; }
static void a1_init(struct sha1_apple *c) { struct sha1_ctxt s; sha1_init(&s); a1_store(c, &s); }
static void a1_update(struct sha1_apple *c, const void *d, size_t n) { struct sha1_ctxt s; a1_load(&s, c); sha1_loop(&s, d, n); a1_store(c, &s); }
static void a1_final(struct sha1_apple *c, unsigned char *md) { struct sha1_ctxt s; a1_load(&s, c); sha1_result(&s, md); memset(c, 0, sizeof *c); }

/* CC_<name>_Init, _Update, _Final (each returns 1) and the one-shot CC_<name> (returns the digest pointer) */
#define DIGEST(name, ctx, size, init, upd, fin)                                            \
	int CC_##name##_Init(ctx *c) { init; return 1; }                                   \
	int CC_##name##_Update(ctx *c, const void *d, CC_LONG n) { if (n) upd; return 1; } \
	int CC_##name##_Final(unsigned char *md, ctx *c) { fin; return 1; }                \
	unsigned char *CC_##name(const void *d, CC_LONG n, unsigned char *md)              \
	{ ctx c; if (!md) return NULL; CC_##name##_Init(&c); CC_##name##_Update(&c, d, n); CC_##name##_Final(md, &c); return md; }

DIGEST(MD4, MD4_CTX, 16, MD4Init(c), MD4Update(c, d, n), MD4Final(md, c))
DIGEST(MD5, MD5_CTX, 16, MD5Init(c), MD5Update(c, d, n), MD5Final(md, c))
DIGEST(SHA1, struct sha1_apple, 20, a1_init(c), a1_update(c, d, n), a1_final(c, md))
DIGEST(SHA224, SHA224_CTX, 28, SHA224_Init(c), SHA224_Update(c, d, n), SHA224_Final(md, c))
DIGEST(SHA256, SHA256_CTX, 32, SHA256_Init(c), SHA256_Update(c, d, n), SHA256_Final(md, c))
DIGEST(SHA384, SHA384_CTX, 48, SHA384_Init(c), SHA384_Update(c, d, n), SHA384_Final(md, c))
DIGEST(SHA512, SHA512_CTX, 64, SHA512_Init(c), SHA512_Update(c, d, n), SHA512_Final(md, c))

/* CCDigest*: the algorithm numbers of CommonDigestSPI.h */
union state { unsigned char md2[96], rmd[96]; MD4_CTX md4; MD5_CTX md5; struct sha1_ctxt s1; SHA224_CTX s224; SHA256_CTX s256; SHA384_CTX s384; SHA512_CTX s512; };
struct alg {
	uint32_t id;
	size_t out, block;
	void (*init)(union state *);
	void (*update)(union state *, const void *, size_t);
	void (*final)(union state *, unsigned char *);
};

#define STEPS(n, member, init, upd, fin)                                                       \
	static void n##_i(union state *s) { init((void *)&s->member); }                                \
	static void n##_u(union state *s, const void *d, size_t len)                           \
	{ const char *p = d; while (len) { unsigned k = len > CHUNK ? CHUNK : (unsigned)len; upd(&s->member, (const void *)p, k); p += k; len -= k; } } \
	static void n##_f(union state *s, unsigned char *md) { fin; }

STEPS(md4, md4, MD4Init, MD4Update, MD4Final(md, &s->md4))
STEPS(md5, md5, MD5Init, MD5Update, MD5Final(md, &s->md5))
STEPS(s1, s1, sha1_init, sha1_loop, sha1_result(&s->s1, md))
STEPS(s224, s224, SHA224_Init, SHA224_Update, SHA224_Final(md, &s->s224))
STEPS(s256, s256, SHA256_Init, SHA256_Update, SHA256_Final(md, &s->s256))
STEPS(s384, s384, SHA384_Init, SHA384_Update, SHA384_Final(md, &s->s384))
STEPS(s512, s512, SHA512_Init, SHA512_Update, SHA512_Final(md, &s->s512))

extern int MD2_Init(void *), MD2_Update(void *, const unsigned char *, size_t), MD2_Final(unsigned char *, void *);	/* OpenSSL */
STEPS(md2, md2, MD2_Init, MD2_Update, MD2_Final(md, &s->md2))
extern int RIPEMD160_Init(void *), RIPEMD160_Update(void *, const void *, size_t), RIPEMD160_Final(unsigned char *, void *);
STEPS(rmd, rmd, RIPEMD160_Init, RIPEMD160_Update, RIPEMD160_Final(md, &s->rmd))

static const struct alg algs[] = {
	{ 1, 16, 16, md2_i, md2_u, md2_f },
	{ 2, 16, 64, md4_i, md4_u, md4_f }, { 3, 16, 64, md5_i, md5_u, md5_f }, { 5, 20, 64, rmd_i, rmd_u, rmd_f },
	{ 8, 20, 64, s1_i, s1_u, s1_f },
	{ 9, 28, 64, s224_i, s224_u, s224_f }, { 10, 32, 64, s256_i, s256_u, s256_f },
	{ 11, 48, 128, s384_i, s384_u, s384_f }, { 12, 64, 128, s512_i, s512_u, s512_f },
};

static const struct alg *
find(uint32_t id)
{
	for (size_t i = 0; i < sizeof algs / sizeof *algs; i++)
		if (algs[i].id == id) return &algs[i];
	return NULL;
}

struct digest { const struct alg *a; union state s; };
#define CC_DIGEST_CTX_SIZE 1032	/* sizeof(CCDigestCtx) of the SPI: callers put one on their stack */
_Static_assert(sizeof(struct digest) <= CC_DIGEST_CTX_SIZE, "CCDigestCtx");

int CCDigestInit(uint32_t alg, struct digest *c)
{
	if (!alg || !c) return kCCParamError;
	if (!(c->a = find(alg))) return kCCUnimplemented;
	c->a->init(&c->s);
	return kCCSuccess;
}
int CCDigestUpdate(struct digest *c, const void *d, size_t n)
{
	if (!c || (n && !d)) return kCCParamError;
	if (!c->a) return kCCUnimplemented;
	c->a->update(&c->s, d, n);
	return kCCSuccess;
}
int CCDigestFinal(struct digest *c, unsigned char *out)
{
	if (!c || !out) return kCCParamError;
	if (!c->a) return kCCUnimplemented;
	c->a->final(&c->s, out);
	return kCCSuccess;
}
int CCDigest(uint32_t alg, const unsigned char *d, size_t n, unsigned char *out)
{
	struct digest c;
	if (!find(alg)) return kCCUnimplemented;
	if (!out || (n && !d)) return kCCParamError;
	CCDigestInit(alg, &c);
	CCDigestUpdate(&c, d, n);
	return CCDigestFinal(&c, out);
}
struct digest *CCDigestCreate(uint32_t alg)
{
	struct digest *c = malloc(CC_DIGEST_CTX_SIZE);
	if (c && CCDigestInit(alg, c)) { free(c); return NULL; }
	return c;
}
void CCDigestDestroy(struct digest *c)
{
	if (c) { memset_s(c, CC_DIGEST_CTX_SIZE, 0, CC_DIGEST_CTX_SIZE); free(c); }
}
void CCDigestReset(struct digest *c) { if (c && c->a) c->a->init(&c->s); }
size_t CCDigestGetBlockSize(uint32_t alg) { const struct alg *a = find(alg); return a ? a->block : 0; }
size_t CCDigestGetOutputSize(uint32_t alg) { const struct alg *a = find(alg); return a ? a->out : 0; }
size_t CCDigestGetBlockSizeFromRef(struct digest *c) { return c && c->a ? c->a->block : 0; }
size_t CCDigestGetOutputSizeFromRef(struct digest *c) { return c && c->a ? c->a->out : 0; }
size_t CCDigestBlockSize(struct digest *c) { return CCDigestGetBlockSizeFromRef(c); }
size_t CCDigestOutputSize(struct digest *c) { return CCDigestGetOutputSizeFromRef(c); }

/* HMAC (RFC 2104); CCHmacContext is 384 bytes (uint32_t ctx[96]) */
struct hmac { const struct alg *a; union state s; unsigned char opad[128]; };
_Static_assert(sizeof(struct hmac) <= 384, "CCHmacContext");

/* kCCHmacAlgSHA1, MD5, SHA256, SHA384, SHA512, SHA224 */
static const struct alg *
hmac_alg(uint32_t h)
{
	static const uint32_t ids[] = { 8, 3, 10, 11, 12, 9 };
	return h < 6 ? find(ids[h]) : NULL;
}

static void
hmac_start(struct hmac *h, const struct alg *a, const void *key, size_t keylen)
{
	unsigned char k[128] = { 0 }, ipad[128];
	h->a = a;
	if (!a) return;
	if (keylen > a->block) { a->init(&h->s); a->update(&h->s, key, keylen); a->final(&h->s, k); }
	else if (keylen) memcpy(k, key, keylen);
	for (size_t i = 0; i < a->block; i++) { ipad[i] = k[i] ^ 0x36; h->opad[i] = k[i] ^ 0x5c; }
	a->init(&h->s);
	a->update(&h->s, ipad, a->block);
}

void CCHmacInit(struct hmac *h, uint32_t alg, const void *key, size_t keylen) { hmac_start(h, hmac_alg(alg), key, keylen); }
void CCHmacUpdate(struct hmac *h, const void *d, size_t n) { if (h->a && n) h->a->update(&h->s, d, n); }
void CCHmacFinal(struct hmac *h, void *out)
{
	unsigned char in[64];
	if (!h->a) return;
	h->a->final(&h->s, in);
	h->a->init(&h->s);
	h->a->update(&h->s, h->opad, h->a->block);
	h->a->update(&h->s, in, h->a->out);
	h->a->final(&h->s, out);
}
void CCHmac(uint32_t alg, const void *key, size_t keylen, const void *d, size_t n, void *out)
{
	struct hmac h;
	CCHmacInit(&h, alg, key, keylen);
	CCHmacUpdate(&h, d, n);
	CCHmacFinal(&h, out);
}

/* PBKDF2 (RFC 8018); kCCPBKDF2 = 2, kCCPRFHmacAlgSHA1 = 1, SHA224, SHA256, SHA384, SHA512 = 5 */
int CCKeyDerivationPBKDF(uint32_t algorithm, const char *password, size_t plen, const uint8_t *salt, size_t slen, uint32_t prf,
    unsigned rounds, uint8_t *key, size_t keylen)
{
	static const uint32_t ids[] = { 0, 8, 9, 10, 11, 12 };
	const struct alg *a = prf && prf < 6 ? find(ids[prf]) : NULL;
	struct hmac base, h;
	unsigned char u[64], t[64];

	if (algorithm != 2 || !a || !rounds || !key || !keylen || (slen && !salt) || (plen && !password)) return kCCParamError;
	hmac_start(&base, a, password, plen);
	for (uint32_t block = 1; keylen; block++) {
		unsigned char be[4] = { block >> 24, block >> 16, block >> 8, block };
		h = base; CCHmacUpdate(&h, salt, slen); CCHmacUpdate(&h, be, 4); CCHmacFinal(&h, u);
		memcpy(t, u, a->out);
		for (unsigned r = 1; r < rounds; r++) {
			h = base; CCHmacUpdate(&h, u, a->out); CCHmacFinal(&h, u);
			for (size_t i = 0; i < a->out; i++) t[i] ^= u[i];
		}
		size_t n = keylen < a->out ? keylen : a->out;
		memcpy(key, t, n);
		key += n; keylen -= n;
	}
	return kCCSuccess;
}

int CCRandomGenerateBytes(void *bytes, size_t count)
{
	if (!bytes && count) return kCCParamError;
	arc4random_buf(bytes, count);
	return kCCSuccess;
}
int CCRandomCopyBytes(void *rnd, void *bytes, size_t count) { (void)rnd; return CCRandomGenerateBytes(bytes, count); }

/* the DER object identifiers, tag and length included, as corecrypto keeps them */
static const struct { uint32_t id; unsigned char oid[11]; } oids[] = {
	{ 1, { 6, 8, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 2 } },
	{ 2, { 6, 8, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 4 } },
	{ 3, { 6, 8, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 5 } },
	{ 5, { 6, 5, 0x2b, 0x24, 3, 2, 1 } },
	{ 8, { 0 } },	/* SHA-1: empty, as Apple's answers */
	{ 9, { 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 4 } },
	{ 10, { 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1 } },
	{ 11, { 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2 } },
	{ 12, { 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3 } },
};
const unsigned char *
CCDigestOID(struct digest *c)
{
	for (size_t i = 0; c && c->a && i < sizeof oids / sizeof *oids; i++)
		if (oids[i].id == c->a->id) return oids[i].oid;
	return NULL;
}
static size_t oid_len(const unsigned char *o) { return o[0] ? (size_t)o[1] + 2 : 0; }
size_t CCDigestOIDLen(struct digest *c) { const unsigned char *o = CCDigestOID(c); return o ? oid_len(o) : 0; }
struct digest *
CCDigestCreateByOID(const unsigned char *oid, size_t n)
{
	for (size_t i = 0; oid && i < sizeof oids / sizeof *oids; i++)
		if (n == oid_len(oids[i].oid) && !memcmp(oid, oids[i].oid, n)) return CCDigestCreate(oids[i].id);
	return NULL;
}
