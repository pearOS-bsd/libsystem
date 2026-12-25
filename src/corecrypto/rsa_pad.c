/* SPDX-License-Identifier: BSD-2-Clause */
/* The paddings of PKCS #1 (RFC 8017): v1.5 signatures and encryption, PSS, OAEP, and the signature checks built on them. */
#include <stdlib.h>
#include "rsa.h"

#define ERR_DECRYPT (-27)
#define ERR_SIGNATURE (-146)

/* oid is a whole DER object identifier (tag, length, value) or NULL: the digest alone */
int ccrsa_emsa_pkcs1v15_encode(size_t emlen, uint8_t *em, size_t dlen, const uint8_t *digest, const uint8_t *oid)
{
	size_t ol = oid ? 2 + oid[1] : 0, tl = oid ? 2 + (2 + ol + 2) + 2 + dlen : dlen;
	if (ol > 100 || (oid && tl - 2 > 127) || emlen < tl + 11) return CCERR_PARAMETER;
	uint8_t *p = em;
	*p++ = 0;
	*p++ = 1;
	memset(p, 0xff, emlen - tl - 3);
	p += emlen - tl - 3;
	*p++ = 0;
	if (oid) {
		*p++ = 0x30; *p++ = (uint8_t)(tl - 2);
		*p++ = 0x30; *p++ = (uint8_t)(ol + 2);
		memcpy(p, oid, ol);
		p += ol;
		*p++ = 5; *p++ = 0;
		*p++ = 4; *p++ = (uint8_t)dlen;
	}
	memcpy(p, digest, dlen);
	return 0;
}

int ccrsa_emsa_pkcs1v15_verify(size_t emlen, uint8_t *em, size_t dlen, const uint8_t *digest, const uint8_t *oid)
{
	uint8_t *want = malloc(emlen ? emlen : 1);
	if (!want) return CCERR_INTERNAL;
	int e = ccrsa_emsa_pkcs1v15_encode(emlen, want, dlen, digest, oid);
	if (!e && cc_cmp_safe(emlen, em, want)) e = ERR_SIGNATURE;
	free(want);
	return e;
}

static void mgf_xor(const struct ccdigest_info *di, uint8_t *out, size_t len, const uint8_t *seed, size_t seedlen)
{
	ccdigest_di_decl(di, ctx);
	uint8_t md[64], ctr[4];
	for (uint32_t i = 0; len; i++) {
		ctr[0] = i >> 24; ctr[1] = i >> 16; ctr[2] = i >> 8; ctr[3] = i;
		ccdigest_init(di, ctx);
		ccdigest_update(di, ctx, seedlen, seed);
		ccdigest_update(di, ctx, 4, ctr);
		ccdigest_final(di, ctx, md);
		size_t n = len < di->output_size ? len : di->output_size;
		for (size_t j = 0; j < n; j++) *out++ ^= md[j];
		len -= n;
	}
}

static void pss_hash(const struct ccdigest_info *di, size_t hlen, const uint8_t *hash, size_t saltlen, const uint8_t *salt, uint8_t *h)
{
	static const uint8_t zero[8];
	ccdigest_di_decl(di, ctx);
	ccdigest_init(di, ctx);
	ccdigest_update(di, ctx, 8, zero);
	ccdigest_update(di, ctx, hlen, hash);
	ccdigest_update(di, ctx, saltlen, salt);
	ccdigest_final(di, ctx, h);
}

int ccrsa_emsa_pss_encode(const struct ccdigest_info *di, const struct ccdigest_info *mgf, size_t saltlen, const uint8_t *salt, size_t hlen, const uint8_t *hash, size_t modbits, uint8_t *em)
{
	size_t h = di->output_size, emlen = (modbits + 7) / 8;
	if (hlen != h || emlen < h + 2 || saltlen > emlen - h - 2) return CCERR_PARAMETER;
	size_t dblen = emlen - h - 1;
	uint8_t *db = em, *hh = em + dblen;
	pss_hash(di, hlen, hash, saltlen, salt, hh);
	memset(db, 0, dblen);
	db[dblen - saltlen - 1] = 1;
	if (saltlen) memcpy(db + dblen - saltlen, salt, saltlen);
	mgf_xor(mgf, db, dblen, hh, h);
	db[0] &= 0xff >> (8 * emlen - modbits);
	em[emlen - 1] = 0xbc;
	return 0;
}

int ccrsa_emsa_pss_decode(const struct ccdigest_info *di, const struct ccdigest_info *mgf, size_t saltlen, size_t hlen, const uint8_t *hash, size_t modbits, uint8_t *em)
{
	size_t h = di->output_size, emlen = (modbits + 7) / 8;
	if (hlen != h || emlen < h + 2 || saltlen > emlen - h - 2) return CCERR_PARAMETER;
	size_t dblen = emlen - h - 1;
	uint8_t top = 0xff >> (8 * emlen - modbits), md[64], *db = em, *hh = em + dblen;
	int bad = em[emlen - 1] != 0xbc || (db[0] & ~top);
	mgf_xor(mgf, db, dblen, hh, h);
	db[0] &= top;
	for (size_t i = 0; i < dblen - saltlen - 1; i++) bad |= db[i];
	bad |= db[dblen - saltlen - 1] ^ 1;
	pss_hash(di, hlen, hash, saltlen, db + dblen - saltlen, md);
	bad |= cc_cmp_safe(h, md, hh);
	return bad ? -26 : 0;
}

/* the encoded block as the number the RSA operation takes */
static int to_number(size_t len, const uint8_t *em, cc_unit *r) { return ccn_read_uint((len + 7) / 8, r, len, em); }
static uint8_t *from_number(size_t len, const cc_unit *s)
{
	uint8_t *em = malloc(len ? len : 1);
	if (em) ccn_write_uint_padded((len + 7) / 8, s, len, em);
	return em;
}

int ccrsa_eme_pkcs1v15_encode(struct ccrng_state *rng, size_t rsize, cc_unit *r, size_t slen, const uint8_t *s)
{
	if (rsize < 11 || slen > rsize - 11) return CCERR_PARAMETER;
	uint8_t *em = malloc(rsize);
	if (!em) return CCERR_INTERNAL;
	size_t pl = rsize - slen - 3;
	em[0] = 0;
	em[1] = 2;
	int e = rng->generate(rng, pl, em + 2);
	for (size_t i = 0; !e && i < pl; i++)
		while (!e && !em[2 + i]) e = rng->generate(rng, 1, em + 2 + i);
	em[2 + pl] = 0;
	if (slen) memcpy(em + 3 + pl, s, slen);
	if (!e) e = to_number(rsize, em, r);
	cc_clear(rsize, em);
	free(em);
	return e;
}

int ccrsa_eme_pkcs1v15_decode(size_t *rlen, uint8_t *r, size_t slen, cc_unit *s)
{
	if (slen < 11) return ERR_DECRYPT;
	uint8_t *em = from_number(slen, s);
	if (!em) return CCERR_INTERNAL;
	size_t i = 2;
	while (i < slen && em[i]) i++;
	int e = ERR_DECRYPT;
	if (em[0] == 0 && em[1] == 2 && i >= 10 && i < slen && slen - i - 1 <= *rlen) {
		*rlen = slen - i - 1;
		memcpy(r, em + i + 1, *rlen);
		e = 0;
	}
	cc_clear(slen, em);
	free(em);
	return e;
}

/* HMAC_DRBG (SP 800-90A) over SHA-256, as far as the implicit rejection needs it */
struct drbg { uint8_t k[32], v[32]; };
static void drbg_update(struct drbg *d, size_t len, const uint8_t *seed)
{
	const struct ccdigest_info *di = ccsha256_di();
	uint8_t in[160];
	for (uint8_t round = 0; round < (len ? 2 : 1); round++) {
		memcpy(in, d->v, 32);
		in[32] = round;
		if (len) memcpy(in + 33, seed, len);
		cchmac(di, 32, d->k, 33 + len, in, d->k);
		cchmac(di, 32, d->k, 32, d->v, d->v);
	}
	cc_clear(sizeof in, in);
}
static void drbg_generate(struct drbg *d, size_t len, uint8_t *out)
{
	while (len) {
		size_t n = len < 32 ? len : 32;
		cchmac(ccsha256_di(), 32, d->k, 32, d->v, d->v);
		memcpy(out, d->v, n);
		out += n;
		len -= n;
	}
	drbg_update(d, 0, NULL);
}
struct drbg_rng { struct ccrng_state rng; struct drbg *d; };
static int drbg_rng_generate(struct ccrng_state *r, size_t len, void *out)
{
	drbg_generate(((struct drbg_rng *)r)->d, len, out);
	return 0;
}

/* Bad padding is not reported: the caller gets a message made from the private key and the decrypted block, of a length it cannot tell from a real one. */
int ccrsa_eme_pkcs1v15_decode_safe(ccrsa_full_ctx_t key, size_t *rlen, uint8_t *r, size_t slen, cc_unit *s)
{
	static const char what[] = "ccrsa_eme_pkcs1v15_decode_generate_random";
	if (slen < 11 || *rlen < slen) return -23;
	uint8_t *em = from_number(slen, s), *fake = malloc(slen - 11 + 1), seed[64 + sizeof what - 1];
	if (!em || !fake) { free(em); free(fake); return CCERR_INTERNAL; }
	ccdigest(ccsha256_di(), 8 * key->n, rsa_d(key), seed);
	ccdigest(ccsha256_di(), slen, em, seed + 32);
	memcpy(seed + 64, what, sizeof what - 1);
	struct drbg d;
	memset(d.k, 0, 32);
	memset(d.v, 1, 32);
	drbg_update(&d, sizeof seed, seed);
	drbg_generate(&d, slen - 11, fake);
	struct drbg_rng rng = { { drbg_rng_generate }, &d };
	uint64_t skip = 0;
	int e = ccrng_uniform(&rng.rng, slen - 10, &skip);
	if (!e) {
		size_t i = 2;
		while (i < slen && em[i]) i++;
		cc_clear(*rlen, r);
		if (em[0] == 0 && em[1] == 2 && i >= 10 && i < slen) {
			*rlen = slen - i - 1;
			memcpy(r, em + i + 1, *rlen);
		} else {
			*rlen = slen - 11 - skip;
			memcpy(r, fake + skip, *rlen);
		}
	}
	cc_clear(sizeof d, &d);
	cc_clear(sizeof seed, seed);
	cc_clear(slen, em);
	free(em);
	free(fake);
	return e;
}

/* OAEP with an empty label */
int pear_cc_oaep_encode(const struct ccdigest_info *di, struct ccrng_state *rng, size_t rsize, cc_unit *r, size_t mlen, const uint8_t *m, size_t ll, const void *label)
{
	size_t h = di->output_size;
	if (rsize < 2 * h + 2 || mlen > rsize - 2 * h - 2) return -23;
	uint8_t *em = calloc(1, rsize);
	if (!em) return CCERR_INTERNAL;
	uint8_t *seed = em + 1, *db = em + 1 + h;
	size_t dblen = rsize - h - 1;
	int e = rng->generate(rng, h, seed);
	ccdigest(di, ll, ll ? label : "", db);
	db[dblen - mlen - 1] = 1;
	if (mlen) memcpy(db + dblen - mlen, m, mlen);
	mgf_xor(di, db, dblen, seed, h);
	mgf_xor(di, seed, h, db, dblen);
	if (!e) e = to_number(rsize, em, r);
	cc_clear(rsize, em);
	free(em);
	return e;
}

int ccrsa_oaep_encode(const struct ccdigest_info *di, struct ccrng_state *rng, size_t rsize, cc_unit *r, size_t mlen, const uint8_t *m)
{
	return pear_cc_oaep_encode(di, rng, rsize, r, mlen, m, 0, NULL);
}

int pear_cc_oaep_decode(const struct ccdigest_info *di, size_t *rlen, uint8_t *r, size_t clen, cc_unit *c, size_t ll, const void *label)
{
	size_t h = di->output_size;
	if (clen < 2 * h + 2) return ERR_DECRYPT;
	if (*rlen < clen - 2 * h - 2) return -23;
	uint8_t *em = from_number(clen, c), md[64];
	if (!em) return CCERR_INTERNAL;
	uint8_t *seed = em + 1, *db = em + 1 + h;
	size_t dblen = clen - h - 1, i = h;
	mgf_xor(di, seed, h, db, dblen);
	mgf_xor(di, db, dblen, seed, h);
	ccdigest(di, ll, ll ? label : "", md);
	int bad = em[0] | cc_cmp_safe(h, md, db), e = ERR_DECRYPT;
	while (i < dblen && !db[i]) i++;
	if (!bad && i < dblen && db[i] == 1 && dblen - i - 1 <= *rlen) {
		*rlen = dblen - i - 1;
		memcpy(r, db + i + 1, *rlen);
		e = 0;
	}
	cc_clear(clen, em);
	free(em);
	return e;
}

int ccrsa_oaep_decode(const struct ccdigest_info *di, size_t *rlen, uint8_t *r, size_t clen, cc_unit *c)
{
	return pear_cc_oaep_decode(di, rlen, r, clen, c, 0, NULL);
}

/* what a successful check leaves in the caller's buffer (macOS's value) */
const uint8_t CCRSA_PKCS1_FAULT_CANARY[16] = { 0xea, 0xc5, 0x4a, 0x7c, 0x9f, 0x28, 0xdf, 0x10, 0xb6, 0xe9, 0x3e, 0xb9, 0x1c, 0xd3, 0x3a, 0xc5 };

/* 0: the signature (at most the modulus long) is the v1.5 one of the digest */
static int check(ccrsa_pub_ctx_t k, const uint8_t *oid, size_t dlen, const uint8_t *digest, size_t siglen, const uint8_t *sig, int allow_short)
{
	size_t len = ccrsa_block_size(k);
	if (siglen > len || (siglen < len && !allow_short)) return -23;
	cc_unit *s = calloc(2 * k->n, sizeof *s), *m = s + k->n;
	uint8_t *em = malloc(len);
	int e = CCERR_INTERNAL;
	if (s && em) {
		e = ccn_read_uint(k->n, s, siglen, sig);
		if (!e) e = ccrsa_pub_crypt(k, m, s);
		if (!e) {
			ccn_write_uint_padded(k->n, m, len, em);
			e = ccrsa_emsa_pkcs1v15_verify(len, em, dlen, digest, oid);
		}
	}
	free(s);
	free(em);
	return e;
}

static int as_valid(int e, bool *valid)
{
	*valid = !e;
	return e == ERR_SIGNATURE ? 0 : e;
}

int ccrsa_verify_pkcs1v15(ccrsa_pub_ctx_t k, const uint8_t *oid, size_t dlen, const uint8_t *digest, size_t siglen, const uint8_t *sig, bool *valid)
{
	return as_valid(check(k, oid, dlen, digest, siglen, sig, 0), valid);
}

int ccrsa_verify_pkcs1v15_allowshortsigs(ccrsa_pub_ctx_t k, const uint8_t *oid, size_t dlen, const uint8_t *digest, size_t siglen, const uint8_t *sig, bool *valid)
{
	return as_valid(check(k, oid, dlen, digest, siglen, sig, 1), valid);
}

int ccrsa_verify_pkcs1v15_digest(ccrsa_pub_ctx_t k, const uint8_t *oid, size_t dlen, const uint8_t *digest, size_t siglen, const uint8_t *sig, uint8_t canary[16])
{
	int e = check(k, oid, dlen, digest, siglen, sig, 0);
	if (!e || e == ERR_SIGNATURE) {	/* a failed check writes a value that does not compare equal */
		memcpy(canary, CCRSA_PKCS1_FAULT_CANARY, 16);
		if (e) canary[1] ^= 1;
	}
	return e;
}
