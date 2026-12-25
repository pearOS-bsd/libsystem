/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * ECVRF-EDWARDS25519-SHA512-Elligator2 of draft-irtf-cfrg-vrf-03, verification (Key Transparency).  Every input is public, so the curve
 * arithmetic is plain extended coordinates on OpenSSL's numbers, not constant time.
 */
#include <openssl/bn.h>
#include <openssl/err.h>
#include "vrf.h"

#define BAD_POINT (-87)	/* not an encoding of a curve point */
#define SMALL_ORDER (-88)
#define BAD_PROOF (-89)

struct pt { BIGNUM *x, *y, *z, *t; };

struct field { BN_CTX *bn; BIGNUM *p, *q, *d, *d2, *a, *i, *one; };

static BIGNUM *num(struct field *f) { return BN_CTX_get(f->bn); }
static struct pt point(struct field *f) { struct pt r = { num(f), num(f), num(f), num(f) }; return r; }
#define MUL(r, a, b) BN_mod_mul(r, a, b, f->p, f->bn)
#define ADD(r, a, b) BN_mod_add(r, a, b, f->p, f->bn)
#define SUB(r, a, b) BN_mod_sub(r, a, b, f->p, f->bn)

/* r = a + b, complete on this curve, so it also doubles; r may be a or b */
static void add(struct field *f, struct pt *r, const struct pt *a, const struct pt *b)
{
	BN_CTX_start(f->bn);
	BIGNUM *A = num(f), *B = num(f), *C = num(f), *D = num(f), *E = num(f), *F = num(f), *G = num(f), *H = num(f);
	SUB(E, a->y, a->x); SUB(F, b->y, b->x); MUL(A, E, F);
	ADD(E, a->y, a->x); ADD(F, b->y, b->x); MUL(B, E, F);
	MUL(C, a->t, b->t); MUL(C, C, f->d2);
	MUL(D, a->z, b->z); ADD(D, D, D);
	SUB(E, B, A); SUB(F, D, C); ADD(G, D, C); ADD(H, B, A);
	MUL(r->x, E, F); MUL(r->y, G, H); MUL(r->t, E, H); MUL(r->z, F, G);
	BN_CTX_end(f->bn);
}

static void identity(struct pt *r) { BN_zero(r->x); BN_one(r->y); BN_one(r->z); BN_zero(r->t); }

/* r = k * a; r is not a */
static void times(struct field *f, struct pt *r, const BIGNUM *k, const struct pt *a)
{
	identity(r);
	for (int i = BN_num_bits(k) - 1; i >= 0; i--) {
		add(f, r, r, r);
		if (BN_is_bit_set(k, i)) add(f, r, r, a);
	}
}

static void encode(struct field *f, uint8_t out[32], const struct pt *a)
{
	BN_CTX_start(f->bn);
	BIGNUM *zi = num(f), *x = num(f), *y = num(f);
	BN_mod_inverse(zi, a->z, f->p, f->bn);
	MUL(x, a->x, zi); MUL(y, a->y, zi);
	BN_bn2lebinpad(y, out, 32);
	if (BN_is_odd(x)) out[31] |= 0x80;
	BN_CTX_end(f->bn);
}

/* the point with this y and this parity of x (RFC 8032 decoding); y is taken mod p */
static int from_y(struct field *f, struct pt *r, const BIGNUM *y, int odd)
{
	BN_CTX_start(f->bn);
	BIGNUM *u = num(f), *v = num(f), *x = num(f), *c = num(f);
	int ok = 0;
	MUL(u, y, y); MUL(v, u, f->d); ADD(v, v, f->one); SUB(u, u, f->one);
	if (BN_mod_inverse(v, v, f->p, f->bn)) {
		MUL(u, u, v);
		BIGNUM *e = num(f);
		BN_copy(e, f->p); BN_add_word(e, 3); BN_rshift(e, e, 3);
		BN_mod_exp(x, u, e, f->p, f->bn);
		MUL(c, x, x);
		if (BN_cmp(c, u)) MUL(x, x, f->i);
		MUL(c, x, x);
		if (!BN_cmp(c, u) && !(BN_is_zero(x) && odd)) {
			if (BN_is_odd(x) != odd) BN_sub(x, f->p, x);
			BN_copy(r->x, x); BN_nnmod(r->y, y, f->p, f->bn); BN_one(r->z); MUL(r->t, x, r->y);
			ok = 1;
		}
	}
	ERR_clear_error();
	BN_CTX_end(f->bn);
	return ok;
}

static int decode(struct field *f, struct pt *r, const uint8_t in[32])
{
	uint8_t b[32];
	memcpy(b, in, 32);
	b[31] &= 127;
	BN_CTX_start(f->bn);
	BIGNUM *y = num(f);
	int ok = BN_lebin2bn(b, 32, y) && from_y(f, r, y, in[31] >> 7);
	BN_CTX_end(f->bn);
	return ok;
}

/* hash to the curve: Elligator 2 on curve25519, mapped to the Edwards form with a positive x, times the cofactor */
static int hash_to_curve(struct field *f, struct pt *r, const uint8_t pk[32], const void *msg, size_t len)
{
	const struct ccdigest_info *di = ccsha512_di();
	ccdigest_di_decl(di, dc);
	uint8_t h[64], head[2] = { 4, 1 };
	ccdigest_init(di, dc);
	ccdigest_update(di, dc, 2, head);
	ccdigest_update(di, dc, 32, pk);
	ccdigest_update(di, dc, len, msg);
	ccdigest_final(di, dc, h);
	h[31] &= 127;
	BN_CTX_start(f->bn);
	BIGNUM *u = num(f), *v = num(f), *g = num(f), *e = num(f), *y = num(f);
	BN_lebin2bn(h, 32, u);
	MUL(u, u, u); ADD(u, u, u); ADD(u, u, f->one);
	BN_mod_inverse(v, u, f->p, f->bn);
	MUL(u, v, f->a); BN_set_word(v, 0); SUB(u, v, u);	/* u = -A / (1 + 2 r^2) */
	ADD(g, u, f->a); MUL(g, g, u); ADD(g, g, f->one); MUL(g, g, u);
	BN_copy(e, f->p); BN_sub_word(e, 1); BN_rshift1(e, e);
	BN_mod_exp(g, g, e, f->p, f->bn);
	if (!BN_is_zero(g) && !BN_is_one(g)) { SUB(u, v, u); SUB(u, u, f->a); }	/* not a square: u = -u - A */
	ADD(v, u, f->one); SUB(y, u, f->one);
	int ok = BN_mod_inverse(v, v, f->p, f->bn) != NULL;
	if (ok) { MUL(y, y, v); ok = from_y(f, r, y, 0); }
	for (int i = 0; i < 3 && ok; i++) add(f, r, r, r);
	BN_CTX_end(f->bn);
	return ok;
}

/* c is the first 16 bytes of the hash of the four points */
static void challenge(struct field *f, const struct ccdigest_info *di, const struct pt *const all[4], uint8_t h[64])
{
	uint8_t head[2] = { 4, 2 }, enc[32];
	ccdigest_di_decl(di, dc);
	ccdigest_init(di, dc);
	ccdigest_update(di, dc, 2, head);
	for (int i = 0; i < 4; i++) { encode(f, enc, all[i]); ccdigest_update(di, dc, 32, enc); }
	ccdigest_final(di, dc, h);
}

/* the field, the curve and its base point; f's numbers are already taken */
static int constants(struct field *f, struct pt *B)
{
	BIGNUM *e = num(f), *n = num(f);
	int ok = 0;
	if (!n) return 0;
	BN_one(f->one);
	BN_set_bit(f->p, 255); BN_sub_word(f->p, 19);
	BN_hex2bn(&f->q, "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed");
	BN_set_word(f->a, 486662);
	BN_set_word(n, 121666); BN_mod_inverse(n, n, f->p, f->bn);
	BN_set_word(e, 121665); SUB(e, f->p, e); MUL(f->d, e, n); ADD(f->d2, f->d, f->d);
	BN_set_word(n, 2); BN_copy(e, f->p); BN_sub_word(e, 1); BN_rshift(e, e, 2); BN_mod_exp(f->i, n, e, f->p, f->bn);
	BN_set_word(n, 5); BN_mod_inverse(e, n, f->p, f->bn); BN_set_word(n, 4); MUL(e, e, n);	/* the base point: y = 4/5 */
	ok = from_y(f, B, e, 0);
	return ok;
}

static int verify(const struct ccvrf *c, const uint8_t *pk, size_t mlen, const void *msg, const uint8_t *proof)
{
	const struct ccdigest_info *di = c->di;
	struct field F, *f = &F;
	f->bn = BN_CTX_new();
	if (!f->bn) return CCERR_PARAMETER;
	BN_CTX_start(f->bn);
	f->p = num(f); f->q = num(f); f->d = num(f); f->d2 = num(f); f->a = num(f); f->i = num(f); f->one = num(f);
	BIGNUM *e = num(f), *n = num(f), *cc = num(f), *s = num(f);
	struct pt Y = point(f), B = point(f), G = point(f), H = point(f), U = point(f), V = point(f), T = point(f);
	int rc = CCERR_PARAMETER;
	if (!T.t) goto out;
	if (!constants(f, &B)) goto out;

	rc = BAD_POINT;
	if (!decode(f, &Y, pk)) goto out;
	{
		struct pt E = point(f);
		BN_set_word(n, 8);
		times(f, &E, n, &Y);
		rc = SMALL_ORDER;
		if (BN_is_zero(E.x) && !BN_cmp(E.y, E.z)) goto out;
	}
	rc = BAD_POINT;
	if (!decode(f, &G, proof)) goto out;
	BN_lebin2bn(proof + 32, 16, cc);
	BN_lebin2bn(proof + 48, 32, s);
	rc = CCERR_PARAMETER;
	if (!hash_to_curve(f, &H, pk, msg, mlen)) goto out;

	/* U = s B - c Y, V = s H - c Gamma */
	T = point(f);
	BN_set_word(e, 8); BN_mul(e, e, f->q, f->bn);	/* c times any point, its torsion part kept */
	BN_sub(n, e, cc);
	times(f, &U, s, &B); times(f, &T, n, &Y); add(f, &U, &U, &T);
	times(f, &V, s, &H); times(f, &T, n, &G); add(f, &V, &V, &T);

	uint8_t h[64];
	const struct pt *all[4] = { &H, &G, &U, &V };
	challenge(f, di, all, h);
	rc = cc_cmp_safe(16, h, proof + 32) ? BAD_PROOF : 0;
out:
	BN_CTX_end(f->bn);
	BN_CTX_free(f->bn);
	return rc;
}

/* proving.  The secret is used with OpenSSL's variable time numbers, as verification is: see the note above */
static void expand(const struct ccvrf *c, const uint8_t *sk, uint8_t h[64])
{
	ccdigest(c->di, 32, sk, h);
	h[0] &= 248;
	h[31] = (h[31] & 63) | 64;
}
static int prover(const struct ccvrf *c, const uint8_t *sk, size_t mlen, const void *msg, uint8_t *pk, uint8_t *proof)
{
	const struct ccdigest_info *di = c->di;
	struct field F, *f = &F;
	f->bn = BN_CTX_new();
	if (!f->bn) return CCERR_PARAMETER;
	BN_CTX_start(f->bn);
	f->p = num(f); f->q = num(f); f->d = num(f); f->d2 = num(f); f->a = num(f); f->i = num(f); f->one = num(f);
	BIGNUM *x = num(f), *k = num(f), *cc = num(f), *s = num(f);
	struct pt B = point(f), Y = point(f), H = point(f), G = point(f), U = point(f), V = point(f);
	uint8_t h[64], hs[32], kh[64], ch[64];
	int rc = CCERR_PARAMETER;
	if (!V.t || !constants(f, &B)) goto out;
	expand(c, sk, h);
	BN_lebin2bn(h, 32, x);
	times(f, &Y, x, &B);
	encode(f, pk, &Y);
	if (proof) {
		if (!hash_to_curve(f, &H, pk, msg, mlen)) goto out;
		times(f, &G, x, &H);
		encode(f, hs, &H);
		ccdigest_di_decl(di, dc);
		ccdigest_init(di, dc);
		ccdigest_update(di, dc, 32, h + 32);
		ccdigest_update(di, dc, 32, hs);
		ccdigest_final(di, dc, kh);
		BN_lebin2bn(kh, 64, k);
		BN_mod(k, k, f->q, f->bn);
		times(f, &U, k, &B);
		times(f, &V, k, &H);
		const struct pt *all[4] = { &H, &G, &U, &V };
		challenge(f, di, all, ch);
		BN_lebin2bn(ch, 16, cc);
		BN_mod_mul(s, cc, x, f->q, f->bn);
		BN_mod_add(s, s, k, f->q, f->bn);
		encode(f, proof, &G);
		memcpy(proof + 32, ch, 16);
		BN_bn2lebinpad(s, proof + 48, 32);
	}
	rc = 0;
out:
	cc_clear(sizeof h, h);
	cc_clear(sizeof kh, kh);
	BN_CTX_end(f->bn);
	BN_CTX_free(f->bn);
	return rc;
}
/* the hash of a proof's Gamma times the cofactor */
static int to_hash(const struct ccvrf *c, const uint8_t *proof, uint8_t *out)
{
	struct field F, *f = &F;
	f->bn = BN_CTX_new();
	if (!f->bn) return CCERR_PARAMETER;
	BN_CTX_start(f->bn);
	f->p = num(f); f->q = num(f); f->d = num(f); f->d2 = num(f); f->a = num(f); f->i = num(f); f->one = num(f);
	struct pt B = point(f), G = point(f);
	int rc = CCERR_PARAMETER;
	if (!G.t || !constants(f, &B)) goto out;
	rc = BAD_POINT;
	if (!decode(f, &G, proof)) goto out;
	for (int i = 0; i < 3; i++) add(f, &G, &G, &G);
	uint8_t in[34] = { 4, 3 };
	encode(f, in + 2, &G);
	ccdigest(c->di, sizeof in, in, out);
	rc = 0;
out:
	BN_CTX_end(f->bn);
	BN_CTX_free(f->bn);
	return rc;
}

int ccvrf_factory_irtfdraft03(struct ccvrf *c, const struct ccdigest_info *di)
{
	if (di->output_size != ccsha512_di()->output_size) return CCERR_PARAMETER;
	*c = (struct ccvrf){ 32, 80, 64, 32, di, verify };
	return 0;
}
int ccvrf_factory_irtfdraft03_default(struct ccvrf *c) { return ccvrf_factory_irtfdraft03(c, ccsha512_di()); }
size_t ccvrf_sizeof_hash(const struct ccvrf *c) { return c->hash; }
size_t ccvrf_sizeof_secret_key(const struct ccvrf *c) { return c->secret_key; }
int ccvrf_derive_public_key(const struct ccvrf *c, size_t sklen, const uint8_t *sk, size_t pklen, uint8_t *pk)
{
	if (sklen != c->secret_key || pklen != c->public_key) return CCERR_PARAMETER;
	return prover(c, sk, 0, NULL, pk, NULL);
}
int ccvrf_prove(const struct ccvrf *c, size_t sklen, const uint8_t *sk, size_t mlen, const void *msg, size_t prooflen, uint8_t *proof)
{
	uint8_t pk[32];
	if (sklen != c->secret_key || prooflen != c->proof) return CCERR_PARAMETER;
	return prover(c, sk, mlen, msg, pk, proof);
}
int ccvrf_proof_to_hash(const struct ccvrf *c, size_t prooflen, const uint8_t *proof, size_t hashlen, uint8_t *out)
{
	if (prooflen != c->proof || hashlen != c->hash) return CCERR_PARAMETER;
	return to_hash(c, proof, out);
}
size_t ccvrf_sizeof_public_key(const struct ccvrf *c) { return c->public_key; }
size_t ccvrf_sizeof_proof(const struct ccvrf *c) { return c->proof; }
int ccvrf_verify(const struct ccvrf *c, size_t pklen, const void *pk, size_t mlen, const void *msg, size_t prooflen, const void *proof)
{
	if (pklen != c->public_key || prooflen != c->proof) return CCERR_PARAMETER;
	return c->verify(c, pk, mlen, msg, proof);
}
