/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Shamir secret sharing over a prime field (Shamir, "How to share a secret", 1979).  The call shapes, structure layouts, serialization and error
 * numbers are the ones of macOS 26.7.2.  Arithmetic is OpenSSL's BIGNUM.
 */
#include <openssl/bn.h>
#include "ec.h"
#include "pear_cc_pk.h"

enum { SS_PARAM = -7, SS_SECRET_BIG = -120, SS_FEW = -121, SS_DUPLICATE = -124, SS_THRESHOLD = -125, SS_FULL = -126, SS_REPEATED = -127,
	SS_PRIME_SMALL = -128, SS_FIELDS = -130, SS_INDEX = -131 };

/* parameters: the threshold, then the prime's field {n, bitlen, funcs, p[n], -1/p, R^2} */
struct ss_params { uint32_t t, pad; cc_unit field[]; };
struct ss_share { const struct cczp *zp; uint32_t x, pad; cc_unit y[]; };
/* the polynomial: deg + 1 coefficients of n words, the secret first */
struct ss_poly { const struct cczp *zp; uint32_t deg, pad; cc_unit a[]; };
/* the bag: entries of n + 1 words, {x, y[n]} */
struct ss_bag { const struct ss_params *params; uint32_t count, pad; cc_unit e[]; };
#define ZP(p) ((const struct cczp *)(p)->field)

const uint8_t CCSS_PRIME_P192[24] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
const uint8_t CCSS_PRIME_P224[28] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
const uint8_t CCSS_PRIME_P256[32] = { 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
const uint8_t CCSS_PRIME_P384[48] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff };
const uint8_t CCSS_PRIME_P521[66] = { 0x01, [1 ... 65] = 0xff };

static BIGNUM *num(const cc_unit *w, size_t n) { return BN_lebin2bn((const unsigned char *)w, (int)(n * 8), NULL); }
static void words(const BIGNUM *a, cc_unit *w, size_t n) { BN_bn2lebinpad(a, (unsigned char *)w, (int)(n * 8)); }

size_t ccss_sizeof_parameters(size_t prime_len) { return ((2 * prime_len + 14) & ~(size_t)15) + 48; }

int ccss_shamir_parameters_init(struct ss_params *p, size_t len, const uint8_t *prime, uint32_t threshold)
{
	if (threshold < 2) return SS_THRESHOLD;
	struct cczp *zp = (struct cczp *)p->field;
	zp->n = (len + 7) / 8;
	int e = ccn_read_uint(zp->n, zp->ccn, len, prime);
	if (e) return e;
	zp->bitlen = ccn_bitlen(zp->n, zp->ccn);
	zp->funcs = NULL;
	/* a prime modulus is odd and more than one */
	if (zp->bitlen < 2 || !(zp->ccn[0] & 1)) return SS_PARAM;
	cc_unit t = threshold;
	if (ccn_cmpn(1, &t, zp->n, zp->ccn) >= 0) return SS_PRIME_SMALL;
	p->t = threshold;
	return 0;
}
size_t ccss_shamir_parameters_maximum_secret_length(const struct ss_params *p) { return ZP(p)->n * 8 - 1; }

void ccss_shamir_share_init(struct ss_share *s, const struct ss_params *p) { s->zp = ZP(p); }
size_t ccss_sizeof_share(const struct ss_params *p) { return 16 + 8 * ZP(p)->n; }
size_t ccss_shamir_share_sizeof_y(const struct ss_share *s) { return 8 * s->zp->n; }

static int consistent(const struct cczp *a, const struct cczp *b)
{
	return a == b || !ccn_cmpn(b->n, b->ccn, a->n, a->ccn) ? 0 : SS_FIELDS;
}

int ccss_shamir_share_export(const struct ss_share *s, uint32_t *x, uint8_t *y, size_t ylen)
{
	if (ccn_write_uint_size(s->zp->n, s->y) > ylen) return SS_PARAM;
	ccn_write_uint_padded(s->zp->n, s->y, ylen, y);
	*x = s->x;
	return 0;
}

/* bytes into a number of the field, which must hold a value below the prime */
static int below_prime(const struct cczp *zp, cc_unit *r, size_t len, const uint8_t *data)
{
	int e = ccn_read_uint(zp->n, r, len, data);
	if (!e && ccn_cmpn(zp->n, r, zp->n, zp->ccn) >= 0) e = SS_SECRET_BIG;
	if (e) cc_clear(8 * zp->n, r);
	return e;
}

int ccss_shamir_share_import(struct ss_share *s, uint32_t x, const uint8_t *y, size_t ylen)
{
	int e = below_prime(s->zp, s->y, ylen, y);
	if (!e) s->x = x;
	return e;
}

size_t ccss_sizeof_generator(const struct ss_params *p) { return 16 + 8 * p->t * ZP(p)->n; }

/* a random element: 64 bits more than the prime, reduced mod p; non zero: reduced mod p - 1, plus 1 */
static int random_element(const struct cczp *zp, struct ccrng_state *rng, int nonzero, cc_unit *r)
{
	size_t bits = zp->bitlen + 64, w = (bits + 63) / 64;
	cc_unit buf[w];
	int e = rng->generate(rng, 8 * w, buf);
	if (e) return e;
	if (bits % 64) buf[w - 1] &= ~0ULL >> (64 - bits % 64);
	BN_CTX *c = BN_CTX_new();
	BIGNUM *a = num(buf, w), *m = num(zp->ccn, zp->n), *o = BN_new();
	if (nonzero) BN_sub_word(m, 1);
	BN_nnmod(o, a, m, c);
	if (nonzero) BN_add_word(o, 1);
	words(o, r, zp->n);
	BN_clear_free(a); BN_free(m); BN_clear_free(o); BN_CTX_free(c);
	cc_clear(sizeof buf, buf);
	return 0;
}

static int generator_init(struct ss_poly *g, const struct ss_params *p, struct ccrng_state *rng, const uint8_t *secret, size_t len, int below)
{
	const struct cczp *zp = ZP(p);
	size_t n = zp->n;
	g->zp = zp;
	g->deg = p->t - 1;
	if (!below && len >= (zp->bitlen + 7) / 8) return SS_SECRET_BIG;
	for (uint32_t i = 0; i <= g->deg; i++) {	/* the first is replaced by the secret, after its random bytes are used */
		int e = random_element(zp, rng, i == g->deg, g->a + i * n);
		if (e) return e;
	}
	return below_prime(zp, g->a, len, secret);
}
int ccss_shamir_share_generator_init(struct ss_poly *g, const struct ss_params *p, struct ccrng_state *rng, const uint8_t *secret, size_t len)
{ return generator_init(g, p, rng, secret, len, 0); }
int ccss_shamir_share_generator_init_with_secrets_less_than_prime(struct ss_poly *g, const struct ss_params *p, struct ccrng_state *rng, const uint8_t *secret, size_t len)
{ return generator_init(g, p, rng, secret, len, 1); }

int ccss_shamir_share_generator_generate_share(const struct ss_poly *g, uint32_t x, struct ss_share *s)
{
	if (!x) return SS_INDEX;
	int e = consistent(g->zp, s->zp);
	if (e) return e;
	const struct cczp *zp = g->zp;
	size_t n = zp->n;
	cc_unit xx = x;
	if (ccn_cmpn(1, &xx, n, zp->ccn) >= 0) return SS_INDEX;
	BN_CTX *c = BN_CTX_new();
	BIGNUM *p = num(zp->ccn, n), *X = BN_new(), *y = BN_new();
	BN_set_word(X, x);
	BN_zero(y);
	for (uint32_t i = g->deg + 1; i--; ) {
		BIGNUM *a = num(g->a + i * n, n);
		BN_mod_mul(y, y, X, p, c);
		BN_mod_add(y, y, a, p, c);
		BN_clear_free(a);
	}
	words(y, s->y, n);
	s->x = x;
	BN_free(p); BN_free(X); BN_clear_free(y); BN_CTX_free(c);
	return 0;
}

static void put32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

/* 01 | bytes of a number (32 bits) | degree (32 bits) | prime | coefficients */
bool ccss_sizeof_shamir_share_generator_serialization(const struct ss_poly *g, size_t *size)
{
	*size = ((size_t)g->deg + 2) * g->zp->n * 8 + 9;
	return true;
}
int ccss_shamir_share_generator_serialize(size_t outlen, uint8_t *out, const struct ss_poly *g)
{
	size_t n = g->zp->n, l = n * 8;
	if (outlen < ((size_t)g->deg + 2) * l + 9) return SS_PARAM;
	out[0] = 1;
	put32(out + 1, (uint32_t)l);
	put32(out + 5, g->deg);
	ccn_write_uint_padded(n, g->zp->ccn, l, out + 9);
	for (uint32_t i = 0; i <= g->deg; i++) ccn_write_uint_padded(n, g->a + i * n, l, out + 9 + (i + 1) * l);
	return 0;
}
int ccss_shamir_share_generator_deserialize(struct ss_poly *g, const struct ss_params *p, size_t len, const uint8_t *in)
{
	const struct cczp *zp = ZP(p);
	size_t n = zp->n;
	g->zp = zp;
	g->deg = p->t - 1;
	if (len < 10 || in[0] != 1) return SS_PARAM;
	size_t l = get32(in + 1);
	if (!l || (l + 7) / 8 != n) return SS_PARAM;
	g->deg = get32(in + 5);
	if (g->deg == UINT32_MAX || g->deg + 1 != p->t || ((size_t)g->deg + 2) * l + 9 != len) return SS_PARAM;
	cc_unit prime[n];
	int e = ccn_read_uint(n, prime, l, in + 9);
	if (e) return e;
	if (ccn_cmpn(n, prime, n, zp->ccn)) return SS_PARAM;
	for (uint32_t i = 0; i <= g->deg; i++) {
		e = ccn_read_uint(n, g->a + i * n, l, in + 9 + (i + 1) * l);
		if (e || ccn_cmpn(n, g->a + i * n, n, zp->ccn) >= 0) return SS_PARAM;
	}
	return 0;
}

size_t ccss_sizeof_share_bag(const struct ss_params *p) { return 16 + 8 * p->t * (ZP(p)->n + 1); }
void ccss_shamir_share_bag_init(struct ss_bag *b, const struct ss_params *p) { b->params = p; b->count = 0; }
bool csss_shamir_share_bag_can_recover_secret(const struct ss_bag *b) { return b->count >= b->params->t; }

int ccss_shamir_share_bag_add_share(struct ss_bag *b, const struct ss_share *s)
{
	if (b->count >= b->params->t) return SS_FULL;
	int e = consistent(ZP(b->params), s->zp);
	if (e) return e;
	size_t n = ZP(b->params)->n;
	for (uint32_t i = 0; i < b->count; i++)
		if ((uint32_t)b->e[i * (n + 1)] == s->x) return SS_REPEATED;
	b->e[b->count * (n + 1)] = s->x;
	memcpy(&b->e[b->count * (n + 1) + 1], s->y, 8 * n);
	b->count++;
	return 0;
}

/* Lagrange interpolation at 0 */
int ccss_shamir_share_bag_recover_secret(const struct ss_bag *b, uint8_t *secret, size_t len)
{
	const struct cczp *zp = ZP(b->params);
	size_t n = zp->n;
	uint32_t t = b->params->t;
	if (b->count < t) return SS_FEW;
	BN_CTX *c = BN_CTX_new();
	BIGNUM *p = num(zp->ccn, n), *sum = BN_new(), *up = BN_new(), *down = BN_new(), *xi = BN_new(), *xj = BN_new(), *d = BN_new();
	int e = 0;
	BN_zero(sum);
	for (uint32_t i = 0; i < t && !e; i++) {
		BIGNUM *y = num(&b->e[i * (n + 1) + 1], n);
		BN_one(up); BN_one(down);
		BN_set_word(xi, (uint32_t)b->e[i * (n + 1)]);
		for (uint32_t j = 0; j < t; j++) {
			if (j == i) continue;
			BN_set_word(xj, (uint32_t)b->e[j * (n + 1)]);
			BN_mod_mul(up, up, xj, p, c);
			BN_mod_sub(d, xj, xi, p, c);
			BN_mod_mul(down, down, d, p, c);
		}
		if (!BN_mod_inverse(down, down, p, c)) e = SS_DUPLICATE;
		else {
			BN_mod_mul(up, up, down, p, c);
			BN_mod_mul(up, up, y, p, c);
			BN_mod_add(sum, sum, up, p, c);
		}
		BN_clear_free(y);
	}
	if (!e) {
		cc_unit r[n];
		words(sum, r, n);
		if (ccn_write_uint_size(n, r) > len) e = SS_PARAM;
		else ccn_write_uint_padded(n, r, len, secret);
		cc_clear(sizeof r, r);
	}
	BN_free(p); BN_clear_free(sum); BN_clear_free(up); BN_free(down); BN_free(xi); BN_free(xj); BN_free(d); BN_CTX_free(c);
	return e;
}
