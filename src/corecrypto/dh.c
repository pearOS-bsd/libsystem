/* SPDX-License-Identifier: BSD-2-Clause */
/* Diffie-Hellman groups and keys, with OpenSSL's big numbers and group constants (RFC 2409, 3526, 5114, 5054). */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <pthread.h>
#include <openssl/bn.h>
#include <openssl/dh.h>
#include <openssl/srp.h>
#include "dh.h"
#include "rsa.h"	/* pear_cc_field */

const uint8_t *ccder_decode_constructed_tl(uint64_t, const uint8_t **, const uint8_t *, const uint8_t *), *ccder_decode_uint(cc_size, cc_unit *, const uint8_t *, const uint8_t *),
	*ccder_decode_uint64(uint64_t *, const uint8_t *, const uint8_t *);

enum { DH_MAX_N = 128 };

/* words in use, and the order of two numbers of n words */
static cc_size used(cc_size n, const cc_unit *s) { while (n && !s[n - 1]) n--; return n; }
static int cmp(cc_size n, const cc_unit *s, const cc_unit *t) { return ccn_cmpn(n, s, n, t); }

static BIGNUM *bn(const cc_unit *s, cc_size n) { return BN_lebin2bn((const unsigned char *)s, (int)(8 * n), NULL); }
static void words(cc_unit *r, cc_size n, const BIGNUM *v) { BN_bn2lebinpad(v, (unsigned char *)r, (int)(8 * n)); }

cc_size ccdh_gp_n(ccdh_const_gp_t gp) { return gp->n; }
size_t ccdh_ccn_size(ccdh_const_gp_t gp) { return 8 * gp->n; }
size_t ccdh_gp_size(size_t nbytes) { return ((4 * nbytes + 28) & ~(size_t)31) + 40; }

static void fill_gp(struct ccdh_gp *gp, cc_size n, const BIGNUM *p, const BIGNUM *g, const BIGNUM *q, size_t l, BN_CTX *c)
{
	pear_cc_field((cc_unit *)gp, n, p, c);
	words(dh_g(gp), n, g);
	if (q) words(dh_q(gp), n, q);
	else memset(dh_q(gp), 0, 8 * n);
	dh_l(gp) = l;
}

/* macOS's 768-bit group (ccdh_gp_apple768, read from the running library), least significant word first; the generator is 2 */
static const uint64_t apple768[12] = { 0xffffffffffffffff, 0xec14ad084d0a476d, 0xb7996e88529b1a37, 0xcbf608fb894c7297, 0x332ddefdaae97663, 0xbb1332a71044f868,
	0x552a24e169ee3091, 0x66c505dbbeaf8ddc, 0x94619e6e28fccda3, 0xd4a0df17fccdb09a, 0x6575089ba8f8373b, 0xffffffffffffffff };

/* ---- the named groups ---- */
enum { G02, G05, G14, G15, G16, G17, G18, M1024, M2048A, M2048B, S1024, S2048, S3072, S4096, S8192, A768, NGROUPS };
static const struct { uint16_t n, l; } shape[NGROUPS] = {
	{ 16, 160 }, { 24, 240 }, { 32, 320 }, { 48, 420 }, { 64, 480 }, { 96, 540 }, { 128, 620 }, { 16, 0 }, { 32, 0 }, { 32, 0 },
	{ 16, 160 }, { 32, 256 }, { 48, 256 }, { 64, 384 }, { 128, 384 }, { 12, 160 },
};
static cc_unit *named[NGROUPS];
static pthread_mutex_t named_lock = PTHREAD_MUTEX_INITIALIZER;

static struct ccdh_gp *build(int i)
{
	cc_size n = shape[i].n;
	cc_unit *w = calloc(5 + 4 * n, 8);
	BIGNUM *p = NULL, *g = BN_new(), *q = NULL;
	BN_CTX *c = BN_CTX_new();
	const BIGNUM *cp = NULL, *cq = NULL, *cg = NULL;
	DH *d = NULL;
	SRP_gN *s = NULL;
	BN_set_word(g, 2);
	switch (i) {
	case G02: p = BN_get_rfc2409_prime_1024(NULL); break;
	case G05: p = BN_get_rfc3526_prime_1536(NULL); break;
	case G14: p = BN_get_rfc3526_prime_2048(NULL); break;
	case G15: p = BN_get_rfc3526_prime_3072(NULL); break;
	case G16: p = BN_get_rfc3526_prime_4096(NULL); break;
	case G17: p = BN_get_rfc3526_prime_6144(NULL); break;
	case G18: p = BN_get_rfc3526_prime_8192(NULL); break;
	case M1024: d = DH_get_1024_160(); break;
	case M2048A: d = DH_get_2048_224(); break;
	case M2048B: d = DH_get_2048_256(); break;
	case S1024: s = SRP_get_default_gN("1024"); break;
	case S2048: s = SRP_get_default_gN("2048"); break;
	case S3072: s = SRP_get_default_gN("3072"); break;
	case S4096: s = SRP_get_default_gN("4096"); break;
	case A768: p = BN_lebin2bn((const unsigned char *)apple768, sizeof apple768, NULL); break;
	default: s = SRP_get_default_gN("8192"); break;
	}
	if (d) { DH_get0_pqg(d, &cp, &cq, &cg); p = BN_dup(cp); q = BN_dup(cq); BN_copy(g, cg); }
	if (s) { p = BN_dup(s->N); BN_copy(g, s->g); }
	if (w && p) fill_gp((struct ccdh_gp *)w, n, p, g, q, shape[i].l, c);
	BN_free(p); BN_free(g); BN_free(q);
	BN_CTX_free(c);
	DH_free(d);
	return (struct ccdh_gp *)w;
}

static ccdh_const_gp_t group(int i)
{
	pthread_mutex_lock(&named_lock);
	if (!named[i]) named[i] = (cc_unit *)build(i);
	pthread_mutex_unlock(&named_lock);
	return (ccdh_const_gp_t)named[i];
}
#define GROUP(name, i) ccdh_const_gp_t name(void) { return group(i); }
GROUP(ccdh_gp_rfc2409group02, G02) GROUP(ccdh_gp_rfc3526group05, G05) GROUP(ccdh_gp_rfc3526group14, G14) GROUP(ccdh_gp_rfc3526group15, G15)
GROUP(ccdh_gp_rfc3526group16, G16) GROUP(ccdh_gp_rfc3526group17, G17) GROUP(ccdh_gp_rfc3526group18, G18) GROUP(ccdh_gp_rfc5114_MODP_1024_160, M1024)
GROUP(ccdh_gp_rfc5114_MODP_2048_224, M2048A) GROUP(ccdh_gp_rfc5114_MODP_2048_256, M2048B) GROUP(ccsrp_gp_rfc5054_1024, S1024)
GROUP(ccsrp_gp_rfc5054_2048, S2048) GROUP(ccsrp_gp_rfc5054_3072, S3072) GROUP(ccsrp_gp_rfc5054_4096, S4096) GROUP(ccsrp_gp_rfc5054_8192, S8192)
GROUP(ccdh_gp_apple768, A768)

/* the named group with this prime and generator (words of n) */
static ccdh_const_gp_t lookup(cc_size n, const cc_unit *p, const cc_unit *g)
{
	for (int i = 0; i < NGROUPS; i++) {
		if (shape[i].n > n) continue;
		ccdh_const_gp_t k = group(i);
		if (!ccn_cmpn(n, p, k->n, dh_p(k)) && !ccn_cmpn(n, g, k->n, dh_g(k))) return k;
	}
	return NULL;
}

/* SEQUENCE { p, g, l OPTIONAL } into gp, whose n is set; a group macOS knows also gets its q */
const uint8_t *ccder_decode_dhparams(struct ccdh_gp *gp, const uint8_t *der, const uint8_t *end)
{
	cc_size n = gp->n;
	const uint8_t *body_end;
	uint64_t l = 0;
	der = ccder_decode_constructed_tl(0x2000000000000010ull, &body_end, der, end);
	der = ccder_decode_uint(n, gp->ccn, der, body_end);
	if (!der || !(gp->ccn[0] & 1)) return NULL;
	BN_CTX *c = BN_CTX_new();
	BIGNUM *p = bn(gp->ccn, n);
	if (c && p) pear_cc_field((cc_unit *)gp, n, p, c);
	BN_free(p);
	BN_CTX_free(c);
	der = ccder_decode_uint(n, dh_g(gp), der, body_end);
	ccdh_const_gp_t k = lookup(n, gp->ccn, dh_g(gp));
	memset(dh_q(gp), 0, 8 * n);
	if (k) memcpy(dh_q(gp), dh_q(k), 8 * k->n);
	const uint8_t *after = ccder_decode_uint64(&l, der, body_end);
	if (after) der = after;
	dh_l(gp) = l && l < 160 ? 160 : l;
	return der;
}

/* p (and its words) from the caller; a named group with the same p and g is taken whole, any other p must be a prime with a known q or (p-1)/2 prime */
int ccdh_init_gp_from_bytes(struct ccdh_gp *gp, cc_size n, size_t plen, const uint8_t *p, size_t glen, const uint8_t *g, size_t qlen, const uint8_t *q, size_t l)
{
	int e = ccn_read_uint(n, dh_p(gp), plen, p);
	if (e) return e;
	n = used(n, dh_p(gp));
	gp->n = n;
	if ((e = ccn_read_uint(n, dh_g(gp), glen, g))) return e;
	if (n && n <= DH_MAX_N)
		for (int i = 0; i < NGROUPS; i++) {
			if (shape[i].n != n) continue;
			ccdh_const_gp_t k = group(i);
			if (!k || memcmp(dh_p(k), dh_p(gp), 8 * n) || memcmp(dh_g(k), dh_g(gp), 8 * n)) continue;
			memcpy(gp, k, (5 + 4 * n) * 8);
			if (l && !dh_l(gp)) dh_l(gp) = l > 160 ? l : 160;
			return 0;
		}
	BN_CTX *c = BN_CTX_new();
	BIGNUM *bp = bn(dh_p(gp), n), *bg = bn(dh_g(gp), n), *bq = NULL, *half = BN_new();
	if (BN_check_prime(bp, c, NULL) != 1) e = -166;
	else if (q) {
		cc_unit *t = calloc(n + 1, 8);
		if (!(e = ccn_read_uint(n, t, qlen, q))) {
			bq = bn(t, n);
			if (BN_check_prime(bq, c, NULL) != 1) e = -167;
			else fill_gp(gp, n, bp, bg, bq, 0, c);
		}
		free(t);
	} else if (!BN_is_odd(bp)) e = CCERR_PARAMETER;
	else {
		BN_rshift1(half, bp);
		if (BN_check_prime(half, c, NULL) != 1) e = -168;
		else fill_gp(gp, n, bp, bg, NULL, l ? (l > 160 ? l : 160) : 0, c);
	}
	BN_free(bp); BN_free(bg); BN_free(bq); BN_free(half);
	BN_CTX_free(c);
	return e;
}

/* ---- keys ---- */
void ccdh_ctx_init(ccdh_const_gp_t gp, ccdh_pub_ctx_t k) { k->gp = gp; }
ccdh_pub_ctx_t ccdh_ctx_public(ccdh_full_ctx_t k) { return k; }

int ccdh_import_pub(ccdh_const_gp_t gp, size_t len, const uint8_t *in, ccdh_pub_ctx_t key)
{
	ccdh_ctx_init(gp, key);
	if (ccn_read_uint(gp->n, dh_y(key), len, in)) return -52;
	return cmp(gp->n, dh_y(key), dh_p(gp)) < 0 ? 0 : -49;
}
size_t ccdh_export_pub_size(ccdh_pub_ctx_t k) { return ccn_write_uint_size(k->gp->n, dh_y(k)); }
void ccdh_export_pub(ccdh_pub_ctx_t k, void *out) { ccn_write_uint(k->gp->n, dh_y(k), ccdh_export_pub_size(k), out); }

/* r = b^x mod p, in constant time in x */
static int power(ccdh_const_gp_t gp, cc_unit *r, const cc_unit *b, const cc_unit *x)
{
	BN_CTX *c = BN_CTX_new();
	BIGNUM *p = bn(dh_p(gp), gp->n), *bb = bn(b, gp->n), *bx = bn(x, gp->n), *v = BN_new();
	BN_set_flags(bx, BN_FLG_CONSTTIME);
	int e = BN_mod_exp(v, bb, bx, p, c) ? 0 : CCERR_INTERNAL;
	if (!e) words(r, gp->n, v);
	BN_free(p); BN_free(bb); BN_clear_free(bx); BN_clear_free(v);
	BN_CTX_free(c);
	return e;
}

/* 2 <= y < p - 1, and of order q when q is known */
static int check_pub(ccdh_const_gp_t gp, ccdh_pub_ctx_t pub)
{
	cc_size n = gp->n;
	if (pub->gp->n != n || cmp(n, dh_p(gp), dh_p(pub->gp))) return -53;
	if (!(dh_p(gp)[0] & 1)) return -51;
	BIGNUM *p = bn(dh_p(gp), n), *y = bn(dh_y(pub), n);
	BN_sub_word(p, 1);
	int e = BN_cmp(y, p) >= 0 || BN_cmp(y, BN_value_one()) <= 0 ? -49 : 0;
	BN_free(p); BN_free(y);
	if (!e && used(n, dh_q(gp))) {
		cc_unit r[DH_MAX_N];
		if (n > DH_MAX_N) return CCERR_PARAMETER;
		e = power(gp, r, dh_y(pub), dh_q(gp));
		if (!e && !(used(n, r) == 1 && r[0] == 1)) e = -49;
	}
	return e;
}

/* n bytes-of-words from the generator, cut to bits */
static int random_bits(cc_size n, cc_unit *x, size_t bits, struct ccrng_state *rng)
{
	size_t w = (bits + 63) / 64;
	memset(x, 0, 8 * n);
	int e = rng->generate(rng, 8 * w, x);
	if (!e && bits % 64) x[w - 1] &= ((cc_unit)1 << bits % 64) - 1;
	return e;
}

int ccdh_generate_key(ccdh_const_gp_t gp, struct ccrng_state *rng, ccdh_full_ctx_t key)
{
	cc_size n = gp->n;
	size_t l = dh_l(gp), qbits = ccn_bitlen(n, dh_q(gp)), pbits = gp->bitlen;
	ccdh_ctx_init(gp, key);	/* dh_x goes by the key's group */
	cc_unit *x = dh_x(key), limit[DH_MAX_N];
	if (n > DH_MAX_N || l > pbits) return CCERR_PARAMETER;
	size_t bits = qbits ? qbits : l ? l : pbits;
	int e = random_bits(n, x, bits, rng);
	if (e) return e;
	if (!qbits && l)
		x[(l - 1) / 64] |= (cc_unit)1 << (l - 1) % 64;	/* exactly l bits */
	else {
		BIGNUM *m = bn(qbits ? dh_q(gp) : dh_p(gp), n);
		BN_sub_word(m, 1);
		words(limit, n, m);
		BN_free(m);
		for (int i = 0; i < 100 && (cmp(n, x, limit) > 0 || !used(n, x)); i++)
			if ((e = random_bits(n, x, bits, rng))) return e;
	}
	uint64_t blind;	/* macOS draws twice more (its blinding): a repeating generator gives the same keys */
	for (int i = 0; i < 2; i++)
		if ((e = rng->generate(rng, sizeof blind, &blind))) return e;
	if ((e = power(gp, dh_y(key), dh_g(gp), x))) return e;
	return check_pub(gp, key);
}

int ccdh_compute_shared_secret(ccdh_full_ctx_t priv, ccdh_pub_ctx_t pub, size_t *len, uint8_t *out, struct ccrng_state *rng)
{
	ccdh_const_gp_t gp = priv->gp;
	cc_size n = gp->n;
	cc_unit z[DH_MAX_N];
	(void)rng;
	if (n > DH_MAX_N || (gp->bitlen + 7) / 8 > *len) return -52;
	int e = check_pub(gp, pub);
	if (e) return e;
	if ((e = power(gp, z, dh_y(pub), dh_x(priv)))) return e;
	BIGNUM *p1 = bn(dh_p(gp), n), *v = bn(z, n);
	BN_sub_word(p1, 1);
	if (BN_cmp(v, BN_value_one()) <= 0 || !BN_cmp(v, p1)) {
		*len = 0;
		e = -52;
	} else {
		*len = ccn_write_uint_size(n, z);
		ccn_write_uint(n, z, *len, out);
	}
	BN_free(p1); BN_clear_free(v);
	cc_clear(8 * n, z);
	return e;
}
