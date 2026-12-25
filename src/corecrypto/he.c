/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * cche_*: homomorphic encryption (BFV, and BGV by scheme number) over Z_q[x]/(x^N+1) with an RNS modulus chain.  Written for pearOS from the schemes'
 * papers, the data formats of Apple's swift-homomorphic-encryption (Apache-2.0, read as a description, no code taken) and the behaviour of macOS 26.7.2
 * (test/corecrypto_he_test.c).  No Apple corecrypto source or header is used.  Callers see the objects only through these calls, except the first
 * fields of a ciphertext (context, number of polynomials, correction factor).
 */
#include <stdlib.h>
#include "pear_cc.h"

/* drbg.c's */
struct ccdrbg_info {
	size_t size;
	int (*init)(const struct ccdrbg_info *, void *, size_t, const void *, size_t, const void *, size_t, const void *);
	int (*reseed)(void *, size_t, const void *, size_t, const void *);
	int (*generate)(void *, size_t, void *, size_t, const void *);
	void (*done)(void *);
	const void *custom;
	bool (*must_reseed)(const void *);
};
void ccdrbg_factory_nistctr(struct ccdrbg_info *, const void *);
size_t ccdrbg_context_size(const struct ccdrbg_info *);
int ccdrbg_init(const struct ccdrbg_info *, void *, size_t, const void *, size_t, const void *, size_t, const void *);
int ccdrbg_generate(const struct ccdrbg_info *, void *, size_t, void *, size_t, const void *);

typedef unsigned __int128 u128;
typedef uint64_t u64;
#define HE_ALLOC (-13)
#define SEED 32

/* ---- predefined parameters ---- */
struct he_params { uint32_t n, nmod, skip0, skip1; u64 t; u64 q[5]; };
#include "he_params.h"
#define NPARAMS (sizeof he_params / sizeof he_params[0])
static const struct he_params *params_get(uint32_t id) { return id < NPARAMS ? &he_params[id] : NULL; }

/* ---- modular arithmetic (no division on secret values) ---- */
struct mod { u64 q, r0, r1; };	/* r = floor(2^128 / q) */
static void mod_init(struct mod *m, u64 q) { u128 r = ~(u128)0 / q; if ((q & (q - 1)) == 0) r++; m->q = q; m->r0 = (u64)r; m->r1 = (u64)(r >> 64); }
static u64 quot(u128 x, const struct mod *m, u64 *rem)	/* floor(x / q), which must fit 64 bits */
{
	u64 lo = (u64)x, hi = (u64)(x >> 64);
	u128 a = (u128)lo * m->r0, b = (u128)lo * m->r1, c = (u128)hi * m->r0;
	u128 mid = (a >> 64) + (u64)b + (u64)c;
	u64 q = (u64)(b >> 64) + (u64)(c >> 64) + (u64)(mid >> 64) + hi * m->r1;
	u64 r = lo - q * m->q;
	u64 ge = r >= m->q;
	*rem = r - (m->q & -ge);
	return q + ge;
}
static u64 red(u128 x, const struct mod *m) { u64 r; quot(x, m, &r); return r; }
static u64 mulm(u64 a, u64 b, const struct mod *m) { return red((u128)a * b, m); }
static u64 addm(u64 a, u64 b, u64 q) { u64 r = a + b; return r - (q & -(u64)(r >= q)); }
static u64 subm(u64 a, u64 b, u64 q) { return a - b + (q & -(u64)(a < b)); }
static u64 powm(u64 b, u64 e, const struct mod *m) { u64 r = 1; for (; e; e >>= 1, b = mulm(b, b, m)) if (e & 1) r = mulm(r, b, m); return r; }
static u64 invm(u64 a, const struct mod *m)	/* extended Euclid; 0 when there is no inverse */
{
	int64_t s = 0, ns = 1;
	u64 r = m->q, nr = red(a, m);
	while (nr) {
		u64 k = r / nr, tr = r - k * nr;
		int64_t ts = s - (int64_t)k * ns;
		r = nr; nr = tr; s = ns; ns = ts;
	}
	if (r != 1) return 0;
	return s < 0 ? (u64)(s + (int64_t)m->q) : (u64)s;
}
static int bits(u64 x) { return 64 - __builtin_clzll(x); }
static uint32_t brv(uint32_t x, int n) { uint32_t r = 0; while (n--) { r = r << 1 | (x & 1); x >>= 1; } return r; }

/* ---- NTT: the smallest primitive 2N-th root, output in bit-reversed order ---- */
struct ntt { struct mod m; u64 ninv; u64 *w, *wi; };
static int ntt_init(struct ntt *t, u64 q, uint32_t n, u64 *mem)
{
	mod_init(&t->m, q);
	if ((q - 1) % (2 * n)) return CCERR_PARAMETER;
	u64 root = 0;
	for (u64 x = 2; x < 1000 && !root; x++) {
		u64 r = powm(x, (q - 1) / (2 * n), &t->m);
		if (powm(r, n, &t->m) == q - 1) root = r;
	}
	if (!root) return CCERR_PARAMETER;
	u64 sq = mulm(root, root, &t->m), cur = root, min = root;
	for (uint32_t i = 0; i < n; i++, cur = mulm(cur, sq, &t->m)) if (cur < min) min = cur;
	int lg = bits(n) - 1;
	u64 inv = invm(min, &t->m), p = 1, pi = 1;
	t->w = mem; t->wi = mem + n;
	for (uint32_t i = 0; i < n; i++) {
		t->w[brv(i, lg)] = p; t->wi[brv(i, lg)] = pi;
		p = mulm(p, min, &t->m); pi = mulm(pi, inv, &t->m);
	}
	t->ninv = invm(n, &t->m);
	return 0;
}
static void ntt_fwd(const struct ntt *t, u64 *a, uint32_t n)
{
	u64 q = t->m.q;
	for (uint32_t m = 1, len = n / 2; m < n; m *= 2, len /= 2)
		for (uint32_t i = 0; i < m; i++)
			for (uint32_t j = 2 * i * len; j < 2 * i * len + len; j++) {
				u64 u = a[j], v = mulm(a[j + len], t->w[m + i], &t->m);
				a[j] = addm(u, v, q); a[j + len] = subm(u, v, q);
			}
}
static void ntt_inv(const struct ntt *t, u64 *a, uint32_t n)
{
	u64 q = t->m.q;
	for (uint32_t m = n / 2, len = 1; m >= 1; m /= 2, len *= 2)
		for (uint32_t i = 0; i < m; i++)
			for (uint32_t j = 2 * i * len; j < 2 * i * len + len; j++) {
				u64 u = a[j], v = a[j + len];
				a[j] = addm(u, v, q); a[j + len] = mulm(subm(u, v, q), t->wi[m + i], &t->m);
			}
	for (uint32_t j = 0; j < n; j++) a[j] = mulm(a[j], t->ninv, &t->m);
}

/* ---- objects ---- */
struct he_ctx {		/* cche_param_ctx */
	uint32_t scheme, n, nmod, skip0, skip1, simd;
	u64 t;
	u64 q[5];
	struct ntt ntt[5], tntt;
	struct mod tm;
	uint32_t *index;	/* SIMD slot i is coefficient index[i] of the plaintext's NTT */
	u64 mem[];
};
struct he_pt { const struct he_ctx *ctx; u64 nmod; u64 d[]; };		/* plaintext (nmod 1), dcrt plaintext, secret key */
struct he_ct { const struct he_ctx *ctx; uint32_t npolys, nmod; u64 cf; u64 d[]; };
struct he_ks { const struct he_ctx *ctx; uint32_t ngal, pad; uint32_t elt[]; };	/* Galois key; relinearization key with ngal 0 */

static uint32_t ct_nmod(const struct he_ctx *c) { return c->nmod > 1 ? c->nmod - 1 : 1; }	/* the last modulus is for key switching */
static u64 *poly(const struct he_ct *ct, uint32_t i) { return (u64 *)ct->d + (size_t)i * ct->nmod * ct->ctx->n; }
static size_t ct_size(const struct he_ctx *c, uint32_t nmod, uint32_t npolys) { return sizeof(struct he_ct) + 8 * (size_t)npolys * nmod * c->n; }
static size_t ks_count(uint32_t ngal) { return ngal ? ngal : 1; }
static size_t ks_hdr(uint32_t ngal) { return (sizeof(struct he_ks) + 4 * (size_t)ngal + 7) & ~(size_t)7; }
static size_t ks_size(const struct he_ctx *c, uint32_t ngal) { return ks_hdr(ngal) + ks_count(ngal) * ct_nmod(c) * ct_size(c, c->nmod, 2); }
static struct he_ct *ks_ct(const struct he_ks *k, uint32_t g, uint32_t i)
{
	const struct he_ctx *c = k->ctx;
	return (struct he_ct *)((char *)k + ks_hdr(k->ngal) + ((size_t)g * ct_nmod(c) + i) * ct_size(c, c->nmod, 2));
}

/* ---- polynomials in RNS form: nmod rows of n values ---- */
static void p_ntt(const struct he_ctx *c, u64 *p, uint32_t nmod, int inverse)
{
	for (uint32_t i = 0; i < nmod; i++) (inverse ? ntt_inv : ntt_fwd)(&c->ntt[i], p + (size_t)i * c->n, c->n);
}
static void p_add(const struct he_ctx *c, u64 *r, const u64 *a, const u64 *b, uint32_t nmod)
{
	for (uint32_t i = 0; i < nmod; i++) for (size_t j = i * (size_t)c->n; j < (i + 1) * (size_t)c->n; j++) r[j] = addm(a[j], b[j], c->q[i]);
}
static void p_mul(const struct he_ctx *c, u64 *r, const u64 *a, const u64 *b, uint32_t nmod)
{
	for (uint32_t i = 0; i < nmod; i++) for (size_t j = i * (size_t)c->n; j < (i + 1) * (size_t)c->n; j++) r[j] = mulm(a[j], b[j], &c->ntt[i].m);
}
static void p_neg(const struct he_ctx *c, u64 *r, uint32_t nmod)
{
	for (uint32_t i = 0; i < nmod; i++) for (size_t j = i * (size_t)c->n; j < (i + 1) * (size_t)c->n; j++) r[j] = subm(0, r[j], c->q[i]);
}
static void p_galois_coeff(const struct he_ctx *c, u64 *r, const u64 *a, uint32_t elt, uint32_t nmod)
{
	uint32_t n = c->n;
	for (uint32_t i = 0; i < nmod; i++)
		for (uint32_t j = 0, raw = 0; j < n; j++, raw += elt) {
			u64 v = a[i * (size_t)n + j];
			r[i * (size_t)n + (raw & (n - 1))] = raw & n ? subm(0, v, c->q[i]) : v;
		}
}
static void p_galois_eval(const struct he_ctx *c, u64 *r, const u64 *a, uint32_t elt, uint32_t nmod)
{
	uint32_t n = c->n;
	int lg = bits(n) - 1;
	for (uint32_t j = 0; j < n; j++) {
		uint32_t from = brv((elt * brv(j + n, lg + 1) >> 1) & (n - 1), lg);
		for (uint32_t i = 0; i < nmod; i++) r[i * (size_t)n + j] = a[i * (size_t)n + from];
	}
}

/* ---- parameter context ---- */
size_t cche_rng_seed_sizeof(void) { return SEED; }
uint32_t cche_encryption_params_polynomial_degree(uint32_t id) { const struct he_params *p = params_get(id); return p ? p->n : 0; }
u64 cche_encryption_params_plaintext_modulus(uint32_t id) { const struct he_params *p = params_get(id); return p ? p->t : 0; }
uint32_t cche_encryption_params_coefficient_nmoduli(uint32_t id) { const struct he_params *p = params_get(id); return p ? p->nmod : 0; }
void cche_encryption_params_coefficient_moduli(size_t n, u64 *out, uint32_t id)
{
	const struct he_params *p = params_get(id);
	for (size_t i = 0; p && i < n && i < p->nmod; i++) out[i] = p->q[i];
}

size_t cche_param_ctx_sizeof(uint32_t id)
{
	const struct he_params *p = params_get(id);
	if (!p) return 0;
	return sizeof(struct he_ctx) + 8 * (size_t)p->n * 2 * (p->nmod + 1) + 4 * (size_t)p->n;
}

int cche_param_ctx_init(struct he_ctx *c, uint32_t scheme, uint32_t id)
{
	const struct he_params *p = params_get(id);
	if (!p || scheme < 1 || scheme > 2) return CCERR_PARAMETER;
	uint32_t n = p->n;
	c->scheme = scheme; c->n = n; c->nmod = p->nmod; c->skip0 = p->skip0; c->skip1 = p->skip1; c->t = p->t;
	mod_init(&c->tm, p->t);
	for (uint32_t i = 0; i < p->nmod; i++) {
		c->q[i] = p->q[i];
		if (p->t >= p->q[i] || ntt_init(&c->ntt[i], p->q[i], n, c->mem + 2 * (size_t)n * i)) return CCERR_PARAMETER;
	}
	c->simd = !ntt_init(&c->tntt, p->t, n, c->mem + 2 * (size_t)n * p->nmod);
	c->index = (uint32_t *)(c->mem + 2 * (size_t)n * (p->nmod + 1));
	int lg = bits(n) - 1;
	for (uint32_t i = 0, e = 1; i < n / 2; i++, e = e * 3 & (2 * n - 1)) {
		c->index[i] = brv((e - 1) >> 1, lg);
		c->index[i + n / 2] = brv((2 * n - e - 1) >> 1, lg);
	}
	return 0;
}

uint32_t cche_param_ctx_he_scheme(const struct he_ctx *c) { return c->scheme; }
u64 cche_param_ctx_plaintext_modulus(const struct he_ctx *c) { return c->t; }
uint32_t cche_param_ctx_polynomial_degree(const struct he_ctx *c) { return c->n; }
const u64 *cche_param_ctx_coefficient_moduli(const struct he_ctx *c) { return c->q; }
uint32_t cche_param_ctx_key_ctx_nmoduli(const struct he_ctx *c) { return c->nmod; }
uint32_t cche_param_ctx_ciphertext_ctx_nmoduli(const struct he_ctx *c) { return ct_nmod(c); }
bool cche_param_ctx_supports_simd_encoding(const struct he_ctx *c) { return c->simd; }
int cche_param_ctx_plaintext_modulus_inverse(u64 *r, const struct he_ctx *c, u64 x)
{
	u64 v = invm(x, &c->tm);
	if (!v) return CCERR_PARAMETER;
	*r = v;
	return 0;
}

/* ---- coefficient packing: each value's bits above skip, most significant first ---- */
/* as macOS: a value that does not fit its width spills into the bits before it, and only in that case */
static void pack(uint8_t *out, size_t nbytes, const u64 *v, size_t n, int width, int skip)
{
	int room = 8;
	unsigned byte = 0;
	size_t o = 0;
	for (size_t i = 0; i < n; i++) {
		u64 x = v[i] >> skip;
		for (int left = width - skip; left > 0;) {
			if (!room) {
				if (o >= nbytes) return;
				out[o++] = (uint8_t)byte;
				byte = 0; room = 8;
				if (o == nbytes) return;
			}
			int take = left < room ? left : room;
			byte = byte << take | (unsigned)((x >> (left - take)) & (~0ULL >> (64 - left)));
			left -= take; room -= take;
		}
	}
	if (o < nbytes) out[o] = (uint8_t)(byte << room);
}
static void unpack(u64 *v, size_t n, const uint8_t *in, size_t nbytes, int width, int skip)
{
	int w = width - skip, have = 0;
	u128 acc = 0;
	size_t i = 0;
	for (size_t o = 0; o < nbytes && i < n; o++) {
		acc = acc << 8 | in[o];
		for (have += 8; have >= w && i < n; have -= w) v[i++] = ((u64)(acc >> (have - w)) & (~0ULL >> (64 - w))) << skip;
	}
	if (i < n) { v[i] = ((u64)acc & ((1ULL << have) - 1)) << (w - have + skip); }
}
int cche_bytes_to_coeffs(size_t ncoeffs, u64 *coeffs, size_t nbytes, const uint8_t *bytes, size_t width)
{
	if (width == 0 || width > 64) return CCERR_PARAMETER;
	if (width * ncoeffs != nbytes && (width + 8 * nbytes - 1) / width != ncoeffs) return CCERR_PARAMETER;
	unpack(coeffs, ncoeffs, bytes, nbytes, (int)width, 0);
	return 0;
}
int cche_coeffs_to_bytes(size_t nbytes, uint8_t *bytes, size_t ncoeffs, const u64 *coeffs, size_t width)
{
	if (width == 0 || width > 64) return CCERR_PARAMETER;
	if (width * ncoeffs != nbytes && (width + 8 * nbytes - 1) / width != ncoeffs) return CCERR_PARAMETER;
	pack(bytes, nbytes, coeffs, ncoeffs, (int)width, 0);
	return 0;
}

static size_t poly_nbytes(const struct he_ctx *c, uint32_t nmod, uint32_t skip)
{
	size_t s = 0;
	for (uint32_t i = 0; i < nmod; i++) s += ((size_t)c->n * (bits(c->q[i] - 1) - skip) + 7) / 8;
	return s;
}
static int poly_save(const struct he_ctx *c, uint8_t *out, const u64 *p, uint32_t nmod, uint32_t skip)
{
	if (skip && nmod != 1) return CCERR_PARAMETER;
	for (uint32_t i = 0; i < nmod; i++) {
		int width = bits(c->q[i] - 1);
		if (skip >= (uint32_t)width) return CCERR_PARAMETER;
		size_t len = ((size_t)c->n * (width - skip) + 7) / 8;
		pack(out, len, p + (size_t)i * c->n, c->n, width, (int)skip);
		out += len;
	}
	return 0;
}
static int poly_load(const struct he_ctx *c, u64 *p, const uint8_t *in, uint32_t nmod, uint32_t skip)
{
	if (skip && nmod != 1) return CCERR_PARAMETER;
	for (uint32_t i = 0; i < nmod; i++) {
		int width = bits(c->q[i] - 1);
		if (skip >= (uint32_t)width) return CCERR_PARAMETER;
		size_t len = ((size_t)c->n * (width - skip) + 7) / 8;
		unpack(p + (size_t)i * c->n, c->n, in, len, width, (int)skip);
		in += len;
	}
	return 0;
}
size_t cche_param_ctx_key_ctx_poly_nbytes(const struct he_ctx *c) { return poly_nbytes(c, c->nmod, 0); }

/* ---- randomness, drawn in the sizes macOS draws it ---- */
#define CHUNK(n) ((n) < 1024 ? (n) : 1024)
struct block_rng {	/* AES-128 CTR_DRBG from a 32 byte seed, read 4096 bytes at a time */
	struct ccrng_state rng;
	struct ccdrbg_info info;
	size_t used;
	uint8_t state[512], buf[4096];
};
static int block_generate(struct ccrng_state *r, size_t len, void *out)
{
	struct block_rng *b = (struct block_rng *)r;
	uint8_t *o = out;
	while (len) {
		if (b->used == sizeof b->buf) {
			int e = ccdrbg_generate(&b->info, b->state, sizeof b->buf, b->buf, 0, NULL);
			if (e) return e;
			b->used = 0;
		}
		size_t k = sizeof b->buf - b->used < len ? sizeof b->buf - b->used : len;
		memcpy(o, b->buf + b->used, k);
		b->used += k; o += k; len -= k;
	}
	return 0;
}
static int block_init(struct block_rng *b, const void *seed)
{
	struct { const struct ccmode_ctr *ctr; size_t keylen; u64 strict; const void *df; } custom = { ccaes_ctr_crypt_mode(), 16, 1, NULL };
	ccdrbg_factory_nistctr(&b->info, &custom);
	if (ccdrbg_context_size(&b->info) > sizeof b->state) return CCERR_INTERNAL;
	b->rng.generate = block_generate;
	b->used = sizeof b->buf;
	return ccdrbg_init(&b->info, b->state, SEED, seed, 0, NULL, 0, NULL);
}

/* values -1, 0, 1 from 96 bit numbers mod 3, the same value in every row */
static int rand_ternary(const struct he_ctx *c, u64 *p, uint32_t nmod, struct ccrng_state *rng)
{
	uint32_t n = c->n, chunk = CHUNK(n);
	uint8_t buf[12 * 1024];
	int e = 0;
	for (uint32_t j = 0; j < n && !e; j++) {
		if (j % chunk == 0 && (e = rng->generate(rng, 12 * (size_t)chunk, buf))) break;
		const uint8_t *s = buf + 12 * (j % chunk);
		uint32_t w[3];
		memcpy(w, s, 12);
		/* 2^32 = 1 mod 3 */
		u64 sum = (u64)w[0] + w[1] + w[2];
		uint32_t v = (uint32_t)(sum % 3);
		for (uint32_t i = 0; i < nmod; i++) p[(size_t)i * n + j] = v ? v - 1 : c->q[i] - 1;
	}
	cc_clear(sizeof buf, buf);
	return e;
}
/* uniform: 128 bit numbers mod q, row by row */
static int rand_uniform(const struct he_ctx *c, u64 *p, uint32_t nmod, struct ccrng_state *rng)
{
	uint32_t n = c->n, chunk = CHUNK(n);
	uint8_t buf[16 * 1024];
	for (uint32_t i = 0; i < nmod; i++)
		for (uint32_t j = 0; j < n; j++) {
			if (j % chunk == 0) { int e = rng->generate(rng, 16 * (size_t)chunk, buf); if (e) return e; }
			u128 v;
			memcpy(&v, buf + 16 * (j % chunk), 16);
			/* reduce the high half first so the quotient fits */
			u64 hi = red((u64)(v >> 64), &c->ntt[i].m);
			p[(size_t)i * n + j] = red((u128)hi << 64 | (u64)v, &c->ntt[i].m);
		}
	return 0;
}
/* centred binomial with k = 21 (standard deviation 3.2): 42 bits from each 6 bytes */
static int rand_cbd(const struct he_ctx *c, u64 *p, uint32_t nmod, struct ccrng_state *rng)
{
	uint32_t n = c->n, chunk = CHUNK(n);
	uint8_t buf[6 * 1024 + 2] = { 0 };
	int e = 0;
	for (uint32_t j = 0; j < n; j++) {
		if (j % chunk == 0 && (e = rng->generate(rng, 6 * (size_t)chunk, buf))) break;
		u64 x;
		memcpy(&x, buf + 6 * (j % chunk), 8);
		int64_t v = __builtin_popcountll(x & 0x1fffff) - __builtin_popcountll(x & 0x3ffffe00000ULL);
		for (uint32_t i = 0; i < nmod; i++) p[(size_t)i * n + j] = (u64)v + (c->q[i] & (u64)(v >> 63));
	}
	cc_clear(sizeof buf, buf);
	return e;
}

/* ---- secret key: ternary, kept in NTT form over every modulus ---- */
size_t cche_secret_key_sizeof(const struct he_ctx *c) { return sizeof(struct he_pt) + 8 * (size_t)c->nmod * c->n; }
int cche_secret_key_generate(struct he_pt *sk, const struct he_ctx *c, struct ccrng_state *rng)
{
	sk->ctx = c; sk->nmod = c->nmod;
	int e = rand_ternary(c, sk->d, c->nmod, rng);
	if (!e) p_ntt(c, sk->d, c->nmod, 0);
	return e;
}
int cche_secret_key_generate_from_seed(struct he_pt *sk, const struct he_ctx *c, const void *seed)
{
	struct block_rng *b = malloc(sizeof *b);
	if (!b) return HE_ALLOC;
	int e = block_init(b, seed);
	if (!e) e = cche_secret_key_generate(sk, c, &b->rng);
	cc_clear(sizeof *b, b);
	free(b);
	return e;
}

/* (-(a s + e), a) over nmod moduli; a comes from a new seed when the caller wants one */
static int encrypt_zero(struct he_ct *ct, const struct he_ctx *c, const struct he_pt *sk, uint32_t nmod, int eval, void *seed, struct ccrng_state *rng)
{
	if (!nmod || nmod > c->nmod || sk->ctx->n != c->n || sk->nmod < nmod) return CCERR_PARAMETER;
	ct->ctx = c; ct->npolys = 2; ct->nmod = nmod; ct->cf = 1;
	u64 *c0 = poly(ct, 0), *a = poly(ct, 1);
	u64 *err = malloc(8 * (size_t)nmod * c->n);
	if (!err) return HE_ALLOC;
	int e;
	if (seed) {
		struct block_rng *b = malloc(sizeof *b);
		if (!b) { free(err); return HE_ALLOC; }
		e = rng->generate(rng, SEED, seed);
		if (!e) e = block_init(b, seed);
		if (!e) e = rand_uniform(c, a, nmod, &b->rng);
		free(b);
	} else e = rand_uniform(c, a, nmod, rng);
	if (!e) e = rand_cbd(c, err, nmod, rng);
	if (!e) {
		if (c->scheme == 2) for (uint32_t i = 0; i < nmod; i++) for (uint32_t j = 0; j < c->n; j++) err[i * (size_t)c->n + j] = mulm(err[i * (size_t)c->n + j], c->t, &c->ntt[i].m);
		p_mul(c, c0, a, sk->d, nmod);
		if (eval) p_ntt(c, err, nmod, 0);
		else { p_ntt(c, c0, nmod, 1); p_ntt(c, a, nmod, 1); }
		p_add(c, c0, c0, err, nmod);
		p_neg(c, c0, nmod);
	}
	cc_clear(8 * (size_t)nmod * c->n, err);
	free(err);
	return e;
}

/* ---- ciphertexts ---- */
uint32_t cche_ciphertext_fresh_npolys(void) { return 2; }
u64 cche_ciphertext_fresh_correction_factor(void) { return 1; }
u64 cche_ciphertext_correction_factor(const struct he_ct *ct) { return ct->cf; }
size_t cche_ciphertext_sizeof(const struct he_ctx *c, uint32_t nmod, uint32_t npolys) { return ct_size(c, nmod, npolys); }
int cche_ciphertext_fwd_ntt(struct he_ct *ct) { for (uint32_t i = 0; i < ct->npolys; i++) p_ntt(ct->ctx, poly(ct, i), ct->nmod, 0); return 0; }
int cche_ciphertext_inv_ntt(struct he_ct *ct) { for (uint32_t i = 0; i < ct->npolys; i++) p_ntt(ct->ctx, poly(ct, i), ct->nmod, 1); return 0; }

/* as on macOS, a result argument must already be a ciphertext of the input's shape (a copy of it, an encryption) */
static int same_shape(const struct he_ct *r, const struct he_ct *ct) { return r->npolys == ct->npolys && r->nmod == ct->nmod && r->ctx && r->ctx->n == ct->ctx->n; }

/* BFV adds round(q m / t); BGV adds cf m mod t */
int cche_ciphertext_plaintext_add(struct he_ct *r, const struct he_ct *ct, const struct he_pt *pt)
{
	const struct he_ctx *c = ct->ctx;
	uint32_t n = c->n, nmod = ct->nmod;
	if (ct->npolys != 2 || pt->ctx->n != n || pt->ctx->t != c->t || (c->scheme == 1 && ct->cf != 1) || !same_shape(r, ct)) return CCERR_PARAMETER;
	if (r != ct) memmove(r, ct, ct_size(c, nmod, 2));
	u64 qt = 1;
	for (uint32_t i = 0; i < nmod; i++) qt = mulm(qt, red(c->q[i], &c->tm), &c->tm);
	u64 *c0 = poly(r, 0);
	for (uint32_t i = 0; i < nmod; i++) {
		const struct mod *m = &c->ntt[i].m;
		u64 delta = mulm(subm(0, red(qt, m), m->q), invm(c->t, m), m);	/* floor(q / t) */
		for (uint32_t j = 0; j < n; j++) {
			u64 v;
			if (c->scheme == 1) {
				u64 rem, adj = quot((u128)qt * pt->d[j] + (c->t + 1) / 2, &c->tm, &rem);
				v = addm(mulm(delta, pt->d[j], m), red(adj, m), m->q);
			} else v = mulm(pt->d[j], r->cf, &c->tm);
			c0[i * (size_t)n + j] = addm(c0[i * (size_t)n + j], v, m->q);
		}
	}
	return 0;
}

int cche_encrypt_symmetric(struct he_ct *ct, const struct he_pt *pt, const struct he_ctx *c, const struct he_pt *sk, uint32_t nmod, void *seed, struct ccrng_state *rng)
{
	int e = encrypt_zero(ct, c, sk, nmod, 0, seed, rng);
	return e ? e : cche_ciphertext_plaintext_add(ct, ct, pt);
}

int cche_decrypt(struct he_pt *pt, const struct he_ctx *c, const struct he_ct *ct, const struct he_pt *sk)
{
	uint32_t n = c->n, nmod = ct->nmod;
	if (ct->npolys != 2 || ct->ctx->n != n || sk->ctx->n != n || sk->nmod < nmod) return CCERR_PARAMETER;
	u64 *x = malloc(8 * (size_t)nmod * n);
	if (!x) return HE_ALLOC;
	memcpy(x, poly(ct, 1), 8 * (size_t)nmod * n);
	p_ntt(c, x, nmod, 0);
	p_mul(c, x, x, sk->d, nmod);
	p_ntt(c, x, nmod, 1);
	p_add(c, x, x, poly(ct, 0), nmod);

	/* CRT: x = sum y_i q/q_i - v q with y_i = x_i (q/q_i)^-1 mod q_i */
	u64 hinv[5], qt = 1;
	for (uint32_t i = 0; i < nmod; i++) {
		const struct mod *m = &c->ntt[i].m;
		u64 h = 1;
		for (uint32_t k = 0; k < nmod; k++) if (k != i) h = mulm(h, red(c->q[k], m), m);
		hinv[i] = invm(h, m);
		qt = mulm(qt, red(c->q[i], &c->tm), &c->tm);
	}
	u64 cfinv = invm(ct->cf, &c->tm);
	pt->ctx = c; pt->nmod = 1;
	for (uint32_t j = 0; j < n; j++) {
		u64 sum = 0;
		u128 frac = 0;
		for (uint32_t i = 0; i < nmod; i++) {
			const struct mod *m = &c->ntt[i].m;
			u64 y = mulm(x[i * (size_t)n + j], hinv[i], m), rem;
			if (c->scheme == 1) {	/* round(sum t y_i / q_i) mod t */
				u64 whole = quot((u128)c->t * y, m, &rem);
				sum = addm(sum, red(whole, &c->tm), c->t);
				frac += quot((u128)rem << 64, m, &rem);
			} else {		/* the centred x mod t */
				u64 h = 1;
				for (uint32_t k = 0; k < nmod; k++) if (k != i) h = mulm(h, red(c->q[k], &c->tm), &c->tm);
				sum = addm(sum, mulm(red(y, &c->tm), h, &c->tm), c->t);
				frac += quot((u128)y << 64, m, &rem);
			}
		}
		u64 v = (u64)((frac + ((u128)1 << 63)) >> 64);
		if (c->scheme == 1) sum = addm(sum, red(v, &c->tm), c->t);
		else sum = mulm(subm(sum, mulm(red(v, &c->tm), qt, &c->tm), c->t), cfinv, &c->tm);
		pt->d[j] = sum;
	}
	cc_clear(8 * (size_t)nmod * n, x);
	free(x);
	return 0;
}

/* ---- serialization: npolys (16 bits) and the polynomials; a seeded ciphertext is its first polynomial only ---- */
static size_t ct_nbytes(const struct he_ct *ct, const uint32_t *skip)
{
	size_t s = 2;
	for (uint32_t i = 0; i < ct->npolys; i++) s += poly_nbytes(ct->ctx, ct->nmod, skip ? skip[i] : 0);
	return s;
}
size_t cche_serialize_ciphertext_coeff_nbytes(const struct he_ct *ct, const uint32_t *skip) { return ct_nbytes(ct, skip); }
size_t cche_serialize_ciphertext_eval_nbytes(const struct he_ct *ct) { return ct_nbytes(ct, NULL); }
size_t cche_serialize_seeded_ciphertext_coeff_nbytes(const struct he_ct *ct) { return poly_nbytes(ct->ctx, ct->nmod, 0); }
size_t cche_serialize_seeded_ciphertext_eval_nbytes(const struct he_ct *ct) { return poly_nbytes(ct->ctx, ct->nmod, 0); }
/* the low bits each polynomial may drop when the ciphertext is only going to be decrypted (one modulus) */
void cche_serialize_ciphertext_coeff_max_nskip_lsbs(uint32_t *skip, const struct he_ct *ct)
{
	for (uint32_t i = 0; i < ct->npolys; i++) skip[i] = 0;
	if (ct->npolys != 2) return;
	skip[0] = ct->ctx->skip0;
	skip[1] = ct->ctx->skip1;
}
int cche_serialize_ciphertext_coeff(size_t nbytes, uint8_t *out, const struct he_ct *ct, const uint32_t *skip)
{
	if (nbytes != ct_nbytes(ct, skip) || ct->npolys > 0xffff) return CCERR_PARAMETER;
	if (skip) {
		uint32_t max[2];
		if (ct->npolys != 2) return CCERR_PARAMETER;
		cche_serialize_ciphertext_coeff_max_nskip_lsbs(max, ct);
		if (skip[0] > max[0] || skip[1] > max[1]) return CCERR_PARAMETER;
	}
	out[0] = (uint8_t)ct->npolys; out[1] = (uint8_t)(ct->npolys >> 8);
	out += 2;
	for (uint32_t i = 0; i < ct->npolys; i++) {
		uint32_t s = skip ? skip[i] : 0;
		int e = poly_save(ct->ctx, out, poly(ct, i), ct->nmod, s);
		if (e) return e;
		out += poly_nbytes(ct->ctx, ct->nmod, s);
	}
	return 0;
}
int cche_serialize_ciphertext_eval(size_t nbytes, uint8_t *out, const struct he_ct *ct) { return cche_serialize_ciphertext_coeff(nbytes, out, ct, NULL); }
int cche_serialize_seeded_ciphertext_eval(size_t nbytes, uint8_t *out, const struct he_ct *ct)
{
	if (nbytes != poly_nbytes(ct->ctx, ct->nmod, 0)) return CCERR_PARAMETER;
	return poly_save(ct->ctx, out, poly(ct, 0), ct->nmod, 0);
}
int cche_serialize_seeded_ciphertext_coeff(size_t nbytes, uint8_t *out, const struct he_ct *ct) { return cche_serialize_seeded_ciphertext_eval(nbytes, out, ct); }

int cche_deserialize_ciphertext_coeff(struct he_ct *ct, size_t nbytes, const uint8_t *in, const struct he_ctx *c, uint32_t nmod, uint32_t npolys, u64 cf,
    const uint32_t *skip)
{
	if (!nmod || nmod > c->nmod || !npolys || npolys > 0xffff) return CCERR_PARAMETER;
	ct->ctx = c; ct->npolys = npolys; ct->nmod = nmod; ct->cf = 1;
	if (nbytes != ct_nbytes(ct, skip) || (in[0] | (uint32_t)in[1] << 8) != npolys) return CCERR_PARAMETER;
	in += 2;
	for (uint32_t i = 0; i < npolys; i++) {
		uint32_t s = skip ? skip[i] : 0;
		int e = poly_load(c, poly(ct, i), in, nmod, s);
		if (e) return e;
		in += poly_nbytes(c, nmod, s);
	}
	ct->cf = cf;
	return 0;
}
int cche_deserialize_ciphertext_eval(struct he_ct *ct, size_t nbytes, const uint8_t *in, const struct he_ctx *c, uint32_t nmod, uint32_t npolys, u64 cf)
{
	return cche_deserialize_ciphertext_coeff(ct, nbytes, in, c, nmod, npolys, cf, NULL);
}
int cche_deserialize_seeded_ciphertext_eval(struct he_ct *ct, size_t nbytes, const uint8_t *in, const void *seed, const struct he_ctx *c, uint32_t nmod, u64 cf)
{
	if (!nmod || nmod > c->nmod || nbytes != poly_nbytes(c, nmod, 0)) return CCERR_PARAMETER;
	ct->ctx = c; ct->npolys = 2; ct->nmod = nmod; ct->cf = 1;
	int e = poly_load(c, poly(ct, 0), in, nmod, 0);
	if (e) return e;
	struct block_rng *b = malloc(sizeof *b);
	if (!b) return HE_ALLOC;
	e = block_init(b, seed);
	if (!e) e = rand_uniform(c, poly(ct, 1), nmod, &b->rng);
	free(b);
	if (!e) ct->cf = cf;
	return e;
}
int cche_deserialize_seeded_ciphertext_coeff(struct he_ct *ct, size_t nbytes, const uint8_t *in, const void *seed, const struct he_ctx *c, uint32_t nmod, u64 cf)
{
	int e = cche_deserialize_seeded_ciphertext_eval(ct, nbytes, in, seed, c, nmod, cf);
	if (!e) p_ntt(c, poly(ct, 1), nmod, 1);	/* the first polynomial was stored as coefficients */
	return e;
}

/* ---- key switching keys: for each ciphertext modulus i an encryption of zero plus (q_special mod q_i) * target in row i ---- */
static int ks_generate(struct he_ks *k, uint32_t g, const u64 *target, const struct he_pt *sk, uint8_t *seeds, struct ccrng_state *rng)
{
	const struct he_ctx *c = k->ctx;
	for (uint32_t i = 0; i < ct_nmod(c); i++) {
		struct he_ct *ct = ks_ct(k, g, i);
		int e = encrypt_zero(ct, c, sk, c->nmod, 1, seeds ? seeds + SEED * (size_t)i : NULL, rng);
		if (e) return e;
		const struct mod *m = &c->ntt[i].m;
		u64 f = red(c->q[c->nmod - 1], m), *row = poly(ct, 0) + (size_t)i * c->n;
		for (uint32_t j = 0; j < c->n; j++) row[j] = addm(row[j], mulm(f, target[i * (size_t)c->n + j], m), m->q);
	}
	return 0;
}
static int elts_ok(const struct he_ctx *c, size_t n, const uint32_t *elt)
{
	for (size_t i = 0; i < n; i++) {
		if (elt[i] < 2 || !(elt[i] & 1) || elt[i] >= 2 * c->n) return 0;
		for (size_t j = 0; j < i; j++) if (elt[j] == elt[i]) return 0;
	}
	return 1;
}
size_t cche_galois_key_sizeof(const struct he_ctx *c, uint32_t ngal) { return ks_size(c, ngal); }
size_t cche_relin_key_sizeof(const struct he_ctx *c) { return ks_size(c, 0); }

int cche_galois_key_generate(struct he_ks *k, uint32_t ngal, const uint32_t *elt, const struct he_pt *sk, const struct he_ctx *c, size_t seeds_len,
    uint8_t *seeds, struct ccrng_state *rng)
{
	if (!ngal || c->nmod < 2 || (seeds_len && seeds_len != SEED * (size_t)ngal * ct_nmod(c)) || !elts_ok(c, ngal, elt)) return CCERR_PARAMETER;
	k->ctx = c; k->ngal = ngal;
	memcpy(k->elt, elt, 4 * (size_t)ngal);
	u64 *target = malloc(8 * (size_t)c->nmod * c->n);
	if (!target) return HE_ALLOC;
	int e = 0;
	for (uint32_t g = 0; g < ngal && !e; g++) {
		p_galois_eval(c, target, sk->d, elt[g], c->nmod);
		e = ks_generate(k, g, target, sk, seeds ? seeds + SEED * (size_t)g * ct_nmod(c) : NULL, rng);
	}
	cc_clear(8 * (size_t)c->nmod * c->n, target);
	free(target);
	return e;
}
int cche_relin_key_generate(struct he_ks *k, const struct he_pt *sk, const struct he_ctx *c, size_t seeds_len, uint8_t *seeds, struct ccrng_state *rng)
{
	if (c->nmod < 2 || (seeds_len && seeds_len != SEED * (size_t)ct_nmod(c))) return CCERR_PARAMETER;
	k->ctx = c; k->ngal = 0;
	u64 *target = malloc(8 * (size_t)c->nmod * c->n);
	if (!target) return HE_ALLOC;
	p_mul(c, target, sk->d, sk->d, c->nmod);
	int e = ks_generate(k, 0, target, sk, seeds, rng);
	cc_clear(8 * (size_t)c->nmod * c->n, target);
	free(target);
	return e;
}
/* saved keys are the first polynomials, ciphertext after ciphertext; the seeds were given at generation */
static int ks_save(size_t nbytes, uint8_t *out, const struct he_ks *k)
{
	const struct he_ctx *c = k->ctx;
	size_t one = poly_nbytes(c, c->nmod, 0);
	if (nbytes != one * ks_count(k->ngal) * ct_nmod(c)) return CCERR_PARAMETER;
	for (uint32_t g = 0; g < ks_count(k->ngal); g++)
		for (uint32_t i = 0; i < ct_nmod(c); i++, out += one) {
			int e = poly_save(c, out, poly(ks_ct(k, g, i), 0), c->nmod, 0);
			if (e) return e;
		}
	return 0;
}
static int ks_load(struct he_ks *k, size_t nbytes, const uint8_t *in, size_t seeds_len, const uint8_t *seeds)
{
	const struct he_ctx *c = k->ctx;
	size_t one = poly_nbytes(c, c->nmod, 0), cts = ks_count(k->ngal) * ct_nmod(c);
	if (nbytes != one * cts || seeds_len != SEED * cts) return CCERR_PARAMETER;
	for (uint32_t g = 0; g < ks_count(k->ngal); g++)
		for (uint32_t i = 0; i < ct_nmod(c); i++, in += one, seeds += SEED) {
			int e = cche_deserialize_seeded_ciphertext_eval(ks_ct(k, g, i), one, in, seeds, c, c->nmod, 1);
			if (e) return e;
		}
	return 0;
}
int cche_galois_key_save(size_t nbytes, uint8_t *out, const struct he_ks *k) { return ks_save(nbytes, out, k); }
int cche_relin_key_save(size_t nbytes, uint8_t *out, const struct he_ks *k) { return ks_save(nbytes, out, k); }
int cche_galois_key_load(struct he_ks *k, uint32_t ngal, const uint32_t *elt, const struct he_ctx *c, size_t nbytes, const uint8_t *in, size_t seeds_len,
    const uint8_t *seeds)
{
	if (!ngal || c->nmod < 2 || !elts_ok(c, ngal, elt)) return CCERR_PARAMETER;
	k->ctx = c; k->ngal = ngal;
	memcpy(k->elt, elt, 4 * (size_t)ngal);
	return ks_load(k, nbytes, in, seeds_len, seeds);
}
int cche_relin_key_load(struct he_ks *k, const struct he_ctx *c, size_t nbytes, const uint8_t *in, size_t seeds_len, const uint8_t *seeds)
{
	if (c->nmod < 2) return CCERR_PARAMETER;
	k->ctx = c; k->ngal = 0;
	return ks_load(k, nbytes, in, seeds_len, seeds);
}

/* (x - d) / q_last, d = x mod q_last rounded (BFV), or x_last + q_last [-x_last / q_last]_t, a multiple of t (BGV) */
static void mod_switch_down(const struct he_ctx *c, u64 *r, const u64 *x, uint32_t nmod)	/* x: nmod rows and the special modulus's row */
{
	uint32_t n = c->n;
	const struct mod *ml = &c->ntt[c->nmod - 1].m;
	u64 ql = ml->q, half = ql / 2;
	const u64 *xl = x + (size_t)nmod * n;
	u64 qlinv_t = c->scheme == 2 ? invm(ql, &c->tm) : 0;
	for (uint32_t i = 0; i < nmod; i++) {
		const struct mod *m = &c->ntt[i].m;
		u64 inv = invm(ql, m), qlm = red(ql, m);
		for (uint32_t j = 0; j < n; j++) {
			u64 d;
			if (c->scheme == 1) d = subm(red(addm(xl[j], half, ql), m), red(half, m), m->q);
			else {
				u64 u = mulm(subm(0, red(xl[j], &c->tm), c->t), qlinv_t, &c->tm);
				d = addm(red(xl[j], m), mulm(red(u, m), qlm, m), m->q);
			}
			r[i * (size_t)n + j] = mulm(subm(x[i * (size_t)n + j], d, m->q), inv, m);
		}
	}
}

int cche_ciphertext_apply_galois(struct he_ct *r, const struct he_ct *ct, uint32_t elt, const struct he_ks *k)
{
	uint32_t g = 0;
	while (g < k->ngal && k->elt[g] != elt) g++;
	const struct he_ctx *c = k->ctx;
	uint32_t n = c->n, nmod = ct->nmod;
	if (g == k->ngal || r == ct || !same_shape(r, ct) || ct->npolys != 2 || ct->ctx->n != n || nmod > ct_nmod(c)) return CCERR_PARAMETER;
	size_t row = n, kmod = nmod + 1;
	u64 *target = malloc(8 * row * nmod), *acc = calloc(2 * kmod * row, 8), *digit = malloc(8 * row), *down = malloc(8 * row * nmod);
	int e = HE_ALLOC;
	if (!target || !acc || !digit || !down) goto out;
	r->ctx = ct->ctx; r->npolys = 2; r->nmod = nmod; r->cf = ct->cf;
	p_galois_coeff(c, poly(r, 0), poly(ct, 0), elt, nmod);
	p_galois_coeff(c, target, poly(ct, 1), elt, nmod);
	for (uint32_t i = 0; i < nmod; i++) {
		const struct he_ct *key = ks_ct(k, g, i);
		for (uint32_t m = 0; m < kmod; m++) {
			uint32_t km = m == nmod ? c->nmod - 1 : m;	/* the key's row for this modulus */
			const struct mod *md = &c->ntt[km].m;
			for (uint32_t j = 0; j < n; j++) digit[j] = red(target[i * row + j], md);
			ntt_fwd(&c->ntt[km], digit, n);
			for (uint32_t p = 0; p < 2; p++) {
				u64 *a = acc + (p * kmod + m) * row;
				const u64 *s = poly(key, p) + km * row;
				for (uint32_t j = 0; j < n; j++) a[j] = addm(a[j], mulm(digit[j], s[j], md), md->q);
			}
		}
	}
	for (uint32_t p = 0; p < 2; p++) {
		for (uint32_t m = 0; m < kmod; m++) ntt_inv(&c->ntt[m == nmod ? c->nmod - 1 : m], acc + (p * kmod + m) * row, n);
		mod_switch_down(c, down, acc + p * kmod * row, nmod);
		if (p == 0) p_add(c, poly(r, 0), poly(r, 0), down, nmod);
		else memcpy(poly(r, 1), down, 8 * row * nmod);
	}
	e = 0;
out:
	free(target); free(acc); free(digit); free(down);
	return e;
}

static int galois_elt(uint32_t *r, int32_t step, uint32_t n)
{
	uint32_t m = step < 0 ? -(uint32_t)step : (uint32_t)step;
	if (!n || (n & (n - 1)) || m >= n / 2) return CCERR_PARAMETER;
	uint32_t k = step >= 0 ? m : n / 2 - m, e = 1;
	while (k--) e = e * 3 & (2 * n - 1);
	*r = e;
	return 0;
}
int cche_ciphertext_galois_elt_rotate_rows_left(uint32_t *r, int32_t step, uint32_t n) { return galois_elt(r, step, n); }
int cche_ciphertext_galois_elt_rotate_rows_right(uint32_t *r, int32_t step, uint32_t n) { return galois_elt(r, -step, n); }
int cche_ciphertext_galois_elt_swap_columns(uint32_t *r, uint32_t n)
{
	if (!n || (n & (n - 1))) return CCERR_PARAMETER;
	*r = 2 * n - 1;
	return 0;
}

/* ---- plaintexts ---- */
size_t cche_plaintext_sizeof(const struct he_ctx *c) { return sizeof(struct he_pt) + 8 * (size_t)c->n; }
size_t cche_dcrt_plaintext_sizeof(const struct he_ctx *c, uint32_t nmod) { return sizeof(struct he_pt) + 8 * (size_t)nmod * c->n; }

int cche_encode_poly_uint64(struct he_pt *pt, const struct he_ctx *c, uint32_t nv, const u64 *v)
{
	pt->ctx = c; pt->nmod = 1;
	if (nv > c->n) return CCERR_PARAMETER;
	for (uint32_t i = 0; i < c->n; i++) {
		u64 x = i < nv ? v[i] : 0;
		if (x >= c->t) return CCERR_PARAMETER;
		pt->d[i] = x;
	}
	return 0;
}
int cche_decode_poly_uint64(uint32_t nv, u64 *v, const struct he_pt *pt)
{
	if (nv > pt->ctx->n) return CCERR_PARAMETER;
	for (uint32_t i = 0; i < nv; i++) { if (pt->d[i] >= pt->ctx->t) return CCERR_PARAMETER; v[i] = pt->d[i]; }
	return 0;
}
enum { ENC_UNSIGNED, ENC_CENTRED, ENC_REDUCED };
static int encode_simd(struct he_pt *pt, const struct he_ctx *c, uint32_t nv, const void *values, int how)
{
	pt->ctx = c; pt->nmod = 1;
	if (!c->simd || nv > c->n) return CCERR_PARAMETER;
	memset(pt->d, 0, 8 * (size_t)c->n);
	int64_t max = (int64_t)((c->t - 1) >> 1), min = -(int64_t)(c->t >> 1);
	for (uint32_t i = 0; i < nv; i++) {
		int64_t s = ((const int64_t *)values)[i];
		u64 x = (u64)s;
		if (how == ENC_UNSIGNED) { if (x >= c->t) return CCERR_PARAMETER; }
		else if (how == ENC_CENTRED) {
			if (s > max || s < min) return CCERR_PARAMETER;
			if (s < 0) x += c->t;
		} else {
			x = red(s < 0 ? -x : x, &c->tm);
			if (s < 0) x = subm(0, x, c->t);
		}
		pt->d[c->index[i]] = x;
	}
	ntt_inv(&c->tntt, pt->d, c->n);
	return 0;
}
int cche_encode_simd_uint64(struct he_pt *pt, const struct he_ctx *c, uint32_t nv, const u64 *v) { return encode_simd(pt, c, nv, v, ENC_UNSIGNED); }
int cche_encode_simd_int64(struct he_pt *pt, const struct he_ctx *c, uint32_t nv, const int64_t *v) { return encode_simd(pt, c, nv, v, ENC_CENTRED); }
int cche_encode_simd_reduced_int64(struct he_pt *pt, const struct he_ctx *c, uint32_t nv, const int64_t *v) { return encode_simd(pt, c, nv, v, ENC_REDUCED); }

int cche_decode_simd_uint64(const struct he_ctx *c, uint32_t nv, u64 *v, const struct he_pt *pt)
{
	if (!c->simd || nv > c->n || pt->ctx->n != c->n) return CCERR_PARAMETER;
	u64 *x = malloc(8 * (size_t)c->n);
	if (!x) return HE_ALLOC;
	memcpy(x, pt->d, 8 * (size_t)c->n);
	ntt_fwd(&c->tntt, x, c->n);
	for (uint32_t i = 0; i < nv; i++) v[i] = x[c->index[i]];
	free(x);
	return 0;
}
int cche_decode_simd_int64(const struct he_ctx *c, uint32_t nv, int64_t *v, const struct he_pt *pt)
{
	int e = cche_decode_simd_uint64(c, nv, (u64 *)v, pt);
	for (uint32_t i = 0; !e && i < nv; i++) if ((u64)v[i] > (c->t - 1) / 2) v[i] -= (int64_t)c->t;
	return e;
}

/* a plaintext lifted centred into the ciphertext moduli, in NTT form */
int cche_dcrt_plaintext_encode(struct he_pt *r, const struct he_pt *pt, const struct he_ctx *c, uint32_t nmod)
{
	if (!nmod || nmod > ct_nmod(c) || pt->ctx->n != c->n || pt->ctx->t != c->t) return CCERR_PARAMETER;
	r->ctx = c; r->nmod = nmod;
	for (uint32_t i = 0; i < nmod; i++) {
		u64 *row = r->d + (size_t)i * c->n;
		for (uint32_t j = 0; j < c->n; j++) row[j] = pt->d[j] >= (c->t + 1) / 2 ? c->q[i] - (c->t - pt->d[j]) : pt->d[j];
		ntt_fwd(&c->ntt[i], row, c->n);
	}
	return 0;
}
static int ct_mul(struct he_ct *r, const struct he_ct *ct, const struct he_pt *d, int eval)
{
	const struct he_ctx *c = ct->ctx;
	if (d->ctx->n != c->n || d->nmod != ct->nmod || !same_shape(r, ct)) return CCERR_PARAMETER;
	if (r != ct) memmove(r, ct, ct_size(c, ct->nmod, ct->npolys));
	for (uint32_t i = 0; i < r->npolys; i++) {
		if (!eval) p_ntt(c, poly(r, i), r->nmod, 0);
		p_mul(c, poly(r, i), poly(r, i), d->d, r->nmod);
		if (!eval) p_ntt(c, poly(r, i), r->nmod, 1);
	}
	return 0;
}
int cche_ciphertext_coeff_dcrt_plaintext_mul(struct he_ct *r, const struct he_ct *ct, const struct he_pt *d) { return ct_mul(r, ct, d, 0); }
int cche_ciphertext_eval_dcrt_plaintext_mul(struct he_ct *r, const struct he_ct *ct, const struct he_pt *d) { return ct_mul(r, ct, d, 1); }
static int ct_mul_plain(struct he_ct *r, const struct he_ct *ct, const struct he_pt *pt, int eval)
{
	struct he_pt *d = malloc(cche_dcrt_plaintext_sizeof(ct->ctx, ct->nmod));
	if (!d) return HE_ALLOC;
	int e = cche_dcrt_plaintext_encode(d, pt, ct->ctx, ct->nmod);
	if (!e) e = ct_mul(r, ct, d, eval);
	free(d);
	return e;
}
int cche_ciphertext_coeff_plaintext_mul(struct he_ct *r, const struct he_ct *ct, const struct he_pt *pt) { return ct_mul_plain(r, ct, pt, 0); }
int cche_ciphertext_eval_plaintext_mul(struct he_ct *r, const struct he_ct *ct, const struct he_pt *pt) { return ct_mul_plain(r, ct, pt, 1); }

/* ---- a ciphertext as plaintexts (for another round of computation on it): digits of floor(log2 t) bits above the skipped ones ---- */
static uint32_t ndigits(const struct he_ctx *c, uint32_t i, uint32_t skip)
{
	uint32_t s = bits(c->t) - 1, w = bits(c->q[i] - 1);
	return skip >= w ? 0 : (w - skip + s - 1) / s;
}
int cche_ciphertext_coeff_decompose_nptexts(uint32_t *n, const struct he_ct *ct, const uint32_t *skip)
{
	uint32_t total = 0;
	for (uint32_t p = 0; p < ct->npolys; p++)
		for (uint32_t i = 0; i < ct->nmod; i++) {
			uint32_t s = skip ? skip[p * ct->nmod + i] : 0;
			if (s >= (uint32_t)bits(ct->ctx->q[i] - 1)) return CCERR_PARAMETER;
			total += ndigits(ct->ctx, i, s);
		}
	*n = total;
	return 0;
}
int cche_ciphertext_coeff_decompose(uint32_t n, struct he_pt **pts, const struct he_ct *ct, const uint32_t *skip)
{
	const struct he_ctx *c = ct->ctx;
	uint32_t want, k = 0, w = bits(c->t) - 1;
	int e = cche_ciphertext_coeff_decompose_nptexts(&want, ct, skip);
	if (e) return e;
	if (n != want) return CCERR_PARAMETER;
	for (uint32_t p = 0; p < ct->npolys; p++)
		for (uint32_t i = 0; i < ct->nmod; i++) {
			uint32_t s = skip ? skip[p * ct->nmod + i] : 0;
			for (uint32_t d = 0, nd = ndigits(c, i, s); d < nd; d++, k++, s += w) {
				pts[k]->ctx = c; pts[k]->nmod = 1;
				for (uint32_t j = 0; j < c->n; j++) pts[k]->d[j] = (poly(ct, p)[i * (size_t)c->n + j] >> s) & ((1ULL << w) - 1);
			}
		}
	return 0;
}
int cche_ciphertext_coeff_compose(struct he_ct *r, uint32_t n, struct he_pt *const *pts, const struct he_ctx *c, uint32_t nmod, u64 cf, const uint32_t *skip)
{
	uint32_t want, k = 0, w = bits(c->t) - 1;
	if (!n || nmod > c->nmod || cf >= c->t) return CCERR_PARAMETER;
	memset(r, 0, ct_size(c, nmod, 2));
	r->ctx = c; r->npolys = 2; r->nmod = nmod; r->cf = cf;
	int e = cche_ciphertext_coeff_decompose_nptexts(&want, r, skip);
	if (e) return e;
	if (n != want) return CCERR_PARAMETER;
	for (uint32_t p = 0; p < 2; p++)
		for (uint32_t i = 0; i < nmod; i++) {
			uint32_t s = skip ? skip[p * nmod + i] : 0;
			for (uint32_t d = 0, nd = ndigits(c, i, s); d < nd; d++, k++, s += w)
				for (uint32_t j = 0; j < c->n && s < 64; j++) poly(r, p)[i * (size_t)c->n + j] |= pts[k]->d[j] << s;
		}
	return 0;
}

/* rows of residues (nmoduli rows of n values) to the values mod their product */
int cche_crt_compose(size_t n, u64 *r, const u64 *x, uint32_t nmod, const u64 *q)
{
	if (!nmod) return CCERR_PARAMETER;
	if (nmod == 1) { memcpy(r, x, 8 * n); return 0; }
	u128 all = 1;
	for (uint32_t i = 0; i < nmod; i++) if ((all *= q[i]) >> 62) return -1;
	for (size_t j = 0; j < n; j++) {
		u64 v = x[j], prod = q[0];
		for (uint32_t i = 1; i < nmod; i++) {
			struct mod m;
			mod_init(&m, q[i]);
			u64 inv = invm(red(prod, &m), &m);
			if (!inv) return CCERR_PARAMETER;
			u64 d = mulm(subm(red(x[i * n + j], &m), red(v, &m), m.q), inv, &m);
			v += prod * d;
			prod *= q[i];
		}
		r[j] = v > (prod - 1) / 2 ? v - prod : v;
	}
	return 0;
}
