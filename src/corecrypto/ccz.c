/* SPDX-License-Identifier: BSD-2-Clause */
#include <openssl/bn.h>
#include "ccz.h"
#include "pear_cc_pk.h"

size_t ccz_size(const void *isa) { (void)isa; return sizeof(struct ccz); }
void ccz_init(const struct ccz_class *isa, struct ccz *z) { z->n = 0; z->isa = isa; z->capacity = 0; z->u = NULL; }
size_t ccz_n(const struct ccz *z) { return z->n; }
void ccz_set_n(struct ccz *z, cc_size n) { z->n = n; }
size_t ccz_capacity(const struct ccz *z) { return (size_t)(z->capacity < 0 ? -z->capacity : z->capacity); }
int ccz_sign(const struct ccz *z) { return z->capacity < 0 ? -1 : 1; }
void ccz_set_sign(struct ccz *z, int sign) { if (ccz_sign(z) != sign) z->capacity = -z->capacity; }

void ccz_set_capacity(struct ccz *z, size_t units)
{
	size_t have = ccz_capacity(z);
	if (z->u && units <= have) return;
	units = (units & ~(size_t)31) + 64;
	z->u = have ? z->isa->realloc(z->isa->ctx, have * 8, z->u, units * 8) : z->isa->alloc(z->isa->ctx, units * 8);
	z->capacity = z->capacity < 0 ? -(int32_t)units : (int32_t)units;
}

void ccz_free(struct ccz *z)
{
	if (z->isa && z->isa->free && ccz_capacity(z)) z->isa->free(z->isa->ctx, ccz_capacity(z), z->u);
}

void ccz_zero(struct ccz *z) { ccz_set_sign(z, 1); z->n = 0; }
static size_t used(const cc_unit *u, size_t n) { while (n && !u[n - 1]) n--; return n; }
static void trim(struct ccz *z, size_t n) { z->n = used(z->u, n); }
bool ccz_is_zero(const struct ccz *z) { return z->n == 0; }
bool ccz_is_one(const struct ccz *z) { return used(z->u, z->n) == 1 && z->u[0] == 1 && ccz_sign(z) > 0; }
bool ccz_is_negative(const struct ccz *z) { return ccz_sign(z) < 0; }
size_t ccz_bitlen(const struct ccz *z) { return ccn_bitlen(z->n, z->u); }
size_t ccz_trailing_zeros(const struct ccz *z)
{
	for (size_t i = 0; i < z->n; i++) if (z->u[i]) return 64 * i + __builtin_ctzll(z->u[i]);
	return 64 * z->n;
}
bool ccz_bit(const struct ccz *z, size_t k) { return k / 64 < z->n && (z->u[k / 64] >> (k % 64) & 1); }

void ccz_set_bit(struct ccz *z, size_t k, unsigned value)
{
	size_t w = k / 64;
	if (w >= z->n) {
		ccz_set_capacity(z, w + 1);
		cc_clear((w + 1 - z->n) * 8, z->u + z->n);
		z->n = w + 1;
	}
	ccn_set_bit(z->u, k, value);
}

void ccz_set(struct ccz *r, const struct ccz *s)
{
	if (r == s) return;
	ccz_set_sign(r, ccz_sign(s));
	ccz_set_capacity(r, s->n);
	r->n = s->n;
	if (s->n) memcpy(r->u, s->u, s->n * 8);
}

/* a number of one word on the stack */
#define ONE(name, value) cc_unit name##_w = (value); struct ccz name = { name##_w ? 1 : 0, NULL, 1, 0, &name##_w }

void ccz_seti(struct ccz *z, uint64_t v) { ONE(t, v); ccz_set(z, &t); }

static int cmp_abs(const struct ccz *a, const struct ccz *b) { return ccn_cmpn(a->n, a->u, b->n, b->u); }

int ccz_cmp(const struct ccz *a, const struct ccz *b)
{
	if (!a->n && !b->n) return 0;
	if (ccz_sign(a) != ccz_sign(b)) return ccz_sign(a);
	return cmp_abs(a, b) * ccz_sign(a);
}
int ccz_cmpi(const struct ccz *a, uint32_t v) { ONE(t, v); return ccz_cmp(a, &t); }

/* r = |a| + |b| with sign; a is the longer */
static void add_abs(struct ccz *r, const struct ccz *a, const struct ccz *b, int sign)
{
	if (a->n < b->n) { const struct ccz *t = a; a = b; b = t; }
	size_t na = a->n, nb = b->n;
	ccz_set_sign(r, sign);
	ccz_set_capacity(r, na + 1);
	unsigned __int128 c = 0;
	for (size_t i = 0; i < na; i++) {
		c += (unsigned __int128)a->u[i] + (i < nb ? b->u[i] : 0);
		r->u[i] = (cc_unit)c;
		c >>= 64;
	}
	r->u[na] = (cc_unit)c;
	trim(r, na + 1);
}

/* r = |a| - |b|, |a| >= |b| */
static void sub_abs(struct ccz *r, const struct ccz *a, const struct ccz *b, int sign)
{
	size_t na = a->n, nb = b->n;
	ccz_set_sign(r, sign);
	ccz_set_capacity(r, na);
	cc_unit borrow = 0;
	for (size_t i = 0; i < na; i++) {
		cc_unit x = a->u[i], y = i < nb ? b->u[i] : 0, d = x - y - borrow;
		borrow = x < y || (x == y && borrow);
		r->u[i] = d;
	}
	trim(r, na);
}

static void addsub(struct ccz *r, const struct ccz *s, const struct ccz *t, int tsign)
{
	int ssign = ccz_sign(s);
	if (ssign == tsign) add_abs(r, s, t, ssign);
	else if (cmp_abs(s, t) >= 0) sub_abs(r, s, t, ssign);
	else sub_abs(r, t, s, tsign);
}
void ccz_add(struct ccz *r, const struct ccz *s, const struct ccz *t) { addsub(r, s, t, ccz_sign(t)); }
void ccz_sub(struct ccz *r, const struct ccz *s, const struct ccz *t) { addsub(r, s, t, -ccz_sign(t)); }
void ccz_addi(struct ccz *r, const struct ccz *s, uint32_t v) { ONE(t, v); ccz_add(r, s, &t); }
void ccz_subi(struct ccz *r, const struct ccz *s, uint32_t v) { ONE(t, v); ccz_sub(r, s, &t); }
void ccz_neg(struct ccz *z) { if (z->n) ccz_set_sign(z, -ccz_sign(z)); }

void ccz_mul(struct ccz *r, const struct ccz *s, const struct ccz *t)
{
	size_t ns = s->n, nt = t->n;
	int sign = ccz_sign(s) * ccz_sign(t);
	cc_unit *p = calloc(ns + nt + 1, 8);
	for (size_t i = 0; i < ns; i++) {
		unsigned __int128 c = 0;
		for (size_t j = 0; j < nt; j++) {
			c += (unsigned __int128)s->u[i] * t->u[j] + p[i + j];
			p[i + j] = (cc_unit)c;
			c >>= 64;
		}
		p[i + nt] = (cc_unit)c;
	}
	ccz_set_sign(r, sign);
	ccz_set_capacity(r, ns + nt);
	if (ns + nt) memcpy(r->u, p, (ns + nt) * 8);
	trim(r, ns + nt);
	cc_clear((ns + nt) * 8, p);
	free(p);
}
void ccz_muli(struct ccz *r, const struct ccz *s, uint32_t v) { ONE(t, v); ccz_mul(r, s, &t); }

void ccz_lsl(struct ccz *r, const struct ccz *s, size_t k)
{
	size_t n = s->n, w = k / 64, b = k % 64;
	ccz_set_sign(r, ccz_sign(s));
	ccz_set_capacity(r, n + w + 1);
	for (size_t i = n + w + 1; i--;) {
		cc_unit hi = i >= w && i - w < n ? s->u[i - w] : 0, lo = i > w && i - w - 1 < n ? s->u[i - w - 1] : 0;
		r->u[i] = b ? hi << b | lo >> (64 - b) : hi;
	}
	trim(r, n + w + 1);
}

void ccz_lsr(struct ccz *r, const struct ccz *s, size_t k)
{
	size_t bits = ccn_bitlen(s->n, s->u), w = k / 64, b = k % 64, n;
	if (bits <= k) { ccz_zero(r); return; }
	n = s->n - w;
	ccz_set_sign(r, ccz_sign(s));
	ccz_set_capacity(r, n);
	for (size_t i = 0; i < n; i++) r->u[i] = b ? s->u[i + w] >> b | (i + 1 < n ? s->u[i + w + 1] << (64 - b) : 0) : s->u[i + w];
	r->n = (bits - k + 63) / 64;
}

/* BIGNUMs of OpenSSL for the slow calls */
static BIGNUM *bn_of(const cc_unit *u, size_t n) { return BN_lebin2bn((const unsigned char *)u, (int)(n * 8), NULL); }

static void set_bn(struct ccz *r, const BIGNUM *v, int sign)
{
	size_t n = ((size_t)BN_num_bits(v) + 63) / 64;
	ccz_set_capacity(r, n);
	if (n) BN_bn2lebinpad(v, (unsigned char *)r->u, (int)(n * 8));
	r->n = n;
	ccz_set_sign(r, sign);
}

/* q = s / t towards zero, the remainder with the sign of s; q and rem may be NULL */
void ccz_divmod(struct ccz *q, struct ccz *rem, const struct ccz *s, const struct ccz *t)
{
	if (!t->n) return;
	int ssign = ccz_sign(s), tsign = ccz_sign(t);
	if (cmp_abs(s, t) < 0) {
		if (rem) ccz_set(rem, s);
		if (q) ccz_zero(q);
		return;
	}
	BN_CTX *c = BN_CTX_new();
	BIGNUM *a = bn_of(s->u, s->n), *b = bn_of(t->u, t->n), *bq = BN_new(), *br = BN_new();
	BN_div(bq, br, a, b, c);
	if (q) set_bn(q, bq, ssign * tsign);
	if (rem) set_bn(rem, br, BN_is_zero(br) ? 1 : ssign);
	BN_clear_free(a); BN_clear_free(b); BN_clear_free(bq); BN_clear_free(br);
	BN_CTX_free(c);
}
void ccz_mod(struct ccz *r, const struct ccz *s, const struct ccz *t) { ccz_divmod(NULL, r, s, t); }
void ccz_mulmod(struct ccz *r, const struct ccz *s, const struct ccz *t, const struct ccz *m) { ccz_mul(r, s, t); ccz_mod(r, r, m); }

/* r = s^e mod m; m odd */
int ccz_expmod(struct ccz *r, const struct ccz *s, const struct ccz *e, const struct ccz *m)
{
	if (!m->n || !(m->u[0] & 1)) return CCERR_PARAMETER;
	if (cmp_abs(s, m) >= 0) return CCERR_PARAMETER;
	BN_CTX *c = BN_CTX_new();
	BIGNUM *a = bn_of(s->u, s->n), *x = bn_of(e->u, e->n), *n = bn_of(m->u, m->n), *o = BN_new();
	int ok = BN_mod_exp(o, a, x, n, c);
	if (ok) set_bn(r, o, 1);
	BN_clear_free(a); BN_clear_free(x); BN_clear_free(n); BN_clear_free(o);
	BN_CTX_free(c);
	return ok ? 0 : CCERR_INTERNAL;
}

int ccz_is_prime(const struct ccz *z, unsigned depth)
{
	(void)depth;	/* OpenSSL picks a number of Miller-Rabin rounds for the size */
	BN_CTX *c = BN_CTX_new();
	BIGNUM *a = bn_of(z->u, z->n);
	int r = BN_check_prime(a, c, NULL) == 1;
	BN_clear_free(a);
	BN_CTX_free(c);
	return r;
}

int ccz_random_bits(struct ccz *z, size_t nbits, struct ccrng_state *rng)
{
	size_t n = (nbits + 63) / 64;
	ccz_set_sign(z, 1);
	ccz_set_capacity(z, n);
	int err = n ? rng->generate(rng, n * 8, z->u) : 0;
	if (!err && nbits % 64) z->u[n - 1] &= ~(cc_unit)0 >> (64 - nbits % 64);
	trim(z, n);
	return err;
}

void ccz_read_uint(struct ccz *z, size_t len, const uint8_t *data)
{
	size_t n = (len + 7) / 8;
	ccz_set_sign(z, 1);
	ccz_set_capacity(z, n);
	ccn_read_uint(n, z->u, len, data);
	trim(z, n);
}
size_t ccz_write_uint_size(const struct ccz *z) { return ccn_write_uint_size(z->n, z->u); }
size_t ccz_write_int_size(const struct ccz *z) { return ccn_write_int_size(z->n, z->u); }
void ccz_write_uint(const struct ccz *z, size_t len, void *out) { ccn_write_uint_padded(z->n, z->u, len, out); }
void ccz_write_int(const struct ccz *z, size_t len, void *out) { ccn_write_int(z->n, z->u, len, out); }

static int digit(int c) { return c >= '0' && c <= '9' ? c - '0' : (c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 'a' + 10 : 16; }

int ccz_read_radix(struct ccz *z, size_t len, const char *s, unsigned radix)
{
	if (radix != 16 && radix != 10) return -45;
	if (!len) return CCERR_PARAMETER;
	int sign = 1;
	if (*s == '-' || *s == '+') {
		sign = *s == '-' ? -1 : 1;
		s++;
		if (!--len) return CCERR_PARAMETER;
	}
	while (len && *s == '0') s++, len--;
	size_t n = (len * 4 + 63) / 64;
	ccz_set_capacity(z, n);
	z->n = n;
	cc_clear(n * 8, z->u);
	ccz_set_sign(z, sign);
	for (size_t i = 0; i < len; i++) {
		int d = digit((unsigned char)s[radix == 10 ? i : len - 1 - i]);
		if (d >= (int)radix) return -44;
		if (radix == 16) z->u[i / 16] |= (cc_unit)d << (4 * (i % 16));
		else {
			unsigned __int128 c = (unsigned)d;
			for (size_t k = 0; k < n; k++) {
				c += (unsigned __int128)z->u[k] * 10;
				z->u[k] = (cc_unit)c;
				c >>= 64;
			}
		}
	}
	trim(z, n);
	if (!z->n) ccz_set_sign(z, 1);
	return 0;
}

/* the decimal digits of |z|, without sign; allocated */
static char *decimal(const struct ccz *z)
{
	BIGNUM *a = bn_of(z->u, z->n);
	char *d = BN_bn2dec(a);
	BN_clear_free(a);
	return d;
}

size_t ccz_write_radix_size(const struct ccz *z, unsigned radix)
{
	if (radix != 16 && radix != 10) return 0;
	if (!z->n) return 1;
	size_t len = (ccz_bitlen(z) + 3) / 4;
	if (radix == 10) {
		char *d = decimal(z);
		len = strlen(d);
		OPENSSL_free(d);
	}
	return len + (ccz_sign(z) < 0);
}

/* right aligned in len bytes, filled with '0'; the low digits are kept when it is short */
int ccz_write_radix(const struct ccz *z, size_t len, char *out, unsigned radix)
{
	if (radix != 16 && radix != 10) return -45;
	if (!len) return CCERR_PARAMETER;
	if (z->n && ccz_sign(z) < 0) {
		if (len == 1) return CCERR_PARAMETER;
		*out++ = '-';
		len--;
	}
	char *d = radix == 10 ? decimal(z) : NULL;
	size_t nd = radix == 10 ? (z->n ? strlen(d) : 0) : (ccz_bitlen(z) + 3) / 4;
	for (size_t i = 0; i < len; i++) {
		char c = '0';
		if (i < nd) c = radix == 10 ? d[nd - 1 - i] : "0123456789ABCDEF"[z->u[i / 16] >> (4 * (i % 16)) & 15];
		out[len - 1 - i] = c;
	}
	if (d) OPENSSL_free(d);
	return 0;
}
