/* SPDX-License-Identifier: BSD-2-Clause */
/* ChaCha20 (BearSSL), Poly1305 and the AEAD of RFC 8439. */
#include "inner.h"
#include "pear_cc.h"

struct chacha { uint8_t key[32], nonce[12], pad[64]; uint32_t counter, used; };
int ccchacha20_reset(void *ctx) { struct chacha *c = ctx; c->counter = 0; c->used = 0; return 0; }
int ccchacha20_init(void *ctx, const void *key) { struct chacha *c = ctx; memcpy(c->key, key, 32); memset(c->nonce, 0, 12); return ccchacha20_reset(c); }
int ccchacha20_setnonce(void *ctx, const void *nonce) { struct chacha *c = ctx; memcpy(c->nonce, nonce, 12); c->used = 0; return 0; }
int ccchacha20_setcounter(void *ctx, uint32_t counter) { struct chacha *c = ctx; c->counter = counter; c->used = 0; return 0; }
int ccchacha20_update(void *ctx, size_t n, const void *in, void *out)
{
	struct chacha *c = ctx;
	const uint8_t *i = in;
	uint8_t *o = out;
	while (n--) {
		if (!c->used) { memset(c->pad, 0, 64); c->counter = br_chacha20_ct_run(c->key, c->nonce, c->counter, c->pad, 64); }
		*o++ = *i++ ^ c->pad[c->used];
		c->used = (c->used + 1) & 63;
	}
	return 0;
}
int ccchacha20_final(void *ctx) { cc_clear(sizeof(struct chacha), ctx); return 0; }
int ccchacha20(const void *key, const void *nonce, uint32_t counter, size_t n, const void *in, void *out)
{
	struct chacha c;
	ccchacha20_init(&c, key);
	ccchacha20_setnonce(&c, nonce);
	ccchacha20_setcounter(&c, counter);
	ccchacha20_update(&c, n, in, out);
	return ccchacha20_final(&c);
}

/* Poly1305 with 26-bit limbs */
struct poly { uint32_t r[5], h[5], s[4]; uint8_t buf[16]; uint64_t used; };
static void poly_block(struct poly *p, const uint8_t *m, uint32_t top)
{
	uint32_t *r = p->r, *h = p->h, c;
	uint64_t d[5];
	h[0] += br_dec32le(m) & 0x3ffffff;
	h[1] += (br_dec32le(m + 3) >> 2) & 0x3ffffff;
	h[2] += (br_dec32le(m + 6) >> 4) & 0x3ffffff;
	h[3] += (br_dec32le(m + 9) >> 6) & 0x3ffffff;
	h[4] += (br_dec32le(m + 12) >> 8) | top;
	for (int i = 0; i < 5; i++) {
		d[i] = 0;
		for (int j = 0; j < 5; j++) d[i] += (uint64_t)h[j] * (j <= i ? r[i - j] : 5 * r[5 + i - j]);
	}
	c = 0;
	for (int i = 0; i < 5; i++) { d[i] += c; c = d[i] >> 26; h[i] = d[i] & 0x3ffffff; }
	h[0] += c * 5; h[1] += h[0] >> 26; h[0] &= 0x3ffffff;
}
int ccpoly1305_init(void *ctx, const void *key)
{
	struct poly *p = ctx;
	const uint8_t *k = key;
	memset(p, 0, sizeof *p);
	p->r[0] = br_dec32le(k) & 0x3ffffff;
	p->r[1] = (br_dec32le(k + 3) >> 2) & 0x3ffff03;
	p->r[2] = (br_dec32le(k + 6) >> 4) & 0x3ffc0ff;
	p->r[3] = (br_dec32le(k + 9) >> 6) & 0x3f03fff;
	p->r[4] = (br_dec32le(k + 12) >> 8) & 0x00fffff;
	for (int i = 0; i < 4; i++) p->s[i] = br_dec32le(k + 16 + 4 * i);
	return 0;
}
int ccpoly1305_update(void *ctx, size_t n, const void *data)
{
	struct poly *p = ctx;
	const uint8_t *d = data;
	while (n--) {
		p->buf[p->used++] = *d++;
		if (p->used == 16) { poly_block(p, p->buf, 1 << 24); p->used = 0; }
	}
	return 0;
}
int ccpoly1305_final(void *ctx, void *tag)
{
	struct poly *p = ctx;
	uint32_t *h = p->h, g[5], c = 0, mask;
	if (p->used) {
		p->buf[p->used] = 1;
		memset(p->buf + p->used + 1, 0, 15 - p->used);
		poly_block(p, p->buf, 0);
	}
	for (int i = 1; i < 5; i++) { h[i] += c; c = h[i] >> 26; h[i] &= 0x3ffffff; }
	h[0] += c * 5; h[1] += h[0] >> 26; h[0] &= 0x3ffffff;
	c = 5;	/* g = h - (2^130 - 5) */
	for (int i = 0; i < 5; i++) { g[i] = h[i] + c; c = g[i] >> 26; g[i] &= 0x3ffffff; }
	mask = -c;
	for (int i = 0; i < 5; i++) h[i] = (h[i] & ~mask) | (g[i] & mask);
	uint64_t f;
	uint8_t *t = tag;
	f = (uint64_t)(uint32_t)(h[0] | h[1] << 26) + p->s[0]; br_enc32le(t, f);
	f = (uint64_t)(uint32_t)(h[1] >> 6 | h[2] << 20) + p->s[1] + (f >> 32); br_enc32le(t + 4, f);
	f = (uint64_t)(uint32_t)(h[2] >> 12 | h[3] << 14) + p->s[2] + (f >> 32); br_enc32le(t + 8, f);
	f = (uint64_t)(uint32_t)(h[3] >> 18 | h[4] << 8) + p->s[3] + (f >> 32); br_enc32le(t + 12, f);
	cc_clear(sizeof *p, p);
	return 0;
}
int ccpoly1305(const void *key, size_t n, const void *data, void *tag)
{
	struct poly p;
	ccpoly1305_init(&p, key);
	ccpoly1305_update(&p, n, data);
	return ccpoly1305_final(&p, tag);
}

/* ---- ChaCha20-Poly1305 ---- */
struct aead { struct chacha c; struct poly p; uint64_t aad_len, len; uint8_t state; };
enum { A_SETNONCE = 1, A_AAD, A_ENC, A_DEC, A_DONE };
static const uint8_t info;
const void *ccchacha20poly1305_info(void) { return &info; }
int ccchacha20poly1305_reset(const void *i, void *ctx)
{
	struct aead *a = ctx;
	(void)i;
	a->aad_len = a->len = 0; a->state = A_SETNONCE;
	return ccchacha20_reset(&a->c);
}
int ccchacha20poly1305_init(const void *i, void *ctx, const void *key)
{
	struct aead *a = ctx;
	ccchacha20_init(&a->c, key);
	return ccchacha20poly1305_reset(i, ctx);
}
int ccchacha20poly1305_setnonce(const void *i, void *ctx, const void *nonce)
{
	struct aead *a = ctx;
	uint8_t pk[32] = { 0 };
	(void)i;
	if (a->state != A_SETNONCE) return CCERR_CALL_SEQUENCE;
	ccchacha20_setnonce(&a->c, nonce);
	br_chacha20_ct_run(a->c.key, a->c.nonce, 0, pk, 32);
	ccpoly1305_init(&a->p, pk);
	ccchacha20_setcounter(&a->c, 1);
	a->state = A_AAD;
	cc_clear(32, pk);
	return 0;
}
int ccchacha20poly1305_incnonce(const void *i, void *ctx, void *nonce)
{
	struct aead *a = ctx;
	uint8_t *n = nonce;
	for (int k = 4; k < 12 && ++n[k] == 0; k++) {}
	a->state = A_SETNONCE; a->aad_len = a->len = 0;
	return ccchacha20poly1305_setnonce(i, ctx, nonce);
}
int ccchacha20poly1305_aad(const void *i, void *ctx, size_t n, const void *aad)
{
	struct aead *a = ctx;
	(void)i;
	if (a->state != A_AAD) return CCERR_CALL_SEQUENCE;
	a->aad_len += n;
	return ccpoly1305_update(&a->p, n, aad);
}
static const uint8_t zeros[16];
static int aead_run(struct aead *a, int mode, size_t n, const void *in, void *out)
{
	if (a->state == A_AAD) { ccpoly1305_update(&a->p, -a->aad_len & 15, zeros); a->state = mode; }
	if (a->state != mode) return CCERR_CALL_SEQUENCE;
	if (a->len + n > 274877906880ULL) return CCERR_PARAMETER;
	a->len += n;
	if (mode == A_DEC) ccpoly1305_update(&a->p, n, in);
	ccchacha20_update(&a->c, n, in, out);
	if (mode == A_ENC) ccpoly1305_update(&a->p, n, out);
	return 0;
}
int ccchacha20poly1305_encrypt(const void *i, void *ctx, size_t n, const void *in, void *out) { (void)i; return aead_run(ctx, A_ENC, n, in, out); }
int ccchacha20poly1305_decrypt(const void *i, void *ctx, size_t n, const void *in, void *out) { (void)i; return aead_run(ctx, A_DEC, n, in, out); }
static int aead_tag(struct aead *a, int mode, uint8_t *tag)
{
	uint8_t l[16];
	if (a->state == A_AAD) { ccpoly1305_update(&a->p, -a->aad_len & 15, zeros); a->state = mode; }
	if (a->state != mode) return CCERR_CALL_SEQUENCE;
	ccpoly1305_update(&a->p, -a->len & 15, zeros);
	br_enc64le(l, a->aad_len); br_enc64le(l + 8, a->len);
	ccpoly1305_update(&a->p, 16, l);
	ccpoly1305_final(&a->p, tag);
	a->state = A_DONE;
	return 0;
}
int ccchacha20poly1305_finalize(const void *i, void *ctx, void *tag) { (void)i; return aead_tag(ctx, A_ENC, tag); }
int ccchacha20poly1305_verify(const void *i, void *ctx, const void *tag)
{
	uint8_t t[16];
	(void)i;
	int e = aead_tag(ctx, A_DEC, t);
	if (!e && cc_cmp_safe(16, t, tag)) e = CCERR_INTEGRITY;
	return e;
}
int ccchacha20poly1305_encrypt_oneshot(const void *i, const void *key, const void *nonce, size_t aad_n, const void *aad, size_t n, const void *in, void *out, void *tag)
{
	struct aead a;
	ccchacha20poly1305_init(i, &a, key);
	ccchacha20poly1305_setnonce(i, &a, nonce);
	ccchacha20poly1305_aad(i, &a, aad_n, aad);
	int e = ccchacha20poly1305_encrypt(i, &a, n, in, out);
	if (!e) e = ccchacha20poly1305_finalize(i, &a, tag);
	cc_clear(sizeof a, &a);
	return e;
}
int ccchacha20poly1305_decrypt_oneshot(const void *i, const void *key, const void *nonce, size_t aad_n, const void *aad, size_t n, const void *in, void *out, const void *tag)
{
	struct aead a;
	ccchacha20poly1305_init(i, &a, key);
	ccchacha20poly1305_setnonce(i, &a, nonce);
	ccchacha20poly1305_aad(i, &a, aad_n, aad);
	int e = ccchacha20poly1305_decrypt(i, &a, n, in, out);
	if (!e) e = ccchacha20poly1305_verify(i, &a, tag);
	cc_clear(sizeof a, &a);
	return e;
}
