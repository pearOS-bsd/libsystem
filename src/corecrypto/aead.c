/* SPDX-License-Identifier: BSD-2-Clause */
/* GCM (SP 800-38D, GHASH from BearSSL), CCM (SP 800-38C), CMAC (SP 800-38B), AES key wrap (RFC 3394), ChaCha20 (from BearSSL) and Poly1305 (RFC 8439), and the padding helpers. */
#include "inner.h"
#include "cipher.h"

/* ---- GCM ---- */
enum { G_NEW, G_AAD, G_TEXT, G_DONE };
struct gcm {
	const struct pear_cipher *c; int dec, state; uint32_t used;
	uint64_t aad_len, len;
	uint8_t h[16], y[16], j0[16], ctr[16], pad[16], buf[16];
	uint8_t iv[12]; int own_iv;	/* ccgcm_init_with_iv: the vector ccgcm_inc_iv counts in */
	uint64_t ks[64];
};
static void ghash(struct gcm *g, const void *data, size_t len)
{
	br_ghash f = br_ghash_pclmul_get();
	(f ? f : br_ghash_ctmul64)(g->y, g->h, data, len);
}
/* bytes into the GHASH, whole blocks at once, the rest kept in buf */
static void absorb(struct gcm *g, const uint8_t *p, size_t len)
{
	while (len) {
		if (!g->used && len >= 16) { size_t n = len & ~15ul; ghash(g, p, n); p += n; len -= n; continue; }
		g->buf[g->used++] = *p++; len--;
		if (g->used == 16) { ghash(g, g->buf, 16); g->used = 0; }
	}
}
static void absorb_end(struct gcm *g) { if (g->used) { ghash(g, g->buf, g->used); g->used = 0; } }
static int gcm_reset(void *ctx)
{
	struct gcm *g = ctx;
	g->state = G_NEW; g->used = 0; g->aad_len = g->len = 0;
	memset(g->y, 0, 16);
	return 0;
}
static int gcm_init(const struct ccmode_gcm *m, void *ctx, size_t len, const void *key)
{
	struct gcm *g = ctx;
	uint8_t z[16] = { 0 };
	g->c = m->c; g->dec = m->encdec == CCGCM_DECRYPT; g->own_iv = 0;
	int e = m->c->setkey(g->ks, len, key, 0);
	if (e) return e;
	g->c->block(g->ks, 0, z, g->h);
	return gcm_reset(g);
}
static int gcm_start(struct gcm *g, size_t len, const void *iv)
{
	if (len == 12) {
		memcpy(g->j0, iv, 12);
		memset(g->j0 + 12, 0, 3); g->j0[15] = 1;
	} else {
		uint8_t l[16] = { 0 };
		br_enc64be(l + 8, (uint64_t)len * 8);
		memset(g->y, 0, 16);
		ghash(g, iv, len);
		ghash(g, l, 16);
		memcpy(g->j0, g->y, 16);
		memset(g->y, 0, 16);
	}
	memcpy(g->ctr, g->j0, 16);
	g->state = G_AAD;
	return 0;
}
static int gcm_set_iv(void *ctx, size_t len, const void *iv)
{
	struct gcm *g = ctx;
	if (g->state != G_NEW) return CCERR_CALL_SEQUENCE;
	if (!len || !iv) return CCERR_PARAMETER;
	return gcm_start(g, len, iv);
}
static int gcm_aad(void *ctx, size_t len, const void *data)
{
	struct gcm *g = ctx;
	if (g->state != G_AAD) return CCERR_CALL_SEQUENCE;
	absorb(g, data, len);
	g->aad_len += len;
	return 0;
}
static int gcm_run(void *ctx, size_t len, const void *in, void *out)
{
	struct gcm *g = ctx;
	const uint8_t *i = in;
	uint8_t *o = out;
	if (g->state == G_AAD) { absorb_end(g); g->state = G_TEXT; }
	if (g->state != G_TEXT) return CCERR_CALL_SEQUENCE;
	while (len--) {
		if (!(g->len % 16)) {
			br_enc32be(g->ctr + 12, br_dec32be(g->ctr + 12) + 1);
			g->c->block(g->ks, 0, g->ctr, g->pad);
		}
		uint8_t c = *i++, r = c ^ g->pad[g->len++ % 16], h = g->dec ? c : r;
		absorb(g, &h, 1);
		*o++ = r;
	}
	return 0;
}
static int gcm_finalize(void *ctx, size_t tag_len, void *tag)
{
	struct gcm *g = ctx;
	uint8_t l[16], t[16];
	if (g->state != G_AAD && g->state != G_TEXT) return CCERR_CALL_SEQUENCE;
	if (tag_len > 16) return CCERR_PARAMETER;
	absorb_end(g);
	br_enc64be(l, g->aad_len * 8); br_enc64be(l + 8, g->len * 8);
	ghash(g, l, 16);
	g->c->block(g->ks, 0, g->j0, t);
	xor_to(t, t, g->y, 16);
	g->state = G_DONE;
	int e = 0;
	if (g->dec && cc_cmp_safe(tag_len, t, tag)) e = CCERR_INTEGRITY;
	memcpy(tag, t, tag_len);
	cc_clear(16, t);
	return e;
}
#define GCM(dec) { (sizeof(struct gcm) + 15) & ~15u, dec, 1, gcm_init, gcm_set_iv, gcm_aad, gcm_run, gcm_finalize, gcm_reset, &pear_aes }
static const struct ccmode_gcm gcm_e = GCM(CCGCM_ENCRYPT), gcm_d = GCM(CCGCM_DECRYPT);
const struct ccmode_gcm *ccaes_gcm_encrypt_mode(void) { return &gcm_e; }
const struct ccmode_gcm *ccaes_gcm_decrypt_mode(void) { return &gcm_d; }

size_t ccgcm_context_size(const struct ccmode_gcm *m) { return m->size; }
size_t ccgcm_block_size(const struct ccmode_gcm *m) { return m->block_size; }
int ccgcm_init(const struct ccmode_gcm *m, void *ctx, size_t len, const void *key) { return m->init(m, ctx, len, key); }
int ccgcm_set_iv(const struct ccmode_gcm *m, void *ctx, size_t len, const void *iv) { return m->set_iv(ctx, len, iv); }
int ccgcm_set_iv_legacy(const struct ccmode_gcm *m, void *ctx, size_t len, const void *iv)
{
	struct gcm *g = ctx;
	if (len && iv) return m->set_iv(ctx, len, iv);
	if (g->state != G_NEW) return CCERR_CALL_SEQUENCE;
	return gcm_start(g, 0, "");
}
int ccgcm_aad(const struct ccmode_gcm *m, void *ctx, size_t len, const void *data) { return m->gmac(ctx, len, data); }
int ccgcm_gmac(const struct ccmode_gcm *m, void *ctx, size_t len, const void *data) { return m->gmac(ctx, len, data); }
int ccgcm_update(const struct ccmode_gcm *m, void *ctx, size_t len, const void *in, void *out) { return m->gcm(ctx, len, in, out); }
int ccgcm_finalize(const struct ccmode_gcm *m, void *ctx, size_t len, void *tag) { return m->finalize(ctx, len, tag); }
int ccgcm_reset(const struct ccmode_gcm *m, void *ctx) { return m->reset(ctx); }
static int one_shot(const struct ccmode_gcm *m, size_t key_len, const void *key, size_t iv_len, const void *iv, size_t aad_len, const void *aad, size_t len, const void *in, void *out, size_t tag_len, void *tag, int legacy)
{
	struct gcm g;
	int e = m->init(m, &g, key_len, key);
	if (!e) e = legacy ? ccgcm_set_iv_legacy(m, &g, iv_len, iv) : m->set_iv(&g, iv_len, iv);
	if (!e) e = m->gmac(&g, aad_len, aad);
	if (!e) e = m->gcm(&g, len, in, out);
	if (!e) e = m->finalize(&g, tag_len, tag);
	cc_clear(sizeof g, &g);
	return e;
}
int ccgcm_one_shot(const struct ccmode_gcm *m, size_t key_len, const void *key, size_t iv_len, const void *iv, size_t aad_len, const void *aad, size_t len, const void *in, void *out, size_t tag_len, void *tag)
{
	return one_shot(m, key_len, key, iv_len, iv, aad_len, aad, len, in, out, tag_len, tag, 0);
}
int ccgcm_one_shot_legacy(const struct ccmode_gcm *m, size_t key_len, const void *key, size_t iv_len, const void *iv, size_t aad_len, const void *aad, size_t len, const void *in, void *out, size_t tag_len, void *tag)
{
	return one_shot(m, key_len, key, iv_len, iv, aad_len, aad, len, in, out, tag_len, tag, 1);
}

/* ---- CCM ----  the nonce context is the caller's (96 bytes) */
struct ccm { const struct pear_cipher *c; int dec; uint64_t ks[64]; };
struct ccm_nonce { uint8_t ctr[16], mac[16], pad[16]; uint32_t mac_used, pad_used, tag_len, q; };
static int ccm_init(const struct ccmode_ccm *m, void *ctx, size_t len, const void *key)
{
	struct ccm *c = ctx;
	c->c = m->c; c->dec = !m->encdec;
	return m->c->setkey(c->ks, len, key, 0);
}
static void ccm_mac(struct ccm *c, struct ccm_nonce *n, const uint8_t *p, size_t len)
{
	while (len--) {
		n->mac[n->mac_used++] ^= *p++;
		if (n->mac_used == 16) { c->c->block(c->ks, 0, n->mac, n->mac); n->mac_used = 0; }
	}
}
static void ccm_mac_end(struct ccm *c, struct ccm_nonce *n) { if (n->mac_used) { c->c->block(c->ks, 0, n->mac, n->mac); n->mac_used = 0; } }
static int ccm_set_iv(void *ctx, void *nonce, size_t nonce_len, const void *iv, size_t tag_len, size_t aad_len, size_t len)
{
	struct ccm *c = ctx;
	struct ccm_nonce *n = nonce;
	uint8_t b[16], h[10];
	size_t q, hl = 0;
	if (nonce_len < 7 || nonce_len > 13 || tag_len < 4 || tag_len > 16 || tag_len % 2) return CCERR_PARAMETER;
	q = 15 - nonce_len;
	if (q < 8 && (uint64_t)len >> (8 * q)) return CCERR_PARAMETER;
	memset(n, 0, sizeof *n);
	n->tag_len = tag_len; n->q = q;
	b[0] = (aad_len ? 0x40 : 0) | ((tag_len - 2) / 2) << 3 | (q - 1);
	memcpy(b + 1, iv, nonce_len);
	for (size_t i = 0; i < q; i++) b[15 - i] = i < 8 ? (uint64_t)len >> (8 * i) : 0;
	ccm_mac(c, n, b, 16);
	if (aad_len) {
		if (aad_len < 0xff00) { br_enc16be(h, aad_len); hl = 2; }
		else if (aad_len <= 0xffffffff) { h[0] = 0xff; h[1] = 0xfe; br_enc32be(h + 2, aad_len); hl = 6; }
		else { h[0] = 0xff; h[1] = 0xff; br_enc64be(h + 2, aad_len); hl = 10; }
		ccm_mac(c, n, h, hl);
	}
	n->ctr[0] = q - 1;
	memcpy(n->ctr + 1, iv, nonce_len);
	return 0;
}
static int ccm_cbcmac(void *ctx, void *nonce, size_t len, const void *data) { ccm_mac(ctx, nonce, data, len); return 0; }
static int ccm_run(void *ctx, void *nonce, size_t len, const void *in, void *out)
{
	struct ccm *c = ctx;
	struct ccm_nonce *n = nonce;
	const uint8_t *i = in;
	uint8_t *o = out;
	/* the first use ends the associated data */
	if (!n->pad_used) { ccm_mac_end(c, n); n->pad_used = 16; }
	while (len--) {
		if (n->pad_used == 16) { ctr_inc(n->ctr, 16); c->c->block(c->ks, 0, n->ctr, n->pad); n->pad_used = 0; }
		uint8_t a = *i++, r = a ^ n->pad[n->pad_used++], plain = c->dec ? r : a;
		ccm_mac(c, n, &plain, 1);
		*o++ = r;
	}
	return 0;
}
static int ccm_finalize(void *ctx, void *nonce, void *mac)
{
	struct ccm *c = ctx;
	struct ccm_nonce *n = nonce;
	uint8_t s[16];
	ccm_mac_end(c, n);
	memset(n->ctr + 16 - n->q, 0, n->q);
	c->c->block(c->ks, 0, n->ctr, s);
	xor_to(mac, n->mac, s, n->tag_len);
	return 0;
}
static int ccm_reset(void *ctx, void *nonce) { (void)ctx; memset(nonce, 0, sizeof(struct ccm_nonce)); return 0; }
#define CCM(dec) { (sizeof(struct ccm) + 15) & ~15u, 96, 1, ccm_init, ccm_set_iv, ccm_cbcmac, ccm_run, ccm_finalize, ccm_reset, &pear_aes, dec }
static const struct ccmode_ccm ccm_e = CCM(1), ccm_d = CCM(0);
const struct ccmode_ccm *ccaes_ccm_encrypt_mode(void) { return &ccm_e; }
const struct ccmode_ccm *ccaes_ccm_decrypt_mode(void) { return &ccm_d; }
int ccccm_init(const struct ccmode_ccm *m, void *ctx, size_t len, const void *key) { return m->init(m, ctx, len, key); }
int ccccm_set_iv(const struct ccmode_ccm *m, void *ctx, void *nonce, size_t nonce_len, const void *iv, size_t tag_len, size_t aad_len, size_t len) { return m->set_iv(ctx, nonce, nonce_len, iv, tag_len, aad_len, len); }
int ccccm_cbcmac(const struct ccmode_ccm *m, void *ctx, void *nonce, size_t len, const void *data) { return m->cbcmac(ctx, nonce, len, data); }
int ccccm_update(const struct ccmode_ccm *m, void *ctx, void *nonce, size_t len, const void *in, void *out) { return m->ccm(ctx, nonce, len, in, out); }
int ccccm_finalize(const struct ccmode_ccm *m, void *ctx, void *nonce, void *mac) { return m->finalize(ctx, nonce, mac); }
int ccccm_reset(const struct ccmode_ccm *m, void *ctx, void *nonce) { return m->reset(ctx, nonce); }

/* ---- CMAC ----  over a CBC mode; the context is this header and then the mode's */
struct cmac { const struct ccmode_cbc *m; uint64_t used; uint8_t buf[16], iv[16]; uint64_t ctx[]; };
static void dbl(uint8_t *r, const uint8_t *a, size_t bs)
{
	int carry = a[0] >> 7;
	for (size_t i = 0; i + 1 < bs; i++) r[i] = a[i] << 1 | a[i + 1] >> 7;
	r[bs - 1] = (a[bs - 1] << 1) ^ (carry * (bs == 16 ? 0x87 : 0x1b));
}
int cccmac_init(const struct ccmode_cbc *m, void *ctx, size_t len, const void *key)
{
	struct cmac *c = ctx;
	c->m = m; c->used = 0;
	memset(c->iv, 0, 16);
	return m->init(m, c->ctx, len, key);
}
int cccmac_update(void *ctx, size_t len, const void *data)
{
	struct cmac *c = ctx;
	const uint8_t *p = data;
	size_t bs = c->m->block_size;
	uint8_t o[16];
	while (len--) {
		if (c->used == bs) { c->m->cbc(c->ctx, c->iv, 1, c->buf, o); c->used = 0; }	/* the last block waits for final */
		c->buf[c->used++] = *p++;
	}
	return 0;
}
int cccmac_final_generate(void *ctx, size_t mac_len, void *mac)
{
	struct cmac *c = ctx;
	size_t bs = c->m->block_size;
	uint8_t l[16] = { 0 }, k[16], zero[16] = { 0 };
	if (mac_len > bs || mac_len == 0) return CCERR_PARAMETER;
	c->m->cbc(c->ctx, zero, 1, l, l);
	dbl(k, l, bs);
	if (c->used < bs) {
		uint8_t k2[16];
		dbl(k2, k, bs);
		memcpy(k, k2, bs);
		c->buf[c->used] = 0x80;
		memset(c->buf + c->used + 1, 0, bs - c->used - 1);
	}
	xor_to(c->buf, c->buf, k, bs);
	c->m->cbc(c->ctx, c->iv, 1, c->buf, l);
	memcpy(mac, l, mac_len);
	cc_clear(16, k); cc_clear(16, l);
	return 0;
}
int cccmac_final_verify(void *ctx, size_t mac_len, const void *mac)
{
	uint8_t t[16];
	int e = cccmac_final_generate(ctx, mac_len, t);
	if (!e && cc_cmp_safe(mac_len, t, mac)) e = CCERR_INTEGRITY;
	cc_clear(16, t);
	return e;
}
int cccmac_one_shot_generate(const struct ccmode_cbc *m, size_t key_len, const void *key, size_t len, const void *data, size_t mac_len, void *mac)
{
	uint64_t ctx[(sizeof(struct cmac) + m->size + 7) / 8];
	int e = cccmac_init(m, ctx, key_len, key);
	if (!e) e = cccmac_update(ctx, len, data);
	if (!e) e = cccmac_final_generate(ctx, mac_len, mac);
	cc_clear(sizeof ctx, ctx);
	return e;
}
int cccmac_one_shot_verify(const struct ccmode_cbc *m, size_t key_len, const void *key, size_t len, const void *data, size_t mac_len, const void *mac)
{
	uint8_t t[16];
	int e = cccmac_one_shot_generate(m, key_len, key, len, data, mac_len, t);
	if (!e && cc_cmp_safe(mac_len, t, mac)) e = CCERR_INTEGRITY;
	return e;
}

/* ---- key wrap (RFC 3394), over an ECB mode in the matching direction ---- */
static const uint8_t wrap_iv[8] = { 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6 };
size_t ccwrap_wrapped_size(size_t n) { return n + 8; }
size_t ccwrap_unwrapped_size(size_t n) { return n < 8 ? 0 : n - 8; }
int ccwrap_auth_encrypt_withiv(const struct ccmode_ecb *m, void *ctx, size_t len, const void *in, size_t *olen, void *out, const void *iv)
{
	uint8_t b[16], *r = out;
	size_t n = len / 8;
	if (len % 8 || n < 2) return CCERR_PARAMETER;
	memmove(r + 8, in, len);
	memcpy(b, iv, 8);
	for (uint64_t j = 0, t = 1; j < 6; j++)
		for (size_t i = 1; i <= n; i++, t++) {
			memcpy(b + 8, r + 8 * i, 8);
			m->ecb(ctx, 1, b, b);
			for (int k = 0; k < 8; k++) b[7 - k] ^= t >> (8 * k);
			memcpy(r + 8 * i, b + 8, 8);
		}
	memcpy(r, b, 8);
	*olen = len + 8;
	return 0;
}
int ccwrap_auth_decrypt_withiv(const struct ccmode_ecb *m, void *ctx, size_t len, const void *in, size_t *olen, void *out, const void *iv)
{
	uint8_t b[16], *r = out;
	size_t n = len / 8 - 1;
	*olen = 0;
	if (len % 8 || len < 24) return CCERR_PARAMETER;
	memcpy(b, in, 8);
	memmove(r, (const uint8_t *)in + 8, len - 8);
	for (uint64_t j = 0, t = 6 * n; j < 6; j++)
		for (size_t i = n; i >= 1; i--, t--) {
			for (int k = 0; k < 8; k++) b[7 - k] ^= t >> (8 * k);
			memcpy(b + 8, r + 8 * (i - 1), 8);
			m->ecb(ctx, 1, b, b);
			memcpy(r + 8 * (i - 1), b + 8, 8);
		}
	if (cc_cmp_safe(8, b, iv)) { cc_clear(len - 8, r); return CCERR_INTEGRITY; }
	*olen = len - 8;
	return 0;
}
int ccwrap_auth_encrypt(const struct ccmode_ecb *m, void *ctx, size_t len, const void *in, size_t *olen, void *out) { return ccwrap_auth_encrypt_withiv(m, ctx, len, in, olen, out, wrap_iv); }
int ccwrap_auth_decrypt(const struct ccmode_ecb *m, void *ctx, size_t len, const void *in, size_t *olen, void *out) { return ccwrap_auth_decrypt_withiv(m, ctx, len, in, olen, out, wrap_iv); }

/* ---- padding over CBC ---- */
size_t ccpad_pkcs7_decode(size_t bs, const uint8_t *last)
{
	uint8_t pad = last[bs - 1], bad = pad == 0 || pad > bs;
	for (size_t i = 0; i < bs; i++) bad |= (i >= bs - (size_t)pad && last[i] != pad);
	return bad ? 0 : pad;
}
size_t ccpad_pkcs7_encrypt(const struct ccmode_cbc *m, void *ctx, void *iv, size_t len, const void *in, void *out)
{
	size_t bs = m->block_size, n = len / bs, rest = len % bs;
	uint8_t last[16];
	memset(last, bs - rest, bs);
	memcpy(last, (const uint8_t *)in + n * bs, rest);
	m->cbc(ctx, iv, n, in, out);
	m->cbc(ctx, iv, 1, last, (uint8_t *)out + n * bs);
	return (n + 1) * bs;
}
size_t ccpad_pkcs7_decrypt(const struct ccmode_cbc *m, void *ctx, void *iv, size_t len, const void *in, void *out)
{
	size_t bs = m->block_size, n = len / bs;
	uint8_t last[16];
	if (!n || len % bs) return 0;
	m->cbc(ctx, iv, n - 1, in, out);
	m->cbc(ctx, iv, 1, (const uint8_t *)in + (n - 1) * bs, last);
	size_t keep = bs - ccpad_pkcs7_decode(bs, last);
	memcpy((uint8_t *)out + (n - 1) * bs, last, keep);
	return (n - 1) * bs + keep;
}
size_t ccpad_pkcs7_ecb_encrypt(const struct ccmode_ecb *m, void *ctx, size_t len, const void *in, void *out)
{
	size_t bs = m->block_size, n = len / bs, rest = len % bs;
	uint8_t last[16];
	memset(last, bs - rest, bs);
	memcpy(last, (const uint8_t *)in + n * bs, rest);
	m->ecb(ctx, n, in, out);
	m->ecb(ctx, 1, last, (uint8_t *)out + n * bs);
	return (n + 1) * bs;
}
size_t ccpad_pkcs7_ecb_decrypt(const struct ccmode_ecb *m, void *ctx, size_t len, const void *in, void *out)
{
	size_t bs = m->block_size, n = len / bs;
	uint8_t last[16];
	if (!n || len % bs) return 0;
	m->ecb(ctx, n - 1, in, out);
	m->ecb(ctx, 1, (const uint8_t *)in + (n - 1) * bs, last);
	size_t keep = bs - ccpad_pkcs7_decode(bs, last);
	memcpy((uint8_t *)out + (n - 1) * bs, last, keep);
	return (n - 1) * bs + keep;
}

/* CBC ciphertext stealing (addendum to SP 800-38A): CS1 keeps the block order, CS2 swaps the last two when the last is partial, CS3 always swaps them */
static size_t cts(const struct ccmode_cbc *m, void *ctx, void *iv, size_t len, const void *in, void *out, int cs, int dec)
{
	size_t bs = m->block_size;
	const uint8_t *i = in;
	uint8_t *o = out, a[16] = { 0 }, b[16], x[16], z[16] = { 0 };
	if (len < bs) return 0;
	size_t d = len % bs ? len % bs : bs, head = (len - 1) / bs - (len > bs);	/* blocks before the last two */
	if (len == bs) {	/* one block: Apple passes it through CBC and then through the cipher once more (measured on macOS 26.7.2) */
		m->cbc(ctx, dec ? z : iv, 1, i, a);
		m->cbc(ctx, dec ? iv : z, 1, a, o);
		if (!dec) memcpy(iv, o, bs);
		return len;
	}
	m->cbc(ctx, iv, head, i, o);
	i += head * bs; o += head * bs;
	int swap = cs == 3 || (cs == 2 && d != bs);
	if (!dec) {
		m->cbc(ctx, iv, 1, i, a);		/* a = the block before the last */
		memcpy(z, i + bs, d);
		m->cbc(ctx, iv, 1, z, b);		/* b = the last, zero padded */
		if (swap) { memcpy(o, b, bs); memcpy(o + bs, a, d); }
		else { memcpy(o, a, d); memcpy(o + d, b, bs); }
	} else {
		uint8_t cb[16], tail[16];
		memcpy(cb, swap ? i : i + d, bs);	/* the last cipher block */
		memcpy(tail, swap ? i + bs : i, d);
		memcpy(z, cb, bs);
		/* D(cb) = the last plaintext (zero padded) xor the block before: decrypting with a zero vector gives it */
		uint8_t zv[16] = { 0 };
		m->cbc(ctx, zv, 1, cb, x);
		memcpy(a, x, bs); memcpy(a, tail, d);	/* the whole block before, its tail taken from D(cb) */
		for (size_t k = 0; k < d; k++) x[k] ^= tail[k];
		m->cbc(ctx, iv, 1, a, o);
		memcpy(o + bs, x, d);
		if (d == bs) memcpy(iv, cb, bs);	/* with a partial block Apple leaves the block before as the vector */
	}
	return len;
}
#define CTS(n) \
	size_t ccpad_cts##n##_encrypt(const struct ccmode_cbc *m, void *ctx, void *iv, size_t len, const void *in, void *out) { return cts(m, ctx, iv, len, in, out, n, 0); } \
	size_t ccpad_cts##n##_decrypt(const struct ccmode_cbc *m, void *ctx, void *iv, size_t len, const void *in, void *out) { return cts(m, ctx, iv, len, in, out, n, 1); }
CTS(1) CTS(2) CTS(3)

/* XTS ciphertext stealing (IEEE 1619) */
static size_t xts_pad(const struct ccmode_xts *m, const void *ctx, void *tweak, size_t len, const void *in, void *out, int dec)
{
	const uint8_t *i = in;
	uint8_t *o = out, a[16], b[16], t1[16];
	if (len < 16) return 0;
	size_t d = len % 16, n = len / 16 - (d != 0);
	m->xts(ctx, tweak, n, i, o);
	i += n * 16; o += n * 16;
	if (!d) return len;
	if (dec) {
		/* the last whole block takes the second of the two tweaks: run the first over a copy to step past it */
		memcpy(t1, tweak, 16);
		m->xts(ctx, tweak, 1, i, a);
		m->xts(ctx, tweak, 1, i, a);
	} else
		m->xts(ctx, tweak, 1, i, a);
	memcpy(b, i + 16, d);
	memcpy(b + d, a + d, 16 - d);
	memcpy(o + 16, a, d);
	if (dec) m->xts(ctx, t1, 1, b, o); else m->xts(ctx, tweak, 1, b, o);
	return len;
}
size_t ccpad_xts_encrypt(const struct ccmode_xts *m, const void *ctx, void *tweak, size_t len, const void *in, void *out) { return xts_pad(m, ctx, tweak, len, in, out, 0); }
size_t ccpad_xts_decrypt(const struct ccmode_xts *m, const void *ctx, void *tweak, size_t len, const void *in, void *out) { return xts_pad(m, ctx, tweak, len, in, out, 1); }

/* ---- modes over a caller's ECB mode ----  the ECB mode must be one of ours (they are what the callers pass) */
const struct ccmode_gcm *pear_cc_gcm_mode(const struct pear_cipher *c, int dec, struct ccmode_gcm *m)
{
	*m = dec ? gcm_d : gcm_e;
	m->c = c;
	return m;
}
void ccmode_factory_gcm_encrypt(struct ccmode_gcm *m, const struct ccmode_ecb *e) { pear_cc_gcm_mode(e->c, 0, m); }
void ccmode_factory_gcm_decrypt(struct ccmode_gcm *m, const struct ccmode_ecb *e) { pear_cc_gcm_mode(e->c, 1, m); }
void ccmode_factory_ccm_encrypt(struct ccmode_ccm *m, const struct ccmode_ecb *e) { *m = ccm_e; m->c = e->c; }
void ccmode_factory_ccm_decrypt(struct ccmode_ccm *m, const struct ccmode_ecb *e) { *m = ccm_d; m->c = e->c; }

/* GCM with a vector the context keeps: every message after a reset takes the next one (the last 8 bytes count, big endian) */
int ccgcm_init_with_iv(const struct ccmode_gcm *m, void *ctx, size_t key_len, const void *key, const void *iv)
{
	struct gcm *g = ctx;
	int e = m->init(m, ctx, key_len, key);
	if (!e) e = m->set_iv(ctx, 12, iv);
	if (!e) { memcpy(g->iv, iv, 12); g->own_iv = 1; }
	return e;
}
int ccgcm_inc_iv(const struct ccmode_gcm *m, void *ctx, void *iv_out)
{
	struct gcm *g = ctx;
	if (g->state != G_NEW) return CCERR_OUT_OF_ENTROPY;	/* -68: before the reset */
	if (!g->own_iv) return CCERR_OUT_OF_ENTROPY;
	for (int i = 11; i >= 4 && !++g->iv[i]; i--) {}
	memcpy(iv_out, g->iv, 12);
	return gcm_start(g, 12, g->iv);
}

/* ---- CCM, the calls over the whole mode ---- */
size_t ccccm_context_size(const struct ccmode_ccm *m) { return m->size; }
size_t ccccm_nonce_size(const struct ccmode_ccm *m) { return m->nonce_size; }
size_t ccccm_block_size(const struct ccmode_ccm *m) { return m->block_size; }
int ccccm_aad(const struct ccmode_ccm *m, void *ctx, void *nonce, size_t len, const void *data) { return m->cbcmac(ctx, nonce, len, data); }
int ccccm_encrypt(const struct ccmode_ccm *m, void *ctx, void *nonce, size_t len, const void *in, void *out)
{
	return m->encdec != 1 ? CCERR_OUT_OF_ENTROPY : m->ccm(ctx, nonce, len, in, out);	/* -68: the wrong direction */
}
int ccccm_decrypt(const struct ccmode_ccm *m, void *ctx, void *nonce, size_t len, const void *in, void *out)
{
	return m->encdec != 0 ? CCERR_OUT_OF_ENTROPY : m->ccm(ctx, nonce, len, in, out);
}
int ccccm_finalize_and_generate_tag(const struct ccmode_ccm *m, void *ctx, void *nonce, void *tag)
{
	return m->encdec != 1 ? CCERR_OUT_OF_ENTROPY : m->finalize(ctx, nonce, tag);
}
int ccccm_finalize_and_verify_tag(const struct ccmode_ccm *m, void *ctx, void *nonce, const void *tag)
{
	struct ccm_nonce *n = nonce;
	uint8_t t[16];
	if (m->encdec != 0) return CCERR_OUT_OF_ENTROPY;
	int e = m->finalize(ctx, nonce, t);
	if (e) return e;
	if (cc_cmp_safe(n->tag_len, t, tag)) { cc_clear(n->tag_len, t); return CCERR_INTEGRITY; }
	return 0;
}
static int ccm_whole(const struct ccmode_ccm *m, int dir, size_t key_len, const void *key, size_t nonce_len, const void *iv, size_t len, const void *in, void *out,
	size_t aad_len, const void *aad, size_t tag_len, void *tag)
{
	struct ccm c;
	struct ccm_nonce n;
	int e;
	if (dir >= 0 && m->encdec != dir) return CCERR_OUT_OF_ENTROPY;
	e = m->init(m, &c, key_len, key);
	if (!e) e = m->set_iv(&c, &n, nonce_len, iv, tag_len, aad_len, len);
	if (!e) e = m->cbcmac(&c, &n, aad_len, aad);
	if (!e) e = m->ccm(&c, &n, len, in, out);
	if (!e) e = dir ? m->finalize(&c, &n, tag) : ccccm_finalize_and_verify_tag(m, &c, &n, tag);
	cc_clear(sizeof c, &c);
	cc_clear(sizeof n, &n);
	return e;
}
#define CCM_ARGS size_t key_len, const void *key, size_t nonce_len, const void *iv, size_t len, const void *in, void *out, size_t aad_len, const void *aad, size_t tag_len, void *tag
#define CCM_PASS key_len, key, nonce_len, iv, len, in, out, aad_len, aad, tag_len, tag
int ccccm_one_shot(const struct ccmode_ccm *m, CCM_ARGS) { return ccm_whole(m, -1, CCM_PASS); }
int ccccm_one_shot_encrypt(const struct ccmode_ccm *m, CCM_ARGS) { return ccm_whole(m, 1, CCM_PASS); }
int ccccm_one_shot_decrypt(const struct ccmode_ccm *m, CCM_ARGS) { return ccm_whole(m, 0, CCM_PASS); }
