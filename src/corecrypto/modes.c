/* SPDX-License-Identifier: BSD-2-Clause */
/* ECB, CBC, CFB, CFB8, OFB, CTR (SP 800-38A) and XTS (IEEE 1619) over the block ciphers, with the callers' helper functions. */
#include "cipher.h"

struct key { const struct pear_cipher *c; int dec; uint64_t ks[]; };
struct stream { const struct pear_cipher *c; int dec; uint32_t used; uint8_t iv[16], pad[16]; uint64_t ks[]; };
/* callers reserve mode->size bytes; 64 spare ones so that structures built on a mode's size (CMAC) have room for our headers */
#define SIZE(ks) ((sizeof(struct stream) + (ks) + 64 + 15) & ~15u)

static int ecb_init(const struct ccmode_ecb *m, void *ctx, size_t len, const void *key)
{
	struct key *k = ctx;
	k->c = m->c; k->dec = m->dec;
	return m->c->setkey(k->ks, len, key, m->dec);
}
static int ecb_run(const void *ctx, size_t n, const void *in, void *out)
{
	const struct key *k = ctx;
	const uint8_t *i = in;
	uint8_t *o = out;
	for (; n--; i += k->c->bs, o += k->c->bs) k->c->block(k->ks, k->dec, i, o);
	return 0;
}
static int cbc_init(const struct ccmode_cbc *m, void *ctx, size_t len, const void *key)
{
	struct key *k = ctx;
	k->c = m->c; k->dec = m->dec;
	return m->c->setkey(k->ks, len, key, m->dec);
}
static int cbc_run(const void *ctx, void *iv, size_t n, const void *in, void *out)
{
	const struct key *k = ctx;
	const uint8_t *i = in;
	uint8_t *o = out, t[16], save[16];
	size_t bs = k->c->bs;
	for (; n--; i += bs, o += bs) {
		if (k->dec) {
			memcpy(save, i, bs);
			k->c->block(k->ks, 1, i, t);
			xor_to(o, t, iv, bs);
			memcpy(iv, save, bs);
		} else {
			xor_to(t, i, iv, bs);
			k->c->block(k->ks, 0, t, o);
			memcpy(iv, o, bs);
		}
	}
	return 0;
}

static int stream_init(const struct ccmode_stream *m, void *ctx, size_t len, const void *key, const void *iv)
{
	struct stream *s = ctx;
	s->c = m->c; s->dec = m->dec; s->used = 0;
	memset(s->iv, 0, 16);
	if (iv) memcpy(s->iv, iv, m->c->bs);
	return m->c->setkey(s->ks, len, key, 0);
}
static int cfb_run(void *ctx, size_t n, const void *in, void *out)
{
	struct stream *s = ctx;
	const uint8_t *i = in;
	uint8_t *o = out;
	for (; n--; i++, o++) {
		if (!s->used) s->c->block(s->ks, 0, s->iv, s->pad);
		uint8_t c = *i, r = c ^ s->pad[s->used];
		*o = r;
		s->iv[s->used] = s->dec ? c : r;
		s->used = (s->used + 1) % s->c->bs;
	}
	return 0;
}
static int cfb8_run(void *ctx, size_t n, const void *in, void *out)
{
	struct stream *s = ctx;
	const uint8_t *i = in;
	uint8_t *o = out;
	for (; n--; i++, o++) {
		s->c->block(s->ks, 0, s->iv, s->pad);
		uint8_t c = *i, r = c ^ s->pad[0];
		*o = r;
		memmove(s->iv, s->iv + 1, s->c->bs - 1);
		s->iv[s->c->bs - 1] = s->dec ? c : r;
	}
	return 0;
}
static int ofb_run(void *ctx, size_t n, const void *in, void *out)
{
	struct stream *s = ctx;
	const uint8_t *i = in;
	uint8_t *o = out;
	for (; n--; i++, o++) {
		if (!s->used) s->c->block(s->ks, 0, s->iv, s->iv);
		*o = *i ^ s->iv[s->used];
		s->used = (s->used + 1) % s->c->bs;
	}
	return 0;
}
static int ctr_setctr(const struct ccmode_ctr *m, void *ctx, const void *iv)
{
	struct stream *s = ctx;
	s->used = 0;
	memcpy(s->iv, iv, m->c->bs);
	return 0;
}
static int ctr_init(const struct ccmode_ctr *m, void *ctx, size_t len, const void *key, const void *iv)
{
	struct stream *s = ctx;
	s->c = m->c; s->dec = 0; s->used = 0;
	memset(s->iv, 0, 16);
	if (iv) memcpy(s->iv, iv, m->c->bs);
	return m->c->setkey(s->ks, len, key, 0);
}
static int ctr_run(void *ctx, size_t n, const void *in, void *out)
{
	struct stream *s = ctx;
	const uint8_t *i = in;
	uint8_t *o = out;
	for (; n--; i++, o++) {
		if (!s->used) { s->c->block(s->ks, 0, s->iv, s->pad); ctr_inc(s->iv + s->c->bs - 8, 8); }	/* Apple counts in the last 64 bits */
		*o = *i ^ s->pad[s->used];
		s->used = (s->used + 1) % s->c->bs;
	}
	return 0;
}

/* the descriptors: the size depends on the key schedule, so they are built at load time */
#define CIPHERS(X) X(ccaes, pear_aes, sizeof(br_ks_max)) X(ccdes, pear_des, 1160) X(ccdes3, pear_des3, 1160) X(ccblowfish, pear_blowfish, 4168) X(cccast, pear_cast, 132) X(ccrc2, pear_rc2, 128)
typedef uint8_t br_ks_max[512];
#define MODES(p, C, ks) \
	static const struct ccmode_ecb p##_ecb_e = { SIZE(ks), 0, ecb_init, ecb_run, &C, 0 }; \
	static const struct ccmode_ecb p##_ecb_d = { SIZE(ks), 0, ecb_init, ecb_run, &C, 1 }; \
	static const struct ccmode_cbc p##_cbc_e = { SIZE(ks), 0, cbc_init, cbc_run, &C, 0 }; \
	static const struct ccmode_cbc p##_cbc_d = { SIZE(ks), 0, cbc_init, cbc_run, &C, 1 }; \
	static const struct ccmode_stream p##_cfb_e = { SIZE(ks), 1, stream_init, cfb_run, &C, 0 }, p##_cfb_d = { SIZE(ks), 1, stream_init, cfb_run, &C, 1 }; \
	static const struct ccmode_stream p##_cfb8_e = { SIZE(ks), 1, stream_init, cfb8_run, &C, 0 }, p##_cfb8_d = { SIZE(ks), 1, stream_init, cfb8_run, &C, 1 }; \
	static const struct ccmode_stream p##_ofb = { SIZE(ks), 1, stream_init, ofb_run, &C, 0 };
CIPHERS(MODES)

/* the block size field of ECB and CBC is the cipher's */
#define BS(p) (__builtin_strcmp(#p, "ccaes") ? 8 : 16)
#define GET2(T, fn, obj, bsize) const struct T *fn(void) { static struct T m; if (!m.size) { m = obj; m.block_size = bsize; } return &m; }
#define GETTERS(p, C, ks) \
	GET2(ccmode_ecb, p##_ecb_encrypt_mode, p##_ecb_e, BS(p)) GET2(ccmode_ecb, p##_ecb_decrypt_mode, p##_ecb_d, BS(p)) \
	GET2(ccmode_cbc, p##_cbc_encrypt_mode, p##_cbc_e, BS(p)) GET2(ccmode_cbc, p##_cbc_decrypt_mode, p##_cbc_d, BS(p)) \
	const struct ccmode_stream *p##_cfb_encrypt_mode(void) { return &p##_cfb_e; } const struct ccmode_stream *p##_cfb_decrypt_mode(void) { return &p##_cfb_d; } \
	const struct ccmode_stream *p##_cfb8_encrypt_mode(void) { return &p##_cfb8_e; } const struct ccmode_stream *p##_cfb8_decrypt_mode(void) { return &p##_cfb8_d; } \
	const struct ccmode_stream *p##_ofb_crypt_mode(void) { return &p##_ofb; }
CIPHERS(GETTERS)
#define CTR8(p, C, ks) const struct ccmode_ctr *p##_ctr_crypt_mode(void) { static const struct ccmode_ctr m = { SIZE(ks), 1, 8, ctr_init, ctr_setctr, ctr_run, &C }; return &m; }
const struct ccmode_ctr *ccaes_ctr_crypt_mode(void) { static const struct ccmode_ctr m = { SIZE(sizeof(br_ks_max)), 1, 16, ctr_init, ctr_setctr, ctr_run, &pear_aes }; return &m; }
CTR8(ccdes, pear_des, 1160) CTR8(ccdes3, pear_des3, 1160) CTR8(ccblowfish, pear_blowfish, 4168) CTR8(cccast, pear_cast, 132) CTR8(ccrc2, pear_rc2, 128)

/* the processor-specific names of Apple's AES: the same mode */
#define ALIAS(T, name, of) const struct T *name(void) { return of(); }
ALIAS(ccmode_ecb, ccaes_intel_ecb_encrypt_aesni_mode, ccaes_ecb_encrypt_mode) ALIAS(ccmode_ecb, ccaes_intel_ecb_decrypt_aesni_mode, ccaes_ecb_decrypt_mode)
ALIAS(ccmode_ecb, ccaes_intel_ecb_encrypt_opt_mode, ccaes_ecb_encrypt_mode) ALIAS(ccmode_ecb, ccaes_intel_ecb_decrypt_opt_mode, ccaes_ecb_decrypt_mode)
ALIAS(ccmode_ecb, ccaes_ltc_ecb_encrypt_mode, ccaes_ecb_encrypt_mode) ALIAS(ccmode_ecb, ccaes_ltc_ecb_decrypt_mode, ccaes_ecb_decrypt_mode)
ALIAS(ccmode_ecb, ccdes3_ltc_ecb_encrypt_mode, ccdes3_ecb_encrypt_mode) ALIAS(ccmode_ecb, ccdes3_ltc_ecb_decrypt_mode, ccdes3_ecb_decrypt_mode)
ALIAS(ccmode_cbc, ccaes_intel_cbc_encrypt_aesni_mode, ccaes_cbc_encrypt_mode) ALIAS(ccmode_cbc, ccaes_intel_cbc_decrypt_aesni_mode, ccaes_cbc_decrypt_mode)
ALIAS(ccmode_cbc, ccaes_intel_cbc_encrypt_opt_mode, ccaes_cbc_encrypt_mode) ALIAS(ccmode_cbc, ccaes_intel_cbc_decrypt_opt_mode, ccaes_cbc_decrypt_mode)
ALIAS(ccmode_cbc, ccaes_gladman_cbc_encrypt_mode, ccaes_cbc_encrypt_mode) ALIAS(ccmode_cbc, ccaes_gladman_cbc_decrypt_mode, ccaes_cbc_decrypt_mode)

/* ---- the callers' functions ---- */
size_t cccbc_context_size(const struct ccmode_cbc *m) { return m->size; }
size_t cccbc_block_size(const struct ccmode_cbc *m) { return m->block_size; }
int cccbc_init(const struct ccmode_cbc *m, void *ctx, size_t len, const void *key) { return m->init(m, ctx, len, key); }
int cccbc_set_iv(const struct ccmode_cbc *m, void *iv, const void *v) { if (v) memcpy(iv, v, m->block_size); else memset(iv, 0, m->block_size); return 0; }
int cccbc_update(const struct ccmode_cbc *m, const void *ctx, void *iv, size_t n, const void *in, void *out) { return m->cbc(ctx, iv, n, in, out); }
void cccbc_clear_iv(const struct ccmode_cbc *m, void *iv) { cc_clear(m->block_size, iv); }
void cccbc_copy_iv(const struct ccmode_cbc *m, void *dst, const void *src) { memcpy(dst, src, m->block_size); }
int cccbc_one_shot(const struct ccmode_cbc *m, size_t len, const void *key, const void *iv, size_t n, const void *in, void *out)
{
	uint64_t ctx[(m->size + 7) / 8], v[2];
	int e = m->init(m, ctx, len, key);
	cccbc_set_iv(m, v, iv);
	if (!e) e = m->cbc(ctx, v, n, in, out);
	cc_clear(m->size, ctx);
	return e;
}
size_t ccecb_context_size(const struct ccmode_ecb *m) { return m->size; }
size_t ccecb_block_size(const struct ccmode_ecb *m) { return m->block_size; }
int ccecb_init(const struct ccmode_ecb *m, void *ctx, size_t len, const void *key) { return m->init(m, ctx, len, key); }
int ccecb_update(const struct ccmode_ecb *m, const void *ctx, size_t n, const void *in, void *out) { return m->ecb(ctx, n, in, out); }
int ccecb_one_shot(const struct ccmode_ecb *m, size_t len, const void *key, size_t n, const void *in, void *out)
{
	uint64_t ctx[(m->size + 7) / 8];
	int e = m->init(m, ctx, len, key);
	if (!e) e = m->ecb(ctx, n, in, out);
	cc_clear(m->size, ctx);
	return e;
}
#define STREAM(p, T) \
	size_t p##_context_size(const struct T *m) { return m->size; } \
	size_t p##_block_size(const struct T *m) { return m->block_size; } \
	int p##_init(const struct T *m, void *ctx, size_t len, const void *key, const void *iv) { return m->init(m, ctx, len, key, iv); } \
	int p##_one_shot(const struct T *m, size_t len, const void *key, const void *iv, size_t n, const void *in, void *out) \
	{ uint64_t ctx[(m->size + 7) / 8]; int e = m->init(m, ctx, len, key, iv); if (!e) e = p##_update(m, ctx, n, in, out); cc_clear(m->size, ctx); return e; }
int cccfb_update(const struct ccmode_stream *m, void *ctx, size_t n, const void *in, void *out) { return m->crypt(ctx, n, in, out); }
int cccfb8_update(const struct ccmode_stream *m, void *ctx, size_t n, const void *in, void *out) { return m->crypt(ctx, n, in, out); }
int ccofb_update(const struct ccmode_stream *m, void *ctx, size_t n, const void *in, void *out) { return m->crypt(ctx, n, in, out); }
int ccctr_update(const struct ccmode_ctr *m, void *ctx, size_t n, const void *in, void *out) { return m->ctr(ctx, n, in, out); }
STREAM(cccfb, ccmode_stream) STREAM(cccfb8, ccmode_stream) STREAM(ccofb, ccmode_stream) STREAM(ccctr, ccmode_ctr)

/* ---- XTS ---- */
struct xts { const struct pear_cipher *c; int dec; uint64_t ks[2][64]; };
static void xts_key_sched(const struct ccmode_xts *m, void *ctx, size_t len, const void *key, const void *tweak_key)
{
	struct xts *x = ctx;
	x->c = m->c; x->dec = m->dec;
	m->c->setkey(x->ks[0], len, key, m->dec);
	m->c->setkey(x->ks[1], len, tweak_key, 0);
}
static int xts_init(const struct ccmode_xts *m, void *ctx, size_t len, const void *key, const void *tweak_key)
{
	if ((len != 16 && len != 32) || !cc_cmp_safe(len, key, tweak_key)) return CCERR_PARAMETER;
	xts_key_sched(m, ctx, len, key, tweak_key);
	return 0;
}
static int xts_set_tweak(const void *ctx, void *tweak, const void *iv)
{
	const struct xts *x = ctx;
	x->c->block(x->ks[1], 0, iv, tweak);
	return 0;
}
static void *xts_run(const void *ctx, void *tweak, size_t n, const void *in, void *out)
{
	const struct xts *x = ctx;
	const uint8_t *i = in;
	uint8_t *o = out, *t = tweak, b[16];
	for (; n--; i += 16, o += 16) {
		xor_to(b, i, t, 16);
		x->c->block(x->ks[0], x->dec, b, b);
		xor_to(o, b, t, 16);
		int carry = t[15] >> 7;
		for (int k = 15; k; k--) t[k] = t[k] << 1 | t[k - 1] >> 7;
		t[0] = (t[0] << 1) ^ (carry * 0x87);
	}
	return tweak;
}
static const struct ccmode_xts xts_e = { sizeof(struct xts), 16, 16, xts_init, xts_key_sched, xts_set_tweak, xts_run, &pear_aes, 0 };
static const struct ccmode_xts xts_d = { sizeof(struct xts), 16, 16, xts_init, xts_key_sched, xts_set_tweak, xts_run, &pear_aes, 1 };
const struct ccmode_xts *ccaes_xts_encrypt_mode(void) { return &xts_e; }
const struct ccmode_xts *ccaes_xts_decrypt_mode(void) { return &xts_d; }
ALIAS(ccmode_xts, ccaes_intel_xts_encrypt_aesni_mode, ccaes_xts_encrypt_mode) ALIAS(ccmode_xts, ccaes_intel_xts_decrypt_aesni_mode, ccaes_xts_decrypt_mode)
ALIAS(ccmode_xts, ccaes_intel_xts_encrypt_opt_mode, ccaes_xts_encrypt_mode) ALIAS(ccmode_xts, ccaes_intel_xts_decrypt_opt_mode, ccaes_xts_decrypt_mode)
size_t ccxts_context_size(const struct ccmode_xts *m) { return m->size; }
size_t ccxts_block_size(const struct ccmode_xts *m) { return m->block_size; }
int ccxts_init(const struct ccmode_xts *m, void *ctx, size_t len, const void *key, const void *tweak_key) { return m->init(m, ctx, len, key, tweak_key); }
int ccxts_set_tweak(const struct ccmode_xts *m, const void *ctx, void *tweak, const void *iv) { return m->set_tweak(ctx, tweak, iv); }
void *ccxts_update(const struct ccmode_xts *m, const void *ctx, void *tweak, size_t n, const void *in, void *out) { return m->xts(ctx, tweak, n, in, out); }
int ccxts_one_shot(const struct ccmode_xts *m, size_t len, const void *key, const void *tweak_key, const void *iv, size_t n, const void *in, void *out)
{
	struct xts ctx;
	uint8_t t[16];
	int e = m->init(m, &ctx, len, key, tweak_key);
	if (!e) { m->set_tweak(&ctx, t, iv); m->xts(&ctx, t, n, in, out); }
	cc_clear(sizeof ctx, &ctx);
	return e;
}

/* ---- modes over a caller's ECB mode ----  the ECB mode must be one of ours (they are what the callers pass) */
#define FACTORY(T, name, proto) void ccmode_factory_##name(struct T *m, const struct ccmode_ecb *e) { *m = proto; m->c = e->c; }
void ccmode_factory_cbc_encrypt(struct ccmode_cbc *m, const struct ccmode_ecb *e) { *m = ccaes_cbc_e; m->size = SIZE(e->c->ks); m->block_size = e->c->bs; m->c = e->c; }
void ccmode_factory_cbc_decrypt(struct ccmode_cbc *m, const struct ccmode_ecb *e) { *m = ccaes_cbc_d; m->size = SIZE(e->c->ks); m->block_size = e->c->bs; m->c = e->c; }
#define STREAM_FACTORY(name, proto) void ccmode_factory_##name(struct ccmode_stream *m, const struct ccmode_ecb *e) { *m = proto; m->size = SIZE(e->c->ks); m->c = e->c; }
STREAM_FACTORY(cfb_encrypt, ccaes_cfb_e) STREAM_FACTORY(cfb_decrypt, ccaes_cfb_d) STREAM_FACTORY(cfb8_encrypt, ccaes_cfb8_e) STREAM_FACTORY(cfb8_decrypt, ccaes_cfb8_d)
STREAM_FACTORY(ofb_crypt, ccaes_ofb)
void ccmode_factory_ctr_crypt(struct ccmode_ctr *m, const struct ccmode_ecb *e) { *m = *ccaes_ctr_crypt_mode(); m->size = SIZE(e->c->ks); m->ecb_block_size = e->c->bs; m->c = e->c; }
void ccmode_factory_xts_encrypt(struct ccmode_xts *m, const struct ccmode_ecb *e, const struct ccmode_ecb *tweak) { (void)tweak; *m = xts_e; m->c = e->c; }
void ccmode_factory_xts_decrypt(struct ccmode_xts *m, const struct ccmode_ecb *e, const struct ccmode_ecb *tweak) { (void)tweak; *m = xts_d; m->c = e->c; }

/* ---- one block size at a time, keys and vectors given ---- */
int ccecb_one_shot_explicit(const struct ccmode_ecb *m, size_t key_len, size_t block_size, size_t nblocks, const void *key, const void *in, void *out)
{
	if (block_size != m->block_size) return CCERR_PARAMETER;
	uint64_t ctx[(m->size + 7) / 8];
	int e = m->init(m, ctx, key_len, key);
	if (!e) e = m->ecb(ctx, nblocks, in, out);
	cc_clear(m->size, ctx);
	return e;
}
int cccbc_one_shot_explicit(const struct ccmode_cbc *m, size_t key_len, size_t iv_len, size_t block_size, size_t nblocks, const void *key, const void *iv, const void *in, void *out)
{
	if (block_size != m->block_size || (iv_len && iv_len != block_size)) return CCERR_PARAMETER;
	uint64_t ctx[(m->size + 7) / 8];
	uint8_t v[16] = { 0 };
	int e = m->init(m, ctx, key_len, key);
	if (!e) {
		if (iv) memcpy(v, iv, block_size);
		e = m->cbc(ctx, v, nblocks, in, out);
	}
	cc_clear(m->size, ctx);
	return e;
}
