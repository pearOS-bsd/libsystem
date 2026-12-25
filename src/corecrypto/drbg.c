/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The deterministic random bit generators of NIST SP 800-90A: HMAC_DRBG (10.1.2) and CTR_DRBG with AES (10.2), with and without the derivation
 * function (10.3.2).  Call shapes, limits, state sizes and error numbers as macOS 26.7.2 has them.
 */
#include "pear_cc_pk.h"

enum { DRBG_RESEED = -62, DRBG_PARAM = -63, DRBG_BROKEN = -64 };
#define DRBG_MAX 0x10000
#define DRBG_INTERVAL (1ULL << 48)

void cchmac_init(const struct ccdigest_info *, void *, size_t, const void *);
void cchmac_update(const struct ccdigest_info *, void *, size_t, const void *);
void cchmac_final(const struct ccdigest_info *, void *, unsigned char *);
void cc_abort(const char *);
int cccbc_init(const struct ccmode_cbc *, void *, size_t, const void *);

struct ccdrbg_info {
	size_t size;
	int (*init)(const struct ccdrbg_info *, void *, size_t, const void *, size_t, const void *, size_t, const void *);
	int (*reseed)(void *, size_t, const void *, size_t, const void *);
	int (*generate)(void *, size_t, void *, size_t, const void *);
	void (*done)(void *);
	const void *custom;
	bool (*must_reseed)(const void *);
};
struct chunk { size_t len; const void *p; };

size_t ccdrbg_context_size(const struct ccdrbg_info *i) { return i->size; }
int ccdrbg_init(const struct ccdrbg_info *i, void *s, size_t elen, const void *e, size_t nlen, const void *n, size_t plen, const void *ps)
{ return i->init(i, s, elen, e, nlen, n, plen, ps); }
int ccdrbg_reseed(const struct ccdrbg_info *i, void *s, size_t elen, const void *e, size_t alen, const void *a) { return i->reseed(s, elen, e, alen, a); }
int ccdrbg_generate(const struct ccdrbg_info *i, void *s, size_t len, void *out, size_t alen, const void *a) { return i->generate(s, len, out, alen, a); }
bool ccdrbg_must_reseed(const struct ccdrbg_info *i, const void *s) { return i->must_reseed(s); }
void ccdrbg_done(const struct ccdrbg_info *i, void *s) { i->done(s); }

/* ---- HMAC_DRBG ---- */
struct hmac_custom { const struct ccdigest_info *di; int strict; };
struct hmac_state { const struct ccdrbg_info *info; uint8_t key[64], v[64]; uint64_t pad, counter; uint8_t spare[8]; };
_Static_assert(sizeof(struct hmac_state) == 0xa0, "state size");

static const struct hmac_custom *hcustom(const struct hmac_state *s) { return s->info->custom; }

static void hmac_of(const struct ccdigest_info *di, const uint8_t *key, int nc, const struct chunk *c, uint8_t *out)
{
	uint64_t ctx[CCHMAC_MAX_CTX];
	cchmac_init(di, ctx, di->output_size, key);
	for (int i = 0; i < nc; i++) if (c[i].len) cchmac_update(di, ctx, c[i].len, c[i].p);
	cchmac_final(di, ctx, out);
	cc_clear(cchmac_ctx_size(di), ctx);
}
static void hmac_update_state(struct hmac_state *s, int nc, const struct chunk *data)
{
	const struct ccdigest_info *di = hcustom(s)->di;
	size_t h = di->output_size, total = 0;
	for (int i = 0; i < nc; i++) total += data[i].len;
	for (uint8_t round = 0; round < 2; round++) {
		struct chunk c[5] = { { h, s->v }, { 1, &round } };
		for (int i = 0; i < nc; i++) c[2 + i] = data[i];
		hmac_of(di, s->key, 2 + nc, c, s->key);
		struct chunk v = { h, s->v };
		hmac_of(di, s->key, 1, &v, s->v);
		if (!total) break;
	}
}
static int hmac_init(const struct ccdrbg_info *info, void *state, size_t elen, const void *e, size_t nlen, const void *n, size_t plen, const void *ps)
{
	struct hmac_state *s = state;
	s->info = info;
	size_t h = hcustom(s)->di->output_size;
	if (h > 64 || elen > DRBG_MAX || plen > DRBG_MAX || elen < h / 2) return DRBG_PARAM;
	memset(s->key, 0, h);
	memset(s->v, 1, h);
	struct chunk c[3] = { { elen, e }, { nlen, n }, { plen, ps } };
	hmac_update_state(s, 3, c);
	s->counter = 1;
	return 0;
}
static int hmac_reseed(void *state, size_t elen, const void *e, size_t alen, const void *a)
{
	struct hmac_state *s = state;
	if (elen > DRBG_MAX || alen > DRBG_MAX || elen < hcustom(s)->di->output_size / 2) return DRBG_PARAM;
	struct chunk c[2] = { { elen, e }, { alen, a } };
	hmac_update_state(s, 2, c);
	s->counter = 1;
	return 0;
}
static bool hmac_must_reseed(const void *state)
{
	const struct hmac_state *s = state;
	return hcustom(s)->strict && s->counter > DRBG_INTERVAL;
}
static int hmac_generate(void *state, size_t len, void *out, size_t alen, const void *a)
{
	struct hmac_state *s = state;
	const struct ccdigest_info *di = hcustom(s)->di;
	size_t h = di->output_size;
	uint8_t *p = out, old[64];
	if (len > DRBG_MAX || alen > DRBG_MAX) return DRBG_PARAM;
	if (hmac_must_reseed(s)) return DRBG_RESEED;
	struct chunk add = { alen, a }, v = { h, s->v };
	if (alen) hmac_update_state(s, 1, &add);
	while (len) {
		memcpy(old, s->v, h);
		hmac_of(di, s->key, 1, &v, s->v);
		if (!cc_cmp_safe(h, old, s->v)) { s->counter = UINT64_MAX; cc_abort("HMAC_DRBG: repeated block"); return DRBG_BROKEN; }
		size_t k = len < h ? len : h;
		memcpy(p, s->v, k);
		p += k; len -= k;
	}
	hmac_update_state(s, 1, &add);
	s->counter++;
	cc_clear(sizeof old, old);
	return 0;
}
static void hmac_done(void *s) { cc_clear(sizeof(struct hmac_state), s); }

void ccdrbg_factory_nisthmac(struct ccdrbg_info *i, const void *custom)
{
	*i = (struct ccdrbg_info){ sizeof(struct hmac_state), hmac_init, hmac_reseed, hmac_generate, hmac_done, custom, hmac_must_reseed };
}

/* ---- the derivation function of CTR_DRBG ---- */
struct df_ctx {
	int (*derive)(const struct df_ctx *, int, const struct chunk *, size_t, uint8_t *);
	const struct ccmode_cbc *cbc;
	size_t keylen;
};

/* one AES block, by CBC with a zero IV */
static void aes(const struct ccmode_cbc *cbc, void *key, const uint8_t *in, uint8_t *out)
{
	uint64_t iv[2] = { 0 };
	cbc->cbc(key, iv, 1, in, out);
}
static void df_block(const struct ccmode_cbc *cbc, void *key, uint8_t *chain, size_t *fill, size_t len, const uint8_t *p)
{
	while (len--) {
		chain[(*fill)++] ^= *p++;
		if (*fill == 16) { aes(cbc, key, chain, chain); *fill = 0; }
	}
}
static int df_derive(const struct df_ctx *df, int nc, const struct chunk *c, size_t outlen, uint8_t *out)
{
	const struct ccmode_cbc *cbc = df->cbc;
	uint64_t key[(cbc->size + 7) / 8], key2[(cbc->size + 7) / 8];
	uint8_t k[32], temp[64], head[8], x[16], end = 0x80;
	size_t total = 0, need = df->keylen + 16;
	if (outlen > 64) return DRBG_PARAM;
	for (int i = 0; i < nc; i++) total += c[i].len;
	for (int i = 0; i < 32; i++) k[i] = (uint8_t)i;
	cbc->init(cbc, key, df->keylen, k);
	for (int j = 0; j < 4; j++) { head[j] = (uint8_t)(total >> (24 - 8 * j)); head[4 + j] = (uint8_t)(outlen >> (24 - 8 * j)); }
	for (uint32_t n = 0; (size_t)n * 16 < need; n++) {	/* BCC over the counter, the lengths and the inputs */
		uint8_t chain[16] = { 0 }, iv[16] = { n >> 24, n >> 16, n >> 8, n };
		size_t fill = 0;
		df_block(cbc, key, chain, &fill, 16, iv);
		df_block(cbc, key, chain, &fill, 8, head);
		for (int i = 0; i < nc; i++) df_block(cbc, key, chain, &fill, c[i].len, c[i].p);
		df_block(cbc, key, chain, &fill, 1, &end);
		if (fill) aes(cbc, key, chain, chain);
		memcpy(temp + 16 * n, chain, 16);
	}
	cbc->init(cbc, key2, df->keylen, temp);
	memcpy(x, temp + df->keylen, 16);
	for (size_t done = 0; done < outlen; done += 16) {
		aes(cbc, key2, x, x);
		memcpy(out + done, x, outlen - done < 16 ? outlen - done : 16);
	}
	cc_clear(sizeof key, key); cc_clear(sizeof key2, key2); cc_clear(sizeof temp, temp); cc_clear(sizeof x, x);
	return 0;
}
int ccdrbg_df_bc_init(struct df_ctx *df, const struct ccmode_cbc *cbc, size_t keylen)
{
	if (keylen > 32 || cbc->size > 0x400 || cbc->block_size != 16) return -5;
	df->derive = df_derive;
	df->cbc = cbc;
	df->keylen = keylen;
	return 0;
}

/* ---- CTR_DRBG ---- */
struct ctr_custom { const struct ccmode_ctr *ctr; size_t keylen; int strict; const struct df_ctx *df; };
struct ctr_state { uint8_t key[32], v[16]; uint64_t counter; const struct ccmode_ctr *ctr; size_t keylen; uint64_t strict; const struct df_ctx *df; };
_Static_assert(sizeof(struct ctr_state) == 0x58, "state size");
int ccctr_one_shot(const struct ccmode_ctr *, size_t, const void *, const void *, size_t, const void *, void *);

static void next_block(struct ctr_state *s, uint8_t *out)	/* V + 1 in its low 64 bits, then E(K, V) */
{
	static const uint8_t zero[16];
	for (int i = 15; i >= 8; i--) if (++s->v[i]) break;
	ccctr_one_shot(s->ctr, s->keylen, s->key, s->v, 16, zero, out);
}
static void ctr_update_state(struct ctr_state *s, const uint8_t *data)
{
	uint8_t t[64];
	size_t n = s->keylen + 16;
	for (size_t i = 0; i < n; i += 16) next_block(s, t + i);
	for (size_t i = 0; i < n; i++) t[i] ^= data[i];
	memcpy(s->key, t, s->keylen);
	memcpy(s->v, t + s->keylen, 16);
	cc_clear(sizeof t, t);
}
/* the seed material: through the derivation function, or (without one) the first input XORed with the others */
static int ctr_seed(struct ctr_state *s, int nc, const struct chunk *c, uint8_t *seed)
{
	size_t n = s->keylen + 16;
	if (s->df) return s->df->derive(s->df, nc, c, n, seed);
	memset(seed, 0, 48);
	for (int i = 0; i < nc; i++)
		for (size_t j = 0; j < c[i].len && j < n; j++) seed[j] ^= ((const uint8_t *)c[i].p)[j];
	return 0;
}
static void ctr_done(void *s) { cc_clear(sizeof(struct ctr_state), s); }
static int ctr_init(const struct ccdrbg_info *info, void *state, size_t elen, const void *e, size_t nlen, const void *n, size_t plen, const void *ps)
{
	struct ctr_state *s = state;
	const struct ctr_custom *c = info->custom;
	uint8_t seed[48];
	int err = DRBG_PARAM;
	cc_clear(sizeof *s, s);
	s->ctr = c->ctr; s->keylen = c->keylen; s->strict = (uint32_t)c->strict; s->df = c->df;
	if (s->keylen > 32) { cc_abort("ccdrbg_nistctr: key length too long"); return DRBG_PARAM; }
	if (s->ctr->ecb_block_size != 16) { cc_abort("ccdrbg_nistctr: invalid block size"); return DRBG_PARAM; }
	size_t need = s->keylen + 16;
	if (s->df) {
		if (elen <= DRBG_MAX && plen <= DRBG_MAX && elen >= 16) {
			struct chunk in[3] = { { elen, e }, { nlen, n }, { plen, ps } };
			err = ctr_seed(s, 3, in, seed);
		}
	} else if (elen == need && plen <= need) {
		struct chunk in[2] = { { elen, e }, { plen, ps } };
		err = ctr_seed(s, 2, in, seed);
	}
	if (err) {
		cc_clear(sizeof s->key + sizeof s->v, s);
		s->counter = UINT64_MAX;
		return err;
	}
	ctr_update_state(s, seed);
	s->counter = 1;
	cc_clear(sizeof seed, seed);
	return 0;
}
static int ctr_reseed(void *state, size_t elen, const void *e, size_t alen, const void *a)
{
	struct ctr_state *s = state;
	uint8_t seed[48];
	size_t need = s->keylen + 16;
	struct chunk in[2] = { { elen, e }, { alen, a } };
	if (s->df ? elen > DRBG_MAX || alen > DRBG_MAX || elen < s->ctr->ecb_block_size : elen != need || alen > need) return DRBG_PARAM;
	int err = ctr_seed(s, 2, in, seed);
	if (!err) { ctr_update_state(s, seed); s->counter = 1; }
	cc_clear(sizeof seed, seed);
	return err;
}
static bool ctr_must_reseed(const void *state)
{
	const struct ctr_state *s = state;
	return (uint32_t)s->strict && s->counter > DRBG_INTERVAL;
}
static int ctr_generate(void *state, size_t len, void *out, size_t alen, const void *a)
{
	struct ctr_state *s = state;
	uint8_t add[48] = { 0 }, block[16], *p = out;
	if (len > DRBG_MAX) return DRBG_PARAM;
	if (ctr_must_reseed(s)) return DRBG_RESEED;
	if (alen) {
		struct chunk in = { alen, a };
		if (s->df ? alen > DRBG_MAX : alen > s->keylen + 16) return DRBG_PARAM;
		int err = ctr_seed(s, 1, &in, add);
		if (err) return err;
		ctr_update_state(s, add);
	}
	while (len) {
		size_t k = len < 16 ? len : 16;
		next_block(s, block);
		memcpy(p, block, k);
		p += k; len -= k;
	}
	ctr_update_state(s, add);
	s->counter++;
	cc_clear(sizeof block, block); cc_clear(sizeof add, add);
	return 0;
}

void ccdrbg_factory_nistctr(struct ccdrbg_info *i, const void *custom)
{
	*i = (struct ccdrbg_info){ sizeof(struct ctr_state), ctr_init, ctr_reseed, ctr_generate, ctr_done, custom, ctr_must_reseed };
}
