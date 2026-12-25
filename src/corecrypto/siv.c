/* SPDX-License-Identifier: BSD-2-Clause */
/* AES-SIV, RFC 5297: S2V over the associated data, the nonce and the plaintext with CMAC, then CTR with the tag as counter.  The mode structure keeps
 * the members callers reach (size, block size, the functions) and the CBC mode at the offset ccsiv_ciphertext_size reads. */
#include <stdlib.h>
#include "pear_cc_pk.h"

#define MAX_HALF 32
struct siv_ctx {
	const struct ccmode_siv *mode;
	size_t half;
	uint8_t k1[MAX_HALF], k2[MAX_HALF];
	uint8_t d[16];
	int have_aad;
};

static void dbl(uint8_t b[16])
{
	uint8_t carry = b[0] >> 7;
	for (int i = 0; i < 15; i++) b[i] = (uint8_t)(b[i] << 1 | b[i + 1] >> 7);
	b[15] = (uint8_t)(b[15] << 1) ^ (uint8_t)(carry * 0x87);
}

static int cmac(const struct siv_ctx *x, size_t len, const void *data, uint8_t out[16])
{
	return cccmac_one_shot_generate(x->mode->cbc, x->half, x->k1, len, data, 16, out);
}

static int siv_reset(void *ctx)
{
	struct siv_ctx *x = ctx;
	static const uint8_t zero[16];
	x->have_aad = 0;
	return cmac(x, 16, zero, x->d);
}

static int siv_init(const struct ccmode_siv *mode, void *ctx, size_t key_len, const void *key)
{
	struct siv_ctx *x = ctx;
	if (key_len != 32 && key_len != 48 && key_len != 64) return -70;
	x->mode = mode;
	x->half = key_len / 2;
	memcpy(x->k1, key, x->half);
	memcpy(x->k2, (const uint8_t *)key + x->half, x->half);
	return siv_reset(x);
}

static int siv_aad(void *ctx, size_t len, const void *data)
{
	struct siv_ctx *x = ctx;
	uint8_t t[16];
	int e;
	if (!len) return 0;
	if ((e = cmac(x, len, data, t))) return e;
	x->have_aad = 1;
	dbl(x->d);
	for (int i = 0; i < 16; i++) x->d[i] ^= t[i];
	return 0;
}

/* the last step of S2V, over the plaintext */
static int s2v_end(struct siv_ctx *x, size_t len, const uint8_t *p, uint8_t v[16])
{
	if (len >= 16) {
		uint8_t *t = malloc(len);
		if (!t) return CCERR_INTERNAL;
		memcpy(t, p, len);
		for (int i = 0; i < 16; i++) t[len - 16 + i] ^= x->d[i];
		int e = cmac(x, len, t, v);
		cc_clear(len, t);
		free(t);
		return e;
	}
	uint8_t t[16] = { 0 }, d[16];
	if (!len && !x->have_aad) {	/* nothing at all: CMAC of the block "one" (RFC 5297's case of no strings, which macOS takes here) */
		t[15] = 1;
		return cmac(x, 16, t, v);
	}
	if (len) memcpy(t, p, len);
	t[len] = 0x80;
	memcpy(d, x->d, 16);
	dbl(d);
	for (int i = 0; i < 16; i++) t[i] ^= d[i];
	return cmac(x, 16, t, v);
}

static int ctr(const struct siv_ctx *x, const uint8_t v[16], size_t len, const void *in, void *out)
{
	uint8_t q[16];
	memcpy(q, v, 16);
	q[8] &= 0x7f;
	q[12] &= 0x7f;
	return ccctr_one_shot(x->mode->ctr, x->half, x->k2, q, len, in, out);
}

static int siv_encrypt(void *ctx, size_t len, const void *in, void *out)
{
	struct siv_ctx *x = ctx;
	uint8_t v[16];
	int e = s2v_end(x, len, in, v);
	if (e) return e;
	memmove((uint8_t *)out + 16, in, len);
	memcpy(out, v, 16);
	return ctr(x, v, len, (uint8_t *)out + 16, (uint8_t *)out + 16);
}

static int siv_decrypt(void *ctx, size_t len, const void *in, void *out)
{
	struct siv_ctx *x = ctx;
	uint8_t v[16], w[16];
	int e;
	if (len < 16) return CCERR_PARAMETER;
	memcpy(v, in, 16);
	len -= 16;
	memmove(out, (const uint8_t *)in + 16, len);
	if ((e = ctr(x, v, len, out, out)) || (e = s2v_end(x, len, out, w))) return e;
	if (cc_cmp_safe(16, v, w)) {
		cc_clear(len, out);
		return CCERR_INTEGRITY;
	}
	return 0;
}

#define SIV_MODE(name, crypt) \
const struct ccmode_siv *name(void) \
{ \
	static struct ccmode_siv m; \
	m = (struct ccmode_siv){ sizeof(struct siv_ctx), 1, siv_init, siv_aad, siv_aad, crypt, siv_reset, ccaes_cbc_encrypt_mode(), ccaes_ctr_crypt_mode() }; \
	return &m; \
}
SIV_MODE(ccaes_siv_encrypt_mode, siv_encrypt)
SIV_MODE(ccaes_siv_decrypt_mode, siv_decrypt)

void ccmode_factory_siv_encrypt(struct ccmode_siv *m, const struct ccmode_cbc *cbc, const struct ccmode_ctr *ctr)
{
	*m = *ccaes_siv_encrypt_mode(); m->cbc = cbc; m->ctr = ctr;
}
void ccmode_factory_siv_decrypt(struct ccmode_siv *m, const struct ccmode_cbc *cbc, const struct ccmode_ctr *ctr)
{
	*m = *ccaes_siv_decrypt_mode(); m->cbc = cbc; m->ctr = ctr;
}
size_t ccsiv_context_size(const struct ccmode_siv *mode) { return mode->size; }
size_t ccsiv_block_size(const struct ccmode_siv *mode) { return mode->block_size; }
int ccsiv_reset(const struct ccmode_siv *mode, void *ctx) { return mode->reset(ctx); }

int ccsiv_init(const struct ccmode_siv *mode, void *ctx, size_t key_len, const void *key) { return mode->init(mode, ctx, key_len, key); }
int ccsiv_set_nonce(const struct ccmode_siv *mode, void *ctx, size_t len, const void *nonce) { return mode->set_nonce(ctx, len, nonce); }
int ccsiv_aad(const struct ccmode_siv *mode, void *ctx, size_t len, const void *data) { return mode->aad(ctx, len, data); }
int ccsiv_crypt(const struct ccmode_siv *mode, void *ctx, size_t len, const void *in, void *out) { return mode->crypt(ctx, len, in, out); }
size_t ccsiv_ciphertext_size(const struct ccmode_siv *mode, size_t len) { return len + mode->cbc->block_size; }
size_t ccsiv_plaintext_size(const struct ccmode_siv *mode, size_t len) { return len > mode->cbc->block_size ? len - mode->cbc->block_size : 0; }

int ccsiv_one_shot(const struct ccmode_siv *mode, size_t key_len, const void *key, size_t nonce_len, const void *nonce,
	size_t aad_len, const void *aad, size_t in_len, const void *in, void *out)
{
	struct siv_ctx x;
	int e;
	if ((e = mode->init(mode, &x, key_len, key)) || (e = mode->set_nonce(&x, nonce_len, nonce)) || (e = mode->aad(&x, aad_len, aad))
		|| (e = mode->crypt(&x, in_len, in, out))) return e;
	cc_clear(sizeof x, &x);
	return 0;
}
