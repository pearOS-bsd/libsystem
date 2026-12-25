/* SPDX-License-Identifier: BSD-2-Clause */
/* HMAC (RFC 2104), PBKDF2 (RFC 8018), HKDF (RFC 5869), the NIST SP 800-108 counter KDF, the ANSI X9.63 KDF and MGF1 (RFC 8017). */
#include "inner.h"
#include "pear_cc.h"

void cchmac_init(const struct ccdigest_info *di, void *ctx, size_t key_len, const void *key)
{
	uint8_t k[CCDIGEST_MAX_BLOCK] = { 0 };
	size_t bs = di->block_size;
	uint8_t *ostate = (uint8_t *)ctx + ccdigest_di_size(di);

	if (key_len > bs) ccdigest(di, key_len, key, k);
	else if (key_len) memcpy(k, key, key_len);
	for (size_t i = 0; i < bs; i++) k[i] ^= 0x5c;
	ccdigest_init(di, ctx);
	di->compress(ccdigest_state(di, ctx), 1, k);
	memcpy(ostate, ccdigest_state(di, ctx), di->state_size);
	for (size_t i = 0; i < bs; i++) k[i] ^= 0x5c ^ 0x36;
	ccdigest_init(di, ctx);
	di->compress(ccdigest_state(di, ctx), 1, k);
	ccdigest_nbits(di, ctx) = bs * 8;
	cc_clear(sizeof k, k);
}

void cchmac_update(const struct ccdigest_info *di, void *ctx, size_t len, const void *data) { ccdigest_update(di, ctx, len, data); }

/* direct: the inner digest goes straight into the block buffer, as Apple's cchmac_final does.  For MD2, whose output fills its whole block, the final
 * step then adds no padding block (not RFC 2104, but what macOS computes); macOS's PBKDF2 does add it.  Every other digest gives the same either way. */
static void hmac_final(const struct ccdigest_info *di, void *ctx, unsigned char *mac, int direct)
{
	uint8_t inner[64];
	const uint8_t *ostate = (const uint8_t *)ctx + ccdigest_di_size(di);

	di->final(di, ctx, inner);
	memcpy(ccdigest_state(di, ctx), ostate, di->state_size);
	ccdigest_num(di, ctx) = 0;
	ccdigest_nbits(di, ctx) = di->block_size * 8;
	if (direct) {
		memcpy(ccdigest_data(di, ctx), inner, di->output_size);
		ccdigest_num(di, ctx) = (uint32_t)di->output_size;
	} else
		ccdigest_update(di, ctx, di->output_size, inner);
	di->final(di, ctx, mac);
	cc_clear(sizeof inner, inner);
}

void cchmac_final(const struct ccdigest_info *di, void *ctx, unsigned char *mac) { hmac_final(di, ctx, mac, 1); }

void cchmac(const struct ccdigest_info *di, size_t key_len, const void *key, size_t data_len, const void *data, unsigned char *mac)
{
	uint64_t ctx[CCHMAC_MAX_CTX];
	cchmac_init(di, ctx, key_len, key);
	cchmac_update(di, ctx, data_len, data);
	cchmac_final(di, ctx, mac);
	cc_clear(cchmac_ctx_size(di), ctx);
}

int ccpbkdf2_hmac(const struct ccdigest_info *di, size_t pw_len, const void *pw, size_t salt_len, const void *salt, size_t iterations, size_t dk_len, void *dk)
{
	uint64_t base[CCHMAC_MAX_CTX], ctx[CCHMAC_MAX_CTX];
	uint8_t u[64], t[64], *out = dk, ctr[4];
	size_t h = di->output_size, size = cchmac_ctx_size(di);

	if (dk_len / h >= 0xffffffffULL) return -1;
	cchmac_init(di, base, pw_len, pw);
	for (uint32_t i = 1; dk_len; i++) {
		br_enc32be(ctr, i);
		memcpy(ctx, base, size);
		cchmac_update(di, ctx, salt_len, salt);
		cchmac_update(di, ctx, 4, ctr);
		hmac_final(di, ctx, u, 0);
		memcpy(t, u, h);
		for (size_t j = 1; j < iterations; j++) {
			memcpy(ctx, base, size);
			cchmac_update(di, ctx, h, u);
			hmac_final(di, ctx, u, 0);
			for (size_t k = 0; k < h; k++) t[k] ^= u[k];
		}
		size_t n = dk_len < h ? dk_len : h;
		memcpy(out, t, n);
		out += n; dk_len -= n;
	}
	cc_clear(size, base); cc_clear(size, ctx); cc_clear(sizeof u, u); cc_clear(sizeof t, t);
	return 0;
}

int cchkdf_extract(const struct ccdigest_info *di, size_t salt_len, const void *salt, size_t ikm_len, const void *ikm, void *prk)
{
	static const uint8_t zero[64];
	if (salt_len == 0) { salt = zero; salt_len = di->output_size; }
	cchmac(di, salt_len, salt, ikm_len, ikm, prk);
	return 0;
}

int cchkdf_expand(const struct ccdigest_info *di, size_t prk_len, const void *prk, size_t info_len, const void *info, size_t dk_len, void *dk)
{
	uint64_t ctx[CCHMAC_MAX_CTX];
	uint8_t t[64], *out = dk, i = 1;
	size_t h = di->output_size, tl = 0;

	if (dk_len > 255 * h || prk_len < h) return CCERR_PARAMETER;
	for (; dk_len; i++) {
		cchmac_init(di, ctx, prk_len, prk);
		cchmac_update(di, ctx, tl, t);
		cchmac_update(di, ctx, info_len, info);
		cchmac_update(di, ctx, 1, &i);
		cchmac_final(di, ctx, t);
		tl = h;
		size_t n = dk_len < h ? dk_len : h;
		memcpy(out, t, n);
		out += n; dk_len -= n;
	}
	cc_clear(cchmac_ctx_size(di), ctx); cc_clear(sizeof t, t);
	return 0;
}

int cchkdf(const struct ccdigest_info *di, size_t ikm_len, const void *ikm, size_t salt_len, const void *salt, size_t info_len, const void *info, size_t dk_len, void *dk)
{
	uint8_t prk[64];
	cchkdf_extract(di, salt_len, salt, ikm_len, ikm, prk);
	int e = cchkdf_expand(di, di->output_size, prk, info_len, info, dk_len, dk);
	cc_clear(sizeof prk, prk);
	return e;
}

/* K(i) = HMAC(kdk, [i]32 || label || 0x00 || context || [L]32), L the output length in bits */
static int ctr_hmac(const struct ccdigest_info *di, size_t kdk_len, const void *kdk, size_t label_len, const void *label, int split, size_t ctx_len, const void *context, size_t dk_len, void *dk)
{
	uint64_t ctx[CCHMAC_MAX_CTX];
	uint8_t t[64], *out = dk, n4[4], l4[4], zero = 0;
	size_t h = di->output_size;

	if (!kdk_len || !kdk || !dk_len || !dk || dk_len > 0xffffffffULL / 8) return CCERR_PARAMETER;
	br_enc32be(l4, dk_len * 8);
	for (uint32_t i = 1; dk_len; i++) {
		br_enc32be(n4, i);
		cchmac_init(di, ctx, kdk_len, kdk);
		cchmac_update(di, ctx, 4, n4);
		cchmac_update(di, ctx, label_len, label);
		if (split) {
			cchmac_update(di, ctx, 1, &zero);
			cchmac_update(di, ctx, ctx_len, context);
			cchmac_update(di, ctx, 4, l4);
		}
		cchmac_final(di, ctx, t);
		size_t n = dk_len < h ? dk_len : h;
		memcpy(out, t, n);
		out += n; dk_len -= n;
	}
	cc_clear(cchmac_ctx_size(di), ctx); cc_clear(sizeof t, t);
	return 0;
}
int ccnistkdf_ctr_hmac(const struct ccdigest_info *di, size_t kdk_len, const void *kdk, size_t label_len, const void *label, size_t ctx_len, const void *context, size_t dk_len, void *dk)
{
	return ctr_hmac(di, kdk_len, kdk, label_len, label, 1, ctx_len, context, dk_len, dk);
}
int ccnistkdf_ctr_hmac_fixed(const struct ccdigest_info *di, size_t kdk_len, const void *kdk, size_t fixed_len, const void *fixed, size_t dk_len, void *dk)
{
	return ctr_hmac(di, kdk_len, kdk, fixed_len, fixed, 0, 0, 0, dk_len, dk);
}

/* out = Hash(Z || [i]32 || SharedInfo) for i = 1.. ; MGF1 is the same with i from 0 and no info */
static int hash_ctr(const struct ccdigest_info *di, size_t z_len, const void *z, size_t info_len, const void *info, size_t dk_len, void *dk, uint32_t i, int xor)
{
	uint64_t ctx[CCDIGEST_MAX_CTX];
	uint8_t t[64], n4[4], *out = dk;
	size_t h = di->output_size;

	for (; dk_len; i++) {
		br_enc32be(n4, i);
		ccdigest_init(di, ctx);
		ccdigest_update(di, ctx, z_len, z);
		ccdigest_update(di, ctx, 4, n4);
		ccdigest_update(di, ctx, info_len, info);
		di->final(di, ctx, t);
		size_t n = dk_len < h ? dk_len : h;
		for (size_t k = 0; k < n; k++) out[k] = xor ? out[k] ^ t[k] : t[k];
		out += n; dk_len -= n;
	}
	cc_clear(ccdigest_di_size(di), ctx); cc_clear(sizeof t, t);
	return 0;
}
int ccansikdf_x963(const struct ccdigest_info *di, size_t z_len, const void *z, size_t info_len, const void *info, size_t dk_len, void *dk)
{
	if (dk_len >= (uint64_t)di->output_size * 0xffffffffULL) return CCERR_PARAMETER;
	return hash_ctr(di, z_len, z, info_len, info, dk_len, dk, 1, 0);
}
int ccmgf(const struct ccdigest_info *di, size_t r_len, void *r, size_t seed_len, const void *seed)
{
	return hash_ctr(di, seed_len, seed, 0, 0, r_len, r, 0, 0);
}
