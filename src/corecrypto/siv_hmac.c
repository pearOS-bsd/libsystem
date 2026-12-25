/* SPDX-License-Identifier: BSD-2-Clause */
/* SIV with HMAC: the tag is HMAC over the associated data, the nonce and the plaintext, each followed by its length and a letter; a key for this message
 * comes from the tag with AES-CTR under the first half of the key, and encrypts in CTR with the tag as counter block.  As macOS 26.7.2 does it. */
#include "cipher.h"
#include "pear_cc_pk.h"

enum { S_NEW = 2, S_AAD = 4, S_DONE = 5, S_NONCE = 6, S_BAD = 255 };
struct ccmode_siv_hmac {
	size_t size, block_size;
	int (*init)(const struct ccmode_siv_hmac *, void *, size_t, const void *, size_t);
	int (*set_nonce)(void *, size_t, const void *);
	int (*aad)(void *, size_t, const void *);
	int (*crypt)(void *, size_t, const void *, void *);
	int (*reset)(void *);
	const struct ccdigest_info *di;
	const struct ccmode_ctr *ctr;
};
struct ctx { const struct ccmode_siv_hmac *m; size_t key_len, tag_len, state; uint8_t mac_key[32], ctr_key[32]; uint64_t hmac[CCHMAC_MAX_CTX]; };

static int sh_reset(void *p)
{
	struct ctx *x = p;
	cchmac_init(x->m->di, x->hmac, x->key_len / 2, x->mac_key);
	x->state = S_NEW;
	return 0;
}
static int sh_init(const struct ccmode_siv_hmac *m, void *p, size_t key_len, const void *key, size_t tag_len)
{
	struct ctx *x = p;
	x->m = m;
	if (key_len > 64 || (key_len != 64 && (key_len & 0x6f) != 0x20) || key_len / 2 > m->di->state_size) return -70;
	if (tag_len > m->di->output_size) return -100;
	if (tag_len < 20) return -101;
	if (m->ctr->ecb_block_size != 16) return -70;
	x->key_len = key_len; x->tag_len = tag_len;
	memcpy(x->ctr_key, key, key_len / 2);
	memcpy(x->mac_key, (const uint8_t *)key + key_len / 2, key_len / 2);
	return sh_reset(x);
}
static void item(struct ctx *x, size_t len, const void *data, char kind)
{
	uint8_t t[9];
	cchmac_update(x->m->di, x->hmac, len, data);
	for (int i = 0; i < 8; i++) t[i] = (uint8_t)((uint64_t)len >> (56 - 8 * i));
	t[8] = (uint8_t)kind;
	cchmac_update(x->m->di, x->hmac, 9, t);
}
static int sh_aad(void *p, size_t len, const void *data)
{
	struct ctx *x = p;
	if (x->state != S_NEW && x->state != S_AAD) return -68;
	if (!len) return -103;
	item(x, len, data, 'A');
	x->state = S_AAD;
	return 0;
}
static int sh_nonce(void *p, size_t len, const void *data)
{
	struct ctx *x = p;
	if (x->state != S_NEW && x->state != S_AAD) return -68;
	if (!len) return -102;
	item(x, len, data, 'N');
	x->state = S_NONCE;
	return 0;
}
static int tag_of(struct ctx *x, size_t len, const void *data, uint8_t *tag)
{
	uint8_t t[64];
	if (x->state != S_NEW && x->state != S_AAD && x->state != S_NONCE) {
		cc_clear(x->m->di->output_size, tag);
		x->state = S_BAD;
		return -68;
	}
	if (x->state == S_NEW && !len) cchmac(x->m->di, x->key_len / 2, x->mac_key, 4, "\1\2\3\4", t);
	else { item(x, len, data, 'P'); cchmac_final(x->m->di, x->hmac, t); }
	memcpy(tag, t, x->tag_len);
	x->state = S_DONE;
	cc_clear(sizeof t, t);
	return 0;
}
/* the key of this message and, in iv, the counter block */
static int message_key(struct ctx *x, const uint8_t *tag, uint8_t key[32], uint8_t iv[16])
{
	uint8_t q[16], zero[64] = { 0 }, stream[64] = { 0 };
	size_t half = x->key_len / 2;
	memcpy(q, tag, 16);
	q[15] &= 0x7f;
	int e = ccctr_one_shot(x->m->ctr, half, x->ctr_key, q, x->key_len, zero, stream);
	memset(key, 0, 32);
	memcpy(key, stream, 8);
	for (size_t i = 0; x->key_len >= 32 && i < x->key_len / 32; i++) memcpy(key + 8 + 16 * i, stream + 16 + 16 * i, 8);
	memcpy(iv, tag, 16);
	iv[8] &= 0x7f;
	iv[12] &= 0x7f;
	cc_clear(sizeof stream, stream);
	return e;
}
static int sh_encrypt(void *p, size_t len, const void *in, void *out)
{
	struct ctx *x = p;
	uint8_t tag[64], key[32], iv[16];
	if (x->m->ctr->ecb_block_size != 16) return -70;
	size_t tl = x->tag_len;
	int e = tag_of(x, len, in, tag);
	if (e) return e;
	e = message_key(x, tag, key, iv);
	if (!e) e = ccctr_one_shot(x->m->ctr, x->key_len / 2, key, iv, len, in, (uint8_t *)out + tl);
	if (e) { cc_clear(tl + len, out); sh_reset(x); }
	else memcpy(out, tag, tl);
	cc_clear(sizeof key, key);
	return e;
}
static int sh_decrypt(void *p, size_t len, const void *in, void *out)
{
	struct ctx *x = p;
	uint8_t tag[64], want[64], key[32], iv[16];
	size_t tl = x->tag_len;
	if (x->m->ctr->ecb_block_size != 16) return -70;
	if (x->state != S_NEW && x->state != S_AAD && x->state != S_NONCE) return -68;
	if (len < tl) return -67;
	memcpy(tag, in, tl);
	int e = message_key(x, tag, key, iv);
	if (!e) e = ccctr_one_shot(x->m->ctr, x->key_len / 2, key, iv, len - tl, (const uint8_t *)in + tl, out);
	e |= tag_of(x, len - tl, out, want);
	if (e | cc_cmp_safe(tl, tag, want)) {
		cc_clear(len - tl, out);
		sh_reset(x);
		e = -104;
	} else e = 0;
	cc_clear(sizeof key, key);
	return e;
}

#define FACTORY(name, run) static void name(struct ccmode_siv_hmac *m, const struct ccdigest_info *di, const struct ccmode_ctr *ctr) \
{ *m = (struct ccmode_siv_hmac){ sizeof(struct ctx), 1, sh_init, sh_nonce, sh_aad, run, sh_reset, di, ctr }; }
FACTORY(factory_encrypt, sh_encrypt)
FACTORY(factory_decrypt, sh_decrypt)
#define MODE(name, factory) const struct ccmode_siv_hmac *name(void) \
{ static struct ccmode_siv_hmac m; factory(&m, ccsha256_di(), ccaes_ctr_crypt_mode()); return &m; }
MODE(ccaes_siv_hmac_sha256_encrypt_mode, factory_encrypt)
MODE(ccaes_siv_hmac_sha256_decrypt_mode, factory_decrypt)

size_t ccsiv_hmac_context_size(const struct ccmode_siv_hmac *m) { return m->size; }
size_t ccsiv_hmac_block_size(const struct ccmode_siv_hmac *m) { return m->block_size; }
size_t ccsiv_hmac_ciphertext_size(const void *ctx, size_t len) { return len + ((const struct ctx *)ctx)->tag_len; }
size_t ccsiv_hmac_plaintext_size(const void *ctx, size_t len) { size_t t = ((const struct ctx *)ctx)->tag_len; return len >= t ? len - t : 0; }
int ccsiv_hmac_init(const struct ccmode_siv_hmac *m, void *ctx, size_t key_len, const void *key, size_t tag_len) { return m->init(m, ctx, key_len, key, tag_len); }
int ccsiv_hmac_aad(const struct ccmode_siv_hmac *m, void *ctx, size_t len, const void *data) { return m->aad(ctx, len, data); }
int ccsiv_hmac_set_nonce(const struct ccmode_siv_hmac *m, void *ctx, size_t len, const void *data) { return m->set_nonce(ctx, len, data); }
int ccsiv_hmac_crypt(const struct ccmode_siv_hmac *m, void *ctx, size_t len, const void *in, void *out) { return m->crypt(ctx, len, in, out); }
int ccsiv_hmac_reset(const struct ccmode_siv_hmac *m, void *ctx) { return m->reset(ctx); }
int ccsiv_hmac_one_shot(const struct ccmode_siv_hmac *m, size_t key_len, const void *key, size_t tag_len, size_t nonce_len, const void *nonce,
	size_t aad_len, const void *aad, size_t in_len, const void *in, void *out)
{
	struct ctx x;
	int e = m->init(m, &x, key_len, key, tag_len);
	if (e) return e;
	if (aad_len) e = m->aad(&x, aad_len, aad);
	if (!e && nonce_len) e = m->set_nonce(&x, nonce_len, nonce);
	if (!e) e = m->crypt(&x, in_len, in, out);
	if (!e) cc_clear(sizeof x, &x);
	return e;
}
