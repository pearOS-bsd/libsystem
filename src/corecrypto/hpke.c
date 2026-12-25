/* SPDX-License-Identifier: BSD-2-Clause */
/* HPKE (RFC 9180), base mode, sender side: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM. */
#include "hpke.h"

int cchkdf_extract(const struct ccdigest_info *, size_t, const void *, size_t, const void *, void *);
int cchkdf_expand(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, void *);
int ccgcm_one_shot(const struct ccmode_gcm *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, const void *, void *, size_t, void *);
int cccurve25519(uint8_t *, const uint8_t *, const uint8_t *);
int cccurve25519_make_key_pair(struct ccrng_state *, uint8_t *, uint8_t *);

#define NH 32		/* SHA-256 */
#define MAX_INFO 0x40

static const struct cchpke_kdf hkdf_sha256 = { 1, NH };
static const struct cchpke_aead aes128 = { 1, 16, 16, 12 };
static const struct cchpke_kem x25519 = { 0x20, 32 };

const struct cchpke_params *cchpke_params_x25519_AESGCM128_HKDF_SHA256(void)
{
	static const struct cchpke_params p = { &hkdf_sha256, &aes128, &x25519 };
	return &p;
}
size_t cchpke_params_sizeof_kdf_hash(const struct cchpke_params *p) { return p->kdf->hash; }
size_t cchpke_params_sizeof_aead_key(const struct cchpke_params *p) { return p->aead->key; }
size_t cchpke_params_sizeof_aead_tag(const struct cchpke_params *p) { return p->aead->tag; }
size_t cchpke_params_sizeof_aead_nonce(const struct cchpke_params *p) { return p->aead->nonce; }
size_t cchpke_params_sizeof_kem_enc(const struct cchpke_params *p) { return p->kem->enc; }

static void be16(uint8_t *p, unsigned v) { p[0] = v >> 8; p[1] = v; }

/* "HPKE-v1" || suite id || label || data, with the KEM's suite or the whole one; len >= 0 makes it an expand */
static int labeled(const struct cchpke_params *p, int kem, const uint8_t *secret, const char *label, const void *data, size_t n, size_t len, void *out)
{
	uint8_t b[256], *q = b;
	if (len != (size_t)-1) { be16(q, len); q += 2; }
	memcpy(q, "HPKE-v1", 7); q += 7;
	if (kem) { memcpy(q, "KEM", 3); be16(q + 3, p->kem->id); q += 5; }
	else { memcpy(q, "HPKE", 4); be16(q + 4, p->kem->id); be16(q + 6, p->kdf->id); be16(q + 8, p->aead->id); q += 10; }
	size_t l = strlen(label);
	memcpy(q, label, l); q += l;
	if ((size_t)(b + sizeof b - q) < n) return CCERR_PARAMETER;
	if (n) memcpy(q, data, n);
	q += n;
	const struct ccdigest_info *di = ccsha256_di();
	int e = len == (size_t)-1 ? cchkdf_extract(di, secret ? NH : 0, secret, q - b, b, out)
	    : cchkdf_expand(di, NH, secret, q - b, b, len, out);
	cc_clear(sizeof b, b);
	return e;
}
#define EXTRACT ((size_t)-1)

int cchpke_initiator_setup(struct cchpke_ctx *c, const struct cchpke_params *p, struct ccrng_state *rng, size_t pklen, const uint8_t *pkR, size_t infolen, const void *info, size_t enclen, uint8_t *enc)
{
	uint8_t sk[32], dh[32], kctx[64], prk[NH], ss[NH], ks[1 + 2 * NH] = { 0 }, secret[NH];
	if (infolen > MAX_INFO || pklen != p->kem->enc || enclen != p->kem->enc) return CCERR_PARAMETER;
	memset(c, 0, sizeof *c);
	c->p = p;
	int e = cccurve25519_make_key_pair(rng, enc, sk);
	for (int i = 0; i < 3 && !e; i++) e = rng->generate(rng, sizeof dh, dh);	/* macOS blinds with three more draws */
	if (!e) e = cccurve25519(dh, sk, pkR);
	if (!e) e = labeled(p, 1, NULL, "eae_prk", dh, 32, EXTRACT, prk);
	if (!e) {
		memcpy(kctx, enc, 32);
		memcpy(kctx + 32, pkR, 32);
		e = labeled(p, 1, prk, "shared_secret", kctx, 64, NH, ss);
	}
	if (!e) e = labeled(p, 0, NULL, "psk_id_hash", NULL, 0, EXTRACT, ks + 1);
	if (!e) e = labeled(p, 0, NULL, "info_hash", info, infolen, EXTRACT, ks + 1 + NH);
	if (!e) e = labeled(p, 0, ss, "secret", NULL, 0, EXTRACT, secret);
	if (!e) e = labeled(p, 0, secret, "key", ks, sizeof ks, p->aead->key, c->key);
	if (!e) e = labeled(p, 0, secret, "base_nonce", ks, sizeof ks, p->aead->nonce, c->nonce);
	if (!e) e = labeled(p, 0, secret, "exp", ks, sizeof ks, NH, c->exporter);
	cc_clear(sizeof sk, sk);
	cc_clear(sizeof dh, dh);
	cc_clear(sizeof prk, prk);
	cc_clear(sizeof ss, ss);
	cc_clear(sizeof secret, secret);
	return e;
}

int cchpke_initiator_encrypt(struct cchpke_ctx *c, size_t aadlen, const void *aad, size_t len, const void *in, void *out, size_t taglen, void *tag)
{
	uint8_t nonce[12];
	uint64_t s = c->seq;
	memcpy(nonce, c->nonce, 12);
	for (int i = 11; i >= 4; i--, s >>= 8) nonce[i] ^= (uint8_t)s;
	int e = ccgcm_one_shot(ccaes_gcm_encrypt_mode(), c->p->aead->key, c->key, sizeof nonce, nonce, aadlen, aad, len, in, out, taglen, tag);
	if (!e) c->seq++;
	return e;
}

int cchpke_initiator_export(const struct cchpke_ctx *c, size_t ctxlen, const void *context, size_t len, void *out)
{
	if (ctxlen > MAX_INFO || len > 0xffff) return CCERR_PARAMETER;
	return labeled(c->p, 0, c->exporter, "sec", context, ctxlen, len, out);
}
