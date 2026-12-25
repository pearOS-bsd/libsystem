/* SPDX-License-Identifier: BSD-2-Clause */
/* HPKE (RFC 9180), base mode: DHKEM(X25519, HKDF-SHA256) or X-Wing, HKDF-SHA256, AES-GCM. */
#include <stdlib.h>
#include "hpke.h"
#include "pq.h"
const struct cckem_info *cckem_xwing_mlkem768x25519(void);
void cckem_pub_ctx_init(struct cckem_ctx *, const struct cckem_info *);

int cchkdf_extract(const struct ccdigest_info *, size_t, const void *, size_t, const void *, void *);
int cchkdf_expand(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, void *);
int ccgcm_one_shot(const struct ccmode_gcm *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, const void *, void *, size_t, void *);
int cccurve25519(uint8_t *, const uint8_t *, const uint8_t *);
int cccurve25519_make_key_pair(struct ccrng_state *, uint8_t *, uint8_t *);

#define NH 32		/* SHA-256 */
#define MAX_INFO 0x40

static const struct cchpke_kdf hkdf_sha256 = { 1, NH };
static const struct cchpke_aead aes128 = { 1, 16, 16, 12 }, aes256 = { 2, 32, 16, 12 };
static const struct cchpke_kem x25519 = { 0x20, 32, 32, 32, 32 }, xwing = { 0x647a, 1120, 32, 1216, 32 };

#define PARAMS(name, aead, kem) const struct cchpke_params *cchpke_params_##name(void) \
	{ static const struct cchpke_params p = { &hkdf_sha256, &aead, &kem }; return &p; }
PARAMS(x25519_AESGCM128_HKDF_SHA256, aes128, x25519)
PARAMS(x25519_AESGCM256_HKDF_SHA256, aes256, x25519)
PARAMS(xwing_AESGCM128_HKDF_SHA256, aes128, xwing)
size_t cchpke_params_sizeof_kdf_hash(const struct cchpke_params *p) { return p->kdf->hash; }
size_t cchpke_params_sizeof_aead_key(const struct cchpke_params *p) { return p->aead->key; }
size_t cchpke_params_sizeof_aead_tag(const struct cchpke_params *p) { return p->aead->tag; }
size_t cchpke_params_sizeof_aead_nonce(const struct cchpke_params *p) { return p->aead->nonce; }
size_t cchpke_params_sizeof_kem_enc(const struct cchpke_params *p) { return p->kem->enc; }
size_t cchpke_params_sizeof_kem_pk(const struct cchpke_params *p) { return p->kem->pk; }
size_t cchpke_params_sizeof_kem_pk_marshalled(const struct cchpke_params *p) { return p->kem->pk; }
size_t cchpke_params_sizeof_kem_sk(const struct cchpke_params *p) { return p->kem->sk; }
size_t cchpke_params_sizeof_kem_shared_secret(const struct cchpke_params *p) { return p->kem->ss; }

/* an X-Wing key from its seed (the HPKE private key) */
static int xwing_key(struct cckem_ctx **c, const uint8_t *sk)
{
	const struct cckem_info *i = cckem_xwing_mlkem768x25519();
	if (!(*c = calloc(1, cckem_sizeof_full_ctx(i)))) return CCERR_PARAMETER;
	cckem_full_ctx_init(*c, i);
	return cckem_import_privkey(i, 32, sk, *c);
}
static void xwing_free(struct cckem_ctx *c)
{
	if (c) cc_clear(cckem_sizeof_full_ctx(cckem_xwing_mlkem768x25519()), c);
	free(c);
}

int cchpke_kem_generate_key_pair(const struct cchpke_params *p, struct ccrng_state *rng, size_t sklen, uint8_t *sk, size_t pklen, uint8_t *pk)
{
	if (sklen != p->kem->sk || pklen != p->kem->pk) return CCERR_PARAMETER;
	if (p->kem == &x25519) {
		uint8_t s[32], q[32];
		int e = cccurve25519_make_key_pair(rng, q, s);
		if (!e) { memcpy(sk, s, 32); memcpy(pk, q, 32); }
		cc_clear(sizeof s, s);
		return e;
	}
	uint8_t seed[32];
	struct cckem_ctx *c = NULL;
	if (rng->generate(rng, sizeof seed, seed)) return -1;
	int e = xwing_key(&c, seed);
	size_t n = pklen;
	if (!e) e = cckem_export_pubkey(c, &n, pk);
	if (!e) memcpy(sk, seed, 32);
	cc_clear(sizeof seed, seed);
	xwing_free(c);
	return e;
}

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

/* DHKEM's ExtractAndExpand over the shared point */
static int dhkem_secret(const struct cchpke_params *p, const uint8_t *dh, const uint8_t *enc, const uint8_t *pkR, uint8_t *ss)
{
	uint8_t kctx[64], prk[NH];
	int e = labeled(p, 1, NULL, "eae_prk", dh, 32, EXTRACT, prk);
	if (!e) {
		memcpy(kctx, enc, 32);
		memcpy(kctx + 32, pkR, 32);
		e = labeled(p, 1, prk, "shared_secret", kctx, 64, NH, ss);
	}
	cc_clear(sizeof prk, prk);
	return e;
}

static int schedule(struct cchpke_ctx *c, const struct cchpke_params *p, const uint8_t *ss, size_t infolen, const void *info)
{
	uint8_t ks[1 + 2 * NH] = { 0 }, secret[NH];
	memset(c, 0, sizeof *c);
	c->p = p;
	int e = labeled(p, 0, NULL, "psk_id_hash", NULL, 0, EXTRACT, ks + 1);
	if (!e) e = labeled(p, 0, NULL, "info_hash", info, infolen, EXTRACT, ks + 1 + NH);
	if (!e) e = labeled(p, 0, ss, "secret", NULL, 0, EXTRACT, secret);
	if (!e) e = labeled(p, 0, secret, "key", ks, sizeof ks, p->aead->key, c->key);
	if (!e) e = labeled(p, 0, secret, "base_nonce", ks, sizeof ks, p->aead->nonce, c->nonce);
	if (!e) e = labeled(p, 0, secret, "exp", ks, sizeof ks, NH, c->exporter);
	cc_clear(sizeof secret, secret);
	return e;
}

int cchpke_initiator_setup(struct cchpke_ctx *c, const struct cchpke_params *p, struct ccrng_state *rng, size_t pklen, const uint8_t *pkR, size_t infolen, const void *info, size_t enclen, uint8_t *enc)
{
	uint8_t sk[32], dh[32], ss[NH];
	int e;
	if (infolen > MAX_INFO || pklen != p->kem->pk || enclen != p->kem->enc) return CCERR_PARAMETER;
	if (p->kem == &x25519) {
		e = cccurve25519_make_key_pair(rng, enc, sk);
		if (!e) e = cccurve25519(dh, sk, pkR);
		if (!e) e = dhkem_secret(p, dh, enc, pkR, ss);
	} else {
		const struct cckem_info *i = cckem_xwing_mlkem768x25519();
		struct cckem_ctx *k = calloc(1, cckem_sizeof_pub_ctx(i));
		if (!k) return CCERR_PARAMETER;
		cckem_pub_ctx_init(k, i);
		e = cckem_import_pubkey(i, pklen, pkR, k);
		if (!e) e = cckem_encapsulate(k, enclen, enc, sizeof ss, ss, rng);
		free(k);
	}
	if (!e) e = schedule(c, p, ss, infolen, info);
	cc_clear(sizeof sk, sk);
	cc_clear(sizeof dh, dh);
	cc_clear(sizeof ss, ss);
	return e;
}

int cchpke_responder_setup(struct cchpke_ctx *c, const struct cchpke_params *p, size_t sklen, const uint8_t *sk, size_t infolen, const void *info, size_t enclen, const uint8_t *enc)
{
	uint8_t dh[32], pkR[32], ss[NH];
	int e;
	if (infolen > MAX_INFO || enclen != p->kem->enc || sklen != p->kem->sk) return CCERR_PARAMETER;
	if (p->kem == &x25519) {
		static const uint8_t base[32] = { 9 };
		e = cccurve25519(pkR, sk, base);
		if (!e) e = cccurve25519(dh, sk, enc);
		if (!e) e = dhkem_secret(p, dh, enc, pkR, ss);
	} else {
		struct cckem_ctx *k = NULL;
		e = xwing_key(&k, sk);
		if (!e) e = cckem_decapsulate(k, enclen, enc, sizeof ss, ss);
		xwing_free(k);
	}
	if (!e) e = schedule(c, p, ss, infolen, info);
	cc_clear(sizeof dh, dh);
	cc_clear(sizeof ss, ss);
	return e;
}

static void nonce_of(const struct cchpke_ctx *c, uint8_t nonce[12])
{
	uint64_t s = c->seq;
	memcpy(nonce, c->nonce, 12);
	for (int i = 11; i >= 4; i--, s >>= 8) nonce[i] ^= (uint8_t)s;
}

int cchpke_initiator_encrypt(struct cchpke_ctx *c, size_t aadlen, const void *aad, size_t len, const void *in, void *out, size_t taglen, void *tag)
{
	uint8_t nonce[12];
	nonce_of(c, nonce);
	int e = ccgcm_one_shot(ccaes_gcm_encrypt_mode(), c->p->aead->key, c->key, sizeof nonce, nonce, aadlen, aad, len, in, out, taglen, tag);
	if (!e) c->seq++;
	return e;
}

int cchpke_initiator_export(const struct cchpke_ctx *c, size_t ctxlen, const void *context, size_t len, void *out)
{
	if (ctxlen > MAX_INFO || len > 0xffff) return CCERR_PARAMETER;
	return labeled(c->p, 0, c->exporter, "sec", context, ctxlen, len, out);
}

int cchpke_initiator_seal(const struct cchpke_params *p, struct ccrng_state *rng, size_t pklen, const uint8_t *pkR, size_t infolen, const void *info, size_t aadlen, const void *aad,
    size_t len, const void *in, void *out, size_t taglen, void *tag, size_t enclen, uint8_t *enc)
{
	struct cchpke_ctx c;
	int e = cchpke_initiator_setup(&c, p, rng, pklen, pkR, infolen, info, enclen, enc);
	if (!e) e = cchpke_initiator_encrypt(&c, aadlen, aad, len, in, out, taglen, tag);
	cc_clear(sizeof c, &c);
	return e;
}

int cchpke_responder_decrypt(struct cchpke_ctx *c, size_t aadlen, const void *aad, size_t len, const void *in, size_t taglen, const void *tag, void *out)
{
	uint8_t nonce[12], t[16];
	if (taglen > sizeof t) return CCERR_PARAMETER;
	memcpy(t, tag, taglen);	/* ccgcm_one_shot writes the tag it computed */
	nonce_of(c, nonce);
	int e = ccgcm_one_shot(ccaes_gcm_decrypt_mode(), c->p->aead->key, c->key, sizeof nonce, nonce, aadlen, aad, len, in, out, taglen, t);
	if (!e) c->seq++;
	return e;
}

int cchpke_responder_open(const struct cchpke_params *p, size_t sklen, const uint8_t *sk, size_t infolen, const void *info, size_t aadlen, const void *aad,
    size_t len, const void *in, size_t taglen, const void *tag, size_t enclen, const uint8_t *enc, void *out)
{
	struct cchpke_ctx c;
	int e = cchpke_responder_setup(&c, p, sklen, sk, infolen, info, enclen, enc);
	if (!e) e = cchpke_responder_decrypt(&c, aadlen, aad, len, in, taglen, tag, out);
	cc_clear(sizeof c, &c);
	return e;
}

int cchpke_responder_export(const struct cchpke_ctx *c, size_t ctxlen, const void *context, size_t len, void *out)
{
	return cchpke_initiator_export(c, ctxlen, context, len, out);
}
