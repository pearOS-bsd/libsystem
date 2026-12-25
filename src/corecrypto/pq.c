/* SPDX-License-Identifier: BSD-2-Clause */
/* ML-KEM and ML-DSA with OpenSSL's libcrypto, "Kyber" with the pq-crystals reference code; the random bytes are the caller's, as on macOS. */
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdlib.h>
#include "pq.h"

struct ccxof_info;
struct ccxof_ctx;
const struct ccxof_info *ccshake256_xi(void);
void ccshake256(size_t, const void *, size_t, void *), ccxof_init(const struct ccxof_info *, struct ccxof_ctx *), ccxof_absorb(const struct ccxof_info *, struct ccxof_ctx *, size_t, const void *),
	ccxof_squeeze(const struct ccxof_info *, struct ccxof_ctx *, size_t, void *);

/* ---- "Kyber" on macOS: FIPS 203's initial public draft (no domain byte in key generation), the reference code before the final standard ---- */
int pqcrystals_kyber768_ref_keypair_derand(uint8_t *, uint8_t *, const uint8_t *), pqcrystals_kyber1024_ref_keypair_derand(uint8_t *, uint8_t *, const uint8_t *);
int pqcrystals_kyber768_ref_enc_derand(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *), pqcrystals_kyber1024_ref_enc_derand(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
int pqcrystals_kyber768_ref_dec(uint8_t *, const uint8_t *, const uint8_t *), pqcrystals_kyber1024_ref_dec(uint8_t *, const uint8_t *, const uint8_t *);
void randombytes(uint8_t *out, size_t n) { arc4random_buf(out, n); }	/* the reference code's own entry points, not used */

/* ---- KEM ---- */
static const struct cckem_info mlkem768 = { 3584, 2400, 1184, 1088, 32, "ML-KEM-768" }, mlkem1024 = { 4736, 3168, 1568, 1568, 32, "ML-KEM-1024" },
	kyber768 = { 3584, 2400, 1184, 1088, 32, NULL }, kyber1024 = { 4736, 3168, 1568, 1568, 32, NULL },
	xwing = { 3680, 32, 1216, 1120, 32, "X-Wing" };	/* draft-connolly-cfrg-xwing-kem: ML-KEM-768 with X25519, the private key is its seed */
const struct cckem_info *cckem_xwing_mlkem768x25519(void) { return &xwing; }
static size_t seed_nbytes(const struct cckem_info *i) { return i == &xwing || !i->name ? 32 : 64; }	/* "Kyber": d alone; z is drawn when the key is made */
const struct cckem_info *cckem_mlkem768(void) { return &mlkem768; }
const struct cckem_info *cckem_mlkem1024(void) { return &mlkem1024; }
const struct cckem_info *cckem_kyber768(void) { return &kyber768; }
const struct cckem_info *cckem_kyber1024(void) { return &kyber1024; }

size_t cckem_sizeof_full_ctx(const struct cckem_info *i) { return i->full + 8; }
size_t cckem_sizeof_pub_ctx(const struct cckem_info *i) { return i->pk + 8; }
void cckem_full_ctx_init(struct cckem_ctx *c, const struct cckem_info *i) { memset(c->b, 0, i->full); c->info = i; }
struct cckem_ctx *cckem_public_ctx(struct cckem_ctx *c) { return c; }
size_t cckem_pubkey_nbytes_info(const struct cckem_info *i) { return i->pk; }
size_t cckem_privkey_nbytes_info(const struct cckem_info *i) { return i->sk; }
size_t cckem_encapsulated_key_nbytes_info(const struct cckem_info *i) { return i->ct; }
size_t cckem_shared_key_nbytes_info(const struct cckem_info *i) { return i->ss; }
size_t cckem_pubkey_nbytes_ctx(const struct cckem_ctx *c) { return c->info->pk; }
size_t cckem_privkey_nbytes_ctx(const struct cckem_ctx *c) { return c->info->sk; }
size_t cckem_encapsulated_key_nbytes_ctx(const struct cckem_ctx *c) { return c->info->ct; }
size_t cckem_shared_key_nbytes_ctx(const struct cckem_ctx *c) { return c->info->ss; }
#define kem_pk(c) ((c)->b)
#define kem_sk(c) ((c)->b + (c)->info->pk)

/* a key pair of an OpenSSL algorithm from its seed, as raw bytes */
static int keypair_from_seed(const char *name, const char *param, const uint8_t *seed, size_t seedlen, uint8_t *pk, size_t pklen, uint8_t *sk, size_t sklen)
{
	EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
	EVP_PKEY *k = NULL;
	OSSL_PARAM p[] = { OSSL_PARAM_octet_string(param, (void *)seed, seedlen), OSSL_PARAM_END };
	size_t a = pklen, b = sklen;
	int ok = c && EVP_PKEY_keygen_init(c) > 0 && EVP_PKEY_CTX_set_params(c, p) > 0 && EVP_PKEY_generate(c, &k) > 0 &&
	    EVP_PKEY_get_raw_public_key(k, pk, &a) > 0 && a == pklen && EVP_PKEY_get_raw_private_key(k, sk, &b) > 0 && b == sklen;
	EVP_PKEY_free(k);
	EVP_PKEY_CTX_free(c);
	return ok ? 0 : CCERR_INTERNAL;
}

static const uint8_t x_base[32] = { 9 };

/* the two key pairs inside an X-Wing seed */
static int xwing_expand(const uint8_t seed[32], uint8_t *pk_m, uint8_t *sk_m, uint8_t *sk_x, uint8_t *pk_x)
{
	uint8_t e[96];
	ccshake256(32, seed, sizeof e, e);
	int err = keypair_from_seed("ML-KEM-768", OSSL_PKEY_PARAM_ML_KEM_SEED, e, 64, pk_m, 1184, sk_m, 2400);
	memcpy(sk_x, e + 64, 32);
	if (!err) err = cccurve25519_make_pub(pk_x, sk_x);
	cc_clear(sizeof e, e);
	return err;
}
static void xwing_combine(uint8_t *ss, const uint8_t *ss_m, const uint8_t *ss_x, const uint8_t *ct_x, const uint8_t *pk_x)
{
	uint8_t b[134];
	memcpy(b, ss_m, 32); memcpy(b + 32, ss_x, 32); memcpy(b + 64, ct_x, 32); memcpy(b + 96, pk_x, 32); memcpy(b + 128, "\\.//^\\", 6);
	ccdigest(ccsha3_256_di(), sizeof b, b, ss);
	cc_clear(sizeof b, b);
}
static int key_from_seed(struct cckem_ctx *c, const uint8_t *seed, struct ccrng_state *rng)
{
	const struct cckem_info *i = c->info;
	if (i == &xwing) {
		uint8_t sk_m[2400], sk_x[32];
		int e = xwing_expand(seed, kem_pk(c), sk_m, sk_x, kem_pk(c) + 1184);
		memcpy(kem_sk(c), seed, 32);
		cc_clear(sizeof sk_m, sk_m);
		cc_clear(sizeof sk_x, sk_x);
		return e;
	}
	if (i->name) return keypair_from_seed(i->name, OSSL_PKEY_PARAM_ML_KEM_SEED, seed, 64, kem_pk(c), i->pk, kem_sk(c), i->sk);
	uint8_t dz[64];
	memcpy(dz, seed, 32);
	int e = rng->generate(rng, 32, dz + 32);
	if (!e && (i == &kyber768 ? pqcrystals_kyber768_ref_keypair_derand : pqcrystals_kyber1024_ref_keypair_derand)(kem_pk(c), kem_sk(c), dz)) e = CCERR_INTERNAL;
	cc_clear(sizeof dz, dz);
	return e;
}

size_t cckem_seed_nbytes_info(const struct cckem_info *i) { return seed_nbytes(i); }
size_t cckem_seed_nbytes_ctx(const struct cckem_ctx *c) { return seed_nbytes(c->info); }
void cckem_pub_ctx_init(struct cckem_ctx *c, const struct cckem_info *i) { memset(c->b, 0, i->pk); c->info = i; }
int cckem_derive_key_from_seed(struct cckem_ctx *c, size_t len, const uint8_t *seed, struct ccrng_state *rng)
{
	return len != seed_nbytes(c->info) ? CCERR_PARAMETER : key_from_seed(c, seed, rng);
}
/* draws the seed, hands it back and makes the key from it */
int cckem_generate_key_with_seed(struct cckem_ctx *c, size_t len, uint8_t *seed, struct ccrng_state *rng)
{
	if (len != seed_nbytes(c->info)) return CCERR_PARAMETER;
	int e = rng->generate(rng, len, seed);
	return e ? e : key_from_seed(c, seed, rng);
}

int cckem_generate_key(struct cckem_ctx *c, struct ccrng_state *rng)
{
	uint8_t seed[64];
	size_t n = seed_nbytes(c->info);
	int kyber = c->info == &kyber768 || c->info == &kyber1024;
	int e = rng->generate(rng, kyber ? 64 : n, seed);	/* "Kyber": d and z in one draw */
	if (!e && kyber)
		e = (c->info == &kyber768 ? pqcrystals_kyber768_ref_keypair_derand : pqcrystals_kyber1024_ref_keypair_derand)(kem_pk(c), kem_sk(c), seed) ? CCERR_INTERNAL : 0;
	else if (!e) e = key_from_seed(c, seed, rng);
	cc_clear(sizeof seed, seed);
	return e;
}

/* *len: the room, then what was written */
static int export(const void *key, size_t n, size_t *len, void *out)
{
	if (*len < n) return CCERR_PARAMETER;
	memcpy(out, key, n);
	*len = n;
	return 0;
}
int cckem_export_pubkey(const struct cckem_ctx *c, size_t *len, void *out) { return export(kem_pk(c), c->info->pk, len, out); }
int cckem_export_privkey(const struct cckem_ctx *c, size_t *len, void *out) { return export(kem_sk(c), c->info->sk, len, out); }

/* macOS takes the bytes as they are, without checking the key */
int cckem_import_pubkey(const struct cckem_info *i, size_t len, const void *in, struct cckem_ctx *c)
{
	if (len != i->pk) return CCERR_PARAMETER;
	cckem_pub_ctx_init(c, i);	/* only the public part: the context may be a public one */
	memcpy(kem_pk(c), in, len);
	return 0;
}
int cckem_import_privkey(const struct cckem_info *i, size_t len, const void *in, struct cckem_ctx *c)
{
	if (len != i->sk) return CCERR_PARAMETER;
	cckem_full_ctx_init(c, i);
	memcpy(kem_sk(c), in, len);
	if (i == &xwing) return key_from_seed(c, in, NULL);
	memcpy(kem_pk(c), (const uint8_t *)in + (i->sk - i->pk - 64), i->pk);	/* dk holds ek (FIPS 203) */
	return 0;
}

/* a generator that hands out bytes already drawn */
struct drawn { struct ccrng_state rng; const uint8_t *p; };
static int hand_out(struct ccrng_state *r, size_t n, void *out)
{
	struct drawn *d = (struct drawn *)r;
	memcpy(out, d->p, n);
	d->p += n;
	return 0;
}

int cckem_encapsulate(const struct cckem_ctx *c, size_t ctlen, void *ct, size_t sslen, void *ss, struct ccrng_state *rng)
{
	const struct cckem_info *i = c->info;
	uint8_t m[32];
	if (ctlen != i->ct || sslen != i->ss) return CCERR_PARAMETER;
	if (i == &xwing) {
		struct { struct cckem_ctx h; uint8_t b[1184]; } t;
		uint8_t ss_m[32], ss_x[32], ek[32];
		t.h.info = &mlkem768;
		memcpy(t.h.b, kem_pk(c), 1184);
		uint8_t r[64];	/* macOS draws both parts at once: ML-KEM's m, then the ephemeral X25519 key */
		struct drawn d = { { hand_out }, r };
		int e = rng->generate(rng, sizeof r, r);
		if (!e) e = cckem_encapsulate(&t.h, 1088, ct, 32, ss_m, &d.rng);
		if (!e) memcpy(ek, r + 32, 32);
		cc_clear(sizeof r, r);
		if (!e) e = cccurve25519_make_pub((uint8_t *)ct + 1088, ek);
		if (!e) e = cccurve25519(ss_x, ek, kem_pk(c) + 1184);
		if (!e) xwing_combine(ss, ss_m, ss_x, (uint8_t *)ct + 1088, kem_pk(c) + 1184);
		cc_clear(sizeof ek, ek);
		return e;
	}
	int e = rng->generate(rng, sizeof m, m);
	if (e) return e;
	if (!i->name) {
		e = (i == &kyber768 ? pqcrystals_kyber768_ref_enc_derand : pqcrystals_kyber1024_ref_enc_derand)(ct, ss, kem_pk(c), m) ? CCERR_INTERNAL : 0;
	} else {
		EVP_PKEY *k = EVP_PKEY_new_raw_public_key_ex(NULL, i->name, NULL, kem_pk(c), i->pk);
		EVP_PKEY_CTX *x = k ? EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL) : NULL;
		OSSL_PARAM p[] = { OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, m, sizeof m), OSSL_PARAM_END };
		e = x && EVP_PKEY_encapsulate_init(x, p) > 0 && EVP_PKEY_encapsulate(x, ct, &ctlen, ss, &sslen) > 0 ? 0 : CCERR_PARAMETER;
		EVP_PKEY_CTX_free(x);
		EVP_PKEY_free(k);
	}
	cc_clear(sizeof m, m);
	return e;
}

int cckem_decapsulate(const struct cckem_ctx *c, size_t ctlen, const void *ct, size_t sslen, void *ss)
{
	const struct cckem_info *i = c->info;
	if (ctlen != i->ct || sslen != i->ss) return CCERR_PARAMETER;
	if (i == &xwing) {
		struct { struct cckem_ctx h; uint8_t b[1184 + 2400]; } t;
		uint8_t ss_m[32], ss_x[32], sk_x[32], pk_x[32];
		t.h.info = &mlkem768;
		int e = xwing_expand(kem_sk(c), t.h.b, t.h.b + 1184, sk_x, pk_x);
		if (!e) e = cckem_decapsulate(&t.h, 1088, ct, 32, ss_m);
		if (!e) e = cccurve25519(ss_x, sk_x, (const uint8_t *)ct + 1088);
		if (!e) xwing_combine(ss, ss_m, ss_x, (const uint8_t *)ct + 1088, pk_x);
		cc_clear(sizeof t, &t);
		cc_clear(sizeof sk_x, sk_x);
		return e;
	}
	if (!i->name) return (i == &kyber768 ? pqcrystals_kyber768_ref_dec : pqcrystals_kyber1024_ref_dec)(ss, ct, kem_sk(c)) ? CCERR_INTERNAL : 0;
	EVP_PKEY *k = EVP_PKEY_new_raw_private_key_ex(NULL, i->name, NULL, kem_sk(c), i->sk);
	EVP_PKEY_CTX *x = k ? EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL) : NULL;
	int e = x && EVP_PKEY_decapsulate_init(x, NULL) > 0 && EVP_PKEY_decapsulate(x, ss, &sslen, ct, ctlen) > 0 ? 0 : CCERR_PARAMETER;
	EVP_PKEY_CTX_free(x);
	EVP_PKEY_free(k);
	return e;
}

/* ---- ML-DSA ---- */
static const struct ccmldsa_params mldsa65 = { 5984, 4032, 1952, 3309, "ML-DSA-65" }, mldsa87 = { 7488, 4896, 2592, 4627, "ML-DSA-87" };
const struct ccmldsa_params *ccmldsa65(void) { return &mldsa65; }
const struct ccmldsa_params *ccmldsa87(void) { return &mldsa87; }
size_t ccmldsa_sizeof_full_ctx(const struct ccmldsa_params *p) { return p->full + 8; }
size_t ccmldsa_sizeof_pub_ctx(const struct ccmldsa_params *p) { return p->pk + 8; }
void ccmldsa_full_ctx_init(struct ccmldsa_ctx *c, const struct ccmldsa_params *p) { memset(c->b, 0, p->full); c->params = p; }
struct ccmldsa_ctx *ccmldsa_public_ctx(struct ccmldsa_ctx *c) { return c; }
size_t ccmldsa_pubkey_nbytes_params(const struct ccmldsa_params *p) { return p->pk; }
size_t ccmldsa_privkey_nbytes_params(const struct ccmldsa_params *p) { return p->sk; }
size_t ccmldsa_signature_nbytes_params(const struct ccmldsa_params *p) { return p->sig; }
size_t ccmldsa_pubkey_nbytes_ctx(const struct ccmldsa_ctx *c) { return c->params->pk; }
size_t ccmldsa_privkey_nbytes_ctx(const struct ccmldsa_ctx *c) { return c->params->sk; }
size_t ccmldsa_signature_nbytes_ctx(const struct ccmldsa_ctx *c) { return c->params->sig; }
#define dsa_pk(c) ((c)->b)
#define dsa_sk(c) ((c)->b + (c)->params->pk)

size_t ccmldsa_seed_nbytes_params(const struct ccmldsa_params *p) { (void)p; return 32; }
size_t ccmldsa_seed_nbytes_ctx(const struct ccmldsa_ctx *c) { (void)c; return 32; }
size_t ccmldsa_hash_nbytes_params(const struct ccmldsa_params *p) { (void)p; return 64; }
size_t ccmldsa_hash_nbytes_ctx(const struct ccmldsa_ctx *c) { (void)c; return 64; }
void ccmldsa_pub_ctx_init(struct ccmldsa_ctx *c, const struct ccmldsa_params *p) { memset(c->b, 0, p->pk); c->params = p; }
int ccmldsa_derive_key_from_seed(struct ccmldsa_ctx *c, size_t len, const uint8_t *seed)
{
	const struct ccmldsa_params *p = c->params;
	return len != 32 ? CCERR_PARAMETER : keypair_from_seed(p->name, OSSL_PKEY_PARAM_ML_DSA_SEED, seed, 32, dsa_pk(c), p->pk, dsa_sk(c), p->sk);
}
int ccmldsa_generate_key_with_seed(struct ccmldsa_ctx *c, size_t len, uint8_t *seed, struct ccrng_state *rng)
{
	if (len != 32) return CCERR_PARAMETER;
	int e = rng->generate(rng, len, seed);
	return e ? e : ccmldsa_derive_key_from_seed(c, len, seed);
}

int ccmldsa_generate_key(struct ccmldsa_ctx *c, struct ccrng_state *rng)
{
	const struct ccmldsa_params *p = c->params;
	uint8_t seed[32];
	int e = rng->generate(rng, sizeof seed, seed);
	if (!e) e = keypair_from_seed(p->name, OSSL_PKEY_PARAM_ML_DSA_SEED, seed, sizeof seed, dsa_pk(c), p->pk, dsa_sk(c), p->sk);
	cc_clear(sizeof seed, seed);
	return e;
}

int ccmldsa_export_pubkey(const struct ccmldsa_ctx *c, size_t len, void *out)
{
	if (len != c->params->pk) return CCERR_PARAMETER;
	memcpy(out, dsa_pk(c), len);
	return 0;
}
int ccmldsa_export_privkey(const struct ccmldsa_ctx *c, size_t len, void *out)
{
	if (len != c->params->sk) return CCERR_PARAMETER;
	memcpy(out, dsa_sk(c), len);
	return 0;
}
int ccmldsa_import_pubkey(const struct ccmldsa_params *p, size_t len, const void *in, struct ccmldsa_ctx *c)
{
	if (len != p->pk) return CCERR_PARAMETER;
	c->params = p;
	memcpy(dsa_pk(c), in, len);
	return 0;
}
int ccmldsa_import_privkey(const struct ccmldsa_params *p, size_t len, const void *in, struct ccmldsa_ctx *c)
{
	if (len != p->sk) return CCERR_PARAMETER;
	ccmldsa_full_ctx_init(c, p);
	memcpy(dsa_sk(c), in, len);
	return 0;
}

static int sign(const struct ccmldsa_ctx *c, size_t siglen, void *sig, size_t msglen, const void *msg, size_t ctxlen, const void *context, int mu, struct ccrng_state *rng)
{
	const struct ccmldsa_params *p = c->params;
	uint8_t rnd[32];
	int e = ctxlen > 255 || siglen != p->sig ? CCERR_PARAMETER : rng->generate(rng, sizeof rnd, rnd);
	if (!e) {
		EVP_PKEY *k = EVP_PKEY_new_raw_private_key_ex(NULL, p->name, NULL, dsa_sk(c), p->sk);
		EVP_PKEY_CTX *x = k ? EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL) : NULL;
		EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, p->name, NULL);
		OSSL_PARAM par[] = { OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY, rnd, sizeof rnd),
			OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)(ctxlen ? context : ""), ctxlen), OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_MU, &mu), OSSL_PARAM_END };
		e = x && alg && EVP_PKEY_sign_message_init(x, alg, par) > 0 && EVP_PKEY_sign(x, sig, &siglen, msg, msglen) > 0 ? 0 : CCERR_INTERNAL;
		EVP_SIGNATURE_free(alg);
		EVP_PKEY_CTX_free(x);
		EVP_PKEY_free(k);
		cc_clear(sizeof rnd, rnd);
	}
	if (e) cc_clear(siglen, sig);
	return e;
}
int ccmldsa_sign_with_context(const struct ccmldsa_ctx *c, size_t siglen, void *sig, size_t msglen, const void *msg, size_t ctxlen, const void *context, struct ccrng_state *rng)
{
	return sign(c, siglen, sig, msglen, msg, ctxlen, context, 0, rng);
}
int ccmldsa_sign(const struct ccmldsa_ctx *c, size_t siglen, void *sig, size_t msglen, const void *msg, struct ccrng_state *rng)
{
	return sign(c, siglen, sig, msglen, msg, 0, NULL, 0, rng);
}
int ccmldsa_sign_prehashed(const struct ccmldsa_ctx *c, size_t siglen, void *sig, size_t mulen, const void *mu, struct ccrng_state *rng)
{
	return mulen != 64 ? CCERR_PARAMETER : sign(c, siglen, sig, mulen, mu, 0, NULL, 1, rng);
}

/* mu = SHAKE256(SHAKE256(pk) | 0 | context length | context | message), FIPS 204 algorithm 2 */
int ccmldsa_prehash_with_context(const struct ccmldsa_ctx *c, size_t mulen, void *mu, size_t msglen, const void *msg, size_t ctxlen, const void *context)
{
	uint8_t head[66], x[(8 + 136 + 200 + 7) / 8 * 8] __attribute__((aligned(8)));
	if (mulen != 64 || ctxlen > 255) return CCERR_PARAMETER;
	ccshake256(c->params->pk, dsa_pk(c), 64, head);
	head[64] = 0; head[65] = (uint8_t)ctxlen;
	const struct ccxof_info *xi = ccshake256_xi();
	ccxof_init(xi, (void *)x);
	ccxof_absorb(xi, (void *)x, sizeof head, head);
	ccxof_absorb(xi, (void *)x, ctxlen, context);
	ccxof_absorb(xi, (void *)x, msglen, msg);
	ccxof_squeeze(xi, (void *)x, 64, mu);
	cc_clear(sizeof x, x);
	return 0;
}
int ccmldsa_prehash(const struct ccmldsa_ctx *c, size_t mulen, void *mu, size_t msglen, const void *msg)
{
	return ccmldsa_prehash_with_context(c, mulen, mu, msglen, msg, 0, NULL);
}

/* what a caller compares its canary with after a signature that was good */
const uint8_t CCMLDSA_FAULT_CANARY[16] = { 0x43, 0x4c, 0xeb, 0xbf, 0xdf, 0x72, 0xed, 0xc3, 0x87, 0xfd, 0xc7, 0x81, 0xa0, 0x22, 0xd5, 0xd9 };

static int verify(const struct ccmldsa_ctx *c, size_t siglen, const void *sig, size_t msglen, const void *msg, size_t ctxlen, const void *context, int mu, void *canary)
{
	const struct ccmldsa_params *p = c->params;
	if (ctxlen > 255 || siglen != p->sig) return CCERR_PARAMETER;
	EVP_PKEY *k = EVP_PKEY_new_raw_public_key_ex(NULL, p->name, NULL, dsa_pk(c), p->pk);
	EVP_PKEY_CTX *x = k ? EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL) : NULL;
	EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, p->name, NULL);
	OSSL_PARAM par[] = { OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)(ctxlen ? context : ""), ctxlen), OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_MU, &mu), OSSL_PARAM_END };
	int e = x && alg && EVP_PKEY_verify_message_init(x, alg, par) > 0 && EVP_PKEY_verify(x, sig, siglen, msg, msglen) == 1 ? 0 : -146;
	EVP_SIGNATURE_free(alg);
	EVP_PKEY_CTX_free(x);
	EVP_PKEY_free(k);
	if (!e && canary) memcpy(canary, CCMLDSA_FAULT_CANARY, 16);
	return e;
}
int ccmldsa_verify(const struct ccmldsa_ctx *c, size_t siglen, const void *sig, size_t msglen, const void *msg) { return verify(c, siglen, sig, msglen, msg, 0, NULL, 0, NULL); }
int ccmldsa_verify_with_context(const struct ccmldsa_ctx *c, size_t siglen, const void *sig, size_t msglen, const void *msg, size_t ctxlen, const void *context)
{
	return verify(c, siglen, sig, msglen, msg, ctxlen, context, 0, NULL);
}
int ccmldsa_verify_with_canary(const struct ccmldsa_ctx *c, size_t siglen, const void *sig, size_t msglen, const void *msg, void *canary) { return verify(c, siglen, sig, msglen, msg, 0, NULL, 0, canary); }
int ccmldsa_verify_with_context_and_canary(const struct ccmldsa_ctx *c, size_t siglen, const void *sig, size_t msglen, const void *msg, size_t ctxlen, const void *context, void *canary)
{
	return verify(c, siglen, sig, msglen, msg, ctxlen, context, 0, canary);
}
int ccmldsa_verify_prehashed(const struct ccmldsa_ctx *c, size_t siglen, const void *sig, size_t mulen, const void *mu)
{
	return mulen != 64 ? CCERR_PARAMETER : verify(c, siglen, sig, mulen, mu, 0, NULL, 1, NULL);
}
int ccmldsa_verify_prehashed_with_canary(const struct ccmldsa_ctx *c, size_t siglen, const void *sig, size_t mulen, const void *mu, void *canary)
{
	return mulen != 64 ? CCERR_PARAMETER : verify(c, siglen, sig, mulen, mu, 0, NULL, 1, canary);
}
