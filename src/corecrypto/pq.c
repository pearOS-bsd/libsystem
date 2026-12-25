/* SPDX-License-Identifier: BSD-2-Clause */
/* ML-KEM and ML-DSA with OpenSSL's libcrypto, "Kyber" with the pq-crystals reference code; the random bytes are the caller's, as on macOS. */
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdlib.h>
#include "pq.h"

/* ---- "Kyber" on macOS: FIPS 203's initial public draft (no domain byte in key generation), the reference code before the final standard ---- */
int pqcrystals_kyber768_ref_keypair_derand(uint8_t *, uint8_t *, const uint8_t *), pqcrystals_kyber1024_ref_keypair_derand(uint8_t *, uint8_t *, const uint8_t *);
int pqcrystals_kyber768_ref_enc_derand(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *), pqcrystals_kyber1024_ref_enc_derand(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
int pqcrystals_kyber768_ref_dec(uint8_t *, const uint8_t *, const uint8_t *), pqcrystals_kyber1024_ref_dec(uint8_t *, const uint8_t *, const uint8_t *);
void randombytes(uint8_t *out, size_t n) { arc4random_buf(out, n); }	/* the reference code's own entry points, not used */

/* ---- KEM ---- */
static const struct cckem_info mlkem768 = { 3584, 2400, 1184, 1088, 32, "ML-KEM-768" }, mlkem1024 = { 4736, 3168, 1568, 1568, 32, "ML-KEM-1024" },
	kyber768 = { 3584, 2400, 1184, 1088, 32, NULL }, kyber1024 = { 4736, 3168, 1568, 1568, 32, NULL };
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

int cckem_generate_key(struct cckem_ctx *c, struct ccrng_state *rng)
{
	const struct cckem_info *i = c->info;
	uint8_t seed[64];
	int e = rng->generate(rng, sizeof seed, seed);
	if (e) return e;
	if (i->name)
		e = keypair_from_seed(i->name, OSSL_PKEY_PARAM_ML_KEM_SEED, seed, sizeof seed, kem_pk(c), i->pk, kem_sk(c), i->sk);
	else {
		e = (i == &kyber768 ? pqcrystals_kyber768_ref_keypair_derand : pqcrystals_kyber1024_ref_keypair_derand)(kem_pk(c), kem_sk(c), seed) ? CCERR_INTERNAL : 0;
	}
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
	cckem_full_ctx_init(c, i);	/* only the public part: the context may be a public one */
	memcpy(kem_pk(c), in, len);
	return 0;
}
int cckem_import_privkey(const struct cckem_info *i, size_t len, const void *in, struct cckem_ctx *c)
{
	if (len != i->sk) return CCERR_PARAMETER;
	cckem_full_ctx_init(c, i);
	memcpy(kem_sk(c), in, len);
	memcpy(kem_pk(c), (const uint8_t *)in + (i->sk - i->pk - 64), i->pk);	/* dk holds ek (FIPS 203) */
	return 0;
}

int cckem_encapsulate(const struct cckem_ctx *c, size_t ctlen, void *ct, size_t sslen, void *ss, struct ccrng_state *rng)
{
	const struct cckem_info *i = c->info;
	uint8_t m[32];
	if (ctlen != i->ct || sslen != i->ss) return CCERR_PARAMETER;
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

int ccmldsa_sign_with_context(const struct ccmldsa_ctx *c, size_t siglen, void *sig, size_t msglen, const void *msg, size_t ctxlen, const void *context, struct ccrng_state *rng)
{
	const struct ccmldsa_params *p = c->params;
	uint8_t rnd[32];
	int e = ctxlen > 255 || siglen != p->sig ? CCERR_PARAMETER : rng->generate(rng, sizeof rnd, rnd);
	if (!e) {
		EVP_PKEY *k = EVP_PKEY_new_raw_private_key_ex(NULL, p->name, NULL, dsa_sk(c), p->sk);
		EVP_PKEY_CTX *x = k ? EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL) : NULL;
		EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, p->name, NULL);
		OSSL_PARAM par[] = { OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY, rnd, sizeof rnd),
			OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)(ctxlen ? context : ""), ctxlen), OSSL_PARAM_END };
		e = x && alg && EVP_PKEY_sign_message_init(x, alg, par) > 0 && EVP_PKEY_sign(x, sig, &siglen, msg, msglen) > 0 ? 0 : CCERR_INTERNAL;
		EVP_SIGNATURE_free(alg);
		EVP_PKEY_CTX_free(x);
		EVP_PKEY_free(k);
		cc_clear(sizeof rnd, rnd);
	}
	if (e) cc_clear(siglen, sig);
	return e;
}
int ccmldsa_sign(const struct ccmldsa_ctx *c, size_t siglen, void *sig, size_t msglen, const void *msg, struct ccrng_state *rng)
{
	return ccmldsa_sign_with_context(c, siglen, sig, msglen, msg, 0, NULL, rng);
}

int ccmldsa_verify_with_context(const struct ccmldsa_ctx *c, size_t siglen, const void *sig, size_t msglen, const void *msg, size_t ctxlen, const void *context)
{
	const struct ccmldsa_params *p = c->params;
	if (ctxlen > 255 || siglen != p->sig) return CCERR_PARAMETER;
	EVP_PKEY *k = EVP_PKEY_new_raw_public_key_ex(NULL, p->name, NULL, dsa_pk(c), p->pk);
	EVP_PKEY_CTX *x = k ? EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL) : NULL;
	EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, p->name, NULL);
	OSSL_PARAM par[] = { OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)(ctxlen ? context : ""), ctxlen), OSSL_PARAM_END };
	int e = x && alg && EVP_PKEY_verify_message_init(x, alg, par) > 0 && EVP_PKEY_verify(x, sig, siglen, msg, msglen) == 1 ? 0 : -146;
	EVP_SIGNATURE_free(alg);
	EVP_PKEY_CTX_free(x);
	EVP_PKEY_free(k);
	return e;
}
int ccmldsa_verify(const struct ccmldsa_ctx *c, size_t siglen, const void *sig, size_t msglen, const void *msg)
{
	return ccmldsa_verify_with_context(c, siglen, sig, msglen, msg, 0, NULL);
}
