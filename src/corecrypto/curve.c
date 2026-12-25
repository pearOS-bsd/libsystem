/* SPDX-License-Identifier: BSD-2-Clause */
/* X25519, X448, Ed25519 and Ed448 (RFC 7748, RFC 8032) with OpenSSL's libcrypto; private keys come from the caller's generator. */
#include <openssl/evp.h>
#include "pear_cc_pk.h"

static int derive(int type, size_t len, void *out, const void *sk, const void *peer)
{
	EVP_PKEY *k = EVP_PKEY_new_raw_private_key(type, NULL, sk, len), *p = EVP_PKEY_new_raw_public_key(type, NULL, peer, len);
	EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new(k, NULL) : NULL;
	uint8_t z[56] = { 0 };
	size_t n = len;
	int ok = c && p && EVP_PKEY_derive_init(c) > 0 && EVP_PKEY_derive_set_peer(c, p) > 0 && EVP_PKEY_derive(c, z, &n) > 0;
	memcpy(out, z, len);	/* a low order peer gives zeros and an error */
	cc_clear(sizeof z, z);
	EVP_PKEY_CTX_free(c);
	EVP_PKEY_free(k);
	EVP_PKEY_free(p);
	return ok ? 0 : CCERR_PARAMETER;
}

static int public_of(int type, size_t len, void *pk, const void *sk)
{
	EVP_PKEY *k = EVP_PKEY_new_raw_private_key(type, NULL, sk, len);
	size_t n = len;
	int ok = k && EVP_PKEY_get_raw_public_key(k, pk, &n) > 0;
	EVP_PKEY_free(k);
	return ok ? 0 : CCERR_PARAMETER;
}

int cccurve25519(uint8_t *out, const uint8_t *sk, const uint8_t *base) { return derive(EVP_PKEY_X25519, 32, out, sk, base); }
int cccurve25519_with_rng(struct ccrng_state *rng, uint8_t *out, const uint8_t *sk, const uint8_t *base) { (void)rng; return derive(EVP_PKEY_X25519, 32, out, sk, base); }
int cccurve25519_make_pub(uint8_t *pk, const uint8_t *sk) { return public_of(EVP_PKEY_X25519, 32, pk, sk); }
int cccurve25519_make_pub_with_rng(struct ccrng_state *rng, uint8_t *pk, const uint8_t *sk) { (void)rng; return public_of(EVP_PKEY_X25519, 32, pk, sk); }

int cccurve25519_make_key_pair(struct ccrng_state *rng, uint8_t *pk, uint8_t *sk)
{
	int e = rng->generate(rng, 32, sk);
	if (e) return e;
	sk[0] &= 248;
	sk[31] = (sk[31] & 127) | 64;
	uint8_t blind[32];	/* macOS blinds the public key with three more draws (32, 32, 8 bytes) */
	static const size_t n[] = { 32, 32, 8 };
	for (int i = 0; i < 3 && !e; i++) e = rng->generate(rng, n[i], blind);
	if (e) return e;
	return public_of(EVP_PKEY_X25519, 32, pk, sk);
}

int cccurve448(struct ccrng_state *rng, uint8_t *out, const uint8_t *sk, const uint8_t *base) { (void)rng; return derive(EVP_PKEY_X448, 56, out, sk, base); }
int cccurve448_make_pub(struct ccrng_state *rng, uint8_t *pk, const uint8_t *sk) { (void)rng; return public_of(EVP_PKEY_X448, 56, pk, sk); }

int cccurve448_make_key_pair(struct ccrng_state *rng, uint8_t *pk, uint8_t *sk)
{
	int e = rng->generate(rng, 56, sk);
	if (e) return e;
	sk[0] &= 252;
	sk[55] |= 128;
	return public_of(EVP_PKEY_X448, 56, pk, sk);
}

static int ed_sign(int type, size_t klen, size_t slen, uint8_t *sig, size_t len, const void *msg, const void *sk)
{
	EVP_PKEY *k = EVP_PKEY_new_raw_private_key(type, NULL, sk, klen);
	EVP_MD_CTX *c = EVP_MD_CTX_new();
	size_t n = slen;
	int ok = k && c && EVP_DigestSignInit(c, NULL, NULL, NULL, k) > 0 && EVP_DigestSign(c, sig, &n, msg, len) > 0;
	EVP_MD_CTX_free(c);
	EVP_PKEY_free(k);
	return ok ? 0 : CCERR_PARAMETER;
}

static int ed_verify(int type, size_t klen, size_t slen, size_t len, const void *msg, const uint8_t *sig, const void *pk)
{
	EVP_PKEY *k = EVP_PKEY_new_raw_public_key(type, NULL, pk, klen);
	EVP_MD_CTX *c = EVP_MD_CTX_new();
	int ok = k && c && EVP_DigestVerifyInit(c, NULL, NULL, NULL, k) > 0 && EVP_DigestVerify(c, sig, slen, msg, len) == 1;
	EVP_MD_CTX_free(c);
	EVP_PKEY_free(k);
	return ok ? 0 : -146;
}

/* the digest argument of the Ed25519 calls is SHA-512, the only one RFC 8032 allows */
int cced25519_make_pub_with_rng(const struct ccdigest_info *di, struct ccrng_state *rng, uint8_t *pk, const uint8_t *sk)
{
	(void)di, (void)rng;
	return public_of(EVP_PKEY_ED25519, 32, pk, sk);
}

int cced25519_make_key_pair(const struct ccdigest_info *di, struct ccrng_state *rng, uint8_t *pk, uint8_t *sk)
{
	int e = rng->generate(rng, 32, sk);
	return e ? e : cced25519_make_pub_with_rng(di, rng, pk, sk);
}

int cced25519_sign_with_rng(const struct ccdigest_info *di, struct ccrng_state *rng, uint8_t *sig, size_t len, const void *msg, const uint8_t *pk, const uint8_t *sk)
{
	(void)di, (void)rng, (void)pk;
	return ed_sign(EVP_PKEY_ED25519, 32, 64, sig, len, msg, sk);
}

int cced25519_verify(const struct ccdigest_info *di, size_t len, const void *msg, const uint8_t *sig, const uint8_t *pk)
{
	(void)di;
	return ed_verify(EVP_PKEY_ED25519, 32, 64, len, msg, sig, pk);
}

int cced448_make_pub(struct ccrng_state *rng, uint8_t *pk, const uint8_t *sk) { (void)rng; return public_of(EVP_PKEY_ED448, 57, pk, sk); }

int cced448_make_key_pair(struct ccrng_state *rng, uint8_t *pk, uint8_t *sk)
{
	int e = rng->generate(rng, 57, sk);
	return e ? e : cced448_make_pub(rng, pk, sk);
}

int cced448_sign(struct ccrng_state *rng, uint8_t *sig, size_t len, const void *msg, const uint8_t *pk, const uint8_t *sk)
{
	(void)rng, (void)pk;
	return ed_sign(EVP_PKEY_ED448, 57, 114, sig, len, msg, sk);
}

int cced448_verify(size_t len, const void *msg, const uint8_t *sig, const uint8_t *pk) { return ed_verify(EVP_PKEY_ED448, 57, 114, len, msg, sig, pk); }
