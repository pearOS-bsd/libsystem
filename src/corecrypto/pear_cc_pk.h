/* SPDX-License-Identifier: BSD-2-Clause */
/* The public key and newer parts of corecrypto's ABI; same rules as pear_cc.h: declarations of ours, from the callers and from macOS 26.7.2. */
#ifndef PEAR_CC_PK_H
#define PEAR_CC_PK_H
#include "pear_cc.h"

cc_unit ccn_add(cc_size n, cc_unit *r, const cc_unit *s, const cc_unit *t);
cc_unit ccn_add1(cc_size n, cc_unit *r, const cc_unit *s, cc_unit v);
void ccn_set_bit(cc_unit *x, size_t k, unsigned value);
void ccn_swap(cc_size n, cc_unit *s);
void ccn_zero(cc_size n, cc_unit *r);

int ccpbkdf2_hmac(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, size_t, void *);
int cccmac_one_shot_generate(const struct ccmode_cbc *, size_t, const void *, size_t, const void *, size_t, void *);
int ccctr_one_shot(const struct ccmode_ctr *, size_t, const void *, const void *, size_t, const void *, void *);

/* ---- SIV ---- */
struct ccmode_siv {
	size_t size, block_size;
	int (*init)(const struct ccmode_siv *, void *, size_t, const void *);
	int (*set_nonce)(void *, size_t, const void *);
	int (*aad)(void *, size_t, const void *);
	int (*crypt)(void *, size_t, const void *, void *);
	int (*reset)(void *);
	const struct ccmode_cbc *cbc;
	const struct ccmode_ctr *ctr;
};
const struct ccmode_siv *ccaes_siv_encrypt_mode(void), *ccaes_siv_decrypt_mode(void);
int ccsiv_init(const struct ccmode_siv *, void *, size_t, const void *);
int ccsiv_set_nonce(const struct ccmode_siv *, void *, size_t, const void *);
int ccsiv_aad(const struct ccmode_siv *, void *, size_t, const void *);
int ccsiv_crypt(const struct ccmode_siv *, void *, size_t, const void *, void *);
size_t ccsiv_ciphertext_size(const struct ccmode_siv *, size_t);
size_t ccsiv_plaintext_size(const struct ccmode_siv *, size_t);
int ccsiv_one_shot(const struct ccmode_siv *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, const void *, void *);

/* ---- scrypt ---- */
int64_t ccscrypt_storage_size(uint64_t N, uint32_t r, uint32_t p);
int ccscrypt(size_t, const void *, size_t, const void *, void *, uint64_t N, uint32_t r, uint32_t p, size_t, void *);

/* ---- curve25519/448, Ed25519/448 ---- */
int cccurve25519(uint8_t *out, const uint8_t *sk, const uint8_t *base);
int cccurve25519_with_rng(struct ccrng_state *, uint8_t *out, const uint8_t *sk, const uint8_t *base);
int cccurve25519_make_pub(uint8_t *pk, const uint8_t *sk);
int cccurve25519_make_pub_with_rng(struct ccrng_state *, uint8_t *pk, const uint8_t *sk);
int cccurve25519_make_key_pair(struct ccrng_state *, uint8_t *pk, uint8_t *sk);
int cccurve448(struct ccrng_state *, uint8_t *out, const uint8_t *sk, const uint8_t *base);
int cccurve448_make_pub(struct ccrng_state *, uint8_t *pk, const uint8_t *sk);
int cccurve448_make_key_pair(struct ccrng_state *, uint8_t *pk, uint8_t *sk);
int cced25519_make_pub_with_rng(const struct ccdigest_info *, struct ccrng_state *, uint8_t *pk, const uint8_t *sk);
int cced25519_make_key_pair(const struct ccdigest_info *, struct ccrng_state *, uint8_t *pk, uint8_t *sk);
int cced25519_sign_with_rng(const struct ccdigest_info *, struct ccrng_state *, uint8_t *sig, size_t, const void *, const uint8_t *pk, const uint8_t *sk);
int cced25519_verify(const struct ccdigest_info *, size_t, const void *, const uint8_t *sig, const uint8_t *pk);
int cced448_make_pub(struct ccrng_state *, uint8_t *pk, const uint8_t *sk);
int cced448_make_key_pair(struct ccrng_state *, uint8_t *pk, uint8_t *sk);
int cced448_sign(struct ccrng_state *, uint8_t *sig, size_t, const void *, const uint8_t *pk, const uint8_t *sk);
int cced448_verify(size_t, const void *, const uint8_t *sig, const uint8_t *pk);

/* ---- cclr ---- */
struct cclr_ctx;
int cclr_aes_init(struct cclr_ctx *, const struct ccmode_ecb *, const void *ecb_ctx, size_t bits, size_t rounds);
size_t cclr_block_nbytes(const struct cclr_ctx *);
int cclr_encrypt_block(const struct cclr_ctx *, size_t nbytes, void *out, const void *in);
int cclr_decrypt_block(const struct cclr_ctx *, size_t nbytes, void *out, const void *in);
#endif
