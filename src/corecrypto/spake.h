/* SPDX-License-Identifier: BSD-2-Clause */
/* SPAKE2+ (measured on macOS 26.7.2); callers allocate the context (ccspake_sizeof_ctx). */
#ifndef PEAR_CC_SPAKE_H
#define PEAR_CC_SPAKE_H
#include "ec.h"

/* rfc: RFC 9383; else the draft before it (no identities, short context, keys of half a digest) */
struct ccspake_cp { uint32_t rfc; ccec_const_cp_t (*cp)(void); const uint64_t *m, *n; };
struct ccspake_mac { const struct ccdigest_info *(*di)(void); const struct ccmode_cbc *(*cbc)(void); size_t key, tag; };
typedef const struct ccspake_cp *ccspake_const_cp_t;
typedef const struct ccspake_mac *ccspake_const_mac_t;

struct ccspake_ctx {
	ccspake_const_cp_t cp;
	ccspake_const_mac_t mac;
	struct ccrng_state *rng;
	uint8_t prover, state;
	size_t aadlen;
	uint8_t aad[20];
	uint64_t digest[26];	/* the transcript's hash */
	uint8_t key[64];	/* its value */
	cc_unit ccn[];		/* w0; w1 or L; x; our share; the peer's */
};

ccspake_const_cp_t ccspake_cp_256(void), ccspake_cp_384(void), ccspake_cp_521(void), ccspake_cp_256_rfc(void), ccspake_cp_384_rfc(void), ccspake_cp_521_rfc(void);
ccspake_const_mac_t ccspake_mac_hkdf_hmac_sha256(void), ccspake_mac_hkdf_hmac_sha512(void), ccspake_mac_hkdf_cmac_aes128_sha256(void);
size_t ccspake_sizeof_ctx(ccspake_const_cp_t), ccspake_sizeof_w(ccspake_const_cp_t), ccspake_sizeof_point(ccspake_const_cp_t);
int ccspake_reduce_w(ccspake_const_cp_t, size_t inlen, const void *in, size_t wlen, void *w);
int ccspake_reduce_w_RFC9383(ccspake_const_cp_t, size_t inlen, const void *in, size_t wlen, void *w);
int ccspake_generate_L(ccspake_const_cp_t, size_t wlen, const void *w1, size_t llen, void *L, struct ccrng_state *);
int ccspake_prover_init(struct ccspake_ctx *, ccspake_const_cp_t, ccspake_const_mac_t, struct ccrng_state *, size_t aadlen, const void *aad,
	size_t wlen, const void *w0, const void *w1);
int ccspake_verifier_init(struct ccspake_ctx *, ccspake_const_cp_t, ccspake_const_mac_t, struct ccrng_state *, size_t aadlen, const void *aad,
	size_t wlen, const void *w0, size_t llen, const void *L);
int ccspake_prover_initialize(struct ccspake_ctx *, ccspake_const_cp_t, ccspake_const_mac_t, struct ccrng_state *, size_t clen, const void *context,
	size_t idplen, const void *idp, size_t idvlen, const void *idv, size_t wlen, const void *w0, const void *w1);
int ccspake_verifier_initialize(struct ccspake_ctx *, ccspake_const_cp_t, ccspake_const_mac_t, struct ccrng_state *, size_t clen, const void *context,
	size_t idplen, const void *idp, size_t idvlen, const void *idv, size_t wlen, const void *w0, size_t llen, const void *L);
int ccspake_kex_generate(struct ccspake_ctx *, size_t len, void *share);
int ccspake_kex_process(struct ccspake_ctx *, size_t len, const void *share);
int ccspake_mac_compute(struct ccspake_ctx *, size_t taglen, void *tag);
int ccspake_mac_verify_and_get_session_key(struct ccspake_ctx *, size_t taglen, const void *tag, size_t sklen, void *sk);
int ccspake_get_session_key(struct ccspake_ctx *, size_t sklen, void *sk);
#endif
