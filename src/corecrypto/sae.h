/* SPDX-License-Identifier: BSD-2-Clause */
/* SAE with hash-to-element; callers allocate the context (ccsae_sizeof_ctx) and name the h2c suite. */
#ifndef PEAR_CC_SAE_H
#define PEAR_CC_SAE_H
#include "ec.h"

struct cch2c_info { const char *name; const struct ccdigest_info *(*di)(void); ccec_const_cp_t (*cp)(void); size_t len; unsigned z; };
extern const struct cch2c_info cch2c_p256_sha256_sae_compat_info, cch2c_p384_sha384_sae_compat_info;

struct ccsae_ctx {
	ccec_const_cp_t cp;
	struct ccrng_state *rng;
	const struct ccdigest_info *di;
	uint32_t state;
	uint8_t kck[64], pmk[32], pmkid[16];
	uint64_t words[];
};

size_t ccsae_sizeof_ctx(ccec_const_cp_t);
size_t ccsae_sizeof_pt(const struct cch2c_info *);
size_t ccsae_sizeof_kck_h2c(const struct ccsae_ctx *);
size_t ccsae_sizeof_commitment(const struct ccsae_ctx *);
size_t ccsae_sizeof_confirmation(const struct ccsae_ctx *);
int ccsae_init(struct ccsae_ctx *, ccec_const_cp_t, struct ccrng_state *, const struct ccdigest_info *);
void ccsae_lexographic_order_key(const void *A, size_t, const void *B, size_t, void *out);
size_t ccsae_sizeof_kck(const struct ccsae_ctx *);
/* the password element by hunting and pecking: init, then 40 iterations in as many steps as wanted, then finalize (or all at once) */
int ccsae_generate_commitment_init(struct ccsae_ctx *);
int ccsae_generate_commitment_partial(struct ccsae_ctx *, const void *A, size_t, const void *B, size_t, const void *pwd, size_t, const void *id, size_t, uint8_t iterations);
int ccsae_generate_commitment_finalize(struct ccsae_ctx *, uint8_t *commitment);
int ccsae_generate_commitment(struct ccsae_ctx *, const void *A, size_t, const void *B, size_t, const void *pwd, size_t, const void *id, size_t, uint8_t *commitment);
int ccsae_generate_h2c_commit_init(struct ccsae_ctx *, const void *A, size_t, const void *B, size_t, const uint8_t *pt, size_t);
int ccsae_generate_h2c_commit_finalize(struct ccsae_ctx *, uint8_t *commitment);
int ccsae_verify_commitment_with_rejected_groups(struct ccsae_ctx *, const uint8_t *peer, size_t, const void *rejected);
int ccsae_init_p256_sha256(struct ccsae_ctx *, struct ccrng_state *);
int ccsae_init_p384_sha384(struct ccsae_ctx *, struct ccrng_state *);
int ccsae_generate_h2c_pt(const struct cch2c_info *, const void *ssid, size_t, const void *pwd, size_t, const void *id, size_t, uint8_t *pt);
int ccsae_generate_h2c_commit(struct ccsae_ctx *, const void *A, size_t, const void *B, size_t, const uint8_t *pt, size_t, uint8_t *commitment);
int ccsae_verify_commitment(struct ccsae_ctx *, const uint8_t *peer);
int ccsae_generate_confirmation(struct ccsae_ctx *, const void *send_confirm, uint8_t *);
int ccsae_verify_confirmation(struct ccsae_ctx *, const void *send_confirm, const uint8_t *);
int ccsae_get_keys(const struct ccsae_ctx *, void *kck, void *pmk, void *pmkid);
#endif
