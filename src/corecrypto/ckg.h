/* SPDX-License-Identifier: BSD-2-Clause */
/* ccckg and ccckg2: two sides make one EC key so that neither chooses it; the owner gets the private part, both get a shared secret. */
#ifndef PEAR_CC_CKG_H
#define PEAR_CC_CKG_H
#include "ec.h"

struct ccckg_ctx { uint32_t version, pad; ccec_const_cp_t cp; const struct ccdigest_info *di; struct ccrng_state *rng; uint8_t state, pad2[7]; cc_unit w[]; };
struct ccckg2_params { uint64_t version; ccec_const_cp_t (*cp)(void); const struct ccdigest_info *(*di)(void); };

int ccec_point_combine(ccec_const_cp_t, cc_unit *r, const cc_unit *k, const cc_unit *q, const cc_unit *s);	/* these three: ec.c */
int ccec_scalar_add(ccec_const_cp_t, cc_unit *r, const cc_unit *a, const cc_unit *b);
int ccec_blinding_draws(ccec_const_cp_t, struct ccrng_state *, const char *);

size_t ccckg_sizeof_ctx(ccec_const_cp_t, const struct ccdigest_info *);
size_t ccckg_sizeof_commitment(ccec_const_cp_t, const struct ccdigest_info *);
size_t ccckg_sizeof_share(ccec_const_cp_t, const struct ccdigest_info *);
size_t ccckg_sizeof_opening(ccec_const_cp_t, const struct ccdigest_info *);
int ccckg_init(struct ccckg_ctx *, ccec_const_cp_t, const struct ccdigest_info *, struct ccrng_state *);
ccec_const_cp_t ccckg_ctx_cp(const struct ccckg_ctx *);
const struct ccdigest_info *ccckg_ctx_di(const struct ccckg_ctx *);
int ccckg_contributor_commit(struct ccckg_ctx *, size_t, uint8_t *commitment);
int ccckg_owner_generate_share(struct ccckg_ctx *, size_t, const uint8_t *commitment, size_t, uint8_t *share);
int ccckg_contributor_finish(struct ccckg_ctx *, size_t, const uint8_t *share, size_t, uint8_t *opening, ccec_pub_ctx_t P, size_t sk_len, uint8_t *sk);
int ccckg_owner_finish(struct ccckg_ctx *, size_t, const uint8_t *opening, ccec_full_ctx_t P, size_t sk_len, uint8_t *sk);

const struct ccckg2_params *ccckg2_params_p224_sha256_v2(void);
size_t ccckg2_sizeof_ctx(const struct ccckg2_params *);
size_t ccckg2_sizeof_commitment(const struct ccckg2_params *);
size_t ccckg2_sizeof_share(const struct ccckg2_params *);
size_t ccckg2_sizeof_opening(const struct ccckg2_params *);
int ccckg2_init(struct ccckg_ctx *, const struct ccckg2_params *);
ccec_const_cp_t ccckg2_ctx_cp(const struct ccckg_ctx *);
const struct ccdigest_info *ccckg2_ctx_di(const struct ccckg_ctx *);
int ccckg2_contributor_commit(struct ccckg_ctx *, size_t, uint8_t *commitment, struct ccrng_state *);
int ccckg2_owner_generate_share(struct ccckg_ctx *, size_t, const uint8_t *commitment, size_t, uint8_t *share, struct ccrng_state *);
int ccckg2_contributor_finish(struct ccckg_ctx *, size_t, const uint8_t *share, size_t, uint8_t *opening, ccec_pub_ctx_t P, size_t sk_len, uint8_t *sk, struct ccrng_state *);
int ccckg2_owner_finish(struct ccckg_ctx *, size_t, const uint8_t *opening, ccec_full_ctx_t P, size_t sk_len, uint8_t *sk, struct ccrng_state *);
#endif
