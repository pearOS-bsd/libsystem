/* SPDX-License-Identifier: BSD-2-Clause */
/* SRP; the caller allocates the context (header here, then room for the protocol's numbers and digests). */
#ifndef PEAR_CC_SRP_H
#define PEAR_CC_SRP_H
#include "dh.h"

struct ccsrp_ctx { const struct ccdigest_info *di; ccdh_const_gp_t gp; struct ccrng_state *rng; uint32_t flags; };

int ccsrp_ctx_init(struct ccsrp_ctx *, const struct ccdigest_info *, ccdh_const_gp_t);
int ccsrp_generate_verifier(struct ccsrp_ctx *, const char *user, size_t pwlen, const void *pw, size_t saltlen, const void *salt, void *v);
#endif
