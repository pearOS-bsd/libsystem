/* SPDX-License-Identifier: BSD-2-Clause */
/* SPAKE2+ registration. */
#ifndef PEAR_CC_SPAKE_H
#define PEAR_CC_SPAKE_H
#include "ec.h"

struct ccspake_cp { uint32_t rfc; ccec_const_cp_t (*cp)(void); };

const struct ccspake_cp *ccspake_cp_256_rfc(void);
size_t ccspake_sizeof_w(const struct ccspake_cp *);
size_t ccspake_sizeof_point(const struct ccspake_cp *);
int ccspake_reduce_w_RFC9383(const struct ccspake_cp *, size_t inlen, const void *in, size_t wlen, void *w);
int ccspake_generate_L(const struct ccspake_cp *, size_t wlen, const void *w1, size_t llen, void *L, struct ccrng_state *);
#endif
