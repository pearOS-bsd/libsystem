/* SPDX-License-Identifier: BSD-2-Clause */
/* Verifiable random function; callers provide at least 88 bytes for the object. */
#ifndef PEAR_CC_VRF_H
#define PEAR_CC_VRF_H
#include "pear_cc.h"

struct ccvrf {
	size_t public_key, proof, hash, secret_key;
	const struct ccdigest_info *di;
	int (*verify)(const struct ccvrf *, const uint8_t *pk, size_t mlen, const void *msg, const uint8_t *proof);
};

int ccvrf_factory_irtfdraft03_default(struct ccvrf *);
size_t ccvrf_sizeof_public_key(const struct ccvrf *);
size_t ccvrf_sizeof_proof(const struct ccvrf *);
int ccvrf_verify(const struct ccvrf *, size_t pklen, const void *pk, size_t mlen, const void *msg, size_t prooflen, const void *proof);
#endif
