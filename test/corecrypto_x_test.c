/* SPDX-License-Identifier: BSD-2-Clause */
/* ECVRF's prover: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include "corecrypto_show.h"
const void *ccsha512_di(void), *ccsha256_di(void);
int ccvrf_factory_irtfdraft03(void *, const void *), ccvrf_derive_public_key(const void *, size_t, const uint8_t *, size_t, uint8_t *),
	ccvrf_prove(const void *, size_t, const uint8_t *, size_t, const void *, size_t, uint8_t *), ccvrf_proof_to_hash(const void *, size_t, const uint8_t *, size_t, uint8_t *),
	ccvrf_verify(const void *, size_t, const void *, size_t, const void *, size_t, const void *);
size_t ccvrf_sizeof_hash(const void *), ccvrf_sizeof_secret_key(const void *), ccvrf_sizeof_proof(const void *), ccvrf_sizeof_public_key(const void *);
static uint64_t v[32];
static uint8_t sk[64], pk[64], pr[128], h[128], msg[200];

int main(void)
{
	start();
	for (int i = 0; i < 200; i++) msg[i] = (uint8_t)(i * 3 + 7);
	ccvrf_factory_irtfdraft03(v, ccsha512_di());
	printf("sizes %zu %zu %zu %zu\n", ccvrf_sizeof_public_key(v), ccvrf_sizeof_secret_key(v), ccvrf_sizeof_proof(v), ccvrf_sizeof_hash(v));
	for (int i = 0; i < 6; i++) {
		rng.generate(&rng, 32, sk);
		int e = ccvrf_derive_public_key(v, 32, sk, 32, pk);
		show("pk", e, pk, 32);
		e = ccvrf_prove(v, 32, sk, i * 19, msg, 80, pr);
		show("proof", e, pr, 80);
		e = ccvrf_proof_to_hash(v, 80, pr, 64, h);
		show("hash", e, h, 64);
		printf("verify %d\n", ccvrf_verify(v, 32, pk, i * 19, msg, 80, pr));
	}
	printf("bad %d %d %d %d %d %d\n", ccvrf_derive_public_key(v, 31, sk, 32, pk), ccvrf_derive_public_key(v, 32, sk, 31, pk), ccvrf_prove(v, 31, sk, 1, msg, 80, pr),
		ccvrf_prove(v, 32, sk, 1, msg, 79, pr), ccvrf_proof_to_hash(v, 79, pr, 64, h), ccvrf_proof_to_hash(v, 80, pr, 63, h));
	memset(pr, 0xff, 32);
	printf("badpoint %d\n", ccvrf_proof_to_hash(v, 80, pr, 64, h));
	return 0;
}
