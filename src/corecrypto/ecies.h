/* SPDX-License-Identifier: BSD-2-Clause */
/* ECIES with AES-GCM; callers hold the parameter block; the key comes first. */
#ifndef PEAR_CC_ECIES_H
#define PEAR_CC_ECIES_H
#include "ec.h"

enum { ECIES_PUB_AS_INFO = 1, ECIES_FULL_PUB = 2, ECIES_COMPACT_PUB = 4, ECIES_ZERO_IV = 0x10, ECIES_PUB_IN_INFO = 0x20 };

struct ccecies_gcm { const struct ccdigest_info *di; struct ccrng_state *rng; const struct ccmode_gcm *mode; uint32_t keylen, taglen, options; };

int ccecies_encrypt_gcm_setup(struct ccecies_gcm *, const struct ccdigest_info *, struct ccrng_state *, const struct ccmode_gcm *, uint32_t keylen, uint32_t taglen, uint32_t options);
size_t ccecies_pub_key_size(ccec_pub_ctx_t, const struct ccecies_gcm *);
size_t ccecies_encrypt_gcm_ciphertext_size(ccec_pub_ctx_t, const struct ccecies_gcm *, size_t len);
size_t ccecies_decrypt_gcm_plaintext_size(ccec_full_ctx_t, const struct ccecies_gcm *, size_t len);
int ccecies_encrypt_gcm(ccec_pub_ctx_t, const struct ccecies_gcm *, size_t len, const void *, size_t s1len, const void *s1, size_t s2len, const void *s2, size_t *outlen, void *out);
int ccecies_decrypt_gcm(ccec_full_ctx_t, const struct ccecies_gcm *, size_t len, const void *, size_t s1len, const void *s1, size_t s2len, const void *s2, size_t *outlen, void *out);
#endif
