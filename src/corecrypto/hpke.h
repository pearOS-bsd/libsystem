/* SPDX-License-Identifier: BSD-2-Clause */
/* HPKE sender; callers hold the parameters' pointer and a context of 96 bytes. */
#ifndef PEAR_CC_HPKE_H
#define PEAR_CC_HPKE_H
#include "pear_cc.h"

struct cchpke_kdf { uint16_t id; size_t hash; };
struct cchpke_aead { uint16_t id; size_t key, tag, nonce; };
struct cchpke_kem { uint16_t id; size_t enc; };
struct cchpke_params { const struct cchpke_kdf *kdf; const struct cchpke_aead *aead; const struct cchpke_kem *kem; };
struct cchpke_ctx { const struct cchpke_params *p; uint8_t key[32], nonce[16], exporter[32]; uint64_t seq; };

const struct cchpke_params *cchpke_params_x25519_AESGCM128_HKDF_SHA256(void);
size_t cchpke_params_sizeof_kdf_hash(const struct cchpke_params *);
size_t cchpke_params_sizeof_aead_key(const struct cchpke_params *);
size_t cchpke_params_sizeof_aead_tag(const struct cchpke_params *);
size_t cchpke_params_sizeof_aead_nonce(const struct cchpke_params *);
size_t cchpke_params_sizeof_kem_enc(const struct cchpke_params *);
int cchpke_initiator_setup(struct cchpke_ctx *, const struct cchpke_params *, struct ccrng_state *, size_t pklen, const uint8_t *pkR, size_t infolen, const void *info, size_t enclen, uint8_t *enc);
int cchpke_initiator_encrypt(struct cchpke_ctx *, size_t aadlen, const void *aad, size_t len, const void *in, void *out, size_t taglen, void *tag);
int cchpke_initiator_export(const struct cchpke_ctx *, size_t ctxlen, const void *context, size_t len, void *out);
#endif
