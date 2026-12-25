/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The post-quantum calls (measured on macOS 26.7.2).  A context is {parameters, public key, private key}, the keys in the bytes of FIPS 203/204 (and of
 * "Kyber", the draft before FIPS 203); the parameter blocks are opaque to callers.
 */
#ifndef PEAR_CC_PQ_H
#define PEAR_CC_PQ_H
#include "pear_cc_pk.h"

struct cckem_info { size_t full, sk, pk, ct, ss; const char *name; };
struct cckem_ctx { const struct cckem_info *info; uint8_t b[]; };
const struct cckem_info *cckem_mlkem768(void), *cckem_mlkem1024(void), *cckem_kyber768(void), *cckem_kyber1024(void);
size_t cckem_sizeof_full_ctx(const struct cckem_info *), cckem_sizeof_pub_ctx(const struct cckem_info *);
void cckem_full_ctx_init(struct cckem_ctx *, const struct cckem_info *);
struct cckem_ctx *cckem_public_ctx(struct cckem_ctx *);
size_t cckem_pubkey_nbytes_info(const struct cckem_info *), cckem_privkey_nbytes_info(const struct cckem_info *), cckem_encapsulated_key_nbytes_info(const struct cckem_info *),
	cckem_shared_key_nbytes_info(const struct cckem_info *);
size_t cckem_pubkey_nbytes_ctx(const struct cckem_ctx *), cckem_privkey_nbytes_ctx(const struct cckem_ctx *), cckem_encapsulated_key_nbytes_ctx(const struct cckem_ctx *),
	cckem_shared_key_nbytes_ctx(const struct cckem_ctx *);
int cckem_generate_key(struct cckem_ctx *, struct ccrng_state *);
int cckem_export_pubkey(const struct cckem_ctx *, size_t *len, void *), cckem_export_privkey(const struct cckem_ctx *, size_t *len, void *);
int cckem_import_pubkey(const struct cckem_info *, size_t, const void *, struct cckem_ctx *), cckem_import_privkey(const struct cckem_info *, size_t, const void *, struct cckem_ctx *);
int cckem_encapsulate(const struct cckem_ctx *pub, size_t ctlen, void *ct, size_t sslen, void *ss, struct ccrng_state *);
int cckem_decapsulate(const struct cckem_ctx *full, size_t ctlen, const void *ct, size_t sslen, void *ss);

struct ccmldsa_params { size_t full, sk, pk, sig; const char *name; };
struct ccmldsa_ctx { const struct ccmldsa_params *params; uint8_t b[]; };
const struct ccmldsa_params *ccmldsa65(void), *ccmldsa87(void);
size_t ccmldsa_sizeof_full_ctx(const struct ccmldsa_params *), ccmldsa_sizeof_pub_ctx(const struct ccmldsa_params *);
void ccmldsa_full_ctx_init(struct ccmldsa_ctx *, const struct ccmldsa_params *);
struct ccmldsa_ctx *ccmldsa_public_ctx(struct ccmldsa_ctx *);
size_t ccmldsa_pubkey_nbytes_params(const struct ccmldsa_params *), ccmldsa_privkey_nbytes_params(const struct ccmldsa_params *), ccmldsa_signature_nbytes_params(const struct ccmldsa_params *);
size_t ccmldsa_pubkey_nbytes_ctx(const struct ccmldsa_ctx *), ccmldsa_privkey_nbytes_ctx(const struct ccmldsa_ctx *), ccmldsa_signature_nbytes_ctx(const struct ccmldsa_ctx *);
int ccmldsa_generate_key(struct ccmldsa_ctx *, struct ccrng_state *);
int ccmldsa_export_pubkey(const struct ccmldsa_ctx *, size_t, void *), ccmldsa_export_privkey(const struct ccmldsa_ctx *, size_t, void *);
int ccmldsa_import_pubkey(const struct ccmldsa_params *, size_t, const void *, struct ccmldsa_ctx *), ccmldsa_import_privkey(const struct ccmldsa_params *, size_t, const void *, struct ccmldsa_ctx *);
int ccmldsa_sign(const struct ccmldsa_ctx *, size_t siglen, void *sig, size_t msglen, const void *msg, struct ccrng_state *);
int ccmldsa_sign_with_context(const struct ccmldsa_ctx *, size_t siglen, void *sig, size_t msglen, const void *msg, size_t ctxlen, const void *context, struct ccrng_state *);
int ccmldsa_verify(const struct ccmldsa_ctx *, size_t siglen, const void *sig, size_t msglen, const void *msg);
int ccmldsa_verify_with_context(const struct ccmldsa_ctx *, size_t siglen, const void *sig, size_t msglen, const void *msg, size_t ctxlen, const void *context);
#endif
