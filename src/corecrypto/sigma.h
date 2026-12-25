/* SPDX-License-Identifier: BSD-2-Clause */
/* SIGMA (ccsigma): the key exchange and the secure session on top of it; declarations of ours, from the behaviour of macOS 26.7.2. */
#ifndef PEAR_CC_SIGMA_H
#define PEAR_CC_SIGMA_H
#include "ec.h"

struct ccsigma_ctx;
struct ccsigma_session;
struct ccsigma_info;
struct ccsigma_session_info;
typedef int (*ccsigma_sign_fn)(void *, size_t dlen, const uint8_t *digest, size_t *siglen, uint8_t *sig, struct ccrng_state *);

const struct ccsigma_info *ccsigma_mfi_info(void), *ccsigma_mfi_nvm_info(void), *ccsigma_exclave_pairing_info(void);
const struct ccsigma_session_info *ccsigma_exclave_pairing_session_info(void);

int ccsigma_init(const struct ccsigma_info *, struct ccsigma_ctx *, int role, struct ccrng_state *);	/* role 0 initiator, 1 responder */
int ccsigma_import_signing_key(struct ccsigma_ctx *, size_t, const uint8_t *x963);
int ccsigma_set_signing_function(struct ccsigma_ctx *, ccsigma_sign_fn, void *);
int ccsigma_import_peer_verification_key(struct ccsigma_ctx *, size_t, const uint8_t *x963);
int ccsigma_export_key_share(struct ccsigma_ctx *, size_t *len, uint8_t *out);
int ccsigma_import_peer_key_share(struct ccsigma_ctx *, size_t, const uint8_t *);
int ccsigma_derive_session_keys(struct ccsigma_ctx *, size_t extra_len, const void *extra, struct ccrng_state *);
int ccsigma_compute_mac(struct ccsigma_ctx *, size_t key, size_t len, const void *, uint8_t *mac);
int ccsigma_sign(struct ccsigma_ctx *, uint8_t *sig, size_t id_len, const void *id, struct ccrng_state *);
int ccsigma_verify(struct ccsigma_ctx *, const uint8_t *sig, size_t id_len, const void *id);
int ccsigma_seal(struct ccsigma_ctx *, size_t key, size_t iv, size_t aad_len, const void *aad, size_t len, const void *in, void *out, uint8_t *tag);
int ccsigma_open(struct ccsigma_ctx *, size_t key, size_t iv, size_t aad_len, const void *aad, size_t len, const void *in, void *out, const uint8_t *tag);
int ccsigma_clear_key(struct ccsigma_ctx *, size_t key);
void ccsigma_clear(struct ccsigma_ctx *);
ccec_full_ctx_t ccsigma_kex_init_ctx(struct ccsigma_ctx *);
ccec_full_ctx_t ccsigma_kex_resp_ctx(struct ccsigma_ctx *);
int ccsigma_peer_role(const struct ccsigma_ctx *);

int ccsigma_session_init(struct ccsigma_ctx *, size_t key, size_t context_len, const void *context, const struct ccsigma_session_info *,
	struct ccsigma_session *send, struct ccsigma_session *recv);
int ccsigma_session_seal(struct ccsigma_session *, size_t aad_len, const void *aad, size_t len, const void *in, void *out, uint8_t *tag, uint64_t *seqnum);
int ccsigma_session_open(struct ccsigma_session *, size_t aad_len, const void *aad, size_t len, const void *in, void *out, const uint8_t *tag, uint64_t seqnum);
int ccsigma_session_export(struct ccsigma_session *, size_t len, uint8_t *);
int ccsigma_session_import(const struct ccsigma_session_info *, struct ccsigma_session *, size_t len, const uint8_t *);
void ccsigma_session_clear(struct ccsigma_session *);
#endif
