/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * SRP (measured on macOS 26.7.2).  The caller allocates the context: the header here, then four numbers of the group (0: the client's A or the
 * server's B; 1: the private key; 2: the server's verifier; 3: the premaster secret), the session key, M and HAMK.
 */
#ifndef PEAR_CC_SRP_H
#define PEAR_CC_SRP_H
#include "dh.h"

struct ccsrp_ctx { const struct ccdigest_info *di; ccdh_const_gp_t gp; struct ccrng_state *rng; uint32_t flags; uint32_t pad; cc_unit ccn[]; };

/* flags: the two low bits are state, then the option given to ccsrp_ctx_init_option shifted by three */
#define SRP_AUTHENTICATED 1u
#define SRP_NO_USER 2u
#define SRP_HAS_KEY 4u
#define SRP_KDF(f) ((f) >> 3 & 7)	/* 0: H(S), 1: MGF1 to twice the digest, 2: RFC 2945's interleaved hash */
#define SRP_OLD(f) ((f) & 0x1c0)	/* SRP-3 style: k = 1, u = 32 bits */
#define SRP_STRIP(f) ((f) & 0x200)	/* numbers are hashed without their leading zeros */
#define SRP_STRIP_M(f) ((f) & 0x400)

int ccsrp_ctx_init(struct ccsrp_ctx *, const struct ccdigest_info *, ccdh_const_gp_t);
int ccsrp_ctx_init_option(struct ccsrp_ctx *, const struct ccdigest_info *, ccdh_const_gp_t, uint32_t option, struct ccrng_state *);
int ccsrp_ctx_init_with_size_option(struct ccsrp_ctx *, size_t, const struct ccdigest_info *, ccdh_const_gp_t, uint32_t option, struct ccrng_state *);
void ccsrp_client_set_noUsernameInX(struct ccsrp_ctx *, bool);
size_t ccsrp_sizeof_verifier(ccdh_const_gp_t), ccsrp_sizeof_public_key(ccdh_const_gp_t), ccsrp_sizeof_M_HAMK(const struct ccdigest_info *),
	ccsrp_sizeof_session_key(const struct ccdigest_info *, uint32_t option);
size_t ccsrp_exchange_size(const struct ccsrp_ctx *), ccsrp_session_size(const struct ccsrp_ctx *), ccsrp_get_session_key_length(const struct ccsrp_ctx *);
bool ccsrp_is_authenticated(const struct ccsrp_ctx *);
const void *ccsrp_get_session_key(struct ccsrp_ctx *, size_t *), *ccsrp_get_premaster_secret(struct ccsrp_ctx *);
int ccsrp_generate_verifier(struct ccsrp_ctx *, const char *user, size_t pwlen, const void *pw, size_t saltlen, const void *salt, void *v);
int ccsrp_generate_salt_and_verification(struct ccsrp_ctx *, struct ccrng_state *, const char *user, size_t pwlen, const void *pw, size_t saltlen, void *salt, void *v);
int ccsrp_client_start_authentication(struct ccsrp_ctx *, struct ccrng_state *, void *A);
int ccsrp_client_process_challenge(struct ccsrp_ctx *, const char *user, size_t pwlen, const void *pw, size_t saltlen, const void *salt, const void *B, void *M);
bool ccsrp_client_verify_session(struct ccsrp_ctx *, const uint8_t *HAMK);
int ccsrp_server_generate_public_key(struct ccsrp_ctx *, struct ccrng_state *, const void *v, void *B);
int ccsrp_server_compute_session(struct ccsrp_ctx *, const char *user, size_t saltlen, const void *salt, const void *A);
int ccsrp_server_start_authentication(struct ccsrp_ctx *, struct ccrng_state *, const char *user, size_t saltlen, const void *salt, const void *v, const void *A, void *B);
bool ccsrp_server_verify_session(struct ccsrp_ctx *, const void *M, uint8_t *HAMK);
#endif
