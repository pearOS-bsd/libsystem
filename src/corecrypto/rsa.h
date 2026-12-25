/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * RSA key blocks as callers see them (measured on macOS 26.7.2).  Public: the field of N {n, bitlen, funcs, N[n], -N^-1, R^2 mod N}, then e[n].
 * Private: the public block, d[n], the fields of p and q, then dp, dq (one field's size each) and q^-1 mod p.
 */
#ifndef PEAR_CC_RSA_H
#define PEAR_CC_RSA_H
#include "ec.h"

struct ccrsa_key { cc_size n; size_t bitlen; const void *funcs; cc_unit ccn[]; };	/* N[n], n0inv, r2[n], e[n] and, private, the rest */
typedef struct ccrsa_key *ccrsa_pub_ctx_t, *ccrsa_full_ctx_t;
#define rsa_words(k) ((cc_unit *)(k))
#define rsa_N(k) (rsa_words(k) + 3)
#define rsa_e(k) (rsa_words(k) + 4 + 2 * (k)->n)
#define rsa_d(k) (rsa_words(k) + 4 + 3 * (k)->n)
#define rsa_zp(k) ((struct cczp *)(rsa_words(k) + 4 + 4 * (k)->n))

extern const uint8_t CCRSA_PKCS1_FAULT_CANARY[16];

/* {n, bitlen, funcs, m[n], -m^-1, R^2 mod m} (ec_cp.c) */
void pear_cc_field(cc_unit *w, cc_size n, const void *bignum_m, void *bn_ctx);

size_t ccrsa_block_size(ccrsa_pub_ctx_t);
ccrsa_pub_ctx_t ccrsa_ctx_public(ccrsa_full_ctx_t);
struct cczp *ccrsa_ctx_private_zp(ccrsa_full_ctx_t);
size_t ccrsa_import_pub_n(size_t len, const uint8_t *der);
int ccrsa_import_pub(ccrsa_pub_ctx_t, size_t len, const uint8_t *der);
size_t ccrsa_import_priv_n(size_t len, const uint8_t *der);
int ccrsa_import_priv(ccrsa_full_ctx_t, size_t len, const uint8_t *der);
int ccrsa_make_pub(ccrsa_pub_ctx_t, size_t elen, const uint8_t *e, size_t mlen, const uint8_t *m);
size_t ccrsa_export_priv_size(ccrsa_full_ctx_t);
int ccrsa_export_priv(ccrsa_full_ctx_t, size_t len, uint8_t *out);
size_t ccrsa_export_pub_size(ccrsa_pub_ctx_t);
int ccrsa_export_pub(ccrsa_pub_ctx_t, size_t len, uint8_t *out);
int ccrsa_generate_key_deterministic(size_t bits, ccrsa_full_ctx_t, size_t elen, const void *e, size_t entropy_len, const void *entropy, size_t nonce_len,
    const void *nonce, unsigned version, struct ccrng_state *);
int ccrsa_generate_fips186_key(size_t bits, ccrsa_full_ctx_t, size_t elen, const void *e, struct ccrng_state *, struct ccrng_state *);
int ccrsa_pub_crypt(ccrsa_pub_ctx_t, cc_unit *out, const cc_unit *in);
int ccrsa_priv_crypt(ccrsa_full_ctx_t, cc_unit *out, const cc_unit *in);

int ccrsa_emsa_pkcs1v15_encode(size_t emlen, uint8_t *em, size_t dlen, const uint8_t *digest, const uint8_t *oid);
int ccrsa_emsa_pkcs1v15_verify(size_t emlen, uint8_t *em, size_t dlen, const uint8_t *digest, const uint8_t *oid);
int ccrsa_emsa_pss_encode(const struct ccdigest_info *, const struct ccdigest_info *mgf, size_t saltlen, const uint8_t *salt, size_t hlen, const uint8_t *hash, size_t modbits, uint8_t *em);
int ccrsa_emsa_pss_decode(const struct ccdigest_info *, const struct ccdigest_info *mgf, size_t saltlen, size_t hlen, const uint8_t *hash, size_t modbits, uint8_t *em);
int ccrsa_eme_pkcs1v15_encode(struct ccrng_state *, size_t rsize, cc_unit *r, size_t slen, const uint8_t *s);
int ccrsa_eme_pkcs1v15_decode(size_t *rlen, uint8_t *r, size_t slen, cc_unit *s);
int ccrsa_eme_pkcs1v15_decode_safe(ccrsa_full_ctx_t, size_t *rlen, uint8_t *r, size_t slen, cc_unit *s);
int ccrsa_oaep_encode(const struct ccdigest_info *, struct ccrng_state *, size_t rsize, cc_unit *r, size_t mlen, const uint8_t *m);
int pear_cc_oaep_encode(const struct ccdigest_info *, struct ccrng_state *, size_t rsize, cc_unit *r, size_t mlen, const uint8_t *m, size_t label_len, const void *label);
int pear_cc_oaep_decode(const struct ccdigest_info *, size_t *rlen, uint8_t *r, size_t clen, cc_unit *c, size_t label_len, const void *label);
int ccrsa_oaep_decode(const struct ccdigest_info *, size_t *rlen, uint8_t *r, size_t clen, cc_unit *c);
int ccrsa_verify_pkcs1v15(ccrsa_pub_ctx_t, const uint8_t *oid, size_t dlen, const uint8_t *digest, size_t siglen, const uint8_t *sig, bool *valid);
int ccrsa_verify_pkcs1v15_allowshortsigs(ccrsa_pub_ctx_t, const uint8_t *oid, size_t dlen, const uint8_t *digest, size_t siglen, const uint8_t *sig, bool *valid);
int ccrsa_verify_pkcs1v15_digest(ccrsa_pub_ctx_t, const uint8_t *oid, size_t dlen, const uint8_t *digest, size_t siglen, const uint8_t *sig, uint8_t canary[16]);
#endif
