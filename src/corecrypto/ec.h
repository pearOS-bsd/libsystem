/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Elliptic curve structures as callers see them (measured on macOS 26.7.2): the curve is the prime field {n, bitlen, funcs, p[n], -p^-1, R^2 mod p},
 * then b*R mod p, the base point, and the field of the order.  A key is {curve, pad, x[n], y[n], z[n]} and, private, k[n]; R = 2^(64n).
 */
#ifndef PEAR_CC_EC_H
#define PEAR_CC_EC_H
#include "pear_cc_pk.h"

struct cczp { cc_size n; size_t bitlen; const void *funcs; cc_unit ccn[]; };	/* prime[n], p0inv, r2[n] */
typedef const struct cczp *ccec_const_cp_t;
struct ccec_key { ccec_const_cp_t cp; uint64_t pad; cc_unit ccn[]; };
typedef struct ccec_key *ccec_full_ctx_t, *ccec_pub_ctx_t;

#define EC_MAX_N 9
#define EC_MAX_BYTES 66
#define ec_x(k) ((k)->ccn)
#define ec_y(k) ((k)->ccn + (k)->cp->n)
#define ec_z(k) ((k)->ccn + 2 * (k)->cp->n)
#define ec_k(k) ((k)->ccn + 3 * (k)->cp->n)
#define ec_bytes(cp) (((cp)->bitlen + 7) / 8)
#define cczp_prime_words(cp) ((cp)->ccn)
/* the field of the order starts after p's field (4 + 2n words), b and the base point (3n words) */
#define ec_zq(cp) ((const struct cczp *)((const cc_unit *)(cp) + 4 + 5 * (cp)->n))

size_t cczp_bitlen(const struct cczp *zp);
ccec_const_cp_t ccec_cp_192(void), ccec_cp_224(void), ccec_cp_256(void), ccec_cp_384(void), ccec_cp_521(void);
ccec_const_cp_t ccec_get_cp(size_t bits);
ccec_const_cp_t ccec_curve_for_length_lookup(size_t bits, ccec_const_cp_t first, ...);
bool ccec_keysize_is_supported(size_t bits);

size_t ccec_x963_import_pub_size(size_t len);
size_t ccec_x963_import_priv_size(size_t len);
int ccec_import_pub(ccec_const_cp_t, size_t len, const uint8_t *, ccec_pub_ctx_t);
int ccec_x963_import_pub(ccec_const_cp_t, size_t len, const uint8_t *, ccec_pub_ctx_t);
int ccec_x963_import_priv(ccec_const_cp_t, size_t len, const uint8_t *, ccec_full_ctx_t);
int ccec_export_pub(ccec_pub_ctx_t, void *);
int ccec_x963_export(int full, void *, ccec_full_ctx_t);
size_t ccec_compact_import_pub_size(size_t len);
size_t ccec_compact_import_priv_size(size_t len);
int ccec_compact_import_pub(ccec_const_cp_t, size_t len, const uint8_t *, ccec_pub_ctx_t);
int ccec_compact_import_priv(ccec_const_cp_t, size_t len, const uint8_t *, ccec_full_ctx_t);
int ccec_compact_export(int full, void *, ccec_full_ctx_t);
int ccec_compact_generate_key(ccec_const_cp_t, struct ccrng_state *, ccec_full_ctx_t);
int ccec_mult_blinded(ccec_const_cp_t, cc_unit *r, const cc_unit *d, const cc_unit *s, struct ccrng_state *);
int ccec_generate_blinding_keys(ccec_const_cp_t, struct ccrng_state *, ccec_full_ctx_t blinding, ccec_full_ctx_t unblinding);
int ccec_blind(struct ccrng_state *, ccec_full_ctx_t, ccec_pub_ctx_t, ccec_pub_ctx_t);
int ccec_unblind(struct ccrng_state *, ccec_full_ctx_t, ccec_pub_ctx_t, ccec_pub_ctx_t);
int ccec_compact_transform_key(ccec_full_ctx_t);
struct compact_state;
int ccec_generate_key_from(ccec_const_cp_t, struct ccrng_state *, ccec_pub_ctx_t base, ccec_full_ctx_t);	/* not exported by macOS */
int ccec_compact_generate_key_init(ccec_const_cp_t, struct ccrng_state *, struct compact_state *);
int ccec_compact_generate_key_step(struct ccrng_state *, struct compact_state *, ccec_full_ctx_t *);
size_t ccec_compressed_x962_export_pub_size(ccec_const_cp_t);
int ccec_compressed_x962_export_pub(ccec_pub_ctx_t, uint8_t *);
int ccec_compressed_x962_import_pub(ccec_const_cp_t, size_t len, const uint8_t *, ccec_pub_ctx_t);

int ccec_make_pub(size_t bits, size_t xlen, const uint8_t *x, size_t ylen, const uint8_t *y, ccec_pub_ctx_t);
int ccec_make_priv(size_t bits, size_t xlen, const uint8_t *x, size_t ylen, const uint8_t *y, size_t klen, const uint8_t *k, ccec_full_ctx_t);

int ccec_generate_key(ccec_const_cp_t, struct ccrng_state *, ccec_full_ctx_t);
int ccec_generate_key_deterministic(ccec_const_cp_t, size_t entropy_len, const uint8_t *entropy, struct ccrng_state *, uint32_t flags, ccec_full_ctx_t);
int ccec_generate_key_fips(ccec_const_cp_t, struct ccrng_state *, ccec_full_ctx_t);
int ccec_generate_scalar_fips_retry(ccec_const_cp_t, struct ccrng_state *, cc_unit *);
int ccec_sign(ccec_full_ctx_t, size_t dlen, const uint8_t *digest, size_t *siglen, uint8_t *sig, struct ccrng_state *);
int ccec_verify(ccec_pub_ctx_t, size_t dlen, const uint8_t *digest, size_t siglen, const uint8_t *sig, bool *valid);
int ccec_verify_composite(ccec_pub_ctx_t, size_t dlen, const uint8_t *digest, const uint8_t *r, const uint8_t *s, bool *valid);
int ccecdh_compute_shared_secret(ccec_full_ctx_t, ccec_pub_ctx_t, size_t *len, uint8_t *out, struct ccrng_state *);
int ccec_compute_key(ccec_full_ctx_t, ccec_pub_ctx_t, size_t *len, uint8_t *out);
size_t ccec_signature_r_s_size(ccec_pub_ctx_t);
int ccec_sign_composite(ccec_full_ctx_t, size_t dlen, const uint8_t *digest, uint8_t *r, uint8_t *s, struct ccrng_state *);
int ccec_verify_composite_digest(ccec_pub_ctx_t, size_t dlen, const uint8_t *digest, const uint8_t *r, const uint8_t *s, uint8_t *canary);

typedef struct { const uint8_t *oid; } ccoid_t;
int ccec_der_import_priv_keytype(size_t len, const uint8_t *der, ccoid_t *oid, size_t *n);
int ccec_der_import_priv(ccec_const_cp_t, size_t len, const uint8_t *der, ccec_full_ctx_t);

/* DER readers of der.c */
bool ccder_blob_decode_sequence_tl(ccder_read_blob *, ccder_read_blob *);
bool ccder_blob_decode_range(ccder_read_blob *, ccder_tag, ccder_read_blob *);
bool ccder_blob_decode_uint64(ccder_read_blob *, uint64_t *);
bool ccder_blob_decode_oid(ccder_read_blob *, const uint8_t **);
bool ccder_blob_decode_bitstring(ccder_read_blob *, ccder_read_blob *, size_t *);
#endif
