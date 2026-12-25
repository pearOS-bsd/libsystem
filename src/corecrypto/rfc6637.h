/* SPDX-License-Identifier: BSD-2-Clause */
/* RFC 6637 key wrapping; the curve and algorithm blocks are data that callers only point at. */
#ifndef PEAR_CC_RFC6637_H
#define PEAR_CC_RFC6637_H
#include "ec.h"

struct ccec_rfc6637_curve { const uint8_t *oid; uint8_t alg; };	/* oid: its length, then its bytes */
struct ccec_rfc6637_kek { uint8_t hash_id; const struct ccdigest_info *(*di)(void); uint8_t cipher_id; size_t keylen; };
struct ccec_rfc6637_wrap { const struct ccec_rfc6637_kek *kek; const struct ccmode_ecb *(*mode)(void); };
extern struct ccec_rfc6637_curve ccec_rfc6637_dh_curve_p256, ccec_rfc6637_dh_curve_p521;
extern struct ccec_rfc6637_wrap ccec_rfc6637_wrap_sha256_kek_aes128, ccec_rfc6637_wrap_sha512_kek_aes256, ccec_rfc6637_unwrap_sha256_kek_aes128, ccec_rfc6637_unwrap_sha512_kek_aes256;

size_t ccec_rfc6637_wrap_key_size(ccec_pub_ctx_t, unsigned long flags, size_t keylen);
int ccec_rfc6637_wrap_key(ccec_pub_ctx_t, void *wrapped, unsigned long flags, uint8_t sym_alg, size_t keylen, const void *key,
    const struct ccec_rfc6637_curve *, const struct ccec_rfc6637_wrap *, const uint8_t fingerprint[20], struct ccrng_state *);
int ccec_rfc6637_wrap_key_diversified(ccec_pub_ctx_t generator, ccec_pub_ctx_t, void *wrapped, unsigned long flags, uint8_t sym_alg, size_t keylen, const void *key,
    const struct ccec_rfc6637_curve *, const struct ccec_rfc6637_wrap *, const uint8_t fingerprint[20], struct ccrng_state *);
int ccec_rfc6637_unwrap_key(ccec_full_ctx_t, size_t *keylen, void *key, unsigned long flags, uint8_t *sym_alg, const struct ccec_rfc6637_curve *,
    const struct ccec_rfc6637_wrap *, const uint8_t fingerprint[20], size_t wrapped_len, const void *wrapped);
#endif
