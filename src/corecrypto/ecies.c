/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * ECIES with AES-GCM, as SecKey's ECIES algorithms use it and as macOS 26.7.2 answers: ephemeral public value, ciphertext, tag.  Key (and, without
 * the zero-IV option, 16 bytes of IV) = X9.63 KDF of the ECDH x coordinate with the shared info, to which the options add the public value.
 */
#include <stdlib.h>
#include "ecies.h"

int ccansikdf_x963(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, void *);
int ccgcm_one_shot(const struct ccmode_gcm *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, const void *, void *, size_t, void *);

int ccecdh_generate_key(ccec_const_cp_t, struct ccrng_state *, ccec_full_ctx_t);

int ccecies_encrypt_gcm_setup(struct ccecies_gcm *c, const struct ccdigest_info *di, struct ccrng_state *rng, const struct ccmode_gcm *mode, uint32_t keylen, uint32_t taglen, uint32_t options)
{
	*c = (struct ccecies_gcm){ di, rng, mode, keylen, taglen, options };
	if (mode->encdec != CCGCM_ENCRYPT || (keylen != 16 && keylen != 24 && keylen != 32) || taglen < 12 || taglen > 16) return -5;
	return 0;
}

static size_t pub_size(ccec_const_cp_t cp, uint32_t options)
{
	return options & ECIES_FULL_PUB ? 2 * ec_bytes(cp) + 1 : options & ECIES_COMPACT_PUB ? ec_bytes(cp) : 0;
}
size_t ccecies_pub_key_size(ccec_pub_ctx_t pub, const struct ccecies_gcm *c) { return pub_size(pub->cp, c->options); }

size_t ccecies_encrypt_gcm_ciphertext_size(ccec_pub_ctx_t pub, const struct ccecies_gcm *c, size_t len)
{
	size_t p = pub_size(pub->cp, c->options);
	return p ? p + len + c->taglen : 0;
}

size_t ccecies_decrypt_gcm_plaintext_size(ccec_full_ctx_t key, const struct ccecies_gcm *c, size_t len)
{
	size_t p = pub_size(key->cp, c->options);
	return p - 1 >= len || len < p + c->taglen ? 0 : len - p - c->taglen;
}

/* key then IV from the shared secret */
static int key_iv(const struct ccecies_gcm *c, size_t zlen, const uint8_t *z, size_t s1len, const void *s1, size_t publen, const uint8_t *pub, uint8_t out[48])
{
	uint32_t o = c->options;
	if (((o & ECIES_PUB_IN_INFO) && !s1len) || (o & (ECIES_PUB_IN_INFO | ECIES_PUB_AS_INFO)) == (ECIES_PUB_IN_INFO | ECIES_PUB_AS_INFO) || ((o & ECIES_PUB_AS_INFO) && s1len)) return CCERR_PARAMETER;
	size_t first = o & (ECIES_PUB_IN_INFO | ECIES_PUB_AS_INFO) ? publen : 0, second = o & ECIES_PUB_AS_INFO && !(o & ECIES_PUB_IN_INFO) ? 0 : s1len;
	size_t need = c->keylen + (o & ECIES_ZERO_IV ? 0 : 16);
	uint8_t *info = malloc(first + second + 1);
	if (!info || c->keylen > 32) { free(info); return CCERR_PARAMETER; }
	if (first) memcpy(info, pub, first);
	if (second) memcpy(info + first, s1, second);
	memset(out, 0, 48);
	int e = ccansikdf_x963(c->di, zlen, z, first + second, info, need, out);
	free(info);
	return e;
}

int ccecies_encrypt_gcm(ccec_pub_ctx_t pub, const struct ccecies_gcm *c, size_t len, const void *in, size_t s1len, const void *s1, size_t s2len, const void *s2, size_t *outlen, void *out)
{
	ccec_const_cp_t cp = pub->cp;
	uint64_t eph[4 + 4 * EC_MAX_N];
	uint8_t z[EC_MAX_BYTES], kiv[48];
	size_t n = ccecies_encrypt_gcm_ciphertext_size(pub, c, len), p = pub_size(cp, c->options), zlen = ec_bytes(cp);
	if (n > *outlen) { cc_clear(*outlen, out); return CCERR_PARAMETER; }
	int e = c->mode->encdec != CCGCM_ENCRYPT || !p ? CCERR_PARAMETER : ccec_generate_key(cp, c->rng, (ccec_full_ctx_t)eph);
	if (!e) e = ccecdh_compute_shared_secret((ccec_full_ctx_t)eph, pub, &zlen, z, c->rng);
	if (!e) e = c->options & ECIES_FULL_PUB ? ccec_export_pub((ccec_pub_ctx_t)eph, out) : ccec_compact_export(0, out, (ccec_full_ctx_t)eph);
	if (!e) e = key_iv(c, zlen, z, s1len, s1, p, out, kiv);
	if (!e) e = ccgcm_one_shot(c->mode, c->keylen, kiv, 16, kiv + c->keylen, s2len, s2, len, in, (uint8_t *)out + p, c->taglen, (uint8_t *)out + p + len);
	if (!e) *outlen = n;
	else cc_clear(*outlen, out);
	cc_clear(sizeof eph, eph);
	cc_clear(sizeof z, z);
	cc_clear(sizeof kiv, kiv);
	return e;
}

int ccecies_decrypt_gcm(ccec_full_ctx_t key, const struct ccecies_gcm *c, size_t len, const void *in, size_t s1len, const void *s1, size_t s2len, const void *s2, size_t *outlen, void *out)
{
	ccec_const_cp_t cp = key->cp;
	uint64_t eph[4 + 4 * EC_MAX_N];
	uint8_t z[EC_MAX_BYTES], kiv[48], tag[16];
	size_t p = pub_size(cp, c->options), n = ccecies_decrypt_gcm_plaintext_size(key, c, len), zlen = ec_bytes(cp);
	if (!n || n > *outlen) { cc_clear(*outlen, out); return CCERR_PARAMETER; }
	int e = c->mode->encdec != CCGCM_DECRYPT ? CCERR_PARAMETER : 0;
	if (!e) e = c->options & ECIES_FULL_PUB ? ccec_x963_import_pub(cp, p, in, (ccec_pub_ctx_t)eph) : ccec_compact_import_pub(cp, p, in, (ccec_pub_ctx_t)eph);
	if (!e) e = ccecdh_compute_shared_secret(key, (ccec_pub_ctx_t)eph, &zlen, z, NULL);
	if (!e) e = key_iv(c, zlen, z, s1len, s1, p, in, kiv);
	if (!e) {
		memcpy(tag, (const uint8_t *)in + p + n, c->taglen);
		e = ccgcm_one_shot(c->mode, c->keylen, kiv, 16, kiv + c->keylen, s2len, s2, n, (const uint8_t *)in + p, out, c->taglen, tag);
	}
	if (!e) *outlen = n;
	else cc_clear(*outlen, out);
	cc_clear(sizeof z, z);
	cc_clear(sizeof kiv, kiv);
	return e;
}

/* ---- the parts apart: the shared secret given, the ephemeral value, ciphertext and tag as separate buffers ---- */
int ccecies_decrypt_gcm_setup(struct ccecies_gcm *c, const struct ccdigest_info *di, const struct ccmode_gcm *mode, uint32_t keylen, uint32_t taglen, uint32_t options)
{
	int e;
	*c = (struct ccecies_gcm){ di, ccrng(&e), mode, keylen, taglen, options };
	if (!c->rng) return -1;
	if (mode->encdec != CCGCM_DECRYPT || (keylen != 16 && keylen != 24 && keylen != 32) || taglen < 12 || taglen > 16) return -5;
	return 0;
}
size_t ccecies_pub_key_size_cp(ccec_const_cp_t cp, const struct ccecies_gcm *c) { return pub_size(cp, c->options); }
size_t ccecies_decrypt_gcm_plaintext_size_cp(ccec_const_cp_t cp, const struct ccecies_gcm *c, size_t len)
{
	size_t p = pub_size(cp, c->options);
	return p - 1 >= len || len < p + c->taglen ? 0 : len - p - c->taglen;
}
int ccecies_import_eph_pub(ccec_const_cp_t cp, const struct ccecies_gcm *c, size_t len, const void *in, ccec_pub_ctx_t pub)
{
	size_t p = pub_size(cp, c->options);
	if (!p || len < p) return CCERR_PARAMETER;
	return c->options & ECIES_FULL_PUB ? ccec_x963_import_pub(cp, p, in, pub) : ccec_compact_import_pub(cp, p, in, pub);
}

static int from_shared_enc(ccec_full_ctx_t eph, const struct ccecies_gcm *c, size_t zlen, const uint8_t *z, size_t len, const void *in, size_t s1len, const void *s1,
	size_t s2len, const void *s2, uint8_t *pub, uint8_t *ct, uint8_t *tag)
{
	uint8_t kiv[48];
	size_t p = pub_size(eph->cp, c->options);
	int e = c->mode->encdec != CCGCM_ENCRYPT || !p ? CCERR_PARAMETER : 0;
	if (!e) e = c->options & ECIES_FULL_PUB ? ccec_export_pub((ccec_pub_ctx_t)eph, pub) : ccec_compact_export(0, pub, eph);
	if (!e) e = key_iv(c, zlen, z, s1len, s1, p, pub, kiv);
	if (!e) e = ccgcm_one_shot(c->mode, c->keylen, kiv, 16, kiv + c->keylen, s2len, s2, len, in, ct, c->taglen, tag);
	cc_clear(sizeof kiv, kiv);
	return e;
}
static int from_shared_dec(const struct ccecies_gcm *c, size_t zlen, const uint8_t *z, size_t len, size_t publen, const uint8_t *pub, const void *ct, const void *tag,
	size_t s1len, const void *s1, size_t s2len, const void *s2, void *out)
{
	uint8_t kiv[48], t[16];
	int e = c->mode->encdec != CCGCM_DECRYPT || !publen ? CCERR_PARAMETER : key_iv(c, zlen, z, s1len, s1, publen, pub, kiv);
	if (!e) {
		memcpy(t, tag, c->taglen);
		e = ccgcm_one_shot(c->mode, c->keylen, kiv, 16, kiv + c->keylen, s2len, s2, len, ct, out, c->taglen, t);
	}
	if (e) cc_clear(len, out);
	cc_clear(sizeof kiv, kiv);
	return e;
}

int ccecies_encrypt_gcm_from_shared_secret(ccec_pub_ctx_t pub, const struct ccecies_gcm *c, ccec_full_ctx_t eph, size_t zlen, const uint8_t *z, size_t len, const void *in,
	size_t s1len, const void *s1, size_t s2len, const void *s2, size_t *outlen, uint8_t *out)
{
	size_t p = ccecies_pub_key_size(pub, c), n = ccecies_encrypt_gcm_ciphertext_size(pub, c, len);
	int e = !(c->options & (ECIES_PUB_IN_INFO | ECIES_PUB_AS_INFO)) ? -5 : n > *outlen || eph->cp != pub->cp ? CCERR_PARAMETER : 0;
	if (!e) e = from_shared_enc(eph, c, zlen, z, len, in, s1len, s1, s2len, s2, out, out + p, out + p + len);
	if (!e) *outlen = n;
	else cc_clear(*outlen, out);
	return e;
}
int ccecies_decrypt_gcm_from_shared_secret(ccec_const_cp_t cp, const struct ccecies_gcm *c, size_t zlen, const uint8_t *z, size_t len, const uint8_t *in,
	size_t s1len, const void *s1, size_t s2len, const void *s2, size_t *outlen, void *out)
{
	size_t p = pub_size(cp, c->options), n = ccecies_decrypt_gcm_plaintext_size_cp(cp, c, len);
	int e = !(c->options & (ECIES_PUB_IN_INFO | ECIES_PUB_AS_INFO)) ? -5 : !n || n > *outlen ? CCERR_PARAMETER : 0;
	if (!e) e = from_shared_dec(c, zlen, z, n, p, in, in + p, in + len - c->taglen, s1len, s1, s2len, s2, out);
	if (!e) *outlen = n;
	else cc_clear(*outlen, out);
	return e;
}
int ccecies_encrypt_gcm_composite(ccec_pub_ctx_t pub, const struct ccecies_gcm *c, uint8_t *eph_out, uint8_t *ct, uint8_t *tag, size_t len, const void *in,
	size_t s1len, const void *s1, size_t s2len, const void *s2)
{
	uint64_t eph[4 + 4 * EC_MAX_N];
	uint8_t z[EC_MAX_BYTES];
	size_t zlen = ec_bytes(pub->cp);
	int e = ccecdh_generate_key(pub->cp, c->rng, (ccec_full_ctx_t)eph);
	if (!e) e = ccecdh_compute_shared_secret((ccec_full_ctx_t)eph, pub, &zlen, z, c->rng);
	if (!e) e = from_shared_enc((ccec_full_ctx_t)eph, c, zlen, z, len, in, s1len, s1, s2len, s2, eph_out, ct, tag);
	cc_clear(sizeof eph, eph);
	cc_clear(sizeof z, z);
	return e;
}
int ccecies_decrypt_gcm_composite(ccec_full_ctx_t key, const struct ccecies_gcm *c, void *out, size_t s1len, const void *s1, size_t s2len, const void *s2,
	size_t len, const void *ct, const uint8_t *eph_in, const void *tag)
{
	uint64_t eph[4 + 4 * EC_MAX_N];
	uint8_t z[EC_MAX_BYTES];
	size_t zlen = ec_bytes(key->cp), p = pub_size(key->cp, c->options);
	int e = ccecies_import_eph_pub(key->cp, c, p, eph_in, (ccec_pub_ctx_t)eph);
	if (!e) e = ccecdh_compute_shared_secret(key, (ccec_pub_ctx_t)eph, &zlen, z, NULL);
	if (!e) e = from_shared_dec(c, zlen, z, len, p, eph_in, ct, tag, s1len, s1, s2len, s2, out);
	cc_clear(sizeof z, z);
	return e;
}
