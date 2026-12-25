/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * OpenPGP ECDH key wrapping (RFC 6637), as callers see it and as macOS 26.7.2 answers.  A wrapped key is { bits of the public value, big-endian,
 * ephemeral public value (04 x y, or only x with the compact flag), length, AES key wrap of { cipher id, key, checksum, padding up to 40 bytes } }.
 */
#include <stdlib.h>
#include "rfc6637.h"
int ccwrap_auth_encrypt(const struct ccmode_ecb *, void *, size_t, const void *, size_t *, void *);
int ccwrap_auth_decrypt(const struct ccmode_ecb *, void *, size_t, const void *, size_t *, void *);

#define FLAG_COMPACT 1
#define FLAG_DEBUG 2	/* the key and room for the shared secret follow the wrapped key, as macOS does it */

static const uint8_t oid_p256[] = { 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7 }, oid_p521[] = { 5, 0x2b, 0x81, 0x04, 0, 0x23 };
struct ccec_rfc6637_curve ccec_rfc6637_dh_curve_p256 = { oid_p256, 18 }, ccec_rfc6637_dh_curve_p521 = { oid_p521, 18 };

static const struct ccec_rfc6637_kek sha256_aes128 = { 8, ccsha256_di, 7, 16 }, sha512_aes256 = { 10, ccsha512_di, 9, 32 };
struct ccec_rfc6637_wrap ccec_rfc6637_wrap_sha256_kek_aes128 = { &sha256_aes128, ccaes_ecb_encrypt_mode }, ccec_rfc6637_wrap_sha512_kek_aes256 = { &sha512_aes256, ccaes_ecb_encrypt_mode };
struct ccec_rfc6637_wrap ccec_rfc6637_unwrap_sha256_kek_aes128 = { &sha256_aes128, ccaes_ecb_decrypt_mode }, ccec_rfc6637_unwrap_sha512_kek_aes256 = { &sha512_aes256, ccaes_ecb_decrypt_mode };

/* KEK = start of H(00000001 || Z || curve oid || 18 || 03 01 || hash id || cipher id || "Anonymous Sender    " || fingerprint) */
static int kek_of(const struct ccec_rfc6637_curve *cv, const struct ccec_rfc6637_kek *k, size_t zlen, const uint8_t *z, const uint8_t *fp, uint8_t out[64])
{
	const struct ccdigest_info *di = k->di();
	static const uint8_t counter[4] = { 0, 0, 0, 1 }, kdf[2] = { 3, 1 };
	if (di->output_size < k->keylen) return CCERR_PARAMETER;
	ccdigest_di_decl(di, ctx);
	ccdigest_init(di, ctx);
	ccdigest_update(di, ctx, 4, counter);
	ccdigest_update(di, ctx, zlen, z);
	ccdigest_update(di, ctx, 1 + cv->oid[0], cv->oid);
	ccdigest_update(di, ctx, 1, &cv->alg);
	ccdigest_update(di, ctx, 2, kdf);
	ccdigest_update(di, ctx, 1, &k->hash_id);
	ccdigest_update(di, ctx, 1, &k->cipher_id);
	ccdigest_update(di, ctx, 20, "Anonymous Sender    ");
	ccdigest_update(di, ctx, 20, fp);
	ccdigest_final(di, ctx, out);
	cc_clear(ccdigest_di_size(di), ctx);
	return 0;
}

static unsigned checksum(const uint8_t *p, size_t n)
{
	unsigned s = 0;
	while (n--) s += *p++;
	return s & 0xffff;
}

static size_t pub_bytes(ccec_const_cp_t cp, unsigned long flags) { return flags & FLAG_COMPACT ? ec_bytes(cp) : 2 * ec_bytes(cp) + 1; }

size_t ccec_rfc6637_wrap_key_size(ccec_pub_ctx_t pub, unsigned long flags, size_t keylen)
{
	size_t n = 2 + pub_bytes(pub->cp, flags) + 1 + 48;
	return flags & FLAG_DEBUG ? n + 2 + keylen + ec_bytes(pub->cp) : n;
}

static int wrap(ccec_pub_ctx_t generator, ccec_pub_ctx_t pub, void *wrapped, unsigned long flags, uint8_t sym_alg, size_t keylen, const void *key,
    const struct ccec_rfc6637_curve *cv, const struct ccec_rfc6637_wrap *w, const uint8_t *fingerprint, struct ccrng_state *rng)
{
	const struct ccmode_ecb *m = w->mode();
	ccec_const_cp_t cp = pub->cp;
	uint64_t eph[4 + 4 * EC_MAX_N];
	uint8_t z[EC_MAX_BYTES], kek[64], msg[40], *out = wrapped;
	size_t zlen = ec_bytes(cp), n = pub_bytes(cp, flags), olen = 0;
	if (keylen > 36 || w->kek->di()->output_size < w->kek->keylen) return CCERR_PARAMETER;
	void *ctx = malloc(m->size);
	if (!ctx) return CCERR_INTERNAL;
	int e = generator ? ccec_generate_key_from(cp, rng, generator, (ccec_full_ctx_t)eph) : ccec_generate_key(cp, rng, (ccec_full_ctx_t)eph);
	if (!e) e = ccecdh_compute_shared_secret((ccec_full_ctx_t)eph, pub, &zlen, z, rng);
	if (!e) e = kek_of(cv, w->kek, zlen, z, fingerprint, kek);
	if (!e) e = flags & FLAG_COMPACT ? ccec_compact_export(0, out + 2, (ccec_full_ctx_t)eph) : ccec_export_pub((ccec_pub_ctx_t)eph, out + 2);
	if (!e) {
		unsigned sum = checksum(key, keylen);
		msg[0] = sym_alg;
		memcpy(msg + 1, key, keylen);
		msg[1 + keylen] = sum >> 8;
		msg[2 + keylen] = (uint8_t)sum;
		memset(msg + 3 + keylen, (int)(37 - keylen), 37 - keylen);
		out[0] = (uint8_t)(8 * n >> 8);
		out[1] = (uint8_t)(8 * n);
		e = m->init(m, ctx, w->kek->keylen, kek);
		if (!e) e = ccwrap_auth_encrypt(m, ctx, sizeof msg, msg, &olen, out + 3 + n);
		out[2 + n] = (uint8_t)olen;
		if (!e && (flags & FLAG_DEBUG)) {
			uint8_t *d = out + 3 + n + olen;
			d[0] = (uint8_t)keylen;
			d[1] = (uint8_t)zlen;
			memcpy(d + 2, key, keylen);
			memset(d + 2 + keylen, 0, zlen);	/* macOS clears the secret before it copies it: zeros */
		}
	}
	cc_clear(m->size, ctx);
	free(ctx);
	cc_clear(sizeof eph, eph);
	cc_clear(sizeof z, z);
	cc_clear(sizeof kek, kek);
	cc_clear(sizeof msg, msg);
	return e;
}

int ccec_rfc6637_wrap_key(ccec_pub_ctx_t pub, void *wrapped, unsigned long flags, uint8_t sym_alg, size_t keylen, const void *key,
    const struct ccec_rfc6637_curve *cv, const struct ccec_rfc6637_wrap *w, const uint8_t *fingerprint, struct ccrng_state *rng)
{
	return wrap(NULL, pub, wrapped, flags, sym_alg, keylen, key, cv, w, fingerprint, rng);
}

/* the same with the ephemeral public key on another base point */
int ccec_rfc6637_wrap_key_diversified(ccec_pub_ctx_t generator, ccec_pub_ctx_t pub, void *wrapped, unsigned long flags, uint8_t sym_alg, size_t keylen,
    const void *key, const struct ccec_rfc6637_curve *cv, const struct ccec_rfc6637_wrap *w, const uint8_t *fingerprint, struct ccrng_state *rng)
{
	return wrap(generator, pub, wrapped, flags, sym_alg, keylen, key, cv, w, fingerprint, rng);
}

int ccec_rfc6637_unwrap_key(ccec_full_ctx_t priv, size_t *keylen, void *key, unsigned long flags, uint8_t *sym_alg, const struct ccec_rfc6637_curve *cv,
    const struct ccec_rfc6637_wrap *w, const uint8_t *fingerprint, size_t len, const void *wrapped)
{
	const struct ccmode_ecb *m = w->mode();
	ccec_const_cp_t cp = priv->cp;
	const uint8_t *in = wrapped;
	uint64_t eph[4 + 4 * EC_MAX_N];
	uint8_t z[EC_MAX_BYTES], kek[64], msg[264];
	if (w->kek->di()->output_size < w->kek->keylen || len < 5) return CCERR_PARAMETER;
	size_t n = ((size_t)(in[0] << 8 | in[1]) + 7) / 8, zlen = ec_bytes(cp), mlen = 0;
	if (n > len - 3) return CCERR_PARAMETER;
	size_t l = in[2 + n], total = n + 3 + l;
	if (flags & FLAG_DEBUG ? len < total : len != total) return CCERR_PARAMETER;
	int e;
	if (n == 2 * zlen + 1) e = ccec_import_pub(cp, n, in + 2, (ccec_pub_ctx_t)eph);
	else if ((flags & FLAG_COMPACT) && zlen >= n) e = ccec_compact_import_pub(cp, n, in + 2, (ccec_pub_ctx_t)eph);
	else e = CCERR_PARAMETER;
	if (!e) e = ccecdh_compute_shared_secret(priv, (ccec_pub_ctx_t)eph, &zlen, z, NULL);
	if (!e) e = kek_of(cv, w->kek, zlen, z, fingerprint, kek);
	if (e) return e;
	void *ctx = malloc(m->size);
	if (!ctx) return CCERR_INTERNAL;
	e = m->init(m, ctx, w->kek->keylen, kek);
	if (!e && ccwrap_auth_decrypt(m, ctx, l, in + 3 + n, &mlen, msg)) e = -2;
	cc_clear(m->size, ctx);
	free(ctx);
	if (!e) {
		size_t pad = mlen ? msg[mlen - 1] : 0;
		e = -2;
		if (mlen && mlen - 1 < l - 1 && mlen >= 3 + pad) {
			size_t got = mlen - 3 - pad, i;
			*sym_alg = msg[0];
			for (i = 0; i < pad && msg[mlen - 1 - i] == pad; i++) ;
			if (i == pad) {
				if (*keylen < got) e = -163;
				else {
					*keylen = got;
					unsigned sum = checksum(msg + 1, got);
					if (msg[1 + got] == sum >> 8 && msg[2 + got] == (uint8_t)sum) {
						memcpy(key, msg + 1, got);
						e = 0;
					}
				}
			}
		}
	}
	cc_clear(sizeof z, z);
	cc_clear(sizeof kek, kek);
	cc_clear(sizeof msg, msg);
	return e;
}
