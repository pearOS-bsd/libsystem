/* SPDX-License-Identifier: BSD-2-Clause */
/* EC keys: import, export, generation, ECDSA and ECDH, with OpenSSL's libcrypto underneath. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include "ec.h"

static int nid_of(ccec_const_cp_t cp)
{
	switch (cp->bitlen) {
	case 192: return NID_X9_62_prime192v1;
	case 224: return NID_secp224r1;
	case 256: return NID_X9_62_prime256v1;
	case 384: return NID_secp384r1;
	default: return NID_secp521r1;
	}
}
static EC_GROUP *group_of(ccec_const_cp_t cp) { return EC_GROUP_new_by_curve_name(nid_of(cp)); }

static BIGNUM *bn_of(const cc_unit *s, cc_size n) { return BN_lebin2bn((const unsigned char *)s, (int)(8 * n), NULL); }
static void words_of(cc_unit *r, cc_size n, const BIGNUM *v) { BN_bn2lebinpad(v, (unsigned char *)r, (int)(8 * n)); }

/* the public part of a key, affine with z = 1 */
static int set_point(ccec_pub_ctx_t key, const EC_GROUP *g, const EC_POINT *pt, BN_CTX *c)
{
	BIGNUM *x = BN_new(), *y = BN_new();
	cc_size n = key->cp->n;
	int ok = EC_POINT_get_affine_coordinates(g, pt, x, y, c);
	if (ok) {
		words_of(ec_x(key), n, x);
		words_of(ec_y(key), n, y);
		memset(ec_z(key), 0, 8 * n);
		ec_z(key)[0] = 1;
	}
	BN_free(x);
	BN_free(y);
	return ok ? 0 : CCERR_PARAMETER;
}

static EC_POINT *point_of(const EC_GROUP *g, ccec_pub_ctx_t key, BN_CTX *c)
{
	EC_POINT *pt = EC_POINT_new(g);
	BIGNUM *x = bn_of(ec_x(key), key->cp->n), *y = bn_of(ec_y(key), key->cp->n);
	if (!EC_POINT_set_affine_coordinates(g, pt, x, y, c)) { EC_POINT_free(pt); pt = NULL; }
	BN_free(x);
	BN_free(y);
	return pt;
}

/* an X9.62 encoded point: 04 x y, 02|03 x, or 06|07 x y */
static int import_point(ccec_const_cp_t cp, size_t len, const uint8_t *in, ccec_pub_ctx_t key)
{
	EC_GROUP *g = group_of(cp);
	BN_CTX *c = BN_CTX_new();
	EC_POINT *pt = EC_POINT_new(g);
	int e = CCERR_PARAMETER;
	key->cp = cp;
	if (len > 1 && EC_POINT_oct2point(g, pt, in, len, c) && !EC_POINT_is_at_infinity(g, pt)) e = set_point(key, g, pt, c);
	EC_POINT_free(pt);
	BN_CTX_free(c);
	EC_GROUP_free(g);
	return e;
}

/* k (1 <= k < order) and k times the base point */
static int set_private(ccec_full_ctx_t key, const BIGNUM *k)
{
	EC_GROUP *g = group_of(key->cp);
	BN_CTX *c = BN_CTX_new();
	EC_POINT *pt = EC_POINT_new(g);
	int e = CCERR_PARAMETER;
	if (!BN_is_zero(k) && BN_cmp(k, EC_GROUP_get0_order(g)) < 0 && EC_POINT_mul(g, pt, k, NULL, NULL, c)) {
		words_of(ec_k(key), key->cp->n, k);
		e = set_point(key, g, pt, c);
	}
	EC_POINT_free(pt);
	BN_CTX_free(c);
	EC_GROUP_free(g);
	return e;
}

static size_t bits_of_bytes(size_t b) { return b == 24 ? 192 : b == 28 ? 224 : b == 32 ? 256 : b == 48 ? 384 : b == 66 ? 521 : 0; }
size_t ccec_x963_import_pub_size(size_t len) { return len & 1 ? bits_of_bytes((len - 1) / 2) : 0; }
size_t ccec_x963_import_priv_size(size_t len) { return len && (len - 1) % 3 == 0 ? bits_of_bytes((len - 1) / 3) : 0; }
size_t ccec_compact_import_pub_size(size_t len) { return bits_of_bytes(len); }
size_t ccec_compact_import_priv_size(size_t len) { return len % 2 == 0 ? bits_of_bytes(len / 2) : 0; }

int ccec_import_pub(ccec_const_cp_t cp, size_t len, const uint8_t *in, ccec_pub_ctx_t key)
{
	size_t b = ec_bytes(cp);
	key->cp = cp;
	if (len == b + 1 && (in[0] == 2 || in[0] == 3)) return import_point(cp, len, in, key);
	if (len && (in[0] == 2 || in[0] == 3)) return -161;
	if (len && len != 2 * b + 1 && in[0] == 4) return -170;
	if (len != 2 * b + 1) return CCERR_PARAMETER;
	if ((in[0] == 6 || in[0] == 7) && (in[0] & 1) != (in[2 * b] & 1)) return -171;
	if (in[0] != 4 && in[0] != 6 && in[0] != 7) return CCERR_PARAMETER;
	return import_point(cp, len, in, key);
}
int ccec_x963_import_pub(ccec_const_cp_t cp, size_t len, const uint8_t *in, ccec_pub_ctx_t key) { return ccec_import_pub(cp, len, in, key); }

int ccec_x963_import_priv(ccec_const_cp_t cp, size_t len, const uint8_t *in, ccec_full_ctx_t key)
{
	size_t b = ec_bytes(cp);
	if (len != 3 * b + 1) return len > b && in[0] == 4 ? -170 : CCERR_PARAMETER;
	if (in[0] == 2 || in[0] == 3) return CCERR_PARAMETER;
	int e = ccec_import_pub(cp, 2 * b + 1, in, key);
	if (!e) e = ccn_read_uint(cp->n, ec_k(key), b, in + 2 * b + 1);
	return e;
}

int ccec_export_pub(ccec_pub_ctx_t key, void *out)
{
	size_t b = ec_bytes(key->cp);
	uint8_t *o = out;
	o[0] = 4;
	ccn_write_uint_padded(key->cp->n, ec_x(key), b, o + 1);
	ccn_write_uint_padded(key->cp->n, ec_y(key), b, o + 1 + b);
	return 0;
}

int ccec_x963_export(int full, void *out, ccec_full_ctx_t key)
{
	size_t b = ec_bytes(key->cp);
	ccec_export_pub(key, out);
	if (full) ccn_write_uint_padded(key->cp->n, ec_k(key), b, (uint8_t *)out + 1 + 2 * b);
	return 0;
}

int ccec_compact_export(int full, void *out, ccec_full_ctx_t key)
{
	size_t b = ec_bytes(key->cp);
	ccn_write_uint_padded(key->cp->n, ec_x(key), b, out);
	if (full) ccn_write_uint_padded(key->cp->n, ec_k(key), b, (uint8_t *)out + b);
	return 0;
}

/* the compact form keeps only x; y is the smaller of the two roots */
static int smaller_y(ccec_pub_ctx_t key)
{
	cc_size n = key->cp->n;
	BIGNUM *p = bn_of(cczp_prime_words(key->cp), n), *y = bn_of(ec_y(key), n), *m = BN_new();
	int flip;
	BN_sub(m, p, y);
	flip = BN_cmp(m, y) < 0;
	if (flip) words_of(ec_y(key), n, m);
	BN_free(p);
	BN_free(y);
	BN_free(m);
	return flip;
}

int ccec_compact_import_pub(ccec_const_cp_t cp, size_t len, const uint8_t *in, ccec_pub_ctx_t key)
{
	uint8_t oct[1 + EC_MAX_BYTES];
	key->cp = cp;
	if (len != ec_bytes(cp)) return CCERR_PARAMETER;
	oct[0] = 2;
	memcpy(oct + 1, in, len);
	int e = import_point(cp, len + 1, oct, key);
	if (!e) smaller_y(key);
	return e;
}

int ccec_compact_import_priv(ccec_const_cp_t cp, size_t len, const uint8_t *in, ccec_full_ctx_t key)
{
	size_t b = ec_bytes(cp);
	if (len != 2 * b) return CCERR_PARAMETER;
	BIGNUM *k = BN_bin2bn(in + b, (int)b, NULL);
	key->cp = cp;
	int e = set_private(key, k);
	BN_clear_free(k);
	if (!e) {
		uint8_t x[EC_MAX_BYTES];
		ccn_write_uint_padded(cp->n, ec_x(key), b, x);
		if (memcmp(x, in, b)) e = CCERR_PARAMETER;
		else smaller_y(key);
	}
	return e;
}

size_t ccec_compressed_x962_export_pub_size(ccec_const_cp_t cp) { return ec_bytes(cp) + 1; }

int ccec_compressed_x962_export_pub(ccec_pub_ctx_t key, uint8_t *out)
{
	out[0] = 2 | (ec_y(key)[0] & 1);
	ccn_write_uint_padded(key->cp->n, ec_x(key), ec_bytes(key->cp), out + 1);
	return 0;
}

int ccec_compressed_x962_import_pub(ccec_const_cp_t cp, size_t len, const uint8_t *in, ccec_pub_ctx_t key)
{
	key->cp = cp;
	if (len && in[0] != 2 && in[0] != 3 && len != 2 * ec_bytes(cp) + 1) return -170;
	if (len != ec_bytes(cp) + 1 || (in[0] != 2 && in[0] != 3)) return -161;
	return import_point(cp, len, in, key);
}

int ccec_make_pub(size_t bits, size_t xlen, const uint8_t *x, size_t ylen, const uint8_t *y, ccec_pub_ctx_t key)
{
	ccec_const_cp_t cp = ccec_get_cp(bits);
	uint8_t oct[1 + 2 * EC_MAX_BYTES] = { 4 };
	if (!cp || xlen > ec_bytes(cp) || ylen > ec_bytes(cp)) return CCERR_PARAMETER;
	size_t b = ec_bytes(cp);
	memcpy(oct + 1 + b - xlen, x, xlen);
	memcpy(oct + 1 + 2 * b - ylen, y, ylen);
	return import_point(cp, 1 + 2 * b, oct, key);
}

int ccec_make_priv(size_t bits, size_t xlen, const uint8_t *x, size_t ylen, const uint8_t *y, size_t klen, const uint8_t *k, ccec_full_ctx_t key)
{
	int e = ccec_make_pub(bits, xlen, x, ylen, y, key);
	return e ? e : ccn_read_uint(key->cp->n, ec_k(key), klen, k);
}

/* FIPS 186-4 B.4.2, testing candidates: as many random words as the order has, again while the value is not below order - 1; k is one more */
static int candidate(ccec_const_cp_t cp, struct ccrng_state *rng, BIGNUM *k)
{
	const struct cczp *q = ec_zq(cp);
	size_t w = 8 * q->n;
	uint8_t r[8 * EC_MAX_N];
	BIGNUM *limit = bn_of(q->ccn, q->n);
	int e;
	BN_sub_word(limit, 1);
	for (;;) {
		if ((e = rng->generate(rng, w, r))) break;
		BN_lebin2bn(r, (int)w, k);	/* the bytes are the number's words as they lie, as macOS takes them */
		if (BN_num_bits(k) > (int)q->bitlen) BN_mask_bits(k, (int)q->bitlen);
		if (BN_cmp(k, limit) < 0) { BN_add_word(k, 1); break; }
	}
	cc_clear(sizeof r, r);
	BN_free(limit);
	return e;
}
/* macOS also draws to blind and to check the new key; the same draws here, so that a repeating generator leaves both in the same state.
 * 'q' stands for one number of the order's words, 'b' for 8 bytes. */
static int spend(ccec_const_cp_t cp, struct ccrng_state *rng, const char *what)
{
	uint8_t r[8 * EC_MAX_N];
	int e = 0;
	for (; *what && !e; what++) e = rng->generate(rng, *what == 'q' ? 8 * ec_zq(cp)->n : 8, r);
	return e;
}
static int generate(ccec_const_cp_t cp, struct ccrng_state *rng, ccec_full_ctx_t key, const char *after)
{
	BIGNUM *k = BN_new();
	key->cp = cp;
	int e = spend(cp, rng, "q");
	if (!e) e = candidate(cp, rng, k);
	if (!e) e = set_private(key, k);
	if (!e) e = spend(cp, rng, after);
	BN_clear_free(k);
	return e;
}
int ccec_generate_key_fips(ccec_const_cp_t cp, struct ccrng_state *rng, ccec_full_ctx_t key) { return generate(cp, rng, key, "qbqqqb"); }
int ccec_generate_key(ccec_const_cp_t cp, struct ccrng_state *rng, ccec_full_ctx_t key) { return ccec_generate_key_fips(cp, rng, key); }
int ccecdh_generate_key(ccec_const_cp_t cp, struct ccrng_state *rng, ccec_full_ctx_t key) { return generate(cp, rng, key, "qbqb"); }
/* the number alone, as words */
int ccec_generate_scalar_fips_retry(ccec_const_cp_t cp, struct ccrng_state *rng, cc_unit *out)
{
	BIGNUM *k = BN_new();
	int e = candidate(cp, rng, k);
	if (!e) words_of(out, ec_zq(cp)->n, k);
	BN_clear_free(k);
	return e;
}
/* the older way: the words as they are, the order taken off once */
int ccec_generate_key_legacy(ccec_const_cp_t cp, struct ccrng_state *rng, ccec_full_ctx_t key)
{
	const struct cczp *q = ec_zq(cp);
	uint8_t r[8 * EC_MAX_N];
	BIGNUM *k = BN_new(), *o = bn_of(q->ccn, q->n);
	key->cp = cp;
	int e = rng->generate(rng, 8 * cp->n, r);
	if (!e) e = spend(cp, rng, "q");
	if (!e) {
		BN_lebin2bn(r, (int)(8 * cp->n), k);
		if (BN_num_bits(k) > (int)q->bitlen) BN_mask_bits(k, (int)q->bitlen);
		if (BN_cmp(k, o) >= 0) BN_sub(k, k, o);
		e = set_private(key, k);
	}
	cc_clear(sizeof r, r);
	BN_clear_free(k);
	BN_free(o);
	return e;
}

/* a key whose y is the smaller root: the private key is negated when it is not */
int ccec_compact_generate_key(ccec_const_cp_t cp, struct ccrng_state *rng, ccec_full_ctx_t key)
{
	int e = ccec_generate_key_fips(cp, rng, key);
	if (!e && smaller_y(key)) {
		const struct cczp *q = ec_zq(cp);
		BIGNUM *o = bn_of(q->ccn, q->n), *k = bn_of(ec_k(key), cp->n);
		BN_sub(k, o, k);
		words_of(ec_k(key), cp->n, k);
		BN_free(o);
		BN_clear_free(k);
	}
	return e;
}

/* flags, as macOS 26.7.2 reads them: all of 0x19 = candidates tested (FIPS 186-4 B.4.2), else 1 = extra random bits (B.4.1), else 4 = the older
 * "take the words and subtract the order once"; with 1 and 8 the key is turned into the one with the smaller y */
int ccec_generate_key_deterministic(ccec_const_cp_t cp, size_t len, const uint8_t *entropy, struct ccrng_state *rng, uint32_t flags, ccec_full_ctx_t key)
{
	const struct cczp *q = ec_zq(cp);
	size_t pb = 8 * ((cp->bitlen + 62) / 64), qb = 8 * ((q->bitlen + 63) / 64);
	BIGNUM *o = bn_of(q->ccn, q->n), *k = BN_new(), *lim = BN_new();
	BN_CTX *c = BN_CTX_new();
	uint8_t r[8 * EC_MAX_N];
	int e = 0;
	(void)rng;	/* macOS uses it only to blind */
	key->cp = cp;
	BN_copy(lim, o);
	BN_sub_word(lim, 1);
	if ((flags & 0x19) == 0x19) {
		if (len < pb || len - pb < 10 * qb) e = -10;
		else {
			const uint8_t *p = entropy + pb;
			size_t left = len - pb;
			e = -15;
			for (int i = 0; i < 100 && e == -15; i++, p += qb, left -= qb) {
				if (left < qb) { e = -10; break; }
				memcpy(r, p, qb);
				BN_lebin2bn(r, (int)qb, k);
				if (BN_num_bits(k) > (int)q->bitlen) BN_mask_bits(k, (int)q->bitlen);
				if (BN_cmp(k, lim) < 0) e = BN_add_word(k, 1) ? 0 : CCERR_INTERNAL;
			}
		}
	} else if (flags & 1) {
		if (len < (q->bitlen + 71) / 8) e = -20;
		else if (len > 128) e = CCERR_PARAMETER;
		else {
			BN_bin2bn(entropy, (int)len, k);
			if (!BN_mod(k, k, lim, c) || !BN_add_word(k, 1)) e = CCERR_INTERNAL;
		}
	} else if (flags & 4) {
		if (len < 8 * cp->n) e = -20;
		else {
			BN_lebin2bn(entropy, (int)(8 * cp->n), k);
			if (BN_num_bits(k) > (int)q->bitlen) BN_mask_bits(k, (int)q->bitlen);
			if (BN_cmp(k, o) >= 0) BN_sub(k, k, o);
		}
	} else
		e = -21;
	if (!e) e = set_private(key, k);
	if (!e && (flags & 9) == 9 && smaller_y(key)) {
		BN_sub(k, o, k);
		words_of(ec_k(key), cp->n, k);
	}
	cc_clear(sizeof r, r);
	BN_clear_free(k);
	BN_free(o);
	BN_free(lim);
	BN_CTX_free(c);
	return e;
}

/* an ECPrivateKey (RFC 5915): SEQUENCE { 1, OCTET STRING k, [0] oid OPTIONAL, [1] BIT STRING point OPTIONAL } */
static bool der_bits(ccder_read_blob *r, const uint8_t **bits, size_t *count)
{
	ccder_read_blob b;
	if (!ccder_blob_decode_bitstring(r, &b, count)) return false;
	*bits = b.der;
	return true;
}
#define DER_CONTEXT(n) ((ccder_tag)0xa0 << 56 | (n))
static bool der_eckey(size_t len, const uint8_t *der, const uint8_t **k, size_t *klen, const uint8_t **oid, const uint8_t **pub, size_t *bits)
{
	ccder_read_blob in = { der, der + len }, seq, r, o;
	uint64_t v;
	if (!ccder_blob_decode_sequence_tl(&in, &seq) || !ccder_blob_decode_uint64(&seq, &v) || v != 1 ||
	    !ccder_blob_decode_range(&seq, 4, &r)) return false;
	*k = r.der;
	*klen = (size_t)(r.der_end - r.der);
	*oid = *pub = NULL;
	*bits = 0;
	ccder_read_blob at = seq;
	if (ccder_blob_decode_range(&at, DER_CONTEXT(0), &r)) {
		o = r;
		if (!ccder_blob_decode_oid(&o, oid)) return false;
		seq = at;
	}
	at = seq;
	if (ccder_blob_decode_range(&at, DER_CONTEXT(1), &r) && !der_bits(&r, pub, bits)) return false;
	return true;
}

int ccec_der_import_priv_keytype(size_t len, const uint8_t *der, ccoid_t *oid, size_t *n)
{
	const uint8_t *k, *o, *pub;
	size_t klen, bits;
	if (!der_eckey(len, der, &k, &klen, &o, &pub, &bits)) return -1;
	oid->oid = o;
	*n = klen;
	return 0;
}

int ccec_der_import_priv(ccec_const_cp_t cp, size_t len, const uint8_t *der, ccec_full_ctx_t key)
{
	const uint8_t *k, *o, *pub;
	size_t klen, bits, b = ec_bytes(cp);
	key->cp = cp;
	if (!der_eckey(len, der, &k, &klen, &o, &pub, &bits) || klen != b || ccn_read_uint(cp->n, ec_k(key), klen, k)) return -1;
	if (pub && bits / 8 >= 2 * b + 1) return ccec_import_pub(cp, bits / 8, pub, key) ? -1 : 0;
	BIGNUM *d = bn_of(ec_k(key), cp->n);
	int e = set_private(key, d);
	BN_clear_free(d);
	return e;
}

static EC_KEY *eckey_of(ccec_pub_ctx_t key, int private)
{
	EC_GROUP *g = group_of(key->cp);
	BN_CTX *c = BN_CTX_new();
	EC_KEY *k = EC_KEY_new();
	EC_POINT *pt = point_of(g, key, c);
	int ok = pt && EC_KEY_set_group(k, g) && EC_KEY_set_public_key(k, pt);
	if (ok && private) {
		BIGNUM *d = bn_of(ec_k(key), key->cp->n);
		ok = EC_KEY_set_private_key(k, d);
		BN_clear_free(d);
	}
	EC_POINT_free(pt);
	BN_CTX_free(c);
	EC_GROUP_free(g);
	if (ok) return k;
	EC_KEY_free(k);
	return NULL;
}

int ccec_sign(ccec_full_ctx_t key, size_t dlen, const uint8_t *digest, size_t *siglen, uint8_t *sig, struct ccrng_state *rng)
{
	EC_KEY *k = eckey_of(key, 1);
	unsigned char *der = NULL;
	ECDSA_SIG *s = k ? ECDSA_do_sign(digest, (int)dlen, k) : NULL;
	int n = s ? i2d_ECDSA_SIG(s, &der) : 0, e = CCERR_INTERNAL;
	(void)rng;
	if (n > 0) {
		if ((size_t)n <= *siglen) {
			memcpy(sig, der, n);
			*siglen = n;
			e = 0;
		} else
			e = -163;
	}
	OPENSSL_free(der);
	ECDSA_SIG_free(s);
	EC_KEY_free(k);
	return e;
}

int ccec_verify(ccec_pub_ctx_t key, size_t dlen, const uint8_t *digest, size_t siglen, const uint8_t *sig, bool *valid)
{
	const unsigned char *p = sig;
	ECDSA_SIG *s = d2i_ECDSA_SIG(NULL, &p, (long)siglen);
	EC_KEY *k = eckey_of(key, 0);
	unsigned char *der = NULL;
	int e = CCERR_PARAMETER;
	*valid = false;
	/* strict DER only: the signature must be what encoding it again gives */
	if (s && k && p == sig + siglen && i2d_ECDSA_SIG(s, &der) == (int)siglen && !memcmp(der, sig, siglen)) {
		*valid = ECDSA_do_verify(digest, (int)dlen, s, k) == 1;
		e = 0;
	}
	OPENSSL_free(der);
	ECDSA_SIG_free(s);
	EC_KEY_free(k);
	return e;
}

int ccec_verify_composite(ccec_pub_ctx_t key, size_t dlen, const uint8_t *digest, const uint8_t *r, const uint8_t *s, bool *valid)
{
	int b = (int)((ec_zq(key->cp)->bitlen + 7) / 8);
	ECDSA_SIG *sg = ECDSA_SIG_new();
	EC_KEY *k = eckey_of(key, 0);
	int e = CCERR_PARAMETER;
	*valid = false;
	if (k && sg && ECDSA_SIG_set0(sg, BN_bin2bn(r, b, NULL), BN_bin2bn(s, b, NULL))) {
		*valid = ECDSA_do_verify(digest, (int)dlen, sg, k) == 1;
		e = 0;
	}
	ECDSA_SIG_free(sg);
	EC_KEY_free(k);
	return e;
}

/* the x coordinate of private times public */
int ccecdh_compute_shared_secret(ccec_full_ctx_t priv, ccec_pub_ctx_t pub, size_t *len, uint8_t *out, struct ccrng_state *rng)
{
	if (priv->cp->bitlen != pub->cp->bitlen) return CCERR_PARAMETER;
	size_t b = ec_bytes(priv->cp);
	if (*len < b) return -1;
	int drawn = rng ? spend(priv->cp, rng, "qb") : 0;	/* macOS blinds with these */
	if (drawn) return drawn;
	EC_GROUP *g = group_of(priv->cp);
	BN_CTX *c = BN_CTX_new();
	EC_POINT *pt = point_of(g, pub, c), *r = EC_POINT_new(g);
	BIGNUM *d = bn_of(ec_k(priv), priv->cp->n), *x = BN_new();
	int e = CCERR_PARAMETER;
	if (pt && EC_POINT_mul(g, r, NULL, pt, d, c) && EC_POINT_get_affine_coordinates(g, r, x, NULL, c)) {
		BN_bn2binpad(x, out, (int)b);
		*len = b;
		e = 0;
	}
	BN_clear_free(d);
	BN_clear_free(x);
	EC_POINT_free(pt);
	EC_POINT_free(r);
	BN_CTX_free(c);
	EC_GROUP_free(g);
	return e;
}
int ccec_compute_key(ccec_full_ctx_t priv, ccec_pub_ctx_t pub, size_t *len, uint8_t *out) { return ccecdh_compute_shared_secret(priv, pub, len, out, NULL); }

/* S in Jacobian coordinates as macOS keeps them inside: Montgomery residues (times 2^(64n)) on P-224, P-256 and P-384, plain ones on
 * P-192 and P-521 */
static int montgomery(ccec_const_cp_t cp) { return cp->bitlen == 224 || cp->bitlen == 256 || cp->bitlen == 384; }
static EC_POINT *jacobian_point(const EC_GROUP *g, cc_size n, const cc_unit *s, BN_CTX *c)
{
	BIGNUM *p = BN_new(), *x = bn_of(s, n), *y = bn_of(s + n, n), *z = bn_of(s + 2 * n, n), *t = BN_new();
	EC_POINT *pt = EC_POINT_new(g);
	int ok = EC_GROUP_get_curve(g, p, NULL, NULL, c) && BN_mod_inverse(z, z, p, c) && BN_mod_sqr(t, z, p, c) && BN_mod_mul(x, x, t, p, c) &&
	    BN_mod_mul(t, t, z, p, c) && BN_mod_mul(y, y, t, p, c) && EC_POINT_set_affine_coordinates(g, pt, x, y, c);
	BN_free(p); BN_free(x); BN_free(y); BN_free(z); BN_free(t);
	if (!ok) { EC_POINT_free(pt); return NULL; }
	return pt;
}

/* r = k times the point; r gets x, y and, when z is asked for, z = 1 in the same residues as s */
static int times(ccec_const_cp_t cp, cc_unit *r, const cc_unit *k, const cc_unit *s, int z)
{
	EC_GROUP *g = group_of(cp);
	BN_CTX *c = BN_CTX_new();
	cc_size n = cp->n;
	EC_POINT *S = jacobian_point(g, n, s, c), *R = EC_POINT_new(g);
	BIGNUM *d = bn_of(k, n), *x = BN_new(), *y = BN_new();
	int e = CCERR_PARAMETER;
	if (S && EC_POINT_mul(g, R, NULL, S, d, c) && !EC_POINT_is_at_infinity(g, R) && EC_POINT_get_affine_coordinates(g, R, x, y, c)) {
		words_of(r, n, x);
		words_of(r + n, n, y);
		if (z) {
			memset(r + 2 * n, 0, 8 * n);
			r[2 * n] = 1;
		}
		e = 0;
	}
	BN_free(x); BN_free(y); BN_clear_free(d);
	EC_POINT_free(S); EC_POINT_free(R);
	BN_CTX_free(c);
	EC_GROUP_free(g);
	return e;
}

/* n words times 2^(64n), or divided by it, mod p */
static void residues(ccec_const_cp_t cp, cc_unit *out, const cc_unit *in, int count, int inverse)
{
	cc_size n = cp->n;
	BN_CTX *c = BN_CTX_new();
	BIGNUM *p = bn_of(cp->ccn, n), *r = BN_new();
	BN_set_bit(r, (int)(64 * n));
	if (inverse) BN_mod_inverse(r, r, p, c);
	for (int i = 0; i < count; i++) {
		BIGNUM *v = bn_of(in + i * n, n);
		BN_mod_mul(v, v, r, p, c);
		words_of(out + i * n, n, v);
		BN_clear_free(v);
	}
	BN_free(p); BN_free(r);
	BN_CTX_free(c);
}

int ccec_mult_blinded(ccec_const_cp_t cp, cc_unit *r, const cc_unit *d, const cc_unit *s, struct ccrng_state *rng)
{
	cc_unit in[3 * EC_MAX_N];
	int e = spend(cp, rng, "b"), m = montgomery(cp);
	if (e) return e;
	if (m) residues(cp, in, s, 3, 1);
	if (!(e = times(cp, r, d, m ? in : s, 1)) && m) residues(cp, r, r, 3, 0);
	cc_clear(sizeof in, in);
	return e;
}

/* a key pair for blinding (a random number a) and one for unblinding (1/a mod the order) */
int ccec_generate_blinding_keys(ccec_const_cp_t cp, struct ccrng_state *rng, ccec_full_ctx_t blinding, ccec_full_ctx_t unblinding)
{
	const struct cczp *q = ec_zq(cp);
	BN_CTX *c = BN_CTX_new();
	BIGNUM *k = BN_new(), *o = bn_of(q->ccn, q->n), *i = BN_new();
	blinding->cp = unblinding->cp = cp;
	int e = candidate(cp, rng, k);
	if (!e && !BN_mod_inverse(i, k, o, c)) e = CCERR_PARAMETER;
	if (!e) e = set_private(blinding, k);
	if (!e) e = set_private(unblinding, i);
	if (!e) e = spend(cp, rng, "qbbqbqb");
	BN_clear_free(k); BN_clear_free(i); BN_free(o);
	BN_CTX_free(c);
	return e;
}

/* out = the key's number times the public key in; out's curve is left as the caller set it */
static int blinding_op(struct ccrng_state *rng, ccec_full_ctx_t key, ccec_pub_ctx_t in, ccec_pub_ctx_t out)
{
	ccec_const_cp_t cp = in->cp;
	cc_unit s[3 * EC_MAX_N] = { 0 };
	memcpy(s, in->ccn, 16 * cp->n);
	s[2 * cp->n] = 1;
	int e = spend(cp, rng, "qb");
	return e ? e : times(cp, out->ccn, ec_k(key), s, 0);
}
int ccec_blind(struct ccrng_state *rng, ccec_full_ctx_t blinding, ccec_pub_ctx_t pub, ccec_pub_ctx_t out) { return blinding_op(rng, blinding, pub, out); }
int ccec_unblind(struct ccrng_state *rng, ccec_full_ctx_t unblinding, ccec_pub_ctx_t pub, ccec_pub_ctx_t out) { return blinding_op(rng, unblinding, pub, out); }

/* the key with the smaller y: (x, -y) and the order minus the private number when -y is smaller */
int ccec_compact_transform_key(ccec_full_ctx_t key)
{
	ccec_const_cp_t cp = key->cp;
	const struct cczp *q = ec_zq(cp);
	BIGNUM *p = bn_of(cp->ccn, cp->n), *y = bn_of(ec_y(key), cp->n), *m = BN_new(), *o = bn_of(q->ccn, q->n), *k = bn_of(ec_k(key), cp->n);
	BN_sub(m, p, y);
	if (BN_cmp(m, y) < 0) {
		words_of(ec_y(key), cp->n, m);
		BN_sub(k, o, k);
		words_of(ec_k(key), cp->n, k);
	}
	BN_free(p); BN_free(y); BN_free(m); BN_free(o);
	BN_clear_free(k);
	return 0;
}

/* ccec_compact_generate_key in four calls: generate, transform, sign, verify.  state is {curve, step, signature[2n], key[4n + 2]} */
struct compact_state { ccec_const_cp_t cp; uint64_t step; cc_unit sig[]; };
#define STATE_KEY(s) ((ccec_full_ctx_t)((s)->sig + 2 * (s)->cp->n))

int ccec_compact_generate_key_init(ccec_const_cp_t cp, struct ccrng_state *rng, struct compact_state *s)
{
	s->step = 0;
	s->cp = cp;
	STATE_KEY(s)->cp = cp;
	int e = generate(cp, rng, STATE_KEY(s), "qb");
	if (!e) s->step = 1;
	return e;
}

int ccec_compact_generate_key_step(struct ccrng_state *rng, struct compact_state *s, ccec_full_ctx_t *out)
{
	static const uint8_t digest[32] = { 0 };
	*out = NULL;
	if (s->step == 1) {
		s->step = 2;
		return ccec_compact_transform_key(STATE_KEY(s));
	}
	ccec_const_cp_t cp = s->cp;
	if (s->step == 2) {
		uint8_t sig[2 * EC_MAX_BYTES + 16];
		size_t len = sizeof sig;
		int e = spend(cp, rng, "qqqb");
		if (!e) e = ccec_sign(STATE_KEY(s), sizeof digest, digest, &len, sig, rng);
		if (!e) s->step = 3;
		return e;
	}
	if (s->step != 3) return CCERR_PARAMETER;
	s->step = 4;
	*out = STATE_KEY(s);
	return 0;
}

/* a key pair whose public part is on the given base point */
int ccec_generate_key_from(ccec_const_cp_t cp, struct ccrng_state *rng, ccec_pub_ctx_t base, ccec_full_ctx_t key)
{
	BIGNUM *k = BN_new();
	key->cp = cp;
	int e = candidate(cp, rng, k);
	if (!e) words_of(ec_k(key), cp->n, k), e = spend(cp, rng, "qbqb");
	if (!e) {
		cc_unit s[3 * EC_MAX_N] = { 0 };
		memcpy(s, base->ccn, 16 * cp->n);
		s[2 * cp->n] = 1;
		e = times(cp, key->ccn, ec_k(key), s, 1);
	}
	BN_clear_free(k);
	return e;
}

/* r = k times the point q (the base point when q is NULL) plus the point s (nothing when s is NULL); r, q and s are affine x and y words.
 * Not exported by macOS: for ccckg. */
int ccec_point_combine(ccec_const_cp_t cp, cc_unit *r, const cc_unit *k, const cc_unit *q, const cc_unit *s)
{
	EC_GROUP *g = group_of(cp);
	BN_CTX *c = BN_CTX_new();
	cc_size n = cp->n;
	BIGNUM *d = bn_of(k, n), *x = BN_new(), *y = BN_new();
	EC_POINT *Q = EC_POINT_new(g), *S = EC_POINT_new(g), *R = EC_POINT_new(g);
	int ok = 1;
	if (q) {
		BIGNUM *qx = bn_of(q, n), *qy = bn_of(q + n, n);
		ok = EC_POINT_set_affine_coordinates(g, Q, qx, qy, c);
		BN_free(qx); BN_free(qy);
	}
	ok = ok && EC_POINT_mul(g, R, q ? NULL : d, q ? Q : NULL, q ? d : NULL, c);
	if (ok && s) {
		BIGNUM *sx = bn_of(s, n), *sy = bn_of(s + n, n);
		ok = EC_POINT_set_affine_coordinates(g, S, sx, sy, c) && EC_POINT_add(g, R, R, S, c);
		BN_free(sx); BN_free(sy);
	}
	ok = ok && !EC_POINT_is_at_infinity(g, R) && EC_POINT_get_affine_coordinates(g, R, x, y, c);
	if (ok) {
		words_of(r, n, x);
		words_of(r + n, n, y);
	}
	BN_clear_free(d); BN_free(x); BN_free(y);
	EC_POINT_free(Q); EC_POINT_free(S); EC_POINT_free(R);
	BN_CTX_free(c);
	EC_GROUP_free(g);
	return ok ? 0 : CCERR_PARAMETER;
}

/* r = a + b mod the order; fails unless a is in [1, order) */
int ccec_scalar_add(ccec_const_cp_t cp, cc_unit *r, const cc_unit *a, const cc_unit *b)
{
	const struct cczp *q = ec_zq(cp);
	BN_CTX *c = BN_CTX_new();
	BIGNUM *o = bn_of(q->ccn, q->n), *x = bn_of(a, cp->n), *y = bn_of(b, cp->n);
	int e = CCERR_PARAMETER;
	if (!BN_is_zero(x) && BN_cmp(x, o) < 0 && BN_mod_add(x, x, y, o, c)) {
		words_of(r, cp->n, x);
		e = 0;
	}
	BN_free(o); BN_clear_free(x); BN_clear_free(y);
	BN_CTX_free(c);
	return e;
}

/* the draws macOS makes to blind, for code outside this file */
int ccec_blinding_draws(ccec_const_cp_t cp, struct ccrng_state *rng, const char *what) { return spend(cp, rng, what); }
