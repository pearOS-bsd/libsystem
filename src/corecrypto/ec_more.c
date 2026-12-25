/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The rest of the elliptic curve calls: ECDSA over messages and over r and s, points (affine {x, y}, projective {x, y, z} in Jacobian form),
 * components, raw import, DER, key diversification.  Call shapes and answers as macOS 26.7.2 has them.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include "ec.h"

void ccn_print(cc_size, const cc_unit *);
void ccdigest(const struct ccdigest_info *, size_t, const void *, void *);

const uint8_t CCEC_FAULT_CANARY[16] = { 0xce, 0x3c, 0xed, 0x46, 0x6b, 0x11, 0xbf, 0x08, 0x13, 0xa0, 0xd4, 0xbf, 0x89, 0x60, 0xeb, 0x56 };

/* ---- a curve with OpenSSL's numbers ---- */
struct curve { EC_GROUP *g; BN_CTX *c; ccec_const_cp_t cp; cc_size n; const BIGNUM *q; };

static void open_curve(struct curve *v, ccec_const_cp_t cp)
{
	int nid = cp->bitlen == 192 ? NID_X9_62_prime192v1 : cp->bitlen == 224 ? NID_secp224r1 : cp->bitlen == 256 ? NID_X9_62_prime256v1 :
		cp->bitlen == 384 ? NID_secp384r1 : NID_secp521r1;
	v->g = EC_GROUP_new_by_curve_name(nid);
	v->c = BN_CTX_new();
	v->cp = cp;
	v->n = cp->n;
	v->q = EC_GROUP_get0_order(v->g);
}
static void close_curve(struct curve *v) { EC_GROUP_free(v->g); BN_CTX_free(v->c); }
static BIGNUM *num(const cc_unit *w, cc_size n) { return BN_lebin2bn((const unsigned char *)w, (int)(8 * n), NULL); }
static void words(const BIGNUM *a, cc_unit *w, cc_size n) { BN_bn2lebinpad(a, (unsigned char *)w, (int)(8 * n)); }

/* from affine {x, y} or Jacobian {x, y, z}; NULL if it is not on the curve */
static EC_POINT *point(struct curve *v, const cc_unit *p, int projective)
{
	cc_size n = v->n;
	BIGNUM *x = num(p, n), *y = num(p + n, n), *z = projective ? num(p + 2 * n, n) : NULL;
	EC_POINT *pt = EC_POINT_new(v->g);
	int ok = 1;
	if (z && BN_is_zero(z))
		ok = EC_POINT_set_to_infinity(v->g, pt);
	else {
		if (z && !BN_is_one(z)) {
			const BIGNUM *m = EC_GROUP_get0_field(v->g);
			BIGNUM *i = BN_mod_inverse(NULL, z, m, v->c), *i2 = BN_new();
			ok = i && BN_mod_sqr(i2, i, m, v->c) && BN_mod_mul(x, x, i2, m, v->c) && BN_mod_mul(i2, i2, i, m, v->c) && BN_mod_mul(y, y, i2, m, v->c);
			BN_free(i); BN_free(i2);
		}
		ok = ok && EC_POINT_set_affine_coordinates(v->g, pt, x, y, v->c);
	}
	BN_free(x); BN_free(y); BN_free(z);
	if (!ok) { EC_POINT_free(pt); return NULL; }
	return pt;
}
/* into {x, y} or {x, y, 1}; 0 unless it is the point at infinity */
static int store(struct curve *v, const EC_POINT *pt, cc_unit *p, int projective)
{
	cc_size n = v->n;
	BIGNUM *x = BN_new(), *y = BN_new();
	int ok = !EC_POINT_is_at_infinity(v->g, pt) && EC_POINT_get_affine_coordinates(v->g, pt, x, y, v->c);
	memset(p, 0, 8 * n * (projective ? 3 : 2));
	if (ok) {
		words(x, p, n);
		words(y, p + n, n);
		if (projective) p[2 * n] = 1;
	}
	BN_free(x); BN_free(y);
	return ok ? 0 : CCERR_PARAMETER;
}

/* ---- ECDSA over messages, and with r and s apart ---- */
int ccec_sign_composite(ccec_full_ctx_t key, size_t dlen, const uint8_t *digest, uint8_t *r, uint8_t *s, struct ccrng_state *rng)
{
	int b = (int)((ec_zq(key->cp)->bitlen + 7) / 8), e = CCERR_INTERNAL;
	struct curve v;
	open_curve(&v, key->cp);
	EC_KEY *k = EC_KEY_new();
	BIGNUM *d = num(ec_k(key), v.n);
	ECDSA_SIG *sg = EC_KEY_set_group(k, v.g) && EC_KEY_set_private_key(k, d) ? ECDSA_do_sign(digest, (int)dlen, k) : NULL;
	(void)rng;
	if (sg && BN_bn2binpad(ECDSA_SIG_get0_r(sg), r, b) == b && BN_bn2binpad(ECDSA_SIG_get0_s(sg), s, b) == b) e = 0;
	ECDSA_SIG_free(sg);
	BN_clear_free(d);
	EC_KEY_free(k);
	close_curve(&v);
	return e;
}
int ccec_sign_composite_hedged(ccec_full_ctx_t key, size_t dlen, const uint8_t *digest, uint8_t *r, uint8_t *s, struct ccrng_state *rng)
{ return ccec_sign_composite(key, dlen, digest, r, s, rng); }
int ccec_sign_msg(ccec_full_ctx_t key, const struct ccdigest_info *di, size_t len, const void *msg, size_t *siglen, uint8_t *sig, struct ccrng_state *rng)
{
	uint8_t md[64];
	ccdigest(di, len, msg, md);
	return ccec_sign(key, di->output_size, md, siglen, sig, rng);
}
int ccec_sign_composite_msg(ccec_full_ctx_t key, const struct ccdigest_info *di, size_t len, const void *msg, uint8_t *r, uint8_t *s, struct ccrng_state *rng)
{
	uint8_t md[64];
	ccdigest(di, len, msg, md);
	return ccec_sign_composite(key, di->output_size, md, r, s, rng);
}

/* the answer is 0 or an error; a good signature also gives the canary */
static int verified(int e, bool valid, uint8_t *canary)
{
	if (!e && !valid) e = -146;
	if (!e && canary) memcpy(canary, CCEC_FAULT_CANARY, 16);
	return e;
}
int ccec_verify_digest(ccec_pub_ctx_t key, size_t dlen, const uint8_t *digest, size_t siglen, const uint8_t *sig, uint8_t *canary)
{
	bool valid = false;
	int e = ccec_verify(key, dlen, digest, siglen, sig, &valid);
	return verified(e, valid, canary);
}
int ccec_verify_msg(ccec_pub_ctx_t key, const struct ccdigest_info *di, size_t len, const void *msg, size_t siglen, const uint8_t *sig, uint8_t *canary)
{
	uint8_t md[64];
	ccdigest(di, len, msg, md);
	return ccec_verify_digest(key, di->output_size, md, siglen, sig, canary);
}
int ccec_verify_composite_digest(ccec_pub_ctx_t key, size_t dlen, const uint8_t *digest, const uint8_t *r, const uint8_t *s, uint8_t *canary)
{
	bool valid = false;
	int e = ccec_verify_composite(key, dlen, digest, r, s, &valid);
	return verified(e, valid, canary);
}
int ccec_verify_composite_msg(ccec_pub_ctx_t key, const struct ccdigest_info *di, size_t len, const void *msg, const uint8_t *r, const uint8_t *s, uint8_t *canary)
{
	uint8_t md[64];
	ccdigest(di, len, msg, md);
	return ccec_verify_composite_digest(key, di->output_size, md, r, s, canary);
}
size_t ccec_signature_r_s_size(ccec_pub_ctx_t key) { return ec_bytes(key->cp); }
int ccec_extract_rs(ccec_pub_ctx_t key, size_t siglen, const uint8_t *sig, uint8_t *r, uint8_t *s)
{
	int b = (int)((ec_zq(key->cp)->bitlen + 7) / 8), e = CCERR_PARAMETER;
	const unsigned char *p = sig;
	ECDSA_SIG *sg = d2i_ECDSA_SIG(NULL, &p, (long)siglen);
	if (sg && p == sig + siglen && BN_bn2binpad(ECDSA_SIG_get0_r(sg), r, b) == b && BN_bn2binpad(ECDSA_SIG_get0_s(sg), s, b) == b) e = 0;
	ECDSA_SIG_free(sg);
	return e;
}

/* ---- points ---- */
int ccec_projectify(ccec_const_cp_t cp, cc_unit *r, const cc_unit *a, struct ccrng_state *rng)
{
	(void)rng;
	memmove(r, a, 16 * cp->n);
	memset(r + 2 * cp->n, 0, 8 * cp->n);
	r[2 * cp->n] = 1;
	return 0;
}
int ccec_affinify(ccec_const_cp_t cp, cc_unit *r, const cc_unit *p)
{
	struct curve v;
	open_curve(&v, cp);
	EC_POINT *pt = point(&v, p, 1);
	int e = pt ? store(&v, pt, r, 0) : CCERR_PARAMETER;
	EC_POINT_free(pt);
	close_curve(&v);
	return e;
}
static int add(ccec_const_cp_t cp, cc_unit *r, const cc_unit *a, const cc_unit *b, int subtract)
{
	struct curve v;
	open_curve(&v, cp);
	EC_POINT *x = point(&v, a, 1), *y = point(&v, b, 1), *o = EC_POINT_new(v.g);
	if (x && y && (!subtract || EC_POINT_invert(v.g, y, v.c)) && EC_POINT_add(v.g, o, x, y, v.c)) store(&v, o, r, 1);
	EC_POINT_free(x); EC_POINT_free(y); EC_POINT_free(o);
	close_curve(&v);
	return 0;
}
int ccec_full_add(ccec_const_cp_t cp, cc_unit *r, const cc_unit *a, const cc_unit *b) { return add(cp, r, a, b, 0); }
int ccec_full_sub(ccec_const_cp_t cp, cc_unit *r, const cc_unit *a, const cc_unit *b) { return add(cp, r, a, b, 1); }

enum { POINT_X963 = 1, POINT_HYBRID = 2, POINT_COMPRESSED = 3, POINT_COMPACT = 4 };
size_t ccec_export_affine_point_size(ccec_const_cp_t cp, int format)
{
	size_t b = ec_bytes(cp);
	return format == POINT_X963 || format == POINT_HYBRID ? 2 * b + 1 : format == POINT_COMPRESSED ? b + 1 : format == POINT_COMPACT ? b : 0;
}
int ccec_export_affine_point(ccec_const_cp_t cp, int format, const cc_unit *p, size_t *len, uint8_t *out)
{
	size_t b = ec_bytes(cp), need = ccec_export_affine_point_size(cp, format);
	if (!need) return CCERR_PARAMETER;
	if (*len < need) return -163;
	uint8_t *x = out + (format != POINT_COMPACT);
	ccn_write_uint_padded(cp->n, p, b, x);
	if (format <= POINT_HYBRID) { out[0] = format == POINT_HYBRID ? 6 | (p[cp->n] & 1) : 4; ccn_write_uint_padded(cp->n, p + cp->n, b, out + 1 + b); }
	if (format == POINT_COMPRESSED) out[0] = 2 | (p[cp->n] & 1);
	*len = need;
	return 0;
}
int ccec_import_affine_point(ccec_const_cp_t cp, int format, size_t len, const uint8_t *in, cc_unit *p)
{
	uint64_t key[4 + 4 * EC_MAX_N];
	ccec_pub_ctx_t k = (ccec_pub_ctx_t)key;
	int e = format == POINT_X963 || format == POINT_HYBRID ? ccec_import_pub(cp, len, in, k) : format == POINT_COMPRESSED ? ccec_compressed_x962_import_pub(cp, len, in, k) :
		format == POINT_COMPACT ? ccec_compact_import_pub(cp, len, in, k) : CCERR_PARAMETER;
	if (!e) memcpy(p, ec_x(k), 16 * cp->n);
	return e;
}
int ccec_compact_export_pub(void *out, ccec_pub_ctx_t key)
{
	size_t len = ec_bytes(key->cp);
	return ccec_export_affine_point(key->cp, POINT_COMPACT, ec_x(key), &len, out);
}
static bool z_is_one(ccec_pub_ctx_t key)
{
	for (cc_size i = 0; i < key->cp->n; i++) if (ec_z(key)[i] != !i) return false;
	return true;
}
/* whether y is the smaller of the two roots */
bool ccec_is_compactable_pub(ccec_pub_ctx_t key)
{
	cc_size n = key->cp->n;
	if (!z_is_one(key)) return false;
	BIGNUM *p = num(cczp_prime_words(key->cp), n), *y = num(ec_y(key), n), *m = BN_new();
	BN_sub(m, p, y);
	bool r = BN_cmp(y, m) <= 0;
	BN_free(p); BN_free(y); BN_free(m);
	return r;
}
bool ccec_validate_pub(ccec_pub_ctx_t key)
{
	struct curve v;
	open_curve(&v, key->cp);
	EC_POINT *pt = point(&v, ec_x(key), 1);
	bool r = pt && !EC_POINT_is_at_infinity(v.g, pt);
	EC_POINT_free(pt);
	close_curve(&v);
	return r;
}
bool ccec_pairwise_consistency_check(ccec_full_ctx_t key, struct ccrng_state *rng)
{
	uint8_t md[32] = { 1, 2, 3 }, sig[200];
	size_t len = sizeof sig;
	bool valid = false;
	return !ccec_sign(key, sizeof md, md, &len, sig, rng) && !ccec_verify(key, sizeof md, md, len, sig, &valid) && valid;
}

/* ---- keys from and to numbers ---- */
int ccec_raw_import_pub(ccec_const_cp_t cp, size_t len, const uint8_t *in, ccec_pub_ctx_t key)
{
	size_t b = ec_bytes(cp);
	if (len != 2 * b) return -1;
	key->cp = cp;
	int e = ccn_read_uint(cp->n, ec_x(key), b, in);
	if (!e) e = ccn_read_uint(cp->n, ec_y(key), b, in + b);
	if (!e) { memset(ec_z(key), 0, 8 * cp->n); ec_z(key)[0] = 1; }
	return e;
}
/* the private number alone: the public point is left as ones */
int ccec_raw_import_priv_only(ccec_const_cp_t cp, size_t len, const uint8_t *in, ccec_full_ctx_t key)
{
	if (len != (ec_zq(cp)->bitlen + 7) / 8) return -1;
	key->cp = cp;
	memset(ec_x(key), 0xff, 16 * cp->n);
	return ccn_read_uint(cp->n, ec_k(key), len, in);
}
int ccec_get_pubkey_components(ccec_pub_ctx_t key, size_t *bits, uint8_t *x, size_t *xlen, uint8_t *y, size_t *ylen)
{
	cc_size n = key->cp->n;
	size_t l = ccn_write_uint_size(n, ec_x(key));
	if (l > *xlen) return -1;
	*xlen = l;
	ccn_write_uint(n, ec_x(key), l, x);
	l = ccn_write_uint_size(n, ec_y(key));
	if (l > *ylen) return -1;
	*ylen = l;
	ccn_write_uint(n, ec_y(key), l, y);
	*bits = key->cp->bitlen;
	return 0;
}
int ccec_get_fullkey_components(ccec_full_ctx_t key, size_t *bits, uint8_t *x, size_t *xlen, uint8_t *y, size_t *ylen, uint8_t *k, size_t *klen)
{
	if (ccec_get_pubkey_components(key, bits, x, xlen, y, ylen)) return -1;
	size_t l = ccn_write_uint_size(key->cp->n, ec_k(key));
	if (l > *klen) return -1;
	*klen = l;
	ccn_write_uint(key->cp->n, ec_k(key), l, k);
	return 0;
}
size_t ccec_diversify_min_entropy_len(ccec_const_cp_t cp) { return (ec_zq(cp)->bitlen + 7) / 8 + 8; }

static void print_point(const char *label, ccec_pub_ctx_t key)
{
	const cc_unit *p[3] = { ec_x(key), ec_y(key), ec_z(key) };
	const char *name[3] = { " { x -> ", ", y -> ", ", z -> " };
	fprintf(stderr, "%s", label);
	for (int i = 0; i < 3; i++) { fprintf(stderr, "%s", name[i]); ccn_print(key->cp->n, p[i]); }
	fprintf(stderr, "}\n");
}
void ccec_print_public_key(const char *label, ccec_pub_ctx_t key)
{
	fprintf(stderr, "public key ");
	print_point(label, key);
}
void ccec_print_full_key(const char *label, ccec_full_ctx_t key)
{
	fprintf(stderr, "full key %s { \n", label);
	print_point("pubkey:", key);
	fprintf(stderr, "priv: {");
	ccn_print(key->cp->n, ec_k(key));
	fprintf(stderr, "}\n");
}

/* ---- DER ---- */
typedef struct { const uint8_t *oid; } oid_t_;
size_t ccder_encode_eckey_size(size_t, oid_t_, size_t);
uint8_t *ccder_encode_eckey(size_t, const uint8_t *, oid_t_, size_t, const uint8_t *, uint8_t *, uint8_t *);
size_t ccder_sizeof_raw_octet_string(size_t), ccder_sizeof(ccder_tag, size_t);
uint8_t *ccder_encode_raw_octet_string(size_t, const uint8_t *, const uint8_t *, uint8_t *), *ccder_encode_constructed_tl(ccder_tag, const uint8_t *, const uint8_t *, uint8_t *);
const uint8_t *ccder_decode_constructed_tl(ccder_tag, const uint8_t **, const uint8_t *, const uint8_t *), *ccder_decode_tl(ccder_tag, size_t *, const uint8_t *, const uint8_t *);
#define DER_SEQ ((ccder_tag)0x20 << 56 | 16)

static size_t order_bytes(ccec_const_cp_t cp) { return (ec_zq(cp)->bitlen + 7) / 8; }
size_t ccec_der_export_priv_size(ccec_full_ctx_t key, oid_t_ oid, int with_pub)
{
	return ccder_encode_eckey_size(order_bytes(key->cp), oid, with_pub ? 2 * ec_bytes(key->cp) + 1 : 0);
}
int ccec_der_export_priv(ccec_full_ctx_t key, oid_t_ oid, int with_pub, size_t len, uint8_t *out)
{
	size_t kl = order_bytes(key->cp), pl = with_pub ? 2 * ec_bytes(key->cp) + 1 : 0;
	uint8_t k[EC_MAX_BYTES], pub[1 + 2 * EC_MAX_BYTES];
	ccn_write_uint_padded(key->cp->n, ec_k(key), kl, k);
	if (with_pub) ccec_export_pub(key, pub);
	int e = ccder_encode_eckey(kl, k, oid, pl, pub, out, out + len) == out ? 0 : -1;
	cc_clear(sizeof k, k);
	return e;
}

/* a diversified public key: SEQUENCE { OCTET STRING generator, OCTET STRING key }, each as X9.63, or compact with flag 4 */
size_t ccec_der_export_diversified_pub_size(ccec_pub_ctx_t a, ccec_pub_ctx_t b, uint32_t flags)
{
	size_t la = flags & 4 ? ec_bytes(a->cp) : 2 * ec_bytes(a->cp) + 1, lb = flags & 4 ? ec_bytes(b->cp) : 2 * ec_bytes(b->cp) + 1;
	return ccder_sizeof(DER_SEQ, ccder_sizeof_raw_octet_string(la) + ccder_sizeof_raw_octet_string(lb));
}
uint8_t *ccec_der_export_diversified_pub(ccec_pub_ctx_t a, ccec_pub_ctx_t b, uint32_t flags, size_t len, uint8_t *out)
{
	uint8_t pa[1 + 2 * EC_MAX_BYTES], pb[1 + 2 * EC_MAX_BYTES], *end = out + len, *p;
	size_t l = flags & 4 ? ec_bytes(a->cp) : 2 * ec_bytes(a->cp) + 1;
	if (flags & 4) { ccec_compact_export_pub(pa, a); ccec_compact_export_pub(pb, b); }
	else { ccec_export_pub(a, pa); ccec_export_pub(b, pb); }
	p = ccder_encode_raw_octet_string(l, pb, out, end);
	p = ccder_encode_raw_octet_string(l, pa, out, p);
	p = ccder_encode_constructed_tl(DER_SEQ, end, out, p);
	return p;
}
int ccec_der_import_diversified_pub(ccec_const_cp_t cp, size_t len, const uint8_t *in, uint32_t *flags, ccec_pub_ctx_t a, ccec_pub_ctx_t b)
{
	const uint8_t *end = in + len, *body_end = end;
	size_t la = 0, lb = 0;
	const uint8_t *p = ccder_decode_constructed_tl(DER_SEQ, &body_end, in, end);
	const uint8_t *pa = ccder_decode_tl(4, &la, p, body_end);
	const uint8_t *pb = ccder_decode_tl(4, &lb, pa ? pa + la : NULL, body_end);
	if (!pa || !pb || pb + lb != body_end) return CCERR_PARAMETER;
	int compact = !ccec_compact_import_pub(cp, la, pa, a), e;
	if (compact) e = ccec_compact_import_pub(cp, lb, pb, b);
	else { e = ccec_import_pub(cp, la, pa, a); if (!e) e = ccec_import_pub(cp, lb, pb, b); }
	if (!e && flags) *flags = compact ? 4 : 0;
	return e;
}

/* ---- diversification: scalars from the caller's bytes (FIPS 186-4 B.4.1) ---- */
static int scalar(struct curve *v, size_t len, const uint8_t *entropy, BIGNUM *u)
{
	if (len < ccec_diversify_min_entropy_len(v->cp)) return -20;
	BIGNUM *m = BN_dup(v->q);
	int ok = BN_sub_word(m, 1) && BN_bin2bn(entropy, (int)len, u) && BN_mod(u, u, m, v->c) && BN_add_word(u, 1);
	BN_free(m);
	return ok ? 0 : CCERR_INTERNAL;
}
static void key_of(struct curve *v, const EC_POINT *pt, ccec_pub_ctx_t out)
{
	out->cp = v->cp;
	store(v, pt, ec_x(out), 1);
}
/* the generator and the key times the same scalar */
int ccec_diversify_pub(ccec_const_cp_t cp, ccec_pub_ctx_t pub, size_t len, const uint8_t *entropy, struct ccrng_state *rng, ccec_pub_ctx_t gen, ccec_pub_ctx_t out)
{
	struct curve v;
	open_curve(&v, cp);
	BIGNUM *u = BN_new();
	EC_POINT *p = point(&v, ec_x(pub), 1), *o = EC_POINT_new(v.g);
	(void)rng;
	int e = p ? scalar(&v, len, entropy, u) : CCERR_PARAMETER;
	if (!e && EC_POINT_mul(v.g, o, u, NULL, NULL, v.c)) key_of(&v, o, gen);
	if (!e && EC_POINT_mul(v.g, o, NULL, p, u, v.c)) key_of(&v, o, out);
	EC_POINT_free(p); EC_POINT_free(o);
	BN_clear_free(u);
	close_curve(&v);
	return e;
}
/* u P + v G, u and v from the two halves of the bytes */
static int twin(struct curve *v, size_t len, const uint8_t *entropy, BIGNUM *u, BIGNUM *w)
{
	int e = scalar(v, len / 2, entropy, u);
	return e ? e : scalar(v, len / 2, entropy + len / 2, w);
}
int ccec_diversify_pub_twin(ccec_const_cp_t cp, ccec_pub_ctx_t pub, size_t len, const uint8_t *entropy, struct ccrng_state *rng, ccec_pub_ctx_t out)
{
	struct curve v;
	open_curve(&v, cp);
	BIGNUM *u = BN_new(), *w = BN_new();
	EC_POINT *p = point(&v, ec_x(pub), 1), *o = EC_POINT_new(v.g);
	(void)rng;
	int e = p ? twin(&v, len, entropy, u, w) : CCERR_PARAMETER;
	if (!e && EC_POINT_mul(v.g, o, w, p, u, v.c)) key_of(&v, o, out);
	EC_POINT_free(p); EC_POINT_free(o);
	BN_clear_free(u); BN_clear_free(w);
	close_curve(&v);
	return e;
}
int ccec_diversify_priv_twin(ccec_const_cp_t cp, const cc_unit *d, size_t len, const uint8_t *entropy, struct ccrng_state *rng, ccec_full_ctx_t out)
{
	struct curve v;
	open_curve(&v, cp);
	BIGNUM *u = BN_new(), *w = BN_new(), *k = num(d, cp->n);
	EC_POINT *o = EC_POINT_new(v.g);
	(void)rng;
	int e = twin(&v, len, entropy, u, w);	/* the private number is given as its words */
	if (!e && BN_mod_mul(k, k, u, v.q, v.c) && BN_mod_add(k, k, w, v.q, v.c) && EC_POINT_mul(v.g, o, k, NULL, NULL, v.c)) {
		key_of(&v, o, out);
		words(k, ec_k(out), cp->n);
	}
	EC_POINT_free(o);
	BN_clear_free(u); BN_clear_free(w); BN_clear_free(k);
	close_curve(&v);
	return e;
}
