/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Hashing to the NIST curves as macOS 26.7.2 has it: the "SSWU-RO" suites of the early drafts of RFC 9380, where the message becomes field
 * elements with HKDF (salt = the domain tag, IKM = message || 0, info = "H2C" || counter || 1), and the simplified SWU map.  OpenSSL numbers;
 * the choices of the map are not constant time.
 */
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include "ec.h"

int cchkdf_extract(const struct ccdigest_info *, size_t, const void *, size_t, const void *, void *);
int cchkdf_expand(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, void *);

struct cch2c_info {
	const char *name;
	uint32_t l, z;		/* bytes of a field element before reduction, and -Z */
	ccec_const_cp_t (*cp)(void);
	const struct ccdigest_info *(*di)(void);
};
/* data symbols, as macOS */
#define INFO(s, name, l, z, cp, di) const struct cch2c_info s = { name, l, z, cp, di };
INFO(cch2c_p256_sha256_sswu_ro_info, "P256-SHA256-SSWU-RO-", 48, 10, ccec_cp_256, ccsha256_di)
INFO(cch2c_p384_sha512_sswu_ro_info, "P384-SHA512-SSWU-RO-", 72, 12, ccec_cp_384, ccsha512_di)
INFO(cch2c_p521_sha512_sswu_ro_info, "P521-SHA512-SSWU-RO-", 96, 4, ccec_cp_521, ccsha512_di)

const char *cch2c_name(const struct cch2c_info *i) { return i->name; }

struct h2c { BN_CTX *bn; EC_GROUP *g; BIGNUM *p, *a, *b; size_t bytes; cc_size n; };

static void h2c_free(struct h2c *h)
{
	if (h->bn) { BN_CTX_end(h->bn); BN_CTX_free(h->bn); }
	EC_GROUP_free(h->g);
}
static int h2c_init(struct h2c *h, const struct cch2c_info *i)
{
	ccec_const_cp_t cp = i->cp();
	h->n = cp->n;
	h->bytes = ec_bytes(cp);
	h->g = EC_GROUP_new_by_curve_name(cp->bitlen == 256 ? NID_X9_62_prime256v1 : cp->bitlen == 384 ? NID_secp384r1 : NID_secp521r1);
	h->bn = BN_CTX_new();
	if (!h->g || !h->bn) return 0;
	BN_CTX_start(h->bn);
	h->p = BN_CTX_get(h->bn); h->a = BN_CTX_get(h->bn); h->b = BN_CTX_get(h->bn);
	return h->b && EC_GROUP_get_curve(h->g, h->p, h->a, h->b, h->bn);
}

#define MUL(r, x, y) BN_mod_mul(r, x, y, h->p, h->bn)
#define ADD(r, x, y) BN_mod_add(r, x, y, h->p, h->bn)

/* u (already reduced) to a point (x, y) */
static int sswu(struct h2c *h, const struct cch2c_info *i, const BIGNUM *u, BIGNUM *x, BIGNUM *y)
{
	BN_CTX_start(h->bn);
	BIGNUM *z = BN_CTX_get(h->bn), *zu2 = BN_CTX_get(h->bn), *t = BN_CTX_get(h->bn), *d = BN_CTX_get(h->bn), *gx = BN_CTX_get(h->bn), *e = BN_CTX_get(h->bn);
	int ok = 0;
	if (!e) goto out;
	BN_set_word(t, i->z);
	BN_sub(z, h->p, t);
	MUL(zu2, u, u); MUL(zu2, zu2, z);
	MUL(t, zu2, zu2); ADD(t, t, zu2);	/* Z^2 u^4 + Z u^2 */
	if (BN_is_zero(t)) {
		MUL(d, z, h->a);
		if (!BN_mod_inverse(d, d, h->p, h->bn)) goto out;
		MUL(x, h->b, d);
	} else {
		if (!BN_mod_inverse(d, t, h->p, h->bn) || !ADD(d, d, BN_value_one()) || !BN_mod_inverse(e, h->a, h->p, h->bn)) goto out;
		MUL(x, h->b, e); MUL(x, x, d);
		if (!BN_is_zero(x)) BN_sub(x, h->p, x);
	}
	for (int k = 0; k < 2; k++) {
		MUL(gx, x, x); ADD(gx, gx, h->a); MUL(gx, gx, x); ADD(gx, gx, h->b);
		/* p = 3 mod 4 for the first two curves; 2^521-1 too */
		BN_copy(e, h->p); BN_add_word(e, 1); BN_rshift(e, e, 2);
		if (!BN_mod_exp(y, gx, e, h->p, h->bn)) goto out;
		MUL(t, y, y);
		if (!BN_cmp(t, gx)) break;
		MUL(x, x, zu2);
	}
	if (BN_is_odd(u) != BN_is_odd(y) && !BN_is_zero(y)) BN_sub(y, h->p, y);
	ok = 1;
out:
	BN_CTX_end(h->bn);
	return ok;
}

static void words(cc_unit *r, cc_size n, const BIGNUM *x) { BN_bn2lebinpad(x, (uint8_t *)r, (int)(n * sizeof(cc_unit))); }

int map_to_curve_sswu(const struct cch2c_info *i, const cc_unit *u, ccec_pub_ctx_t q)
{
	struct h2c H = { 0 }, *h = &H;
	int e = CCERR_PARAMETER;
	if (!h2c_init(h, i)) goto out;
	BIGNUM *v = BN_CTX_get(h->bn), *x = BN_CTX_get(h->bn), *y = BN_CTX_get(h->bn);
	if (!y || !BN_lebin2bn((const uint8_t *)u, (int)(h->n * sizeof(cc_unit)), v) || !BN_nnmod(v, v, h->p, h->bn) || !sswu(h, i, v, x, y)) goto out;
	q->cp = i->cp();
	words(ec_x(q), h->n, x);
	words(ec_y(q), h->n, y);
	memset(ec_z(q), 0, h->n * sizeof(cc_unit));
	ec_z(q)[0] = 1;
	e = 0;
out:
	h2c_free(h);
	return e;
}

int cch2c(const struct cch2c_info *i, size_t dstlen, const void *dst, size_t len, const void *data, ccec_pub_ctx_t pub)
{
	if (!dstlen) return CCERR_PARAMETER;
	if (len > 0xff) return -7;
	struct h2c H = { 0 }, *h = &H;
	const struct ccdigest_info *di = i->di();
	uint8_t ikm[0x100] = { 0 }, prk[64], okm[96], info[5] = { 'H', '2', 'C', 0, 1 };
	int e = CCERR_PARAMETER;
	if (!h2c_init(h, i)) goto out;
	BIGNUM *u = BN_CTX_get(h->bn);
	EC_POINT *p[2] = { EC_POINT_new(h->g), EC_POINT_new(h->g) };
	BIGNUM *x = BN_CTX_get(h->bn), *y = BN_CTX_get(h->bn);
	if (!y || !p[0] || !p[1]) goto done;
	if (len) memcpy(ikm, data, len);
	if (cchkdf_extract(di, dstlen, dst, len + 1, ikm, prk)) goto done;
	for (int k = 0; k < 2; k++) {
		info[3] = (uint8_t)k;
		if (cchkdf_expand(di, di->output_size, prk, sizeof info, info, i->l, okm)) goto done;
		if (!BN_bin2bn(okm, (int)i->l, u) || !BN_nnmod(u, u, h->p, h->bn) || !sswu(h, i, u, x, y) || !EC_POINT_set_affine_coordinates(h->g, p[k], x, y, h->bn)) goto done;
	}
	if (!EC_POINT_add(h->g, p[0], p[0], p[1], h->bn) || !EC_POINT_get_affine_coordinates(h->g, p[0], x, y, h->bn)) goto done;
	pub->cp = i->cp();
	words(ec_x(pub), h->n, x);
	words(ec_y(pub), h->n, y);
	memset(ec_z(pub), 0, h->n * sizeof(cc_unit));
	ec_z(pub)[0] = 1;
	e = 0;
done:
	EC_POINT_free(p[0]);
	EC_POINT_free(p[1]);
out:
	cc_clear(sizeof ikm, ikm);
	cc_clear(sizeof prk, prk);
	cc_clear(sizeof okm, okm);
	h2c_free(h);
	return e;
}
