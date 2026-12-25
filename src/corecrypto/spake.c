/* SPDX-License-Identifier: BSD-2-Clause */
/* SPAKE2+ (RFC 9383) P-256: the password's two scalars and the verifier's record L = w1 G, the part Security registers with. */
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include "spake.h"

#define W 32		/* bytes of a scalar */
#define POINT 65

const struct ccspake_cp *ccspake_cp_256_rfc(void)
{
	static const struct ccspake_cp cp = { 1, ccec_cp_256 };
	return &cp;
}
size_t ccspake_sizeof_w(const struct ccspake_cp *cp) { return ec_bytes(cp->cp()); }
size_t ccspake_sizeof_point(const struct ccspake_cp *cp) { return 2 * ec_bytes(cp->cp()) + 1; }

int ccspake_reduce_w_RFC9383(const struct ccspake_cp *cp, size_t inlen, const void *in, size_t wlen, void *w)
{
	(void)cp;
	/* at least 64 bits more than the order, at most twice its words */
	if (wlen != W || inlen < W + 8 || inlen > 2 * W) return CCERR_PARAMETER;
	int e = CCERR_PARAMETER;
	BN_CTX *bc = BN_CTX_new();
	EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
	BIGNUM *x = BN_bin2bn(in, (int)inlen, NULL), *r = BN_new();
	if (bc && g && x && r && BN_nnmod(r, x, EC_GROUP_get0_order(g), bc) && !BN_is_zero(r) && BN_bn2binpad(r, w, W) == W) e = 0;
	BN_clear_free(x); BN_clear_free(r);
	EC_GROUP_free(g);
	BN_CTX_free(bc);
	return e;
}

int ccspake_generate_L(const struct ccspake_cp *cp, size_t wlen, const void *w1, size_t llen, void *L, struct ccrng_state *rng)
{
	(void)cp; (void)rng;
	if (wlen != W || llen != POINT) return CCERR_PARAMETER;
	int e = CCERR_PARAMETER;
	EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
	EC_POINT *P = g ? EC_POINT_new(g) : NULL;
	BIGNUM *k = BN_bin2bn(w1, W, NULL);
	if (P && k) {
		BN_set_flags(k, BN_FLG_CONSTTIME);
		if (BN_is_zero(k) || BN_cmp(k, EC_GROUP_get0_order(g)) >= 0) e = -22;	/* macOS: not a private key */
		else if (EC_POINT_mul(g, P, k, NULL, NULL, NULL) &&
		    EC_POINT_point2oct(g, P, POINT_CONVERSION_UNCOMPRESSED, L, POINT, NULL) == POINT) e = 0;
	}
	ERR_clear_error();
	BN_clear_free(k);
	EC_POINT_free(P);
	EC_GROUP_free(g);
	return e;
}
