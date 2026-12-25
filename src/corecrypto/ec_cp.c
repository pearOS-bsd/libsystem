/* SPDX-License-Identifier: BSD-2-Clause */
/* The curve parameter blocks of P-192/224/256/384/521, computed from OpenSSL's curve constants into corecrypto's layout. */
#include <pthread.h>
#include <stdarg.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include "rsa.h"

#define WORDS(n) (8 + 7 * (n))
static cc_unit cp192[WORDS(3)], cp224[WORDS(4)], cp256[WORDS(4)], cp384[WORDS(6)], cp521[WORDS(9)];

static void put(cc_unit *out, cc_size n, const BIGNUM *v) { BN_bn2lebinpad(v, (unsigned char *)out, (int)(8 * n)); }

/* a field: n, bitlen, funcs, m[n], -m^-1 mod 2^64, R^2 mod m */
void pear_cc_field(cc_unit *w, cc_size n, const void *bignum_m, void *bn_ctx)
{
	const BIGNUM *m = bignum_m;
	BN_CTX *c = bn_ctx;
	BIGNUM *r2 = BN_new();
	cc_unit inv = 1;
	w[0] = n;
	w[1] = (cc_unit)BN_num_bits(m);
	w[2] = 0;
	put(w + 3, n, m);
	for (int i = 0; i < 6; i++) inv *= 2 - w[3] * inv;
	w[3 + n] = 0 - inv;
	BN_set_bit(r2, (int)(128 * n));
	BN_mod(r2, r2, m, c);
	put(w + 4 + n, n, r2);
	BN_free(r2);
}

static void curve(cc_unit *w, cc_size n, int nid)
{
	EC_GROUP *g = EC_GROUP_new_by_curve_name(nid);
	BN_CTX *c = BN_CTX_new();
	BIGNUM *p = BN_new(), *b = BN_new(), *x = BN_new(), *y = BN_new();
	EC_GROUP_get_curve(g, p, NULL, b, c);
	EC_POINT_get_affine_coordinates(g, EC_GROUP_get0_generator(g), x, y, c);
	pear_cc_field(w, n, p, c);
	if (nid != NID_X9_62_prime192v1 && nid != NID_secp521r1) {	/* macOS keeps b in Montgomery form, except for P-192 and P-521 */
		BN_lshift(b, b, (int)(64 * n));
		BN_mod(b, b, p, c);
	}
	put(w + 4 + 2 * n, n, b);
	put(w + 4 + 3 * n, n, x);
	put(w + 4 + 4 * n, n, y);
	pear_cc_field(w + 4 + 5 * n, n, EC_GROUP_get0_order(g), c);
	BN_free(p); BN_free(b); BN_free(x); BN_free(y);
	BN_CTX_free(c);
	EC_GROUP_free(g);
}

static void build(void)
{
	curve(cp192, 3, NID_X9_62_prime192v1);
	curve(cp224, 4, NID_secp224r1);
	curve(cp256, 4, NID_X9_62_prime256v1);
	curve(cp384, 6, NID_secp384r1);
	curve(cp521, 9, NID_secp521r1);
}

#define CP(bits) \
ccec_const_cp_t ccec_cp_##bits(void) \
{ \
	static pthread_once_t once = PTHREAD_ONCE_INIT; \
	pthread_once(&once, build); \
	return (ccec_const_cp_t)cp##bits; \
}
CP(192) CP(224) CP(256) CP(384) CP(521)

size_t cczp_bitlen(const struct cczp *zp) { return zp->bitlen; }

ccec_const_cp_t ccec_get_cp(size_t bits)
{
	switch (bits) {
	case 192: return ccec_cp_192();
	case 224: return ccec_cp_224();
	case 256: return ccec_cp_256();
	case 384: return ccec_cp_384();
	case 521: return ccec_cp_521();
	}
	return NULL;
}

bool ccec_keysize_is_supported(size_t bits) { return bits == 192 || bits == 224 || bits == 256 || bits == 384 || bits == 521; }

/* the first of the listed curves (a NULL ends the list) whose size is bits */
ccec_const_cp_t ccec_curve_for_length_lookup(size_t bits, ccec_const_cp_t first, ...)
{
	va_list ap;
	ccec_const_cp_t found = NULL;
	va_start(ap, first);
	for (ccec_const_cp_t cp = first; cp && !found; cp = va_arg(ap, ccec_const_cp_t))
		if (cp->bitlen == bits) found = cp;
	va_end(ap);
	return found;
}
