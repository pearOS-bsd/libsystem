/* SPDX-License-Identifier: BSD-2-Clause */
/* The calls on a modulus (cczp) and the big number calls CryptoKit and old programs still use. */
#include <stdio.h>
#include <openssl/bn.h>
#include "ec.h"
#include "pear_cc_pk.h"

size_t cczp_n(const struct cczp *zp) { return zp->n; }
const cc_unit *cczp_prime(const struct cczp *zp) { return zp->ccn; }

cc_unit ccn_sub(cc_size n, cc_unit *r, const cc_unit *s, const cc_unit *t)
{
	cc_unit borrow = 0;
	for (cc_size i = 0; i < n; i++) {
		cc_unit x = s[i], y = t[i];
		r[i] = x - y - borrow;
		borrow = x < y || (x == y && borrow);
	}
	return borrow;
}
void ccn_seti(cc_size n, cc_unit *r, cc_unit v) { r[0] = v; cc_clear((n - 1) * 8, r + 1); }
void ccn_xor(cc_size n, cc_unit *r, const cc_unit *s, const cc_unit *t) { while (n--) r[n] = s[n] ^ t[n]; }
int ccn_cmp(cc_size n, const cc_unit *s, const cc_unit *t) { return ccn_cmpn(n, s, n, t); }
void ccn_print(cc_size n, const cc_unit *s) { while (n--) fprintf(stderr, "%.016llx", (unsigned long long)s[n]); }
void ccn_lprint(cc_size n, const char *label, const cc_unit *s)
{
	fprintf(stderr, "%s { %zu, ", label, n);
	ccn_print(n, s);
	fprintf(stderr, "}\n");
}
size_t ccn_write_uint_padded_ct(cc_size n, const cc_unit *s, size_t out_size, uint8_t *out) { return ccn_write_uint_padded(n, s, out_size, out); }

enum { ADD, SUB, MUL, MOD, INV };
/* the moduli of P-192 and P-521 keep their numbers as they are; the others, and every group order, multiply in Montgomery form */
static int op(const struct cczp *zp, int what, cc_unit *r, const cc_unit *x, const cc_unit *y)
{
	int n = (int)zp->n, bytes = n * 8, ok = 0;
	int mont = zp->bitlen != 192 && zp->bitlen != 521;
	BN_CTX *c = BN_CTX_new();
	BIGNUM *p = BN_lebin2bn((const unsigned char *)zp->ccn, bytes, NULL), *a = BN_lebin2bn((const unsigned char *)x, what == MOD ? 2 * bytes : bytes, NULL),
		*b = y ? BN_lebin2bn((const unsigned char *)y, bytes, NULL) : BN_new(), *o = BN_new();
	switch (what) {
	case ADD: ok = BN_mod_add(o, a, b, p, c); break;
	case SUB: ok = BN_mod_sub(o, a, b, p, c); break;
	case MUL:	/* x * y / R */
		ok = BN_mod_mul(o, a, b, p, c);
		if (ok && mont) { BN_zero(b); ok = BN_set_bit(b, 64 * n) && BN_mod_inverse(b, b, p, c) && BN_mod_mul(o, o, b, p, c); }
		break;
	case MOD: ok = BN_nnmod(o, a, p, c); break;
	case INV:	/* R^2 / x, the inverse in Montgomery form */
		ok = BN_mod_inverse(o, a, p, c) != NULL;
		if (ok && mont) { BN_zero(b); ok = BN_set_bit(b, 128 * n) && BN_mod_mul(o, o, b, p, c); }
		break;
	}
	if (ok) ok = BN_bn2lebinpad(o, (unsigned char *)r, bytes) == bytes;
	BN_clear_free(p); BN_clear_free(a); BN_clear_free(b); BN_clear_free(o);
	BN_CTX_free(c);
	return ok ? 0 : CCERR_PARAMETER;
}
int cczp_add(const struct cczp *zp, cc_unit *r, const cc_unit *x, const cc_unit *y) { return op(zp, ADD, r, x, y); }
int cczp_sub(const struct cczp *zp, cc_unit *r, const cc_unit *x, const cc_unit *y) { return op(zp, SUB, r, x, y); }
int cczp_mul(const struct cczp *zp, cc_unit *r, const cc_unit *x, const cc_unit *y) { return op(zp, MUL, r, x, y); }
int cczp_mod(const struct cczp *zp, cc_unit *r, const cc_unit *x) { return op(zp, MOD, r, x, NULL); }
int cczp_inv(const struct cczp *zp, cc_unit *r, const cc_unit *x) { return op(zp, INV, r, x, NULL); }
