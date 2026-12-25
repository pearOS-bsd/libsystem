/* SPDX-License-Identifier: BSD-2-Clause */
/* SRP-6a: the verifier g^x mod p with x = H(salt || H(user ":" password)) (RFC 5054), as slapd's {SRP} passwords are made. */
#include <openssl/bn.h>
#include "srp.h"

int ccsrp_ctx_init(struct ccsrp_ctx *c, const struct ccdigest_info *di, ccdh_const_gp_t gp)
{
	cc_clear(4 * (ccdh_ccn_size(gp) + di->output_size) + 0x30, c);
	c->di = di;
	c->gp = gp;
	c->rng = ccrng(NULL);
	return 0;
}

int ccsrp_generate_verifier(struct ccsrp_ctx *c, const char *user, size_t pwlen, const void *pw, size_t saltlen, const void *salt, void *v)
{
	const struct ccdigest_info *di = c->di;
	ccdigest_di_decl(di, dc);
	uint8_t inner[64], x[64];
	ccdigest_init(di, dc);
	ccdigest_update(di, dc, strlen(user), user);
	ccdigest_update(di, dc, 1, ":");
	ccdigest_update(di, dc, pwlen, pw);
	ccdigest_final(di, dc, inner);
	ccdigest_init(di, dc);
	ccdigest_update(di, dc, saltlen, salt);
	ccdigest_update(di, dc, di->output_size, inner);
	ccdigest_final(di, dc, x);

	int n = (int)ccdh_ccn_size(c->gp), e = CCERR_PARAMETER;
	BN_CTX *bc = BN_CTX_new();
	BIGNUM *p = BN_lebin2bn((const uint8_t *)dh_p(c->gp), n, NULL), *g = BN_lebin2bn((const uint8_t *)dh_g(c->gp), n, NULL),
	    *bx = BN_bin2bn(x, (int)di->output_size, NULL), *r = BN_new();
	if (bc && p && g && bx && r) {
		BN_set_flags(bx, BN_FLG_CONSTTIME);
		if (BN_mod_exp(r, g, bx, p, bc) && BN_bn2binpad(r, v, n) == n) e = 0;
	}
	BN_free(p); BN_free(g); BN_clear_free(bx); BN_free(r);
	BN_CTX_free(bc);
	cc_clear(sizeof inner, inner);
	cc_clear(sizeof x, x);
	return e;
}
