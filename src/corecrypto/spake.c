/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * SPAKE2+ (RFC 9383, and draft-bar-cfrg-spake2plus-02 for the non-RFC parameter sets).  The transcript is the hash of the length-prefixed values:
 * (RFC only: context, idProver, idVerifier, M, N,) X, Y, Z, V, w0.
 */
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include "spake.h"
#include "spake_points.h"

int cchkdf(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, void *);
int cccmac_one_shot_generate(const struct ccmode_cbc *, size_t, const void *, size_t, const void *, size_t, void *);

enum { GENERATED = 1, PROCESSED = 2, BOTH = 3, MACED = 4, VERIFIED = 8, E_STATE = -86, E_MISMATCH = -2 };
enum { W0, W1, PRIVATE = 3, OURS = 4, THEIRS = 6 };	/* the slots of ctx->ccn; L takes W1 and the next one */

#define CP(name, rfc, curve) ccspake_const_cp_t ccspake_cp_##name(void) \
	{ static const struct ccspake_cp p = { rfc, ccec_cp_##curve, m##curve, n##curve }; return &p; }
CP(256, 0, 256) CP(384, 0, 384) CP(521, 0, 521) CP(256_rfc, 1, 256) CP(384_rfc, 1, 384) CP(521_rfc, 1, 521)
#define MAC(name, di, cbc, key, tag) ccspake_const_mac_t ccspake_mac_hkdf_##name(void) \
	{ static const struct ccspake_mac m = { di, cbc, key, tag }; return &m; }
MAC(hmac_sha256, ccsha256_di, NULL, 32, 32)
MAC(hmac_sha512, ccsha512_di, NULL, 64, 64)
MAC(cmac_aes128_sha256, ccsha256_di, ccaes_cbc_encrypt_mode, 16, 16)

static size_t field_bytes(ccspake_const_cp_t p) { return ec_bytes(p->cp()); }
static size_t order_bytes(ccspake_const_cp_t p) { return (cczp_bitlen(ec_zq(p->cp())) + 7) / 8; }
size_t ccspake_sizeof_ctx(ccspake_const_cp_t p) { return 64 * p->cp()->n + 0x150; }
size_t ccspake_sizeof_w(ccspake_const_cp_t p) { return order_bytes(p) + (p->rfc ? 0 : 8); }
size_t ccspake_sizeof_point(ccspake_const_cp_t p) { return 2 * field_bytes(p) + 1; }

/* ---- the curve ---- */
struct curve { EC_GROUP *g; BN_CTX *c; const BIGNUM *q; };
static int curve_open(struct curve *cv, ccspake_const_cp_t p)
{
	size_t bits = p->cp()->bitlen;
	cv->g = EC_GROUP_new_by_curve_name(bits == 256 ? NID_X9_62_prime256v1 : bits == 384 ? NID_secp384r1 : NID_secp521r1);
	cv->c = BN_CTX_new();
	cv->q = cv->g ? EC_GROUP_get0_order(cv->g) : NULL;
	return cv->g && cv->c ? 0 : CCERR_PARAMETER;
}
static void curve_close(struct curve *cv)
{
	ERR_clear_error();
	EC_GROUP_free(cv->g);
	BN_CTX_free(cv->c);
}

/* w = (in mod (q - 1)) + 1, or in mod q and not zero */
static int reduce(struct curve *cv, const void *in, size_t inlen, int extra, BIGNUM *w)
{
	BIGNUM *x = BN_bin2bn(in, (int)inlen, NULL), *m = BN_dup(cv->q);
	int e = CCERR_PARAMETER;
	if (x && m && (!extra || BN_sub_word(m, 1)) && BN_nnmod(w, x, m, cv->c) && (!extra || BN_add_word(w, 1)) && !BN_is_zero(w)) e = 0;
	BN_clear_free(x);
	BN_free(m);
	return e;
}

static int reduce_out(ccspake_const_cp_t p, size_t inlen, const void *in, size_t wlen, void *w, int extra)
{
	size_t n = order_bytes(p);
	if (!p->rfc || wlen != n || inlen < n + 8) return CCERR_PARAMETER;
	if (inlen > 16 * (size_t)p->cp()->n) return CCERR_PARAMETER;
	struct curve cv;
	int e = curve_open(&cv, p);
	BIGNUM *r = BN_new();
	if (!e) e = r ? reduce(&cv, in, inlen, extra, r) : CCERR_PARAMETER;
	if (!e) BN_bn2binpad(r, w, (int)n);
	BN_clear_free(r);
	curve_close(&cv);
	return e;
}
int ccspake_reduce_w(ccspake_const_cp_t p, size_t inlen, const void *in, size_t wlen, void *w) { return reduce_out(p, inlen, in, wlen, w, 1); }
int ccspake_reduce_w_RFC9383(ccspake_const_cp_t p, size_t inlen, const void *in, size_t wlen, void *w) { return reduce_out(p, inlen, in, wlen, w, 0); }

int ccspake_generate_L(ccspake_const_cp_t p, size_t wlen, const void *w1, size_t llen, void *L, struct ccrng_state *rng)
{
	(void)rng;
	if (wlen != ccspake_sizeof_w(p) || llen != ccspake_sizeof_point(p)) return CCERR_PARAMETER;
	struct curve cv;
	int e = curve_open(&cv, p);
	EC_POINT *P = e ? NULL : EC_POINT_new(cv.g);
	BIGNUM *k = BN_bin2bn(w1, (int)wlen, NULL);
	if (!e && !p->rfc && k) e = reduce(&cv, w1, wlen, 1, k);
	if (!e && P && k) {
		BN_set_flags(k, BN_FLG_CONSTTIME);
		if (BN_is_zero(k) || BN_cmp(k, cv.q) >= 0) e = -22;	/* macOS: not a private key */
		else if (!EC_POINT_mul(cv.g, P, k, NULL, NULL, cv.c) || EC_POINT_point2oct(cv.g, P, POINT_CONVERSION_UNCOMPRESSED, L, llen, cv.c) != llen)
			e = CCERR_PARAMETER;
	}
	BN_clear_free(k);
	EC_POINT_free(P);
	curve_close(&cv);
	return e;
}

/* ---- the context's numbers ---- */
#define N(c) ((c)->cp->cp()->n)
#define SLOT(c, i) ((c)->ccn + (i) * N(c))
static BIGNUM *num(const struct ccspake_ctx *c, int slot) { return BN_lebin2bn((const uint8_t *)SLOT(c, slot), (int)(8 * N(c)), NULL); }
static void put(struct ccspake_ctx *c, int slot, const BIGNUM *v) { BN_bn2lebinpad(v, (uint8_t *)SLOT(c, slot), (int)(8 * N(c))); }

static EC_POINT *point_at(struct curve *cv, const uint64_t *xy, size_t n)
{
	EC_POINT *P = EC_POINT_new(cv->g);
	BIGNUM *x = BN_lebin2bn((const uint8_t *)xy, (int)(8 * n), NULL), *y = BN_lebin2bn((const uint8_t *)(xy + n), (int)(8 * n), NULL);
	if (P && x && y && !EC_POINT_set_affine_coordinates(cv->g, P, x, y, cv->c)) EC_POINT_free(P), P = NULL;
	BN_free(x);
	BN_free(y);
	return P;
}
static int store_point(struct curve *cv, struct ccspake_ctx *c, int slot, const EC_POINT *P)
{
	BIGNUM *x = BN_new(), *y = BN_new();
	int e = x && y && EC_POINT_get_affine_coordinates(cv->g, P, x, y, cv->c) ? 0 : CCERR_PARAMETER;
	if (!e) put(c, slot, x), put(c, slot + 1, y);
	BN_free(x);
	BN_free(y);
	return e;
}

/* ---- the transcript ---- */
static void append(struct ccspake_ctx *c, size_t len, const void *data)
{
	uint64_t l = len;
	ccdigest_update(c->mac->di(), (void *)c->digest, sizeof l, &l);
	if (data) ccdigest_update(c->mac->di(), (void *)c->digest, len, data);
}
/* 04 || x || y, the numbers as the context and the parameters hold them */
static void uncompressed(const struct ccspake_ctx *c, const cc_unit *x, const cc_unit *y, uint8_t *out)
{
	size_t p = field_bytes(c->cp);
	out[0] = 4;
	for (size_t i = 0; i < p; i++) {
		out[1 + i] = ((const uint8_t *)x)[p - 1 - i];
		out[1 + p + i] = ((const uint8_t *)y)[p - 1 - i];
	}
}
static void append_xy(struct ccspake_ctx *c, const cc_unit *x, const cc_unit *y)
{
	uint8_t b[2 * EC_MAX_BYTES + 1];
	uncompressed(c, x, y, b);
	append(c, ccspake_sizeof_point(c->cp), b);
}

static int start(struct ccspake_ctx *c, ccspake_const_cp_t p, ccspake_const_mac_t mac, struct ccrng_state *rng, int prover)
{
	cc_clear(ccspake_sizeof_ctx(p), c);
	c->cp = p;
	c->mac = mac;
	c->rng = rng;
	c->prover = (uint8_t)prover;
	return 0;
}

/* w0 and w1 (or L) of a new context: the draft takes each w through the extra bits, RFC 9383 takes it as it is */
static int set_secrets(struct ccspake_ctx *c, size_t wlen, const void *w0, const void *w1, size_t llen, const void *L)
{
	struct curve cv;
	int e = curve_open(&cv, c->cp);
	BIGNUM *w = BN_new();
	const void *in[2] = { w0, w1 };
	for (int i = 0; i < 2 && !e; i++) {
		if (!in[i]) continue;
		if (!c->cp->rfc) e = w ? reduce(&cv, in[i], wlen, 1, w) : CCERR_PARAMETER;
		else if (!BN_bin2bn(in[i], (int)wlen, w) || BN_num_bits(w) > 64 * (int)N(c)) e = CCERR_PARAMETER;
		if (!e) put(c, i, w);
	}
	if (!e && L) {
		EC_POINT *P = EC_POINT_new(cv.g);
		if (llen != ccspake_sizeof_point(c->cp) || !P || *(const uint8_t *)L != 4 || !EC_POINT_oct2point(cv.g, P, L, llen, cv.c)) e = CCERR_PARAMETER;
		else e = store_point(&cv, c, W1, P);
		EC_POINT_free(P);
	}
	BN_clear_free(w);
	curve_close(&cv);
	return e;
}

int ccspake_prover_init(struct ccspake_ctx *c, ccspake_const_cp_t p, ccspake_const_mac_t mac, struct ccrng_state *rng, size_t aadlen, const void *aad,
    size_t wlen, const void *w0, const void *w1)
{
	if (p->rfc || aadlen > sizeof c->aad || wlen != ccspake_sizeof_w(p)) return CCERR_PARAMETER;
	start(c, p, mac, rng, 1);
	c->aadlen = aadlen;
	if (aadlen) memcpy(c->aad, aad, aadlen);
	int e = set_secrets(c, wlen, w0, w1, 0, NULL);
	if (!e) ccdigest_init(mac->di(), (void *)c->digest);
	return e;
}

int ccspake_verifier_init(struct ccspake_ctx *c, ccspake_const_cp_t p, ccspake_const_mac_t mac, struct ccrng_state *rng, size_t aadlen, const void *aad,
    size_t wlen, const void *w0, size_t llen, const void *L)
{
	if (p->rfc || aadlen > sizeof c->aad || wlen != ccspake_sizeof_w(p) || llen != ccspake_sizeof_point(p)) return CCERR_PARAMETER;
	start(c, p, mac, rng, 0);
	c->aadlen = aadlen;
	if (aadlen) memcpy(c->aad, aad, aadlen);
	int e = set_secrets(c, wlen, w0, NULL, llen, L);
	if (!e) ccdigest_init(mac->di(), (void *)c->digest);
	return e;
}

/* RFC 9383's transcript begins with the context, the identities, M and N */
static void begin(struct ccspake_ctx *c, size_t clen, const void *context, size_t idplen, const void *idp, size_t idvlen, const void *idv)
{
	cc_size n = N(c);
	ccdigest_init(c->mac->di(), (void *)c->digest);
	append(c, clen, context);
	append(c, idplen, idp);
	append(c, idvlen, idv);
	append_xy(c, c->cp->m, c->cp->m + n);
	append_xy(c, c->cp->n, c->cp->n + n);
}

int ccspake_prover_initialize(struct ccspake_ctx *c, ccspake_const_cp_t p, ccspake_const_mac_t mac, struct ccrng_state *rng, size_t clen, const void *context,
    size_t idplen, const void *idp, size_t idvlen, const void *idv, size_t wlen, const void *w0, const void *w1)
{
	if (!p->rfc) return idp || idv ? CCERR_PARAMETER : ccspake_prover_init(c, p, mac, rng, clen, context, wlen, w0, w1);
	if (!clen || wlen != ccspake_sizeof_w(p)) return CCERR_PARAMETER;
	start(c, p, mac, rng, 1);
	int e = set_secrets(c, wlen, w0, w1, 0, NULL);
	if (!e) begin(c, clen, context, idplen, idp, idvlen, idv);
	return e;
}

int ccspake_verifier_initialize(struct ccspake_ctx *c, ccspake_const_cp_t p, ccspake_const_mac_t mac, struct ccrng_state *rng, size_t clen, const void *context,
    size_t idplen, const void *idp, size_t idvlen, const void *idv, size_t wlen, const void *w0, size_t llen, const void *L)
{
	if (!p->rfc) return idp || idv ? CCERR_PARAMETER : ccspake_verifier_init(c, p, mac, rng, clen, context, wlen, w0, llen, L);
	if (!clen || llen != ccspake_sizeof_point(p) || wlen != ccspake_sizeof_w(p)) return CCERR_PARAMETER;
	start(c, p, mac, rng, 0);
	int e = set_secrets(c, wlen, w0, NULL, llen, L);
	if (!e) begin(c, clen, context, idplen, idp, idvlen, idv);
	return e;
}

/* our share x G + w0 M (the verifier: y G + w0 N), the private number drawn when first needed */
static int share(struct curve *cv, struct ccspake_ctx *c)
{
	if (ccn_bitlen(N(c), SLOT(c, PRIVATE))) return 0;
	int e = ccec_generate_scalar_fips_retry(c->cp->cp(), c->rng, SLOT(c, PRIVATE));
	if (e) return e;
	BIGNUM *x = num(c, PRIVATE), *w0 = num(c, W0);
	EC_POINT *blind = point_at(cv, c->prover ? c->cp->m : c->cp->n, N(c)), *P = EC_POINT_new(cv->g), *Q = EC_POINT_new(cv->g);
	e = CCERR_PARAMETER;
	if (x && w0 && blind && P && Q) {
		BN_set_flags(x, BN_FLG_CONSTTIME);
		BN_set_flags(w0, BN_FLG_CONSTTIME);
		if (EC_POINT_mul(cv->g, P, x, NULL, NULL, cv->c) && EC_POINT_mul(cv->g, Q, NULL, blind, w0, cv->c) && EC_POINT_add(cv->g, P, P, Q, cv->c))
			e = store_point(cv, c, OURS, P);
	}
	BN_clear_free(x);
	BN_clear_free(w0);
	EC_POINT_free(blind);
	EC_POINT_free(P);
	EC_POINT_free(Q);
	return e;
}

int ccspake_kex_generate(struct ccspake_ctx *c, size_t len, void *out)
{
	if (c->state != 0 && c->state != PROCESSED) return E_STATE;
	if (len != ccspake_sizeof_point(c->cp)) return CCERR_PARAMETER;
	struct curve cv;
	int e = curve_open(&cv, c->cp);
	if (!e) e = share(&cv, c);
	curve_close(&cv);
	if (e) return e;
	uncompressed(c, SLOT(c, OURS), SLOT(c, OURS + 1), out);
	c->state |= GENERATED;
	return 0;
}

int ccspake_kex_process(struct ccspake_ctx *c, size_t len, const void *in)
{
	if (c->state != 0 && c->state != GENERATED) return E_STATE;
	if (len != ccspake_sizeof_point(c->cp)) return CCERR_PARAMETER;
	struct curve cv;
	int e = curve_open(&cv, c->cp);
	EC_POINT *peer = NULL, *blind = NULL, *Y = NULL, *Z = NULL, *V = NULL, *L = NULL;
	BIGNUM *x = NULL, *w0 = NULL, *w1 = NULL;
	if (e) goto out;
	peer = EC_POINT_new(cv.g), Y = EC_POINT_new(cv.g), Z = EC_POINT_new(cv.g), V = EC_POINT_new(cv.g);
	e = CCERR_PARAMETER;
	if (!peer || !Y || !Z || !V || *(const uint8_t *)in != 4 || !EC_POINT_oct2point(cv.g, peer, in, len, cv.c)) goto out;
	if ((e = store_point(&cv, c, THEIRS, peer)) || (e = share(&cv, c))) goto out;
	e = CCERR_PARAMETER;
	if (!memcmp(SLOT(c, OURS), SLOT(c, THEIRS), 16 * N(c))) goto out;
	/* Z = x (Y - w0 N); V = w1 (Y - w0 N), or y L for the verifier */
	x = num(c, PRIVATE), w0 = num(c, W0), w1 = num(c, W1);
	blind = point_at(&cv, c->prover ? c->cp->n : c->cp->m, N(c));
	if (!x || !w0 || !w1 || !blind) goto out;
	BN_set_flags(x, BN_FLG_CONSTTIME);
	BN_set_flags(w0, BN_FLG_CONSTTIME);
	BN_set_flags(w1, BN_FLG_CONSTTIME);
	if (!EC_POINT_mul(cv.g, Y, NULL, blind, w0, cv.c) || !EC_POINT_invert(cv.g, Y, cv.c) || !EC_POINT_add(cv.g, Y, peer, Y, cv.c) ||
	    !EC_POINT_mul(cv.g, Z, NULL, Y, x, cv.c)) goto out;
	if (c->prover) {
		if (!EC_POINT_mul(cv.g, V, NULL, Y, w1, cv.c)) goto out;
	} else {
		if (!(L = point_at(&cv, SLOT(c, W1), N(c))) || !EC_POINT_mul(cv.g, V, NULL, L, x, cv.c)) goto out;
	}
	{
		uint8_t b[2 * EC_MAX_BYTES + 1];
		size_t p = ccspake_sizeof_point(c->cp), q = order_bytes(c->cp);
		int mine = c->prover ? OURS : THEIRS, other = c->prover ? THEIRS : OURS;
		append_xy(c, SLOT(c, mine), SLOT(c, mine + 1));
		append_xy(c, SLOT(c, other), SLOT(c, other + 1));
		const EC_POINT *both[2] = { Z, V };
		for (int i = 0; i < 2; i++) {
			if (EC_POINT_point2oct(cv.g, both[i], POINT_CONVERSION_UNCOMPRESSED, b, p, cv.c) != p) goto out;
			append(c, p, b);
		}
		BN_bn2binpad(w0, b, (int)q);
		append(c, q, b);
		cc_clear(sizeof b, b);
	}
	c->mac->di()->final(c->mac->di(), (void *)c->digest, c->key);
	c->state |= PROCESSED;
	e = 0;
out:
	BN_clear_free(x); BN_clear_free(w0); BN_clear_free(w1);
	EC_POINT_free(peer); EC_POINT_free(blind); EC_POINT_free(Y); EC_POINT_free(Z); EC_POINT_free(V); EC_POINT_free(L);
	curve_close(&cv);
	return e;
}

/* the confirmation of one side: a MAC with that side's key over the share it receives */
static int confirm(struct ccspake_ctx *c, int prover, int slot, size_t taglen, uint8_t *tag)
{
	const struct ccdigest_info *di = c->mac->di();
	int rfc = c->cp->rfc;
	size_t klen = rfc ? di->output_size : di->output_size / 2, mac_key = rfc ? c->mac->key : klen;
	uint8_t info[16 + sizeof c->aad] = "ConfirmationKeys", keys[128], point[2 * EC_MAX_BYTES + 1];
	size_t infolen = 16;
	if (!rfc && c->aadlen) memcpy(info + 16, c->aad, c->aadlen), infolen += c->aadlen;
	int e = cchkdf(di, klen, c->key, 0, NULL, infolen, info, 2 * c->mac->key, keys);
	const uint8_t *key = keys + (rfc ? (prover ? 0 : mac_key) : (prover ? klen : 0));
	uncompressed(c, SLOT(c, slot), SLOT(c, slot + 1), point);
	if (!e && taglen != c->mac->tag) e = CCERR_PARAMETER;
	if (!e) {
		if (c->mac->cbc) e = cccmac_one_shot_generate(c->mac->cbc(), mac_key, key, ccspake_sizeof_point(c->cp), point, taglen, tag);
		else cchmac(di, mac_key, key, ccspake_sizeof_point(c->cp), point, tag);
	}
	cc_clear(sizeof keys, keys);
	return e;
}

static int session_key(struct ccspake_ctx *c, size_t len, void *sk)
{
	const struct ccdigest_info *di = c->mac->di();
	if (!c->cp->rfc) {
		memcpy(sk, c->key + di->output_size / 2, len);
		return 0;
	}
	return cchkdf(di, di->output_size, c->key, 0, NULL, 9, "SharedKey", len, sk);
}
static int session_length(const struct ccspake_ctx *c, size_t len)
{
	return c->cp->rfc ? len != 0 : len == c->mac->di()->output_size / 2;
}

int ccspake_mac_compute(struct ccspake_ctx *c, size_t taglen, void *tag)
{
	if (c->state != BOTH && c->state != (BOTH | VERIFIED)) return E_STATE;
	int e = confirm(c, c->prover, THEIRS, taglen, tag);
	if (!e) c->state |= MACED;
	return e;
}

int ccspake_mac_verify_and_get_session_key(struct ccspake_ctx *c, size_t taglen, const void *tag, size_t sklen, void *sk)
{
	uint8_t want[64];
	if (c->state != BOTH && c->state != (BOTH | MACED)) return E_STATE;
	if (!session_length(c, sklen) || taglen > sizeof want) return CCERR_PARAMETER;
	int e = confirm(c, !c->prover, OURS, taglen, want);
	if (!e && cc_cmp_safe(taglen, want, tag)) e = E_MISMATCH;
	if (!e) e = session_key(c, sklen, sk);
	if (!e) c->state |= VERIFIED;
	cc_clear(sizeof want, want);
	return e;
}

int ccspake_get_session_key(struct ccspake_ctx *c, size_t sklen, void *sk)
{
	if (c->state != BOTH && c->state != (BOTH | MACED)) return E_STATE;
	if (!session_length(c, sklen)) return CCERR_PARAMETER;
	return session_key(c, sklen, sk);
}
