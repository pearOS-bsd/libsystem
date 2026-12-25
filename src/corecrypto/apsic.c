/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Private set intersection as macOS does it (measured on 26.7.2).  The server has a key k (public K = k G) and gives X = k H(its element).  The
 * client draws r1, r2 and asks with Q = r1 H(its element) + r2 G, keeping E = r1 X + r2 K; the server sees a match when k Q = E, that is, when the
 * elements are equal.  A made-up match is Q = r G, E = r K.  H is RFC 9380 with the tag "<suite name>APSIC<info>".
 */
#include "apsic.h"
#include "ckg.h"

struct cch2c_info;
extern const struct cch2c_info cch2c_p256_sha256_sswu_ro_info, cch2c_p384_sha512_sswu_ro_info, cch2c_p521_sha512_sswu_ro_info;
const char *cch2c_name(const struct cch2c_info *);
int cch2c(const struct cch2c_info *, size_t, const void *, size_t, const void *, ccec_pub_ctx_t);

struct ccapsic_ctx { ccec_const_cp_t cp; struct ccrng_state *rng; const struct cch2c_info *h2c; size_t dst_len; uint8_t dst[160]; cc_unit w[]; };
/* two numbers, then K, then (the server) k */
#define R1(s) ((s)->w)
#define R2(s) ((s)->w + (s)->cp->n)
#define KP(s) ((s)->w + 11 * (s)->cp->n)
#define KK(s) ((s)->w + 14 * (s)->cp->n)

size_t ccapsic_client_state_sizeof(ccec_pub_ctx_t k) { return sizeof(struct ccapsic_ctx) + 14 * 8 * k->cp->n; }
size_t ccapsic_server_state_sizeof(ccec_pub_ctx_t k) { return sizeof(struct ccapsic_ctx) + 15 * 8 * k->cp->n; }

static void set_affine(ccec_pub_ctx_t k)
{
	cc_clear(8 * k->cp->n, ec_z(k));
	ec_z(k)[0] = 1;
}

int ccapsic_client_init(struct ccapsic_ctx *s, ccec_pub_ctx_t pub, struct ccrng_state *rng, size_t len, const void *info)
{
	ccec_const_cp_t cp = pub->cp;
	s->cp = cp;
	s->rng = rng;
	s->h2c = NULL;
	if (len < 1 || len > 128) return CCERR_PARAMETER;
	cc_unit any = 0;
	for (cc_size i = 0; i < cp->n; i++) any |= ec_z(pub)[i];
	if (!any) return CCERR_PARAMETER;
	memcpy(KP(s), pub->ccn, 16 * cp->n);
	int e = ccec_blinding_draws(cp, rng, "qq");
	if (e) return e;
	s->h2c = cp == ccec_cp_256() ? &cch2c_p256_sha256_sswu_ro_info : cp == ccec_cp_384() ? &cch2c_p384_sha512_sswu_ro_info :
	    cp == ccec_cp_521() ? &cch2c_p521_sha512_sswu_ro_info : NULL;
	if (!s->h2c) return CCERR_PARAMETER;
	size_t n = strlen(cch2c_name(s->h2c));
	memcpy(s->dst, cch2c_name(s->h2c), n);
	memcpy(s->dst + n, "APSIC", 5);
	memcpy(s->dst + n + 5, info, len);
	s->dst_len = n + 5 + len;
	return 0;
}

int ccapsic_server_init(struct ccapsic_ctx *s, ccec_full_ctx_t key, struct ccrng_state *rng, size_t len, const void *info)
{
	int e = ccapsic_client_init(s, key, rng, len, info);
	if (!e) memcpy(KK(s), ec_k(key), 8 * s->cp->n);
	return e;
}

int ccapsic_server_encode_element(struct ccapsic_ctx *s, ccec_pub_ctx_t out, size_t len, const void *element)
{
	int e = cch2c(s->h2c, s->dst_len, s->dst, len, element, out);
	if (!e) e = ccec_blinding_draws(s->cp, s->rng, "qb");
	if (!e) e = ccec_point_combine(s->cp, out->ccn, KK(s), out->ccn, NULL);
	if (!e) set_affine(out);
	return e;
}

/* out = a P + b Q */
static int twin(ccec_const_cp_t cp, cc_unit *out, const cc_unit *a, const cc_unit *P, const cc_unit *b, const cc_unit *Q)
{
	cc_unit t[2 * EC_MAX_N];
	int e = ccec_point_combine(cp, t, b, Q, NULL);
	return e ? e : ccec_point_combine(cp, out, a, P, t);
}

int ccapsic_client_check_intersect_response(struct ccapsic_ctx *s, ccec_pub_ctx_t request, ccec_pub_ctx_t expected, size_t len, const void *element,
    ccec_pub_ctx_t encoded)
{
	ccec_const_cp_t cp = s->cp;
	if (encoded->cp != cp || request->cp != cp || expected->cp != cp) return CCERR_PARAMETER;
	int e = ccec_generate_scalar_fips_retry(cp, s->rng, R1(s));
	if (!e) e = ccec_generate_scalar_fips_retry(cp, s->rng, R2(s));
	if (!e) e = cch2c(s->h2c, s->dst_len, s->dst, len, element, request);
	if (e) return e;
	/* the server's element may not be its public key */
	if (!memcmp(encoded->ccn, KP(s), 8 * cp->n)) return CCERR_PARAMETER;
	if ((e = ccec_blinding_draws(cp, s->rng, "qq"))) return e;
	cc_unit H[2 * EC_MAX_N];
	memcpy(H, request->ccn, 16 * cp->n);
	/* the base point, for r2 G */
	cc_unit one[EC_MAX_N] = { 1 }, G[2 * EC_MAX_N];
	if ((e = ccec_point_combine(cp, G, one, NULL, NULL))) return e;
	if ((e = twin(cp, request->ccn, R1(s), H, R2(s), G))) return e;
	if ((e = twin(cp, expected->ccn, R1(s), encoded->ccn, R2(s), KP(s)))) return e;
	set_affine(request);
	set_affine(expected);
	return 0;
}

int ccapsic_client_generate_match_response(struct ccapsic_ctx *s, ccec_pub_ctx_t request, ccec_pub_ctx_t expected)
{
	ccec_const_cp_t cp = s->cp;
	if (request->cp != cp || expected->cp != cp) return CCERR_PARAMETER;
	int e = ccec_generate_scalar_fips_retry(cp, s->rng, R1(s));
	if (!e) e = ccec_blinding_draws(cp, s->rng, "bb");
	if (!e) e = ccec_point_combine(cp, request->ccn, R1(s), NULL, NULL);
	if (!e) e = ccec_point_combine(cp, expected->ccn, R1(s), KP(s), NULL);
	if (e) return e;
	set_affine(request);
	set_affine(expected);
	return 0;
}

int ccapsic_server_determine_intersection(struct ccapsic_ctx *s, bool *match, ccec_pub_ctx_t request, ccec_pub_ctx_t expected)
{
	ccec_const_cp_t cp = s->cp;
	int e = ccec_blinding_draws(cp, s->rng, "qb");
	if (!e) e = ccec_point_combine(cp, request->ccn, KK(s), request->ccn, NULL);
	if (e) return e;
	set_affine(request);
	*match = !memcmp(request->ccn, expected->ccn, 16 * cp->n);
	return 0;
}
