/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Collaborative key generation as macOS does it (measured on 26.7.2).  The contributor commits to a random s; the owner answers with a public key
 * S; the contributor reveals s.  The key made is S + s G, with the private part known only to the owner.
 *  version 1: share = S || owner's nonce, opening = s || contributor's nonce, secret = X9.63 KDF(x of the key, contributor's nonce || owner's)
 *  version 2: share = S || K, opening = s || R, secret = X9.63 KDF(x of the key, the point shared by K and R)
 */
#include "ckg.h"

#define BAD_STATE (-86)
#define OPEN_FAILED (-2)
int ccansikdf_x963(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, void *);

static size_t qbytes(ccec_const_cp_t cp) { return (ec_zq(cp)->bitlen + 7) / 8; }
static size_t point_len(ccec_const_cp_t cp) { return 2 * ec_bytes(cp) + 1; }
#define up8(x) (((x) + 7) & ~(size_t)7)
#define AT(c, words) ((uint8_t *)((c)->w + (words)))

static void put_point(ccec_const_cp_t cp, const cc_unit *p, uint8_t *out)
{
	out[0] = 4;
	ccn_write_uint_padded(cp->n, p, ec_bytes(cp), out + 1);
	ccn_write_uint_padded(cp->n, p + cp->n, ec_bytes(cp), out + 1 + ec_bytes(cp));
}
/* the affine words of an 04 x y point of the curve */
static int get_point(ccec_const_cp_t cp, const uint8_t *in, cc_unit *p)
{
	uint64_t key[2 + 3 * EC_MAX_N] = { 0 };
	ccec_pub_ctx_t k = (ccec_pub_ctx_t)key;
	if (in[0] != 4 || ccec_import_pub(cp, point_len(cp), in, k)) return CCERR_PARAMETER;
	memcpy(p, k->ccn, 16 * cp->n);
	return 0;
}

/* a key pair made as ccec_generate_key_fips_ws makes it */
static int new_pair(ccec_const_cp_t cp, struct ccrng_state *rng, cc_unit *k, cc_unit *pub)
{
	int e = ccec_blinding_draws(cp, rng, "q");
	if (!e) e = ccec_generate_scalar_fips_retry(cp, rng, k);
	if (!e) e = ccec_point_combine(cp, pub, k, NULL, NULL);
	return e ? e : ccec_blinding_draws(cp, rng, "qbqqqb");
}

/* the contributor's P = S + s G */
static int derive_contributor(struct ccckg_ctx *c, const uint8_t *S, ccec_pub_ctx_t P, struct ccrng_state *rng)
{
	cc_unit s[2 * EC_MAX_N];
	int e = get_point(c->cp, S, s);
	if (!e) e = ccec_blinding_draws(c->cp, rng, "qqb");
	return e ? e : ccec_point_combine(c->cp, P->ccn, c->w, NULL, s);
}
/* the owner's P: r + its own number, and that times G */
static int derive_owner(struct ccckg_ctx *c, const uint8_t *opening, ccec_full_ctx_t P, struct ccrng_state *rng)
{
	ccec_const_cp_t cp = c->cp;
	int e = ccn_read_uint(cp->n, ec_k(P), qbytes(cp), opening);
	if (!e) e = ccec_scalar_add(cp, ec_k(P), ec_k(P), c->w);
	if (!e) e = ccec_blinding_draws(cp, rng, "qb");
	return e ? e : ccec_point_combine(cp, P->ccn, ec_k(P), NULL, NULL);
}

static int secret_v1(struct ccckg_ctx *c, const cc_unit *P, const uint8_t *contributor, const uint8_t *owner, size_t sk_len, uint8_t *sk)
{
	size_t os = c->di->output_size, pb = ec_bytes(c->cp);
	uint8_t z[EC_MAX_BYTES], info[128];
	ccn_write_uint_padded(c->cp->n, P, pb, z);
	memcpy(info, contributor, os);
	memcpy(info + os, owner, os);
	int e = ccansikdf_x963(c->di, pb, z, 2 * os, info, sk_len, sk);
	cc_clear(sizeof z, z);
	return e;
}

ccec_const_cp_t ccckg_ctx_cp(const struct ccckg_ctx *c) { return c->cp; }
const struct ccdigest_info *ccckg_ctx_di(const struct ccckg_ctx *c) { return c->di; }
size_t ccckg_sizeof_ctx(ccec_const_cp_t cp, const struct ccdigest_info *di) { return 0x28 + 8 * cp->n + ((2 * di->output_size + 14) & ~(size_t)15); }
size_t ccckg_sizeof_commitment(ccec_const_cp_t cp, const struct ccdigest_info *di) { (void)cp; return di->output_size; }
size_t ccckg_sizeof_share(ccec_const_cp_t cp, const struct ccdigest_info *di) { return point_len(cp) + di->output_size; }
size_t ccckg_sizeof_opening(ccec_const_cp_t cp, const struct ccdigest_info *di) { return qbytes(cp) + di->output_size; }

int ccckg_init(struct ccckg_ctx *c, ccec_const_cp_t cp, const struct ccdigest_info *di, struct ccrng_state *rng)
{
	cc_clear(ccckg_sizeof_ctx(cp, di), c);
	c->version = 1;
	c->cp = cp;
	c->di = di;
	c->rng = rng;
	return 0;
}

/* H(s in bytes || the rest of what the opening will show) */
static void commit_to(const struct ccckg_ctx *c, const uint8_t *rest, size_t len, uint8_t *out)
{
	uint8_t s[EC_MAX_BYTES];
	size_t qb = qbytes(c->cp);
	const struct ccdigest_info *di = c->di;
	ccdigest_di_decl(di, d);
	ccn_write_uint_padded(c->cp->n, c->w, qb, s);
	ccdigest_init(di, d);
	ccdigest_update(di, d, qb, s);
	ccdigest_update(di, d, len, rest);
	ccdigest_final(di, d, out);
	cc_clear(sizeof s, s);
}

int ccckg_contributor_commit(struct ccckg_ctx *c, size_t len, uint8_t *commitment)
{
	if (c->state != 0) return BAD_STATE;
	size_t os = c->di->output_size;
	if (len != os) return CCERR_PARAMETER;
	uint8_t *nonce = AT(c, c->cp->n);
	int e = ccec_generate_scalar_fips_retry(c->cp, c->rng, c->w);
	if (!e) e = c->rng->generate(c->rng, os, nonce);
	if (e) return e;
	commit_to(c, nonce, os, commitment);
	c->state = 1;
	return 0;
}

int ccckg_owner_generate_share(struct ccckg_ctx *c, size_t clen, const uint8_t *commitment, size_t slen, uint8_t *share)
{
	if (c->state != 0) return BAD_STATE;
	ccec_const_cp_t cp = c->cp;
	size_t os = c->di->output_size;
	if (clen != os || slen != ccckg_sizeof_share(cp, c->di)) return CCERR_PARAMETER;
	uint8_t *nonce = AT(c, cp->n), *kept = nonce + up8(os);
	cc_unit pub[2 * EC_MAX_N];
	memcpy(kept, commitment, os);
	int e = new_pair(cp, c->rng, c->w, pub);
	if (!e) e = c->rng->generate(c->rng, os, nonce);
	if (e) return e;
	put_point(cp, pub, share);
	memcpy(share + point_len(cp), nonce, os);
	c->state = 2;
	return 0;
}

int ccckg_contributor_finish(struct ccckg_ctx *c, size_t slen, const uint8_t *share, size_t olen, uint8_t *opening, ccec_pub_ctx_t P, size_t sk_len, uint8_t *sk)
{
	if (c->state != 1) return BAD_STATE;
	ccec_const_cp_t cp = c->cp;
	size_t os = c->di->output_size, qb = qbytes(cp);
	if (P->cp != cp || slen != ccckg_sizeof_share(cp, c->di) || olen != qb + os || share[0] != 4) return CCERR_PARAMETER;
	uint8_t *nonce = AT(c, cp->n);
	int e = derive_contributor(c, share, P, c->rng);
	if (!e) e = secret_v1(c, P->ccn, nonce, share + point_len(cp), sk_len, sk);
	if (e) return e;
	ccn_write_uint_padded(cp->n, c->w, qb, opening);
	memcpy(opening + qb, nonce, os);
	c->state = 3;
	return 0;
}

static int opens(const struct ccckg_ctx *c, const uint8_t *opening, size_t len, const uint8_t *kept)
{
	uint8_t h[64];
	ccdigest(c->di, len, opening, h);
	return !cc_cmp_safe(c->di->output_size, h, kept);
}

int ccckg_owner_finish(struct ccckg_ctx *c, size_t olen, const uint8_t *opening, ccec_full_ctx_t P, size_t sk_len, uint8_t *sk)
{
	if (c->state != 2) return BAD_STATE;
	ccec_const_cp_t cp = c->cp;
	size_t os = c->di->output_size, qb = qbytes(cp);
	if (P->cp != cp || olen != qb + os) return CCERR_PARAMETER;
	uint8_t *nonce = AT(c, cp->n), *kept = nonce + up8(os);
	if (!opens(c, opening, olen, kept)) return OPEN_FAILED;
	int e = derive_owner(c, opening, P, c->rng);
	if (!e) e = secret_v1(c, P->ccn, opening + qb, nonce, sk_len, sk);
	if (!e) c->state = 3;
	return e;
}

/* ---- version 2 ---- */
const struct ccckg2_params *ccckg2_params_p224_sha256_v2(void)
{
	static const struct ccckg2_params p = { 2, ccec_cp_224, ccsha256_di };
	return &p;
}
ccec_const_cp_t ccckg2_ctx_cp(const struct ccckg_ctx *c) { return c->cp; }
const struct ccdigest_info *ccckg2_ctx_di(const struct ccckg_ctx *c) { return c->di; }
size_t ccckg2_sizeof_commitment(const struct ccckg2_params *p) { return p->di()->output_size; }
size_t ccckg2_sizeof_share(const struct ccckg2_params *p) { return 2 * point_len(p->cp()); }
size_t ccckg2_sizeof_opening(const struct ccckg2_params *p) { return qbytes(p->cp()) + point_len(p->cp()); }
size_t ccckg2_sizeof_ctx(const struct ccckg2_params *p)
{
	ccec_const_cp_t cp = p->cp();
	size_t a = up8(p->di()->output_size), b = point_len(cp);
	return 0x28 + 16 * cp->n + (a > b ? a : b);
}
int ccckg2_init(struct ccckg_ctx *c, const struct ccckg2_params *p)
{
	if (p->version != 2) return CCERR_PARAMETER;
	cc_clear(ccckg2_sizeof_ctx(p), c);
	c->version = 2;
	c->cp = p->cp();
	c->di = p->di();
	return 0;
}

/* X9.63 KDF(x of the made key, the point k Q) */
static int secret_v2(struct ccckg_ctx *c, const uint8_t *Q, const cc_unit *P, size_t sk_len, uint8_t *sk, struct ccrng_state *rng)
{
	ccec_const_cp_t cp = c->cp;
	cc_unit q[2 * EC_MAX_N], t[2 * EC_MAX_N];
	uint8_t z[EC_MAX_BYTES], info[2 * EC_MAX_BYTES + 1];
	int e = get_point(cp, Q, q);
	if (!e) e = ccec_blinding_draws(cp, rng, "qb");
	if (!e) e = ccec_point_combine(cp, t, c->w + cp->n, q, NULL);
	if (e) return e;
	ccn_write_uint_padded(cp->n, P, ec_bytes(cp), z);
	put_point(cp, t, info);
	e = ccansikdf_x963(c->di, ec_bytes(cp), z, point_len(cp), info, sk_len, sk);
	cc_clear(sizeof z, z);
	cc_clear(sizeof info, info);
	return e;
}

/* contributor: s, k, then R = k G in bytes; owner: its two numbers, then the commitment */
int ccckg2_contributor_commit(struct ccckg_ctx *c, size_t len, uint8_t *commitment, struct ccrng_state *rng)
{
	if (c->state != 0) return BAD_STATE;
	if (c->version != 2 || len != c->di->output_size) return CCERR_PARAMETER;
	ccec_const_cp_t cp = c->cp;
	cc_unit pub[2 * EC_MAX_N];
	uint8_t *R = AT(c, 2 * cp->n);
	int e = ccec_generate_scalar_fips_retry(cp, rng, c->w);
	if (!e) e = new_pair(cp, rng, c->w + cp->n, pub);
	if (e) return e;
	put_point(cp, pub, R);
	commit_to(c, R, point_len(cp), commitment);
	c->state = 1;
	return 0;
}

int ccckg2_owner_generate_share(struct ccckg_ctx *c, size_t clen, const uint8_t *commitment, size_t slen, uint8_t *share, struct ccrng_state *rng)
{
	if (c->state != 0) return BAD_STATE;
	ccec_const_cp_t cp = c->cp;
	if (c->version != 2 || clen != c->di->output_size || slen != 2 * point_len(cp)) return CCERR_PARAMETER;
	cc_unit pub[2 * EC_MAX_N], pub2[2 * EC_MAX_N];
	memcpy(AT(c, 2 * cp->n), commitment, clen);
	int e = new_pair(cp, rng, c->w, pub);
	if (!e) e = new_pair(cp, rng, c->w + cp->n, pub2);
	if (e) return e;
	put_point(cp, pub, share);
	put_point(cp, pub2, share + point_len(cp));
	c->state = 2;
	return 0;
}

int ccckg2_contributor_finish(struct ccckg_ctx *c, size_t slen, const uint8_t *share, size_t olen, uint8_t *opening, ccec_pub_ctx_t P, size_t sk_len, uint8_t *sk,
    struct ccrng_state *rng)
{
	if (c->state != 1) return BAD_STATE;
	ccec_const_cp_t cp = c->cp;
	size_t qb = qbytes(cp), pl = point_len(cp);
	if (c->version != 2 || P->cp != cp || slen != 2 * pl || olen != qb + pl) return CCERR_PARAMETER;
	int e = derive_contributor(c, share, P, rng);
	if (!e) e = secret_v2(c, share + pl, P->ccn, sk_len, sk, rng);
	if (e) return e;
	ccn_write_uint_padded(cp->n, c->w, qb, opening);
	memcpy(opening + qb, AT(c, 2 * cp->n), pl);
	c->state = 3;
	return 0;
}

int ccckg2_owner_finish(struct ccckg_ctx *c, size_t olen, const uint8_t *opening, ccec_full_ctx_t P, size_t sk_len, uint8_t *sk, struct ccrng_state *rng)
{
	if (c->state != 2) return BAD_STATE;
	ccec_const_cp_t cp = c->cp;
	size_t qb = qbytes(cp);
	if (c->version != 2 || P->cp != cp || olen != qb + point_len(cp)) return CCERR_PARAMETER;
	if (!opens(c, opening, olen, AT(c, 2 * cp->n))) return OPEN_FAILED;
	int e = derive_owner(c, opening, P, rng);
	if (!e) e = secret_v2(c, opening + qb, P->ccn, sk_len, sk, rng);
	if (!e) c->state = 3;
	return e;
}
