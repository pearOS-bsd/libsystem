/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * SAE (IEEE 802.11, WPA3) with the hash-to-element password element, P-256 and P-384.  The order and size of the random draws are macOS
 * 26.7.2's: blinding, then rand and mask (each reduced to [1, r-1]), then blinding.
 */
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include "sae.h"

#define BAD_STATE (-86)
enum { GENERATED = 1, VERIFIED = 2, CONFIRM_SENT = 4, CONFIRM_CHECKED = 8, KEYS = GENERATED | VERIFIED };

int cchkdf_extract(const struct ccdigest_info *, size_t, const void *, size_t, const void *, void *);
int cchkdf_expand(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, void *);

const struct cch2c_info cch2c_p256_sha256_sae_compat_info = { "P256-HKDF-SHA256-SSWU-SAE", ccsha256_di, ccec_cp_256, 48, 10 };
const struct cch2c_info cch2c_p384_sha384_sae_compat_info = { "P384-HKDF-SHA384-SSWU-SAE", ccsha384_di, ccec_cp_384, 72, 12 };

/* the context's numbers, each of the curve's words; a commitment is three of them */
enum { PWE_X, PWE_Y, RAND, OWN, PEER = OWN + 3, NUMBERS = PEER + 3 };
#define AT(c, i) ((uint8_t *)((c)->words + (i) * (c)->cp->n))

size_t ccsae_sizeof_ctx(ccec_const_cp_t cp) { return sizeof(struct ccsae_ctx) + NUMBERS * 8 * cp->n; }
size_t ccsae_sizeof_pt(const struct cch2c_info *h) { return 2 * ec_bytes(h->cp()) + 1; }
size_t ccsae_sizeof_kck_h2c(const struct ccsae_ctx *c) { return c->di->output_size; }
size_t ccsae_sizeof_commitment(const struct ccsae_ctx *c) { return 3 * ec_bytes(c->cp); }
size_t ccsae_sizeof_confirmation(const struct ccsae_ctx *c) { return c->di->output_size; }

static int init(struct ccsae_ctx *c, ccec_const_cp_t cp, struct ccrng_state *rng, const struct ccdigest_info *di)
{
	cc_clear(ccsae_sizeof_ctx(cp), c);
	c->cp = cp;
	c->rng = rng;
	c->di = di;
	return 0;
}
int ccsae_init_p256_sha256(struct ccsae_ctx *c, struct ccrng_state *rng) { return init(c, ccec_cp_256(), rng, ccsha256_di()); }
int ccsae_init_p384_sha384(struct ccsae_ctx *c, struct ccrng_state *rng) { return init(c, ccec_cp_384(), rng, ccsha384_di()); }

struct curve { EC_GROUP *g; BN_CTX *bc; BIGNUM *p, *a, *b; const BIGNUM *r; int len; };

static int curve_open(struct curve *k, ccec_const_cp_t cp)
{
	k->g = EC_GROUP_new_by_curve_name(cp->bitlen == 384 ? NID_secp384r1 : NID_X9_62_prime256v1);
	k->bc = BN_CTX_new();
	k->len = (int)ec_bytes(cp);
	if (!k->g || !k->bc) return 0;
	BN_CTX_start(k->bc);
	k->p = BN_CTX_get(k->bc); k->a = BN_CTX_get(k->bc); k->b = BN_CTX_get(k->bc);
	k->r = EC_GROUP_get0_order(k->g);
	return k->b && EC_GROUP_get_curve(k->g, k->p, k->a, k->b, k->bc);
}
static void curve_close(struct curve *k)
{
	if (k->bc) { BN_CTX_end(k->bc); BN_CTX_free(k->bc); }
	EC_GROUP_free(k->g);
	ERR_clear_error();
}

static int point_from(struct curve *k, EC_POINT *P, const uint8_t *x, const uint8_t *y)
{
	BIGNUM *bx = BN_bin2bn(x, k->len, NULL), *by = BN_bin2bn(y, k->len, NULL);
	int ok = bx && by && EC_POINT_set_affine_coordinates(k->g, P, bx, by, k->bc);
	BN_free(bx); BN_free(by);
	return ok;
}
static int point_to(struct curve *k, const EC_POINT *P, uint8_t *x, uint8_t *y)
{
	uint8_t o[2 * EC_MAX_BYTES + 1];
	size_t n = 2 * k->len + 1;
	if (EC_POINT_point2oct(k->g, P, POINT_CONVERSION_UNCOMPRESSED, o, n, k->bc) != n) return 0;
	memcpy(x, o + 1, k->len);
	if (y) memcpy(y, o + 1 + k->len, k->len);
	return 1;
}

/* simplified SWU (RFC 9380), Z = -z */
static int sswu(struct curve *k, unsigned z, const BIGNUM *u, EC_POINT *P)
{
	BN_CTX *c = k->bc;
	const BIGNUM *p = k->p;
	BN_CTX_start(c);
	BIGNUM *Z = BN_CTX_get(c), *zu = BN_CTX_get(c), *d = BN_CTX_get(c), *x = BN_CTX_get(c), *g = BN_CTX_get(c), *y = BN_CTX_get(c), *e = BN_CTX_get(c), *t = BN_CTX_get(c);
	int ok = 0;
	if (!t || !BN_set_word(Z, z) || !BN_sub(Z, p, Z)) goto out;
	BN_mod_sqr(zu, u, p, c); BN_mod_mul(zu, zu, Z, p, c);				/* Z u^2 */
	BN_mod_sqr(d, zu, p, c); BN_mod_add(d, d, zu, p, c);
	if (BN_is_zero(d)) {								/* x = B / (Z A) */
		BN_mod_mul(t, Z, k->a, p, c);
		if (!BN_mod_inverse(t, t, p, c)) goto out;
		BN_mod_mul(x, k->b, t, p, c);
	} else {									/* x = (-B / A) (1 + 1 / d) */
		if (!BN_mod_inverse(d, d, p, c) || !BN_mod_inverse(t, k->a, p, c)) goto out;
		BN_add_word(d, 1);
		BN_mod_mul(x, k->b, t, p, c); BN_mod_sub(x, p, x, p, c); BN_mod_mul(x, x, d, p, c);
	}
	BN_copy(e, p); BN_add_word(e, 1); BN_rshift(e, e, 2);
	for (int i = 0; i < 2; i++) {
		BN_mod_sqr(g, x, p, c); BN_mod_add(g, g, k->a, p, c); BN_mod_mul(g, g, x, p, c); BN_mod_add(g, g, k->b, p, c);
		BN_mod_exp(y, g, e, p, c);
		BN_mod_sqr(t, y, p, c);
		if (!BN_cmp(t, g)) break;
		BN_mod_mul(x, x, zu, p, c);
	}
	if (BN_is_odd(u) != BN_is_odd(y) && !BN_is_zero(y)) BN_sub(y, p, y);
	ok = EC_POINT_set_affine_coordinates(k->g, P, x, y, c);
out:
	BN_CTX_end(c);
	return ok;
}

int ccsae_generate_h2c_pt(const struct cch2c_info *h, const void *ssid, size_t ssid_len, const void *pwd, size_t pwd_len, const void *id, size_t id_len, uint8_t *pt)
{
	static const char *const label[] = { "SAE Hash to Element u1 P1", "SAE Hash to Element u2 P2" };
	if (pwd_len > 64 || id_len > 64) return CCERR_PARAMETER;
	const struct ccdigest_info *di = h->di();
	uint8_t msg[128], seed[64], v[96];
	if (pwd_len) memcpy(msg, pwd, pwd_len);
	if (id_len) memcpy(msg + pwd_len, id, id_len);
	int e = cchkdf_extract(di, ssid_len, ssid, pwd_len + id_len, msg, seed);
	struct curve k;
	if (!e && curve_open(&k, h->cp())) {
		EC_POINT *P = EC_POINT_new(k.g), *Q = EC_POINT_new(k.g);
		BIGNUM *u = BN_new();
		e = CCERR_PARAMETER;
		int i = 0;
		for (; P && Q && u && i < 2; i++) {
			if (cchkdf_expand(di, di->output_size, seed, strlen(label[i]), label[i], h->len, v) || !BN_bin2bn(v, (int)h->len, u) ||
			    !BN_nnmod(u, u, k.p, k.bc) || !sswu(&k, h->z, u, i ? Q : P)) break;
		}
		if (i == 2 && EC_POINT_add(k.g, P, P, Q, k.bc) && point_to(&k, P, pt + 1, pt + 1 + k.len)) { pt[0] = 4; e = 0; }
		BN_clear_free(u);
		EC_POINT_free(P); EC_POINT_free(Q);
		curve_close(&k);
	} else if (!e) e = CCERR_PARAMETER;
	cc_clear(sizeof msg, msg);
	cc_clear(sizeof seed, seed);
	cc_clear(sizeof v, v);
	return e;
}

/* n random bytes as a number (least significant first) in [1, r-1] */
static int draw(struct ccsae_ctx *c, struct curve *k, BIGNUM *out)
{
	uint8_t b[EC_MAX_BYTES];
	int e = c->rng->generate(c->rng, k->len, b);
	BIGNUM *m = BN_dup(k->r);
	if (!e && !(m && BN_sub_word(m, 1) && BN_lebin2bn(b, k->len, out) && BN_nnmod(out, out, m, k->bc) && BN_add_word(out, 1))) e = CCERR_PARAMETER;
	BN_free(m);
	cc_clear(sizeof b, b);
	return e;
}
static int blind(struct ccsae_ctx *c)
{
	uint8_t b[8];
	return c->rng->generate(c->rng, sizeof b, b);
}

int ccsae_generate_h2c_commit(struct ccsae_ctx *c, const void *A, size_t alen, const void *B, size_t blen, const uint8_t *pt, size_t pt_len, uint8_t *commitment)
{
	if (c->state) return BAD_STATE;
	if (alen > 16 || blen > 16) return CCERR_PARAMETER;
	struct curve k;
	if (!curve_open(&k, c->cp)) { curve_close(&k); return CCERR_PARAMETER; }
	/* val = H(0..0, larger address || smaller address) mod (r - 1) + 1 */
	uint8_t both[32], zero[64] = { 0 }, h[64];
	int m = memcmp(A, B, alen < blen ? alen : blen), first = m > 0 || (!m && alen > blen);
	memcpy(both, first ? A : B, first ? alen : blen);
	memcpy(both + (first ? alen : blen), first ? B : A, first ? blen : alen);
	EC_POINT *PT = EC_POINT_new(k.g), *P = EC_POINT_new(k.g), *E = EC_POINT_new(k.g);
	BIGNUM *val = BN_new(), *rnd = BN_new(), *mask = BN_new(), *s = BN_new(), *r1 = BN_dup(k.r);
	int e = CCERR_PARAMETER;
	if (!PT || !P || !E || !val || !rnd || !mask || !s || !r1) goto out;
	if (pt_len != (size_t)(2 * k.len + 1) || pt[0] != 4 || !point_from(&k, PT, pt + 1, pt + 1 + k.len)) goto out;
	cchmac(c->di, c->di->output_size, zero, alen + blen, both, h);
	if (!BN_bin2bn(h, (int)c->di->output_size, val) || !BN_sub_word(r1, 1) || !BN_nnmod(val, val, r1, k.bc) || !BN_add_word(val, 1)) goto out;
	uint8_t dummy[EC_MAX_BYTES];
	if ((e = c->rng->generate(c->rng, k.len, dummy)) || (e = blind(c))) goto out;
	e = CCERR_PARAMETER;
	if (!EC_POINT_mul(k.g, P, NULL, PT, val, k.bc) || !point_to(&k, P, AT(c, PWE_X), AT(c, PWE_Y))) goto out;
	do {
		if ((e = draw(c, &k, rnd)) || (e = draw(c, &k, mask))) goto out;
		e = CCERR_PARAMETER;
		if (!BN_mod_add(s, rnd, mask, k.r, k.bc)) goto out;
	} while (BN_is_zero(s) || BN_is_one(s));
	if ((e = blind(c))) goto out;
	e = CCERR_PARAMETER;
	/* element = -(mask PWE) */
	if (!EC_POINT_mul(k.g, E, NULL, P, mask, k.bc) || !EC_POINT_invert(k.g, E, k.bc) || !point_to(&k, E, AT(c, OWN + 1), AT(c, OWN + 2))) goto out;
	if (BN_bn2binpad(s, AT(c, OWN), k.len) != k.len || BN_bn2binpad(rnd, AT(c, RAND), k.len) != k.len) goto out;
	for (int i = 0; i < 3; i++) memcpy(commitment + i * k.len, AT(c, OWN + i), k.len);
	c->state = GENERATED;
	e = 0;
out:
	BN_clear_free(val); BN_clear_free(rnd); BN_clear_free(mask); BN_free(s); BN_free(r1);
	EC_POINT_free(PT); EC_POINT_free(P); EC_POINT_free(E);
	curve_close(&k);
	return e;
}

/* keyseed = H(0..0, k); KCK || PMK = KDF(keyseed, "SAE KCK and PMK", sum of the scalars); PMKID = the sum's first 16 bytes */
static void keys(struct ccsae_ctx *c, size_t len, const uint8_t *shared, const uint8_t *sum)
{
	static const char label[] = "SAE KCK and PMK";
	const struct ccdigest_info *di = c->di;
	size_t hl = di->output_size, total = hl + 32;
	uint8_t zero[64] = { 0 }, seed[64], in[2 + 15 + EC_MAX_BYTES + 2], out[64], all[128];
	cchmac(di, hl, zero, len, shared, seed);
	memcpy(in + 2, label, 15);
	memcpy(in + 17, sum, len);
	in[17 + len] = (total * 8) & 255;
	in[18 + len] = (total * 8) >> 8;
	for (size_t i = 1, done = 0; done < total; i++, done += hl) {
		in[0] = i & 255;
		in[1] = 0;
		cchmac(di, hl, seed, 19 + len, in, out);
		memcpy(all + done, out, total - done < hl ? total - done : hl);
	}
	memcpy(c->kck, all, hl);
	memcpy(c->pmk, all + hl, 32);
	memcpy(c->pmkid, sum, 16);
	cc_clear(sizeof seed, seed);
	cc_clear(sizeof out, out);
	cc_clear(sizeof all, all);
}

int ccsae_verify_commitment(struct ccsae_ctx *c, const uint8_t *peer)
{
	if (c->state != GENERATED) return BAD_STATE;
	struct curve k;
	if (!curve_open(&k, c->cp)) { curve_close(&k); return CCERR_PARAMETER; }
	EC_POINT *PWE = EC_POINT_new(k.g), *E = EC_POINT_new(k.g), *K = EC_POINT_new(k.g);
	BIGNUM *s = BN_bin2bn(peer, k.len, NULL), *own = BN_bin2bn(AT(c, OWN), k.len, NULL), *rnd = BN_bin2bn(AT(c, RAND), k.len, NULL), *sum = BN_new();
	uint8_t shared[EC_MAX_BYTES], total[EC_MAX_BYTES];
	int e = CCERR_PARAMETER;
	if (!PWE || !E || !K || !s || !own || !rnd || !sum) goto out;
	if (BN_is_zero(s) || BN_is_one(s) || BN_cmp(s, k.r) >= 0) { e = -1; goto out; }	/* macOS's answer */
	/* a reflection of our own values */
	for (int i = 0; i < 3; i++)
		if (!memcmp(peer + i * k.len, AT(c, OWN + i), k.len)) goto out;
	/* the same draws as macOS: two points made projective, two blinded multiplications */
	uint8_t dummy[EC_MAX_BYTES];
	if ((e = c->rng->generate(c->rng, k.len, dummy))) goto out;
	e = CCERR_PARAMETER;
	if (!point_from(&k, E, peer + k.len, peer + 2 * k.len) || !point_from(&k, PWE, AT(c, PWE_X), AT(c, PWE_Y))) goto out;
	if ((e = c->rng->generate(c->rng, k.len, dummy)) || (e = blind(c)) || (e = blind(c))) goto out;
	e = CCERR_PARAMETER;
	/* k = x(rand (peer scalar PWE + peer element)) */
	if (!EC_POINT_mul(k.g, K, NULL, PWE, s, k.bc) || !EC_POINT_add(k.g, K, K, E, k.bc) || !EC_POINT_mul(k.g, K, NULL, K, rnd, k.bc) ||
	    !point_to(&k, K, shared, NULL)) goto out;
	if (!BN_mod_add(sum, own, s, k.r, k.bc) || BN_bn2binpad(sum, total, k.len) != k.len) goto out;
	keys(c, k.len, shared, total);
	for (int i = 0; i < 3; i++) memcpy(AT(c, PEER + i), peer + i * k.len, k.len);
	c->state |= VERIFIED;
	e = 0;
out:
	cc_clear(sizeof shared, shared);
	BN_free(s); BN_free(own); BN_clear_free(rnd); BN_free(sum);
	EC_POINT_free(PWE); EC_POINT_free(E); EC_POINT_free(K);
	curve_close(&k);
	return e;
}

/* H(KCK, send-confirm || one side's commitment || the other's) */
static void confirm(struct ccsae_ctx *c, const void *send_confirm, int first, int second, uint8_t *out)
{
	size_t len = ec_bytes(c->cp), n = 2;
	uint8_t in[2 + 6 * EC_MAX_BYTES];
	memcpy(in, send_confirm, 2);
	for (int i = 0; i < 3; i++, n += len) memcpy(in + n, AT(c, first + i), len);
	for (int i = 0; i < 3; i++, n += len) memcpy(in + n, AT(c, second + i), len);
	cchmac(c->di, c->di->output_size, c->kck, n, in, out);
}

int ccsae_generate_confirmation(struct ccsae_ctx *c, const void *send_confirm, uint8_t *out)
{
	if ((c->state & KEYS) != KEYS) return BAD_STATE;
	confirm(c, send_confirm, OWN, PEER, out);
	c->state |= CONFIRM_SENT;
	return 0;
}

int ccsae_verify_confirmation(struct ccsae_ctx *c, const void *send_confirm, const uint8_t *in)
{
	if ((c->state & KEYS) != KEYS || c->state & CONFIRM_CHECKED) return BAD_STATE;
	uint8_t want[64];
	confirm(c, send_confirm, PEER, OWN, want);
	c->state |= CONFIRM_CHECKED;
	return cc_cmp_safe(c->di->output_size, want, in);
}

int ccsae_get_keys(const struct ccsae_ctx *c, void *kck, void *pmk, void *pmkid)
{
	if ((c->state & KEYS) != KEYS) return BAD_STATE;
	memcpy(kck, c->kck, c->di->output_size);
	memcpy(pmk, c->pmk, 32);
	memcpy(pmkid, c->pmkid, 16);
	return 0;
}
