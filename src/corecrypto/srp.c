/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * SRP-6a (RFC 2945, 5054) with corecrypto's options.  x = H(salt || H(user ":" password)), k = H(N, PAD(g)), u = H(PAD(A), PAD(B)),
 * M = H(H(N) ^ H(g) || H(user) || salt || A || B || K), HAMK = H(A || M || K).
 */
#include <openssl/bn.h>
#include <stdlib.h>
#include "srp.h"

int ccmgf(const struct ccdigest_info *, size_t, void *, size_t, const void *);

#define N(c) ((c)->gp->n)
#define BYTES(c) (8 * (size_t)N(c))
#define SLOT(c, i) ((c)->ccn + (i) * N(c))
#define KEY(c) ((uint8_t *)SLOT(c, 4))

static size_t key_len(const struct ccdigest_info *di, uint32_t kdf)
{
	return kdf == 1 || kdf == 2 ? 2 * di->output_size : kdf ? 0 : di->output_size;
}
size_t ccsrp_sizeof_session_key(const struct ccdigest_info *di, uint32_t option) { return key_len(di, option & 7); }
size_t ccsrp_get_session_key_length(const struct ccsrp_ctx *c) { return key_len(c->di, SRP_KDF(c->flags)); }
static uint8_t *m_of(struct ccsrp_ctx *c) { return KEY(c) + ccsrp_get_session_key_length(c); }
static uint8_t *hamk_of(struct ccsrp_ctx *c) { return m_of(c) + c->di->output_size; }

int ccsrp_ctx_init_with_size_option(struct ccsrp_ctx *c, size_t size, const struct ccdigest_info *di, ccdh_const_gp_t gp, uint32_t option, struct ccrng_state *rng)
{
	cc_clear(size, c);
	c->di = di;
	c->gp = gp;
	c->rng = rng;
	c->flags = (uint32_t)(uint16_t)option << 3;
	return 0;
}
int ccsrp_ctx_init_option(struct ccsrp_ctx *c, const struct ccdigest_info *di, ccdh_const_gp_t gp, uint32_t option, struct ccrng_state *rng)
{
	return ccsrp_ctx_init_with_size_option(c, 4 * (ccdh_ccn_size(gp) + di->output_size) + 0x30, di, gp, option, rng);
}
int ccsrp_ctx_init(struct ccsrp_ctx *c, const struct ccdigest_info *di, ccdh_const_gp_t gp) { return ccsrp_ctx_init_option(c, di, gp, 0, ccrng(NULL)); }
void ccsrp_client_set_noUsernameInX(struct ccsrp_ctx *c, bool on) { c->flags = (c->flags & ~SRP_NO_USER) | (on ? SRP_NO_USER : 0); }

size_t ccsrp_sizeof_verifier(ccdh_const_gp_t gp) { return ccdh_ccn_size(gp); }
size_t ccsrp_sizeof_public_key(ccdh_const_gp_t gp) { return ccdh_ccn_size(gp); }
size_t ccsrp_sizeof_M_HAMK(const struct ccdigest_info *di) { return di->output_size; }
size_t ccsrp_exchange_size(const struct ccsrp_ctx *c) { return BYTES(c); }
size_t ccsrp_session_size(const struct ccsrp_ctx *c) { return c->di->output_size; }
bool ccsrp_is_authenticated(const struct ccsrp_ctx *c) { return c->flags & SRP_AUTHENTICATED; }
const void *ccsrp_get_premaster_secret(struct ccsrp_ctx *c) { return c->flags & SRP_HAS_KEY ? SLOT(c, 3) : NULL; }
const void *ccsrp_get_session_key(struct ccsrp_ctx *c, size_t *len)
{
	*len = ccsrp_get_session_key_length(c);
	return c->flags & SRP_HAS_KEY ? KEY(c) : NULL;
}

/* ---- numbers: little-endian words in the context, big-endian bytes outside ---- */
static BIGNUM *num(const struct ccsrp_ctx *c, const cc_unit *w) { return BN_lebin2bn((const uint8_t *)w, (int)BYTES(c), NULL); }
static BIGNUM *modulus(const struct ccsrp_ctx *c) { return num(c, dh_p(c->gp)); }
static void put(const struct ccsrp_ctx *c, cc_unit *w, const BIGNUM *v) { BN_bn2lebinpad(v, (uint8_t *)w, (int)BYTES(c)); }

/* big-endian bytes of a number: all BYTES, or without the leading zeros; the caller frees the result's base */
static uint8_t *bytes(const struct ccsrp_ctx *c, const cc_unit *w, int strip, const uint8_t **p, size_t *len)
{
	uint8_t *b = malloc(BYTES(c));
	if (!b) abort();
	for (size_t i = 0; i < BYTES(c); i++) b[i] = ((const uint8_t *)w)[BYTES(c) - 1 - i];
	size_t skip = 0;
	while (strip && skip < BYTES(c) && !b[skip]) skip++;
	*p = b + skip;
	*len = BYTES(c) - skip;
	return b;
}
static void update_num(const struct ccsrp_ctx *c, struct ccdigest_ctx *dc, const cc_unit *w, int strip)
{
	const uint8_t *p;
	size_t len;
	uint8_t *b = bytes(c, w, strip, &p, &len);
	ccdigest_update(c->di, dc, len, p);
	cc_clear(BYTES(c), b);
	free(b);
}
/* H(a) or H(a || b) */
static void hash_nums(const struct ccsrp_ctx *c, const cc_unit *a, const cc_unit *b, int strip, uint8_t *md)
{
	ccdigest_di_decl(c->di, dc);
	ccdigest_init(c->di, dc);
	update_num(c, dc, a, strip);
	if (b) update_num(c, dc, b, strip);
	ccdigest_final(c->di, dc, md);
}

/* u and k: the hash of one or two numbers as a number; u of the old style is the first four bytes of H(B) */
static BIGNUM *hash_bn(const struct ccsrp_ctx *c, const cc_unit *a, const cc_unit *b, size_t limit)
{
	uint8_t md[64];
	hash_nums(c, a, b, SRP_STRIP(c->flags), md);
	return BN_bin2bn(md, (int)(limit ? limit : c->di->output_size), NULL);
}
static BIGNUM *multiplier(const struct ccsrp_ctx *c)
{
	BIGNUM *k = SRP_OLD(c->flags) ? BN_new() : hash_bn(c, dh_p(c->gp), dh_g(c->gp), 0);
	if (k && SRP_OLD(c->flags)) BN_one(k);
	return k;
}

static BIGNUM *x_of(const struct ccsrp_ctx *c, const char *user, size_t pwlen, const void *pw, size_t saltlen, const void *salt)
{
	const struct ccdigest_info *di = c->di;
	ccdigest_di_decl(di, dc);
	uint8_t inner[64], x[64];
	ccdigest_init(di, dc);
	if (!(c->flags & SRP_NO_USER)) ccdigest_update(di, dc, strlen(user), user);
	ccdigest_update(di, dc, 1, ":");
	ccdigest_update(di, dc, pwlen, pw);
	ccdigest_final(di, dc, inner);
	ccdigest_init(di, dc);
	ccdigest_update(di, dc, saltlen, salt);
	ccdigest_update(di, dc, di->output_size, inner);
	ccdigest_final(di, dc, x);
	BIGNUM *r = BN_bin2bn(x, (int)di->output_size, NULL);
	if (r) BN_set_flags(r, BN_FLG_CONSTTIME);
	cc_clear(sizeof inner, inner);
	cc_clear(sizeof x, x);
	return r;
}

/* the digest must not be wider than the group */
static int check_sizes(const struct ccsrp_ctx *c) { return 8 * c->di->output_size > c->gp->bitlen ? -57 : 0; }

int ccsrp_generate_verifier(struct ccsrp_ctx *c, const char *user, size_t pwlen, const void *pw, size_t saltlen, const void *salt, void *v)
{
	int e = CCERR_PARAMETER;
	BN_CTX *bc = BN_CTX_new();
	BIGNUM *p = modulus(c), *g = num(c, dh_g(c->gp)), *x = x_of(c, user, pwlen, pw, saltlen, salt), *r = BN_new();
	if (bc && p && g && x && r && BN_mod_exp(r, g, x, p, bc) && BN_bn2binpad(r, v, (int)BYTES(c)) == (int)BYTES(c)) e = 0;
	BN_free(p); BN_free(g); BN_clear_free(x); BN_free(r);
	BN_CTX_free(bc);
	return e;
}

int ccsrp_generate_salt_and_verification(struct ccsrp_ctx *c, struct ccrng_state *rng, const char *user, size_t pwlen, const void *pw, size_t saltlen, void *salt, void *v)
{
	int e = rng->generate(rng, saltlen, salt);
	return e ? e : ccsrp_generate_verifier(c, user, pwlen, pw, saltlen, salt, v);
}

/* a private key in slot 1 and g to its power in y */
static int key_pair(struct ccsrp_ctx *c, struct ccrng_state *rng, cc_unit *y)
{
	ccdh_full_ctx_t k = calloc(1, sizeof *k + 2 * BYTES(c));
	if (!k) return CCERR_PARAMETER;
	int e = ccdh_generate_key(c->gp, rng, k);
	if (!e) {
		memcpy(SLOT(c, 1), dh_x(k), BYTES(c));
		memcpy(y, dh_y(k), BYTES(c));
	}
	cc_clear(sizeof *k + 2 * BYTES(c), k);
	free(k);
	return e;
}

static void out_num(const struct ccsrp_ctx *c, const cc_unit *w, void *out)
{
	const uint8_t *p = (const uint8_t *)w;
	for (size_t i = 0; i < BYTES(c); i++) ((uint8_t *)out)[i] = p[BYTES(c) - 1 - i];
}

/* a number read from the peer, reduced; zero is refused */
static int read_peer(const struct ccsrp_ctx *c, const void *in, cc_unit *w, BN_CTX *bc)
{
	BIGNUM *p = modulus(c), *a = BN_bin2bn(in, (int)BYTES(c), NULL), *r = BN_new();
	int e = p && a && r && BN_nnmod(r, a, p, bc) ? BN_is_zero(r) ? -58 : 0 : CCERR_PARAMETER;
	if (!e) put(c, w, r);
	BN_free(p); BN_free(a); BN_free(r);
	return e;
}

static void session_key(struct ccsrp_ctx *c)
{
	const struct ccdigest_info *di = c->di;
	const uint8_t *s;
	size_t len, h = di->output_size;
	uint8_t *b = bytes(c, SLOT(c, 3), SRP_KDF(c->flags) || SRP_STRIP(c->flags), &s, &len);
	if (SRP_KDF(c->flags) == 0) ccdigest(di, len, s, KEY(c));
	else if (SRP_KDF(c->flags) == 1) ccmgf(di, 2 * h, KEY(c), len, s);
	else {
		/* RFC 2945's SHA_Interleave, taking the bytes from the end */
		if (len & 1) s++, len--;
		size_t half = len / 2;
		uint8_t *t = malloc(len ? len : 1), md[64];
		if (!t) abort();
		for (size_t i = 0; i < half; i++) {
			t[half - 1 - i] = s[2 * i + 1];
			t[len - 1 - i] = s[2 * i];
		}
		ccdigest(di, half, t, md);
		ccdigest(di, half, t + half, KEY(c) + h);
		for (size_t i = 0; i < h; i++) {
			KEY(c)[2 * i] = md[i];
			KEY(c)[2 * i + 1] = KEY(c)[h + i];
		}
		cc_clear(len, t);
		free(t);
	}
	cc_clear(BYTES(c), b);
	free(b);
	c->flags |= SRP_HAS_KEY;
}

static void proofs(struct ccsrp_ctx *c, const char *user, size_t saltlen, const void *salt, const cc_unit *A, const cc_unit *B)
{
	const struct ccdigest_info *di = c->di;
	size_t h = di->output_size;
	uint8_t hn[64], hg[64], hi[64];
	int strip = SRP_STRIP_M(c->flags);
	hash_nums(c, dh_p(c->gp), NULL, strip, hn);
	hash_nums(c, dh_g(c->gp), NULL, strip, hg);
	for (size_t i = 0; i < h; i++) hn[i] ^= hg[i];
	ccdigest(di, strlen(user), user, hi);
	ccdigest_di_decl(di, dc);
	ccdigest_init(di, dc);
	ccdigest_update(di, dc, h, hn);
	ccdigest_update(di, dc, h, hi);
	ccdigest_update(di, dc, saltlen, salt);
	update_num(c, dc, A, strip);
	update_num(c, dc, B, strip);
	ccdigest_update(di, dc, ccsrp_get_session_key_length(c), KEY(c));
	ccdigest_final(di, dc, m_of(c));
	ccdigest_init(di, dc);
	update_num(c, dc, A, strip);
	ccdigest_update(di, dc, h, m_of(c));
	ccdigest_update(di, dc, ccsrp_get_session_key_length(c), KEY(c));
	ccdigest_final(di, dc, hamk_of(c));
}

/* ---- the client ---- */
int ccsrp_client_start_authentication(struct ccsrp_ctx *c, struct ccrng_state *rng, void *A)
{
	int e = key_pair(c, rng, SLOT(c, 0));
	if (!e) out_num(c, SLOT(c, 0), A);
	return e;
}

int ccsrp_client_process_challenge(struct ccsrp_ctx *c, const char *user, size_t pwlen, const void *pw, size_t saltlen, const void *salt, const void *B, void *M)
{
	int e = check_sizes(c);
	if (e) return e;
	cc_unit *b = calloc(1, BYTES(c));
	BN_CTX *bc = BN_CTX_new();
	BIGNUM *p = modulus(c), *g = num(c, dh_g(c->gp)), *u = NULL, *x = NULL, *k = NULL, *a = num(c, SLOT(c, 1)), *v = BN_new(), *base = BN_new(), *ex = BN_new(), *S = BN_new(), *peer = NULL;
	e = CCERR_PARAMETER;
	if (!b || !bc || !p || !g || !a || !v || !base || !ex || !S) goto out;
	if ((e = read_peer(c, B, b, bc))) goto out;
	e = CCERR_PARAMETER;
	if (!(u = (SRP_OLD(c->flags) ? hash_bn(c, b, NULL, 4) : hash_bn(c, SLOT(c, 0), b, 0))) || !BN_nnmod(v, u, p, bc)) goto out;
	if (BN_is_zero(v)) { e = -58; goto out; }
	if (!(x = x_of(c, user, pwlen, pw, saltlen, salt)) || !(k = multiplier(c)) || !(peer = num(c, b))) goto out;
	/* S = (B - k g^x) ^ (a + u x) */
	BN_set_flags(a, BN_FLG_CONSTTIME);
	if (!BN_mod_exp(v, g, x, p, bc) || !BN_mod_mul(v, k, v, p, bc) || !BN_mod_sub(base, peer, v, p, bc) || !BN_mul(ex, u, x, bc) || !BN_add(ex, ex, a)) goto out;
	BN_set_flags(ex, BN_FLG_CONSTTIME);
	if (!BN_mod_exp(S, base, ex, p, bc)) goto out;
	put(c, SLOT(c, 3), S);
	session_key(c);
	proofs(c, user, saltlen, salt, SLOT(c, 0), b);
	memcpy(M, m_of(c), c->di->output_size);
	e = 0;
out:
	BN_free(p); BN_free(g); BN_free(u); BN_clear_free(x); BN_free(k); BN_clear_free(a); BN_clear_free(v); BN_clear_free(base); BN_clear_free(ex); BN_clear_free(S);
	BN_free(peer);
	BN_CTX_free(bc);
	free(b);
	return e;
}

bool ccsrp_client_verify_session(struct ccsrp_ctx *c, const uint8_t *HAMK)
{
	bool ok = !cc_cmp_safe(c->di->output_size, hamk_of(c), HAMK) && c->flags & SRP_HAS_KEY;
	c->flags = (c->flags & ~SRP_AUTHENTICATED) | ok;
	return ok;
}

/* ---- the server ---- */
int ccsrp_server_generate_public_key(struct ccsrp_ctx *c, struct ccrng_state *rng, const void *v, void *B)
{
	int e = ccn_read_uint(N(c), SLOT(c, 2), BYTES(c), v);
	if (e) return e;
	c->flags &= ~SRP_AUTHENTICATED;
	cc_unit *gb = calloc(1, BYTES(c));
	if (!gb) return CCERR_PARAMETER;
	e = key_pair(c, rng, gb);
	if (!e) {
		/* B = k v + g^b */
		BN_CTX *bc = BN_CTX_new();
		BIGNUM *p = modulus(c), *k = multiplier(c), *bv = num(c, SLOT(c, 2)), *y = num(c, gb), *r = BN_new();
		if (bc && p && k && bv && y && r && BN_mod_mul(r, k, bv, p, bc) && BN_mod_add(r, r, y, p, bc)) {
			put(c, SLOT(c, 0), r);
			out_num(c, SLOT(c, 0), B);
		} else e = CCERR_PARAMETER;
		BN_free(p); BN_free(k); BN_free(bv); BN_free(y); BN_free(r);
		BN_CTX_free(bc);
	}
	free(gb);
	return e;
}

int ccsrp_server_compute_session(struct ccsrp_ctx *c, const char *user, size_t saltlen, const void *salt, const void *A)
{
	int e = check_sizes(c);
	if (e) return e;
	cc_unit *a = calloc(1, BYTES(c));
	BN_CTX *bc = BN_CTX_new();
	BIGNUM *p = modulus(c), *u = NULL, *v = num(c, SLOT(c, 2)), *b = num(c, SLOT(c, 1)), *t = BN_new(), *S = BN_new(), *av = NULL;
	e = CCERR_PARAMETER;
	if (!a || !bc || !p || !v || !b || !t || !S) goto out;
	if ((e = read_peer(c, A, a, bc))) goto out;
	e = CCERR_PARAMETER;
	if (!(u = (SRP_OLD(c->flags) ? hash_bn(c, SLOT(c, 0), NULL, 4) : hash_bn(c, a, SLOT(c, 0), 0))) || !(av = num(c, a))) goto out;
	/* S = (A v^u) ^ b */
	BN_set_flags(b, BN_FLG_CONSTTIME);
	if (!BN_mod_exp(t, v, u, p, bc) || !BN_mod_mul(t, av, t, p, bc) || !BN_mod_exp(S, t, b, p, bc)) goto out;
	put(c, SLOT(c, 3), S);
	session_key(c);
	proofs(c, user, saltlen, salt, a, SLOT(c, 0));
	e = 0;
out:
	BN_free(p); BN_free(u); BN_clear_free(v); BN_clear_free(b); BN_clear_free(t); BN_clear_free(S); BN_free(av);
	BN_CTX_free(bc);
	free(a);
	return e;
}

int ccsrp_server_start_authentication(struct ccsrp_ctx *c, struct ccrng_state *rng, const char *user, size_t saltlen, const void *salt, const void *v, const void *A, void *B)
{
	c->rng = rng;
	int e = ccsrp_server_generate_public_key(c, rng, v, B);
	return e ? e : ccsrp_server_compute_session(c, user, saltlen, salt, A);
}

bool ccsrp_server_verify_session(struct ccsrp_ctx *c, const void *M, uint8_t *HAMK)
{
	if (cc_cmp_safe(c->di->output_size, m_of(c), M)) {
		c->flags &= ~SRP_AUTHENTICATED;
		return false;
	}
	c->flags = (c->flags & ~SRP_AUTHENTICATED) | (c->flags >> 2 & 1);
	if (!(c->flags & SRP_AUTHENTICATED)) return false;
	memcpy(HAMK, hamk_of(c), c->di->output_size);
	return true;
}
