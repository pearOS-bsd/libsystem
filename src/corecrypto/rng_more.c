/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The other random generators of corecrypto (over a DRBG, over PBKDF2, the test ones) and its entropy sources.  Structure layouts and error
 * numbers as macOS 26.7.2 has them.
 */
#include <os/lock.h>
#include <stdlib.h>
#include "pear_cc_pk.h"

typedef int (*gen_t)(struct ccrng_state *, size_t, void *);
int ccdrbg_init(const void *, void *, size_t, const void *, size_t, const void *, size_t, const void *);
int ccdrbg_reseed(const void *, void *, size_t, const void *, size_t, const void *);
int ccdrbg_generate(const void *, void *, size_t, void *, size_t, const void *);
void ccdrbg_done(const void *, void *);
void ccdrbg_factory_nistctr(void *, const void *);
int ccdrbg_df_bc_init(void *, const struct ccmode_cbc *, size_t);
void ccdigest_init(const struct ccdigest_info *, void *);

/* ---- over a DRBG ---- */
struct drbg_rng { gen_t generate; const void *info; void *state; };
static int drbg_generate(struct ccrng_state *r, size_t len, void *out)
{
	struct drbg_rng *d = (struct drbg_rng *)r;
	return ccdrbg_generate(d->info, d->state, len, out, 0, NULL);
}
int ccrng_drbg_init(struct drbg_rng *r, const void *info, void *state, size_t len, const void *seed)
{
	static const char who[26] = "corecrypto drbg based rng";
	int e = ccdrbg_init(info, state, len, seed, len, seed, sizeof who, who);
	if (!e) { r->generate = drbg_generate; r->info = info; r->state = state; }
	return e;
}
int ccrng_drbg_init_withdrbg(struct drbg_rng *r, const void *info, void *state)
{
	*r = (struct drbg_rng){ drbg_generate, info, state };
	return 0;
}
int ccrng_drbg_reseed(struct drbg_rng *r, size_t elen, const void *e, size_t alen, const void *a) { return ccdrbg_reseed(r->info, r->state, elen, e, alen, a); }
void ccrng_drbg_done(struct drbg_rng *r) { ccdrbg_done(r->info, r->state); r->state = NULL; }

/* ---- the system's ---- */
int ccrng_system_init(struct ccrng_state *r)
{
	int e;
	struct ccrng_state *s = ccrng(&e);
	if (s) r->generate = s->generate;
	return e;
}
void ccrng_system_done(struct ccrng_state *r) { (void)r; }

/* ---- PBKDF2-HMAC-SHA256 ---- */
struct pbkdf2_rng { gen_t generate; size_t left; uint8_t bytes[4096]; };
static int pbkdf2_generate(struct ccrng_state *r, size_t len, void *out)
{
	struct pbkdf2_rng *p = (struct pbkdf2_rng *)r;
	if (len > p->left) return -10;
	memcpy(out, p->bytes + sizeof p->bytes - p->left, len);
	p->left -= len;
	return 0;
}
int ccrng_pbkdf2_prng_init(struct pbkdf2_rng *r, size_t max, size_t pwlen, const void *pw, size_t saltlen, const void *salt, size_t iterations)
{
	if (max > sizeof r->bytes) { r->left = 0; return CCERR_PARAMETER; }
	r->left = max;
	r->generate = pbkdf2_generate;
	return ccpbkdf2_hmac(ccsha256_di(), pwlen, pw, saltlen, salt, iterations, max, r->bytes + sizeof r->bytes - max);
}

/* ---- for tests ---- */
struct bytes_rng { gen_t generate; const uint8_t *bytes; size_t len; };
static int sequence_generate(struct ccrng_state *r, size_t len, void *out)
{
	struct bytes_rng *s = (struct bytes_rng *)r;
	if (!s->len) return -5;
	for (size_t i = 0; i < len; i++) ((uint8_t *)out)[i] = s->bytes[i % s->len];
	return 0;
}
int ccrng_sequence_init(struct bytes_rng *r, size_t len, const uint8_t *bytes)
{
	*r = (struct bytes_rng){ sequence_generate, bytes, len };
	return 0;
}
/* the big endian number given, less one, least significant byte first: what a FIPS key generation turns back into that number */
static int ecfips_generate(struct ccrng_state *r, size_t len, void *out)
{
	struct bytes_rng *s = (struct bytes_rng *)r;
	unsigned borrow = 1;
	if (!s->len) return -5;
	for (size_t i = 0; i < len; i++) {
		unsigned v = (uint16_t)(s->bytes[(uint64_t)(s->len - 1 - i) % s->len] - borrow);
		((uint8_t *)out)[i] = (uint8_t)v;
		borrow = v >> 15;
	}
	return 0;
}
int ccrng_ecfips_test_init(struct bytes_rng *r, size_t len, const uint8_t *bytes)
{
	*r = (struct bytes_rng){ ecfips_generate, bytes, len };
	return 0;
}
/* gives the three numbers it was made with, one per call, or those of the generator set as the next one */
struct rsa_rng { gen_t generate; uint64_t pad; size_t count; struct rsa_rng *next; struct { cc_size n; const cc_unit *p; } v[3]; };
static int rsafips_generate(struct ccrng_state *r, size_t len, void *out)
{
	struct rsa_rng *s = (struct rsa_rng *)r;
	cc_size n;
	const cc_unit *p;
	for (;;) {
		n = 0; p = NULL;
		if (s->count < 3) {
			n = s->v[s->count].n; p = s->v[s->count].p;
			if (n) break;
		} else
			p = s->v[2].p;
		if (!s->next) break;
		s = s->next;
	}
	size_t bytes = (ccn_bitlen(n, p) + 7) / 8;
	if (len < bytes) return -5;
	if (bytes) memcpy(out, p, bytes);
	cc_clear(len - bytes, (uint8_t *)out + bytes);
	s->count++;
	return 0;
}
int ccrng_rsafips_test_init(struct rsa_rng *r, cc_size n1, const cc_unit *v1, cc_size n2, const cc_unit *v2, cc_size n3, const cc_unit *v3)
{
	*r = (struct rsa_rng){ rsafips_generate, 0, 0, NULL, { { n1, v1 }, { n2, v2 }, { n3, v3 } } };
	return 0;
}
void ccrng_rsafips_test_set_next(struct rsa_rng *r, struct rsa_rng *next) { r->next = next; }

/* CTR_DRBG with AES-128, seeded with the caller's bytes */
struct test_rng { gen_t generate; uint64_t info[7]; void *state; };
static struct { const struct ccmode_ctr *ctr; size_t keylen; int strict; const void *df; } test_custom;
static uint64_t test_df[(32 + 4096) / 8];
static int test_generate(struct ccrng_state *r, size_t len, void *out)
{
	struct test_rng *t = (struct test_rng *)r;
	return ccdrbg_generate(t->info, t->state, len, out, 0, NULL);
}
int ccrng_test_init(struct test_rng *r, size_t len, const void *seed, const char *personalization)
{
	r->generate = test_generate;
	int e = ccdrbg_df_bc_init(test_df, ccaes_cbc_encrypt_mode(), 16);
	if (e) return e;
	test_custom.ctr = ccaes_ctr_crypt_mode(); test_custom.keylen = 16; test_custom.df = test_df;
	ccdrbg_factory_nistctr(r->info, &test_custom);
	r->state = malloc(2 * r->info[0]);
	if (!r->state) return -13;
	const char *ps = personalization ? personalization : "";
	return ccdrbg_init(r->info, r->state, len, seed, len, seed, strlen(ps), ps);
}
void ccrng_test_done(struct test_rng *r) { ccdrbg_done(r->info, r->state); free(r->state); r->state = NULL; }

/* ---- entropy sources ---- */
enum { ENT_NONE = -1, ENT_SIZE = -5, ENT_NOT_READY = -10, ENT_NO_CALL = -173 };
struct entropy_info {
	int (*get_seed)(void *, size_t, void *);
	int (*add)(void *, uint32_t, size_t, const void *, bool *);
	int (*reset)(void *);
};
struct entropy { const struct entropy_info *info; };

int ccentropy_get_seed(struct entropy *s, size_t len, void *seed) { return s->info->get_seed(s, len, seed); }
int ccentropy_add_entropy(struct entropy *s, uint32_t samples, size_t len, const void *data, bool *ready)
{
	if (ready) *ready = false;
	return s->info->add ? s->info->add(s, samples, len, data, ready) : ENT_NO_CALL;
}
int ccentropy_reset(struct entropy *s) { return s->info->reset ? s->info->reset(s) : ENT_NO_CALL; }

/* a digest over what was added */
struct ent_digest { const struct entropy_info *info; const struct ccdigest_info *di; uint64_t ctx[45]; uint32_t threshold, count; };
_Static_assert(offsetof(struct ent_digest, threshold) == 0x178, "layout");
static int digest_get(void *s, size_t len, void *seed)
{
	struct ent_digest *d = s;
	uint8_t md[64];
	if (len > d->di->output_size) return ENT_SIZE;
	if (d->count < d->threshold) return ENT_NOT_READY;
	d->count = 0;
	d->di->final(d->di, d->ctx, md);
	ccdigest_init(d->di, d->ctx);
	memcpy(seed, md, len);
	cc_clear(sizeof md, md);
	return 0;
}
static int digest_add(void *s, uint32_t samples, size_t len, const void *data, bool *ready)
{
	struct ent_digest *d = s;
	d->count = d->count + samples < samples ? UINT32_MAX : d->count + samples;
	if (ready) *ready = d->count >= d->threshold;
	ccdigest_update(d->di, d->ctx, len, data);
	return 0;
}
static int digest_reset(void *s) { ((struct ent_digest *)s)->count = 0; return 0; }
int ccentropy_digest_init(struct ent_digest *d, const struct ccdigest_info *di, uint32_t threshold)
{
	static const struct entropy_info info = { digest_get, digest_add, digest_reset };
	d->info = &info; d->di = di; d->threshold = threshold; d->count = 0;
	ccdigest_init(di, d->ctx);
	return 0;
}

/* the first of a list of sources that is ready */
struct ent_list { const struct entropy_info *info; struct entropy **sources; size_t count; };
static int list_get(void *s, size_t len, void *seed)
{
	struct ent_list *l = s;
	int e = l->count ? ENT_NOT_READY : ENT_NONE;
	for (size_t i = 0; i < l->count; i++)
		if ((e = ccentropy_get_seed(l->sources[i], len, seed)) != ENT_NOT_READY) break;
	if (e) cc_clear(len, seed);
	return e;
}
int ccentropy_list_init(struct ent_list *l, size_t count, struct entropy **sources)
{
	static const struct entropy_info info = { list_get, NULL, NULL };
	*l = (struct ent_list){ &info, sources, count };
	return 0;
}

/* another source behind a lock */
struct ent_lock { const struct entropy_info *info; struct entropy *source; os_unfair_lock_t lock; };
static int lock_get(void *s, size_t len, void *seed)
{
	struct ent_lock *l = s;
	os_unfair_lock_lock(l->lock);
	int e = ccentropy_get_seed(l->source, len, seed);
	os_unfair_lock_unlock(l->lock);
	return e;
}
static int lock_add(void *s, uint32_t samples, size_t len, const void *data, bool *ready)
{
	struct ent_lock *l = s;
	os_unfair_lock_lock(l->lock);
	int e = ccentropy_add_entropy(l->source, samples, len, data, ready);
	os_unfair_lock_unlock(l->lock);
	return e;
}
static int lock_reset(void *s)
{
	struct ent_lock *l = s;
	os_unfair_lock_lock(l->lock);
	int e = ccentropy_reset(l->source);
	os_unfair_lock_unlock(l->lock);
	return e;
}
int ccentropy_lock_init(struct ent_lock *l, struct entropy *source, os_unfair_lock_t lock)
{
	static const struct entropy_info info = { lock_get, lock_add, lock_reset };
	*l = (struct ent_lock){ &info, source, lock };
	return 0;
}

/* a random generator as a source */
struct ent_rng { const struct entropy_info *info; struct ccrng_state *rng; };
static int rng_get(void *s, size_t len, void *seed)
{
	struct ent_rng *r = s;
	return r->rng->generate(r->rng, len, seed);
}
int ccentropy_rng_init(struct ent_rng *r, struct ccrng_state *rng)
{
	static const struct entropy_info info = { rng_get, NULL, NULL };
	*r = (struct ent_rng){ &info, rng };
	return 0;
}
