/* SPDX-License-Identifier: BSD-2-Clause */
/* DRBGs, the other random generators and the entropy sources: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include <os/lock.h>
#include "corecrypto_show.h"

const void *ccsha1_di(void), *ccsha256_di(void), *ccsha512_di(void), *ccaes_ctr_crypt_mode(void), *ccaes_cbc_encrypt_mode(void);
typedef void info_t;
void ccdrbg_factory_nisthmac(void *, const void *), ccdrbg_factory_nistctr(void *, const void *), ccdrbg_done(const void *, void *);
int ccdrbg_df_bc_init(void *, const void *, size_t);
int ccdrbg_init(const void *, void *, size_t, const void *, size_t, const void *, size_t, const void *),
	ccdrbg_reseed(const void *, void *, size_t, const void *, size_t, const void *), ccdrbg_generate(const void *, void *, size_t, void *, size_t, const void *);
_Bool ccdrbg_must_reseed(const void *, const void *);
size_t ccdrbg_context_size(const void *);
int ccrng_drbg_init(void *, const void *, void *, size_t, const void *), ccrng_drbg_init_withdrbg(void *, const void *, void *),
	ccrng_drbg_reseed(void *, size_t, const void *, size_t, const void *), ccrng_system_init(void *), ccrng_pbkdf2_prng_init(void *, size_t, size_t, const void *, size_t, const void *, size_t),
	ccrng_sequence_init(void *, size_t, const void *), ccrng_ecfips_test_init(void *, size_t, const void *), ccrng_test_init(void *, size_t, const void *, const char *),
	ccrng_rsafips_test_init(void *, size_t, const void *, size_t, const void *, size_t, const void *);
void ccrng_drbg_done(void *), ccrng_system_done(void *), ccrng_test_done(void *), ccrng_rsafips_test_set_next(void *, void *);
int ccentropy_get_seed(void *, size_t, void *), ccentropy_add_entropy(void *, uint32_t, size_t, const void *, _Bool *), ccentropy_reset(void *),
	ccentropy_digest_init(void *, const void *, uint32_t), ccentropy_list_init(void *, size_t, void *), ccentropy_lock_init(void *, void *, void *), ccentropy_rng_init(void *, void *);

static uint64_t st[512], st2[512], info[16], rg[1024], rg2[1024], df[512], e1[128], e2[128], e3[128], e4[128];
static uint8_t in[70000], out[70000];

static void run(const char *name, size_t elen, size_t alen, size_t plen)
{
	printf("-- %s size %zu\n", name, ccdrbg_context_size(info));
	int e = ccdrbg_init(info, st, elen, in, 13, in + 100, plen, in + 200);
	printf("init %d\n", e);
	if (e) return;
	size_t lens[] = { 1, 16, 31, 32, 33, 64, 100, 129, 1000, 0x10000 };
	for (int i = 0; i < 10; i++) {
		e = ccdrbg_generate(info, st, lens[i], out, i & 1 ? alen : 0, in + 300);
		show("gen", e, out, e ? 0 : lens[i]);
	}
	printf("long %d %d\n", ccdrbg_generate(info, st, 0x10001, out, 0, 0), ccdrbg_generate(info, st, 16, out, 0x10001, in));
	printf("reseed %d\n", ccdrbg_reseed(info, st, elen, in + 400, alen, in + 500));
	e = ccdrbg_generate(info, st, 48, out, 0, 0);
	show("gen", e, out, 48);
	printf("reseed %d %d %d\n", ccdrbg_reseed(info, st, 3, in, 0, 0), ccdrbg_reseed(info, st, 0x10001, in, 0, 0), ccdrbg_reseed(info, st, elen, in, 0x10001, in));
	printf("short %d\n", ccdrbg_init(info, st2, 7, in, 0, 0, 0, 0));
	printf("must %d\n", ccdrbg_must_reseed(info, st));
	ccdrbg_done(info, st);
}

static void gen(const char *name, void *r, size_t n)
{
	struct ccrng_state *s = r;
	memset(out, 0xaa, 200);
	int e = s->generate(s, n, out);
	show(name, e, out, e ? 0 : n);
}

int main(void)
{
	start();
	for (int i = 0; i < 70000; i++) in[i] = (uint8_t)(i * 11 + i / 251);
	const void *dis[] = { ccsha1_di(), ccsha256_di(), ccsha512_di() };
	for (int k = 0; k < 3; k++) {
		struct { const void *di; int strict; } c = { dis[k], k == 1 };
		ccdrbg_factory_nisthmac(info, &c);
		run("hmac", 32, 20, 40);
		run("hmac", 64, 0, 0);
	}
	for (size_t kl = 16; kl <= 32; kl += 8) {
		printf("df %d\n", ccdrbg_df_bc_init(df, ccaes_cbc_encrypt_mode(), kl));
		struct { const void *ctr; size_t keylen; int strict; const void *df; } c = { ccaes_ctr_crypt_mode(), kl, 1, df };
		ccdrbg_factory_nistctr(info, &c);
		run("ctr df", 32, 20, 40);
		run("ctr df", 100, 77, 0);
		c.df = 0;
		run("ctr", kl + 16, 20, kl + 16);
		run("ctr", kl + 16, kl + 16, 5);
		run("ctr long ps", kl + 16, 1, kl + 17);
	}
	printf("df bad %d\n", ccdrbg_df_bc_init(df, ccaes_cbc_encrypt_mode(), 40));

	struct { const void *di; int strict; } c = { ccsha256_di(), 0 };
	ccdrbg_factory_nisthmac(info, &c);
	printf("drbg rng %d\n", ccrng_drbg_init(rg, info, st, 40, in));
	gen("drbg", rg, 100);
	printf("reseed %d\n", ccrng_drbg_reseed(rg, 40, in + 50, 3, in));
	gen("drbg", rg, 20);
	ccrng_drbg_done(rg);
	printf("short %d\n", ccrng_drbg_init(rg2, info, st2, 2, in));
	ccdrbg_init(info, st2, 32, in, 0, 0, 0, 0);
	printf("with %d\n", ccrng_drbg_init_withdrbg(rg2, info, st2));
	gen("with", rg2, 20);
	printf("system %d\n", ccrng_system_init(rg));
	struct ccrng_state *s = (void *)rg;
	printf("system gen %d\n", s->generate(s, 40, out));
	ccrng_system_done(rg);
	printf("pbkdf2 %d\n", ccrng_pbkdf2_prng_init(rg, 100, 8, in, 16, in + 9, 3));
	gen("pbkdf2", rg, 60);
	gen("pbkdf2", rg, 41);
	gen("pbkdf2", rg, 40);
	gen("pbkdf2", rg, 1);
	printf("pbkdf2 big %d\n", ccrng_pbkdf2_prng_init(rg, 4097, 8, in, 16, in + 9, 3));
	printf("seq %d\n", ccrng_sequence_init(rg, 7, in + 1));
	gen("seq", rg, 20);
	ccrng_sequence_init(rg, 0, in);
	gen("seq0", rg, 4);
	printf("ecfips %d\n", ccrng_ecfips_test_init(rg, 8, in + 60));
	gen("ecfips", rg, 8);
	gen("ecfips", rg, 12);
	uint8_t zz[4] = { 1, 0, 0, 0 };
	ccrng_ecfips_test_init(rg, 4, zz);
	gen("ecfips borrow", rg, 4);
	ccrng_ecfips_test_init(rg, 0, zz);
	gen("ecfips0", rg, 4);
	uint64_t v1[2] = { 0x1122334455667788ULL, 0x99 }, v2[2] = { 5, 0 }, v3[2] = { 7, 8 };
	printf("rsa %d\n", ccrng_rsafips_test_init(rg, 2, v1, 2, v2, 2, v3));
	ccrng_rsafips_test_init(rg2, 1, v1, 0, 0, 1, v2);
	for (int i = 0; i < 4; i++) gen("rsa", rg, 24);
	gen("rsa short", rg2, 4);
	gen("rsa", rg2, 9);
	gen("rsa none", rg2, 9);
	ccrng_rsafips_test_set_next(rg2, rg);
	ccrng_rsafips_test_init(rg, 2, v1, 2, v2, 2, v3);
	gen("rsa next", rg2, 24);
	gen("rsa next", rg2, 24);
	printf("test %d\n", ccrng_test_init(rg, 32, in, "personal"));
	gen("test", rg, 77);
	ccrng_test_done(rg);
	printf("test %d\n", ccrng_test_init(rg, 40, in, 0));
	gen("test", rg, 16);
	ccrng_test_done(rg);

	_Bool ready = 1;
	printf("ent %d\n", ccentropy_digest_init(e1, ccsha256_di(), 10));
	printf("get %d %d\n", ccentropy_get_seed(e1, 33, out), ccentropy_get_seed(e1, 32, out));
	int r = ccentropy_add_entropy(e1, 4, 20, in, &ready);
	printf("add %d %d\n", r, ready);
	r = ccentropy_add_entropy(e1, 6, 30, in + 20, &ready);
	printf("add %d %d\n", r, ready);
	r = ccentropy_get_seed(e1, 32, out);
	show("seed", r, out, 32);
	ccentropy_add_entropy(e1, 0xfffffff0u, 1, in, 0);
	ccentropy_add_entropy(e1, 100, 1, in, 0);
	r = ccentropy_get_seed(e1, 16, out);
	show("seed", r, out, 16);
	ccentropy_add_entropy(e1, 100, 1, in, 0);
	printf("reset %d\n", ccentropy_reset(e1));
	printf("get %d\n", ccentropy_get_seed(e1, 16, out));
	printf("rng ent %d\n", ccentropy_rng_init(e2, &rng));
	r = ccentropy_get_seed(e2, 24, out);
	show("seed", r, out, 24);
	r = ccentropy_add_entropy(e2, 1, 1, in, &ready);
	printf("rng add %d %d reset %d\n", r, ready, ccentropy_reset(e2));
	void *list[2] = { e1, e2 };
	printf("list %d\n", ccentropy_list_init(e3, 2, list));
	r = ccentropy_get_seed(e3, 24, out);
	show("seed", r, out, 24);
	printf("list add %d reset %d\n", ccentropy_add_entropy(e3, 1, 1, in, 0), ccentropy_reset(e3));
	ccentropy_list_init(e3, 1, list);
	memset(out, 0xaa, 32);
	r = ccentropy_get_seed(e3, 24, out);
	show("seed", r, out, 24);
	ccentropy_list_init(e3, 0, list);
	printf("empty %d\n", ccentropy_get_seed(e3, 24, out));
	static os_unfair_lock lk;
	printf("lock %d\n", ccentropy_lock_init(e4, e1, &lk));
	r = ccentropy_add_entropy(e4, 20, 8, in, &ready);
	printf("lock add %d %d\n", r, ready);
	r = ccentropy_get_seed(e4, 20, out);
	show("seed", r, out, 20);
	printf("lock reset %d\n", ccentropy_reset(e4));
	return 0;
}
