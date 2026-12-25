/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Collaborative key generation of two libcommonCrypto builds, on a Mac: every pairing of contributor and owner (Apple/Apple,
 * Apple/ours, ours/Apple, ours/ours) must agree on SK and on the key, and the calls must answer the same numbers.  The values are
 * random, so only agreement, sizes and status codes are printed.
 *   ckg_test OURS.dylib      (Apple's is the system's libcommonCrypto); or test/closed.sh OUT ckg
 */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	int (*csize)(size_t, int), (*ssize)(size_t, int), (*osize)(size_t, int);
	int (*ccreate)(size_t, int, void **), (*ocreate)(size_t, int, void **);
	void *(*params)(void);
	int (*csize2)(void *), (*ssize2)(void *), (*osize2)(void *);
	int (*ccreate2)(void *, void **), (*ocreate2)(void *, void **);
	void (*cdestroy[2])(void *), (*odestroy[2])(void *);
	int (*commit[2])(void *, void *, size_t);
	int (*share[2])(void *, const void *, size_t, void *, size_t);
	int (*cfinish[2])(void *, const void *, size_t, void *, size_t, void *, size_t, void **);
	int (*ofinish[2])(void *, const void *, size_t, void *, size_t, void **);
	int (*export)(int, void *, size_t *, int, void *);
	void (*release)(void *);
} lib;

static void *
sym(void *h, const char *name)
{
	void *p = dlsym(h, name);
	if (!p) { fprintf(stderr, "no %s\n", name); exit(1); }
	return p;
}

static void
load(lib *l, const char *path)
{
	void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	if (!h) { fprintf(stderr, "%s\n", dlerror()); exit(1); }
#define S(f, n) l->f = sym(h, n)
	S(csize, "CCCKGGetCommitmentSize"); S(ssize, "CCCKGGetShareSize"); S(osize, "CCCKGGetOpeningSize");
	S(ccreate, "CCCKGContributorCreate"); S(ocreate, "CCCKGOwnerCreate");
	S(params, "CCCKG2ParamsP224Sha256Version2");
	S(csize2, "CCCKG2GetCommitmentSize"); S(ssize2, "CCCKG2GetShareSize"); S(osize2, "CCCKG2GetOpeningSize");
	S(ccreate2, "CCCKG2ContributorCreate"); S(ocreate2, "CCCKG2OwnerCreate");
	S(cdestroy[0], "CCCKGContributorDestroy"); S(cdestroy[1], "CCCKG2ContributorDestroy");
	S(odestroy[0], "CCCKGOwnerDestroy"); S(odestroy[1], "CCCKG2OwnerDestroy");
	S(commit[0], "CCCKGContributorCommit"); S(commit[1], "CCCKG2ContributorCommit");
	S(share[0], "CCCKGOwnerGenerateShare"); S(share[1], "CCCKG2OwnerGenerateShare");
	S(cfinish[0], "CCCKGContributorFinish"); S(cfinish[1], "CCCKG2ContributorFinish");
	S(ofinish[0], "CCCKGOwnerFinish"); S(ofinish[1], "CCCKG2OwnerFinish");
	S(export, "CCECCryptorExportKey"); S(release, "CCECCryptorRelease");
#undef S
}

/* one run of version v (0: CCCKG, 1: CCCKG2); contributor of c, owner of o */
static void
run(lib *c, lib *o, int v, size_t bits, int alg, size_t sklen)
{
	void *con = NULL, *own = NULL, *pub = NULL, *priv = NULL;
	uint8_t com[64], sh[512], op[256], sk1[100], sk2[100], p1[256], p2[256], p3[256];
	int cl, sl, ol, e1, e2;
	if (v) {
		e1 = c->ccreate2(c->params(), &con); e2 = o->ocreate2(o->params(), &own);
		cl = c->csize2(c->params()); sl = o->ssize2(o->params()); ol = c->osize2(c->params());
	} else {
		e1 = c->ccreate(bits, alg, &con); e2 = o->ocreate(bits, alg, &own);
		cl = c->csize(bits, alg); sl = o->ssize(bits, alg); ol = c->osize(bits, alg);
	}
	printf("v%d %zu/%d create %d %d sizes %d %d %d\n", v + 1, bits, alg, e1, e2, cl, sl, ol);
	if (e1 || e2) return;
	/* out of order and wrong lengths */
	printf(" early: finish %d %d\n", c->cfinish[v](con, sh, sl, op, ol, sk1, sklen, &pub), o->ofinish[v](own, op, ol, sk2, sklen, &priv));
	printf(" short: commit %d share %d\n", c->commit[v](con, com, cl - 1), o->share[v](own, com, cl, sh, sl - 1));
	printf(" commit %d", c->commit[v](con, com, cl));
	printf(" again %d\n", c->commit[v](con, com, cl));
	printf(" share %d", o->share[v](own, com, cl, sh, sl));
	printf(" again %d\n", o->share[v](own, com, cl, sh, sl));
	printf(" cfinish short %d %d", c->cfinish[v](con, sh, sl - 1, op, ol, sk1, sklen, &pub), c->cfinish[v](con, sh, sl, op, ol - 1, sk1, sklen, &pub));
	sh[0] ^= 1;
	printf(" bad form %d", c->cfinish[v](con, sh, sl, op, ol, sk1, sklen, &pub));
	sh[0] ^= 1;
	sh[5] ^= 1;
	printf(" off curve %d\n", c->cfinish[v](con, sh, sl, op, ol, sk1, sklen, &pub));
	sh[5] ^= 1;
	printf(" cfinish %d", c->cfinish[v](con, sh, sl, op, ol, sk1, sklen, &pub));
	printf(" again %d\n", c->cfinish[v](con, sh, sl, op, ol, sk1, sklen, &pub));
	op[ol - 2] ^= 1;
	printf(" ofinish tampered %d", o->ofinish[v](own, op, ol, sk2, sklen, &priv));
	op[ol - 2] ^= 1;
	printf(" short %d", o->ofinish[v](own, op, ol - 1, sk2, sklen, &priv));
	printf(" ofinish %d", e2 = o->ofinish[v](own, op, ol, sk2, sklen, &priv));
	printf(" again %d\n", o->ofinish[v](own, op, ol, sk2, sklen, &priv));
	if (!e2 && pub && priv) {
		size_t n1 = sizeof p1, n2 = sizeof p2, n3 = sizeof p3;
		/* 0: binary (X9.63) */
		e1 = c->export(0, p1, &n1, 0, pub);
		e2 = o->export(0, p2, &n2, 0, priv);
		int e3 = o->export(0, p3, &n3, 1, priv);
		printf(" SK %s export %d %d %d len %zu %zu %zu public %s\n", memcmp(sk1, sk2, sklen) ? "DIFFER" : "equal", e1, e2, e3, n1, n2, n3,
		    n1 == n2 && !memcmp(p1, p2, n1) ? "equal" : "DIFFER");
		c->release(pub);
		o->release(priv);
	}
	c->cdestroy[v](con);
	o->odestroy[v](own);
}

int
main(int argc, char **argv)
{
	static lib l[2];
	if (argc != 2) return 2;
	load(&l[0], "/usr/lib/system/libcommonCrypto.dylib");
	load(&l[1], argv[1]);
	/* CCDigestAlgorithm: 8 SHA-1, 9 SHA-224, 10 SHA-256, 11 SHA-384, 12 SHA-512 */
	static const struct { size_t bits; int alg; size_t sk; } k[] = {
		{ 224, 10, 32 }, { 256, 10, 32 }, { 384, 11, 48 }, { 521, 12, 64 }, { 192, 8, 16 }, { 256, 9, 100 } };
	for (int c = 0; c < 2; c++)
		for (int o = 0; o < 2; o++) {
			printf("== contributor %s, owner %s\n", c ? "ours" : "Apple", o ? "ours" : "Apple");
			for (size_t i = 0; i < sizeof k / sizeof *k; i++) run(&l[c], &l[o], 0, k[i].bits, k[i].alg, k[i].sk);
			run(&l[c], &l[o], 1, 224, 10, 32);
			run(&l[c], &l[o], 1, 224, 10, 80);
		}
	for (int i = 0; i < 2; i++)
		printf("bad sizes %d %d %d\n", l[i].csize(100, 10), l[i].ssize(256, 99), l[i].osize(255, 10));
	return 0;
}
