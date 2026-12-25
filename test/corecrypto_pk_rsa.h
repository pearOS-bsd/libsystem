/* SPDX-License-Identifier: BSD-2-Clause */
/* RSA: DER import and export, the key blocks, the raw operations, the paddings and the v1.5 signature checks.  The keys are made for the test. */
#include "rsa.h"
#include "rsa_test_keys.h"

/* the block's words, the function pointers left out */
static void block(const char *tag, const cc_unit *w, size_t count, size_t n)
{
	uint64_t h = 1469598103934665603ULL;
	for (size_t i = 0; i < count; i++) {
		if (i == 2) continue;
		if (i > 4 + 4 * n) {	/* the fields of p and q have one too */
			size_t np = w[4 + 4 * n], zq = 4 + 4 * n + 4 + 2 * np;
			if (i == 4 + 4 * n + 2 || i == zq + 2) continue;
		}
		h = (h ^ w[i]) * 1099511628211ULL;
	}
	printf("%s %zu %llx\n", tag, count, (unsigned long long)h);
}

static void rsa_one(const uint8_t *der, size_t derlen, const uint8_t *pubder, size_t publen)
{
	static cc_unit fk[2048], pk[1024], a[128], b[128], c[128];
	static uint8_t o[4096], em[1024], dg[64];
	ccrsa_full_ctx_t full = (void *)fk;
	ccrsa_pub_ctx_t pub = (void *)pk;
	size_t n = ccrsa_import_priv_n(derlen, der), pn = ccrsa_import_pub_n(publen, pubder);
	printf("n %zu %zu %zu\n", n, pn, ccrsa_import_pub_n(derlen, der));
	memset(fk, 0, sizeof fk); memset(pk, 0, sizeof pk);
	full->n = n; pub->n = pn;
	int rc = ccrsa_import_priv(full, derlen, der); printf("import_priv %d\n", rc);
	rc = ccrsa_import_pub(pub, publen, pubder); printf("import_pub %d\n", rc);
	size_t np = (size_t)fk[4 + 4 * n], nq;
	nq = (size_t)fk[4 + 4 * n + 4 + 2 * np];
	block("full", fk, 4 + 4 * n + 8 + 2 * np + 2 * nq + 2 * np + nq, n);
	block("pub", pk, 4 + 3 * n, n);
	size_t bs = ccrsa_block_size(pub);
	printf("block %zu bitlen %zu\n", bs, cczp_bitlen((const struct cczp *)pk));
	size_t es = ccrsa_export_priv_size(full);
	rc = ccrsa_export_priv(full, es, o); printf("export %zu %d same %d\n", es, rc, es == derlen && !memcmp(o, der, es));
	rc = ccrsa_export_priv(full, es - 1, o); printf("exportshort %d\n", rc);

	memset(a, 0, sizeof a);
	fill((uint8_t *)a, bs - 1, 3);
	rc = ccrsa_priv_crypt(full, b, a); hex("priv", rc, b, 8 * n);
	rc = ccrsa_pub_crypt(pub, c, b); printf("pub %d back %d\n", rc, !memcmp(a, c, 8 * n));
	memset(c, 0xff, sizeof c);
	rc = ccrsa_pub_crypt(pub, b, c); printf("toolarge %d\n", rc);

	/* signatures */
	const struct ccdigest_info *di[] = { ccsha1_di(), ccsha256_di(), ccsha512_di() };
	for (int d = 0; d < 3; d++) {
		size_t h = di[d]->output_size;
		fill(dg, 64, 40 + d);
		for (int withoid = 0; withoid < 2; withoid++) {
			const uint8_t *oid = withoid ? di[d]->oid : NULL;
			memset(em, 0x55, bs);
			rc = ccrsa_emsa_pkcs1v15_encode(bs, em, h, dg, oid); hex("emsa", rc, em, bs);
			printf("emsaver %d", ccrsa_emsa_pkcs1v15_verify(bs, em, h, dg, oid));
			dg[0] ^= 1; printf(" %d\n", ccrsa_emsa_pkcs1v15_verify(bs, em, h, dg, oid) != 0); dg[0] ^= 1;
			ccn_read_uint(n, a, bs, em);
			ccrsa_priv_crypt(full, b, a);
			uint8_t sig[512];
			ccn_write_uint_padded(n, b, bs, sig);
			bool valid = 7;
			rc = ccrsa_verify_pkcs1v15(pub, oid, h, dg, bs, sig, &valid); printf("verify %d %d", rc, valid);
			sig[9] ^= 1; rc = ccrsa_verify_pkcs1v15(pub, oid, h, dg, bs, sig, &valid); printf(" bad %d %d", rc, valid); sig[9] ^= 1;
			rc = ccrsa_verify_pkcs1v15(pub, oid, h, dg, bs - 1, sig, &valid); printf(" short %d %d", rc, valid);
			rc = ccrsa_verify_pkcs1v15_allowshortsigs(pub, oid, h, dg, bs, sig, &valid); printf(" allow %d %d\n", rc, valid);
			uint8_t canary[16];
			memset(canary, 0x33, 16);
			rc = ccrsa_verify_pkcs1v15_digest(pub, oid, h, dg, bs, sig, canary); hex("canary", rc, canary, 16);
			memset(canary, 0x33, 16); dg[1] ^= 1;
			rc = ccrsa_verify_pkcs1v15_digest(pub, oid, h, dg, bs, sig, canary); hex("canarybad", rc, canary, 16); dg[1] ^= 1;
		}
		uint8_t salt[64];
		fill(salt, 64, 77);
		static const int sl[] = { 0, 20, 32 };
		for (int s = 0; s < 3; s++) {
			size_t bits = cczp_bitlen((const struct cczp *)pk) - 1;
			memset(em, 0, sizeof em);
			rc = ccrsa_emsa_pss_encode(di[d], di[d], sl[s], salt, h, dg, bits, em); hex("pss", rc, em, (bits + 7) / 8);
			if (!rc) {
				uint8_t copy[512];
				memcpy(copy, em, (bits + 7) / 8);
				printf("pssver %d", ccrsa_emsa_pss_decode(di[d], di[d], sl[s], h, dg, bits, copy));
				memcpy(copy, em, (bits + 7) / 8); copy[3] ^= 1;
				printf(" %d\n", ccrsa_emsa_pss_decode(di[d], di[d], sl[s], h, dg, bits, copy));
			}
		}
		/* encryption */
		static const int ml[] = { 0, 1, 32 };
		for (int m = 0; m < 3; m++) {
			uint8_t msg[64], got[512];
			size_t gl = sizeof got;
			fill(msg, 64, 90 + m);
			det_seed = 11;
			memset(a, 0, sizeof a);
			rc = ccrsa_oaep_encode(di[d], &det, bs, a, ml[m], msg); hex("oaep", rc, a, rc ? 0 : 8 * n);
			if (!rc) {
				memcpy(c, a, sizeof a);
				rc = ccrsa_oaep_decode(di[d], &gl, got, bs, c); hex("oaepdec", rc, got, rc ? 0 : gl);
				a[1] ^= 1; gl = sizeof got; rc = ccrsa_oaep_decode(di[d], &gl, got, bs, a); printf("oaepbad %d\n", rc);
			}
			det_seed = 12;
			memset(a, 0, sizeof a);
			rc = ccrsa_eme_pkcs1v15_encode(&det, bs, a, ml[m], msg); hex("eme", rc, a, 8 * n);
			memcpy(c, a, sizeof a); gl = sizeof got;
			rc = ccrsa_eme_pkcs1v15_decode(&gl, got, bs, c); hex("emedec", rc, got, rc ? 0 : gl);
			memcpy(c, a, sizeof a); gl = sizeof got;
			rc = ccrsa_eme_pkcs1v15_decode_safe(full, &gl, got, bs, c); hex("emesafe", rc, got, rc ? 0 : gl);
		}
	}
	/* a public key from its numbers */
	static uint8_t mod[512];
	ccn_write_uint_padded(n, fk + 3, bs, mod);
	memset(pk, 0, sizeof pk); pub->n = n;
	rc = ccrsa_make_pub(pub, 3, (const uint8_t *)"\1\0\1", bs, mod); printf("make %d\n", rc);
	block("made", pk, 4 + 3 * n, n);
	pub->n = n - 1; rc = ccrsa_make_pub(pub, 3, (const uint8_t *)"\1\0\1", bs, mod); printf("makesmall %d\n", rc);
	pub->n = n; mod[bs - 1] &= 0xfe; rc = ccrsa_make_pub(pub, 3, (const uint8_t *)"\1\0\1", bs, mod); printf("makeeven %d\n", rc);
	pub->n = n; rc = ccrsa_import_pub(pub, 10, pubder); printf("importbad %d %zu\n", rc, ccrsa_import_pub_n(10, pubder));
	full->n = n; rc = ccrsa_import_priv(full, 10, der); printf("importbadpriv %d %zu\n", rc, ccrsa_import_priv_n(10, der));
}

static void rsa(void)
{
	rsa_one(rsa1024_der, sizeof rsa1024_der, rsa1024_pub, sizeof rsa1024_pub);
	rsa_one(rsa2048_der, sizeof rsa2048_der, rsa2048_spki, sizeof rsa2048_spki);
	rsa_one(rsa1088_der, sizeof rsa1088_der, rsa1088_pub, sizeof rsa1088_pub);
	/* a generated key: only that it works */
	static cc_unit fk[2048], a[64], b[64], c[64];
	ccrsa_full_ctx_t full = (void *)fk;
	full->n = 16;
	int rc = ccrsa_generate_fips186_key(1024, full, 3, "\1\0\1", ccrng(NULL), ccrng(NULL));
	a[0] = 12345;
	rc |= ccrsa_priv_crypt(full, b, a); rc |= ccrsa_pub_crypt(full, c, b);
	printf("generated %d %zu %d\n", rc, ccrsa_block_size(full), !memcmp(a, c, 128));
}
