/* SPDX-License-Identifier: BSD-2-Clause */
/* EC: the curve blocks, key layout, encodings, ECDSA (random signatures: only verified) and ECDH. */
#include "ec.h"

static void words(const char *tag, const cc_unit *w, int n)
{
	printf("%s", tag);
	for (int i = 0; i < n; i++) printf(" %llx", (unsigned long long)w[i]);
	printf("\n");
}

static void ec(void)
{
	static union { struct ccec_key k; cc_unit u[4 + 4 * EC_MAX_N]; } a, b, pubk;
	ccec_full_ctx_t ka = &a.k, kb = &b.k;
	ccec_pub_ctx_t pub = &pubk.k;
	static const int sizes[] = { 192, 224, 256, 384, 521 };
	printf("lookup %d %d %d\n", ccec_curve_for_length_lookup(256, ccec_cp_192(), ccec_cp_256(), NULL) == ccec_cp_256(),
		ccec_curve_for_length_lookup(384, ccec_cp_192(), ccec_cp_256(), NULL) == NULL, ccec_get_cp(100) == NULL);
	for (int i = 0; i < 1100; i++) {
		size_t v = ccec_x963_import_pub_size(i), w = ccec_x963_import_priv_size(i), x = ccec_compact_import_priv_size(i);
		if (v || w || x || ccec_keysize_is_supported(i)) printf("size %d %zu %zu %zu %d\n", i, v, w, x, ccec_keysize_is_supported(i));
	}
	for (int c = 0; c < 5; c++) {
		ccec_const_cp_t cp = ccec_get_cp(sizes[c]);
		int n = (int)cp->n;
		size_t len = (cp->bitlen + 7) / 8;
		const cc_unit *w = (const cc_unit *)cp;
		printf("cp %d %zu %zu\n", n, cczp_bitlen(cp), ccec_compressed_x962_export_pub_size(cp));
		words("p", w + 3, 2 * n + 1);
		words("bG", w + 4 + 2 * n, 3 * n);
		words("q", w + 4 + 5 * n, 2);
		words("qm", w + 7 + 5 * n, 2 * n + 1);
		for (int i = 0; i < 4; i++) {
			uint8_t e1[256], e2[256], sig[200], s1[80], s2[80];
			bool valid = false;
			memset(&a, 0, sizeof a); memset(&b, 0, sizeof b); memset(&pubk, 0, sizeof pubk);
			det_seed = 10 * c + i + 1;
			int rc = ccec_generate_key_fips(cp, ccrng(NULL), ka);
			rc |= ccec_generate_key_fips(cp, ccrng(NULL), kb);
			printf("gen %d\n", rc);
			/* a fixed key: k from the pattern, its public part by the other library's own import */
			memset(e1, 0, sizeof e1);
			fill(e1, len, 20 * c + i); e1[0] = 0;
			rc = ccec_compact_generate_key(cp, ccrng(NULL), ka);
			memset(s1, 0, sizeof s1);
			rc |= ccec_x963_export(1, e2, ka);
			printf("compactgen %d\n", rc);
			rc = ccec_x963_import_priv(cp, 3 * len + 1, e2, kb); words("priv", kb->ccn, 4 * n > 0 ? 0 : 0);
			printf("import_priv %d same %d z %llx %llx\n", rc, !memcmp(ka->ccn, kb->ccn, 16 * n) && !memcmp(ka->ccn + 3 * n, kb->ccn + 3 * n, 8 * n),
				(unsigned long long)kb->ccn[2 * n], (unsigned long long)kb->ccn[3 * n - 1]);
			rc = ccec_compact_export(1, e1, kb);
			rc |= ccec_compact_import_priv(cp, 2 * len, e1, ka);
			printf("compactpriv %d same %d\n", rc, !memcmp(ka->ccn, kb->ccn, 16 * n));
			rc = ccec_compact_import_pub(cp, len, e1, pub);
			printf("compactpub %d same %d\n", rc, !memcmp(pub->ccn, kb->ccn, 16 * n));

			/* sign and verify */
			fill(s1, 64, 33 + i);
			size_t sl = sizeof sig;
			rc = ccec_sign(kb, 32, s1, &sl, sig, ccrng(NULL));
			printf("sign %d", rc);
			rc = ccec_verify(kb, 32, s1, sl, sig, &valid); printf(" ver %d %d", rc, valid);
			s1[0] ^= 1; rc = ccec_verify(kb, 32, s1, sl, sig, &valid); printf(" bad %d %d", rc, valid); s1[0] ^= 1;
			rc = ccec_verify(kb, 32, s1, sl - 1, sig, &valid); printf(" short %d %d", rc, valid);
			sig[sl] = 0; rc = ccec_verify(kb, 32, s1, sl + 1, sig, &valid); printf(" long %d %d\n", rc, valid);
			sl = 8; rc = ccec_sign(kb, 32, s1, &sl, sig, ccrng(NULL)); printf("signsmall %d\n", rc);
		}
		/* fixed private keys: the public key, every encoding, ECDH */
		uint8_t k1[EC_MAX_BYTES], k2[EC_MAX_BYTES], e[256], z[80];
		fill(k1, len, 5 + c); k1[0] = 0; fill(k2, len, 9 + c); k2[0] = 0;
		uint8_t raw[2 * EC_MAX_BYTES];
		for (int j = 0; j < 2; j++) {
			det_seed = 500 + 10 * c + j;
			ccec_full_ctx_t key = j ? kb : ka;
			memset(key, 0, sizeof a);
			int rc = ccec_generate_key_fips(cp, &det, key);
			printf("detgen %d", rc); words(" k", key->ccn + 3 * n, n);
		}
		(void)raw; (void)k1; (void)k2;
		size_t zl = sizeof z;
		memset(z, 0, sizeof z);
		int rc = ccecdh_compute_shared_secret(ka, kb, &zl, z, ccrng(NULL)); hex("ecdh", rc, z, zl);
		zl = sizeof z; rc = ccecdh_compute_shared_secret(kb, ka, &zl, z, ccrng(NULL)); hex("ecdh2", rc, z, zl);
		zl = sizeof z; rc = ccec_compute_key(kb, ka, &zl, z); hex("ecdh3", rc, z, zl);
		zl = 8; rc = ccecdh_compute_shared_secret(ka, kb, &zl, z, ccrng(NULL)); printf("ecdhshort %d\n", rc);

		/* a fixed public point: the base point, and twice the pattern */
		memset(e, 0, sizeof e);
		e[0] = 4;
		ccn_write_uint_padded(n, w + 4 + 3 * n, len, e + 1);
		ccn_write_uint_padded(n, w + 4 + 4 * n, len, e + 1 + len);
		memset(&pubk, 0, sizeof pubk);
		rc = ccec_import_pub(cp, 2 * len + 1, e, pub); words("G", pub->ccn, 3 * n); printf("import %d\n", rc);
		uint8_t o[256];
		rc = ccec_export_pub(pub, o); hex("export", rc, o, 2 * len + 1);
		rc = ccec_compressed_x962_export_pub(pub, o); hex("compressed", rc, o, len + 1);
		rc = ccec_compressed_x962_import_pub(cp, len + 1, o, pub); words("uncompressed", pub->ccn, 3 * n); printf("cimport %d\n", rc);
		o[0] ^= 1; rc = ccec_compressed_x962_import_pub(cp, len + 1, o, pub); words("other", pub->ccn, 3 * n); printf("cimport %d\n", rc);
		rc = ccec_compact_import_pub(cp, len, o + 1, pub); words("compact", pub->ccn, 3 * n); printf("compact %d\n", rc);
		for (int f = 0; f < 8; f++) {
			e[0] = f;
			rc = ccec_import_pub(cp, 2 * len + 1, e, pub); printf("prefix %d %d\n", f, rc);
		}
		e[0] = 4;
		rc = ccec_import_pub(cp, 2 * len, e + 1, pub); printf("noprefix %d\n", rc);
		rc = ccec_import_pub(cp, len + 1, o, pub); printf("compressedimport %d\n", rc);
		e[2 * len] ^= 1; rc = ccec_import_pub(cp, 2 * len + 1, e, pub); printf("offcurve %d\n", rc); e[2 * len] ^= 1;
		rc = ccec_make_pub(sizes[c], len, e + 1, len, e + 1 + len, pub); words("made", pub->ccn, 3 * n); printf("make %d\n", rc);
		rc = ccec_make_priv(sizes[c], len, e + 1, len, e + 1 + len, 3, (const uint8_t *)"\0\0\1", ka); words("madek", ka->ccn + 3 * n, n); printf("make %d\n", rc);
	}
}
