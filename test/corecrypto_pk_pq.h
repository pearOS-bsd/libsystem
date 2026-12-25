/* SPDX-License-Identifier: BSD-2-Clause */
/* ML-KEM, Kyber, ML-DSA: part of corecrypto_pk_test.c */

/* a short mark of a long string */
static void mark(const char *tag, int rc, const void *p, size_t n)
{
	uint8_t d[32];
	ccdigest(ccsha256_di(), n, p, d);
	hex(tag, rc, d, rc ? 0 : 32);
}

static void pq(void)
{
	static uint64_t a[1200], b[1200];
	static uint8_t pk[8192], sk[8192], ct[8192], ss[64], ss2[64], sig[8192];
	static const struct cckem_info *(*const kems[])(void) = { cckem_mlkem768, cckem_mlkem1024, cckem_kyber768, cckem_kyber1024 };
	for (int k = 0; k < 4; k++) {
		const struct cckem_info *in = kems[k]();
		size_t pl = cckem_pubkey_nbytes_info(in), sl = cckem_privkey_nbytes_info(in), cl = cckem_encapsulated_key_nbytes_info(in), kl = cckem_shared_key_nbytes_info(in), len;
		printf("kem %zu %zu %zu %zu %zu %zu\n", cckem_sizeof_full_ctx(in), cckem_sizeof_pub_ctx(in), pl, sl, cl, kl);
		cckem_full_ctx_init((void *)a, in);
		printf("kem nbytes %zu %zu %zu %zu\n", cckem_pubkey_nbytes_ctx((void *)a), cckem_privkey_nbytes_ctx((void *)a), cckem_encapsulated_key_nbytes_ctx((void *)a), cckem_shared_key_nbytes_ctx((void *)a));
		for (int r = 0; r < 4; r++) {
			det_seed = 500 + 10 * k + r;
			printf("kem gen %d\n", cckem_generate_key((void *)a, &det));
			len = sizeof pk;
			int e = cckem_export_pubkey((void *)a, &len, pk);
			mark("kem pk", e, pk, len);
			len = sizeof sk;
			e = cckem_export_privkey((void *)a, &len, sk);
			mark("kem sk", e, sk, len);
			e = cckem_encapsulate((void *)a, cl, ct, kl, ss, &det);
			mark("kem ct", e, ct, cl);
			hex("kem ss", e, ss, kl);
			e = cckem_decapsulate((void *)a, cl, ct, kl, ss2);
			hex("kem dec", e, ss2, kl);
			ct[r] ^= 1;
			e = cckem_decapsulate((void *)a, cl, ct, kl, ss2);
			hex("kem dec bad", e, ss2, kl);
			cckem_full_ctx_init((void *)b, in);
			printf("kem imp %d %d %d\n", cckem_import_privkey(in, sl, sk, (void *)b), cckem_import_privkey(in, sl - 1, sk, (void *)b), cckem_import_pubkey(in, pl + 1, pk, (void *)b));
			e = cckem_decapsulate((void *)b, cl, ct, kl, ss2);
			hex("kem dec imported", e, ss2, kl);
			printf("kem imp pub %d\n", cckem_import_pubkey(in, pl, pk, (void *)b));
			e = cckem_encapsulate(cckem_public_ctx((void *)b), cl, ct, kl, ss, &det);
			mark("kem ct imported", e, ct, cl);
		}
		len = pl - 1;
		printf("kem short %d %d %d\n", cckem_export_pubkey((void *)a, &len, pk), cckem_decapsulate((void *)a, cl - 1, ct, kl, ss2), cckem_encapsulate((void *)a, cl, ct, kl - 1, ss, &det));
	}
	static const struct ccmldsa_params *(*const dsas[])(void) = { ccmldsa65, ccmldsa87 };
	for (int k = 0; k < 2; k++) {
		const struct ccmldsa_params *p = dsas[k]();
		size_t pl = ccmldsa_pubkey_nbytes_params(p), sl = ccmldsa_privkey_nbytes_params(p), gl = ccmldsa_signature_nbytes_params(p);
		printf("dsa %zu %zu %zu %zu %zu\n", ccmldsa_sizeof_full_ctx(p), ccmldsa_sizeof_pub_ctx(p), pl, sl, gl);
		for (int r = 0; r < 3; r++) {
			det_seed = 700 + 10 * k + r;
			ccmldsa_full_ctx_init((void *)a, p);
			printf("dsa gen %d %zu %zu %zu\n", ccmldsa_generate_key((void *)a, &det), ccmldsa_pubkey_nbytes_ctx((void *)a), ccmldsa_privkey_nbytes_ctx((void *)a), ccmldsa_signature_nbytes_ctx((void *)a));
			int e = ccmldsa_export_pubkey(ccmldsa_public_ctx((void *)a), pl, pk);
			mark("dsa pk", e, pk, pl);
			e = ccmldsa_export_privkey((void *)a, sl, sk);
			mark("dsa sk", e, sk, sl);
			e = ccmldsa_sign((void *)a, gl, sig, 100 * r, in, &det);
			mark("dsa sig", e, sig, gl);
			printf("dsa verify %d", ccmldsa_verify(ccmldsa_public_ctx((void *)a), gl, sig, 100 * r, in));
			printf(" %d", ccmldsa_verify((void *)a, gl, sig, 100 * r + 1, in));
			printf(" %d", ccmldsa_verify((void *)a, gl - 1, sig, 100 * r, in));
			sig[r] ^= 4;
			printf(" %d\n", ccmldsa_verify((void *)a, gl, sig, 100 * r, in));
			e = ccmldsa_sign_with_context((void *)a, gl, sig, 64, in, r * 100, in + 9, &det);
			mark("dsa sig ctx", e, sig, gl);
			printf("dsa verify ctx %d", ccmldsa_verify_with_context((void *)a, gl, sig, 64, in, r * 100, in + 9));
			printf(" %d", ccmldsa_verify_with_context((void *)a, gl, sig, 64, in, r * 100 + 1, in + 9));
			printf(" %d\n", ccmldsa_verify((void *)a, gl, sig, 64, in));
			printf("dsa imp %d %d\n", ccmldsa_import_privkey(p, sl, sk, (void *)b), ccmldsa_import_privkey(p, sl - 1, sk, (void *)b));
			e = ccmldsa_sign((void *)b, gl, sig, 33, in, &det);
			mark("dsa sig imported", e, sig, gl);
			printf("dsa imp pub %d %d\n", ccmldsa_import_pubkey(p, pl, pk, (void *)b), ccmldsa_import_pubkey(p, pl + 1, pk, (void *)b));
			printf("dsa verify imported %d\n", ccmldsa_verify((void *)b, gl, sig, 33, in));
		}
		printf("dsa bad %d %d %d %d\n", ccmldsa_export_pubkey((void *)a, pl - 1, pk), ccmldsa_export_privkey((void *)a, sl + 1, sk), ccmldsa_sign((void *)a, gl - 1, sig, 1, in, &det),
		    ccmldsa_sign_with_context((void *)a, gl, sig, 1, in, 256, in, &det));
	}
}
