/* SPDX-License-Identifier: BSD-2-Clause */
/* ECIES: part of corecrypto_pk_test.c */

static void ecies(void)
{
	static uint64_t key[64];
	static uint8_t c[512], p[128], msg[64];
	static const uint32_t opts[] = { 2, 3, 4, 5, 6, 0x12, 0x14, 0x22, 0x23, 0x24, 0x32, 0x13, 0x25, 0x34 };	/* macOS crashes without a public value format */
	fill(msg, sizeof msg, 11);
	for (int k = 0; k < 2; k++) {
		ccec_const_cp_t cp = ccec_get_cp(k ? 384 : 256);
		det_seed = 1000 + k;
		ccec_generate_key(cp, &det, (void *)key);
		for (int o = 0; o < 14; o++)
			for (int v = 0; v < 4; v++) {
				struct ccecies_gcm e, d;
				uint32_t kl = v == 3 ? 20 : v ? 32 : 16, tl = v == 2 ? 12 : 16;
				int se = ccecies_encrypt_gcm_setup(&e, ccsha256_di(), &det, ccaes_gcm_encrypt_mode(), kl, tl, opts[o]);
				int sd = ccecies_encrypt_gcm_setup(&d, ccsha256_di(), &det, ccaes_gcm_decrypt_mode(), kl, tl, opts[o]);
				printf("ecies setup %d %d %d %d", se, sd, ccecies_encrypt_gcm_setup(&d, ccsha256_di(), &det, ccaes_gcm_decrypt_mode(), kl, 11, opts[o]),
				    ccecies_encrypt_gcm_setup(&e, ccsha256_di(), &det, ccaes_gcm_encrypt_mode(), kl, 17, opts[o]));
				ccecies_encrypt_gcm_setup(&e, ccsha256_di(), &det, ccaes_gcm_encrypt_mode(), kl, tl, opts[o]);
				ccecies_encrypt_gcm_setup(&d, ccsha256_di(), &det, ccaes_gcm_decrypt_mode(), kl, tl, opts[o]);
				if (se) { printf("\n"); continue; }
				for (int s = 0; s < 4; s++) {
					size_t len = s == 3 ? 0 : 33, s1 = s & 1 ? 7 : 0, s2 = s & 2 ? 9 : 0, n = ccecies_encrypt_gcm_ciphertext_size((void *)key, &e, len), out = sizeof c;
					printf("\necies sizes %zu %zu %zu %zu\n", n, ccecies_decrypt_gcm_plaintext_size((void *)key, &d, n), ccecies_decrypt_gcm_plaintext_size((void *)key, &d, 1),
					    ccecies_decrypt_gcm_plaintext_size((void *)key, &d, 0));
					det_seed = 1100 + s;
					memset(c, 0x55, sizeof c);
					int r = ccecies_encrypt_gcm((void *)key, &e, len, msg, s1, in, s2, in + 100, &out, c);
					hex("ecies enc", r, c, r ? 0 : out);
					if (r) continue;
					size_t pl = sizeof p;
					r = ccecies_decrypt_gcm((void *)key, &d, out, c, s1, in, s2, in + 100, &pl, p);
					hex("ecies dec", r, p, r ? 0 : pl);
					c[out - 1] ^= 1;
					pl = sizeof p;
					r = ccecies_decrypt_gcm((void *)key, &d, out, c, s1, in, s2, in + 100, &pl, p);
					printf("ecies bad %d", r);
					pl = 32;
					printf(" %d", ccecies_decrypt_gcm((void *)key, &d, out, c, s1, in, s2, in + 100, &pl, p));
					out = n - 1;
					printf(" %d", ccecies_encrypt_gcm((void *)key, &e, len, msg, s1, in, s2, in + 100, &out, c));
				}
				printf("\n");
			}
	}
}
