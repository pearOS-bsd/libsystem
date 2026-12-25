/* SPDX-License-Identifier: BSD-2-Clause */
/* HPKE: part of corecrypto_pk_test.c */

static void hpke(void)
{
	static struct cchpke_ctx c;
	static uint8_t pk[32], sk[32], enc[32], m[80], out[96], tag[16], x[100];
	const struct cchpke_params *p = cchpke_params_x25519_AESGCM128_HKDF_SHA256();
	printf("hpke sizes %zu %zu %zu %zu %zu\n", cchpke_params_sizeof_kdf_hash(p), cchpke_params_sizeof_aead_key(p), cchpke_params_sizeof_aead_tag(p),
	    cchpke_params_sizeof_aead_nonce(p), cchpke_params_sizeof_kem_enc(p));
	fill(m, sizeof m, 21);
	det_seed = 1200;
	cccurve25519_make_key_pair(&det, pk, sk);
	for (int i = 0; i < 6; i++) {
		static const size_t il[] = { 0, 1, 16, 32, 64, 65 };
		det_seed = 1210 + i;
		memset(enc, 0, sizeof enc);
		int r = cchpke_initiator_setup(&c, p, &det, 32, pk, il[i], m, 32, enc);
		hex("hpke setup", r, enc, r ? 0 : 32);
		printf("hpke draws %d\n", det_seed - 1210 - i);
		if (r) continue;
		for (int n = 0; n < 3; n++) {
			size_t len = n * 31;
			r = cchpke_initiator_encrypt(&c, n * 5, m + 3, len, m, out, 16, tag);
			hex("hpke ct", r, out, r ? 0 : len);
			hex("hpke tag", r, tag, r ? 0 : 16);
			r = cchpke_initiator_export(&c, il[n + 2], m + 1, n * 33 + 1, x);
			hex("hpke export", r, x, r ? 0 : n * 33 + 1);
		}
	}
	printf("hpke bad %d %d\n", cchpke_initiator_setup(&c, p, &det, 31, pk, 0, m, 32, enc), cchpke_initiator_setup(&c, p, &det, 32, pk, 0, m, 31, enc));
}
