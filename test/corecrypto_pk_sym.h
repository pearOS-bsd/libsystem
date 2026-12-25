/* SPDX-License-Identifier: BSD-2-Clause */
/* big number arithmetic, SIV and scrypt */
static void bignum(void)
{
	cc_unit a[5] = { ~0ULL, ~0ULL, 5, 0, ~0ULL }, b[5] = { 1, 0, 7, 9, 1 }, r[5];
	for (int n = 0; n <= 5; n++) {
		memset(r, 0x11, sizeof r);
		cc_unit c = ccn_add(n, r, a, b); hex("add", (int)c, r, sizeof r);
		c = ccn_add1(n, r, a, 3); hex("add1", (int)c, r, sizeof r);
		memcpy(r, a, sizeof r); ccn_swap(n, r); hex("swap", n, r, sizeof r);
		memcpy(r, a, sizeof r); ccn_zero(n, r); hex("zero", n, r, sizeof r);
	}
	memcpy(r, a, sizeof r);
	ccn_set_bit(r, 70, 0); ccn_set_bit(r, 200, 1); ccn_set_bit(r, 3, 0); ccn_set_bit(r, 130, 7); hex("bit", 0, r, sizeof r);
}

static void siv(void)
{
	const struct ccmode_siv *e = ccaes_siv_encrypt_mode(), *d = ccaes_siv_decrypt_mode();
	uint8_t key[64], nonce[32], aad[64];
	static const int lens[] = { 0, 1, 15, 16, 17, 31, 32, 33, 100, 1000 };
	fill(key, 64, 1); fill(nonce, 32, 2); fill(aad, 64, 3);
	printf("sivmode %zu\n", e->block_size);
	for (int kl = 16; kl <= 64; kl += 8) {
		void *ctx = calloc(1, e->size);
		printf("sivinit %d %d\n", kl, ccsiv_init(e, ctx, kl, key));
		free(ctx);
	}
	for (int kl = 32; kl <= 64; kl += 16)
		for (int i = 0; i < 10; i++) {
			size_t n = lens[i], cl = ccsiv_ciphertext_size(e, n);
			for (int v = 0; v < 4; v++) {
				size_t nl = v & 1 ? 12 : 0, al = v & 2 ? 20 : 0;
				memset(out, 0, cl);
				int rc = ccsiv_one_shot(e, kl, key, nl, nonce, al, aad, n, in, out); hex("siv", rc, out, cl);
				rc = ccsiv_one_shot(d, kl, key, nl, nonce, al, aad, cl, out, back); hex("sivd", rc, back, n);
				if (n) {
					out[0] ^= 1;
					memset(back, 0x55, n);
					rc = ccsiv_one_shot(d, kl, key, nl, nonce, al, aad, cl, out, back); hex("sivbad", rc, back, n);
				}
			}
		}
	printf("sivsize %zu %zu %zu\n", ccsiv_plaintext_size(d, 0), ccsiv_plaintext_size(d, 16), ccsiv_plaintext_size(d, 40));
	/* several pieces of associated data, the nonce between them */
	void *ctx = calloc(1, e->size);
	int rc = ccsiv_init(e, ctx, 32, key);
	rc |= ccsiv_aad(e, ctx, 5, aad); rc |= ccsiv_set_nonce(e, ctx, 16, nonce); rc |= ccsiv_aad(e, ctx, 0, aad); rc |= ccsiv_aad(e, ctx, 33, aad);
	rc |= ccsiv_crypt(e, ctx, 40, in, out); hex("sivsteps", rc, out, 56);
	free(ctx);
}

static void scrypt(void)
{
	static const struct { uint64_t n; uint32_t r, p; } t[] = { { 2, 1, 1 }, { 16, 1, 1 }, { 1024, 8, 2 }, { 1, 1, 1 }, { 64, 3, 5 }, { 3, 1, 1 }, { 0, 1, 1 }, { 16, 0, 1 }, { 16, 1, 0 }, { 1ULL << 60, 8, 1 } };
	for (int i = 0; i < 10; i++) {
		int64_t s = ccscrypt_storage_size(t[i].n, t[i].r, t[i].p);
		printf("scryptsize %lld\n", (long long)s);
		if (s > 0 && s < (1 << 24)) {
			void *buf = malloc(s);
			memset(out, 0, 100);
			int rc = ccscrypt(8, "password", 4, "salt", buf, t[i].n, t[i].r, t[i].p, 100, out);
			hex("scrypt", rc, out, 100);
			free(buf);
		}
	}
}

/* HMAC over MD2: its output fills its block, and macOS adds no padding block in the outer hash */
static void hmacmd2(void)
{
	static const int kl[] = { 0, 8, 16, 17, 64, 100 }, ml[] = { 0, 5, 16, 40 };
	uint8_t mac[16];
	for (int i = 0; i < 6; i++)
		for (int j = 0; j < 4; j++) {
			cchmac(&ccmd2_ltc_di, kl[i], in + 100, ml[j], in, mac);
			hex("hmacmd2", 0, mac, 16);
		}
}
