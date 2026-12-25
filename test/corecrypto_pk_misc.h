/* SPDX-License-Identifier: BSD-2-Clause */
/* cclr, deterministic EC keys, ECPrivateKey DER: part of corecrypto_pk_test.c */

static void lr(void)
{
	const struct ccmode_ecb *m = ccaes_ecb_encrypt_mode();
	static uint64_t ecb[128];
	uint64_t c[8];
	uint8_t key[16], a[16], b[16], d[16];
	fill(key, sizeof key, 3);
	m->init(m, ecb, sizeof key, key);
	for (size_t bits = 0; bits <= 136; bits += 4)
		for (size_t r = 3; r <= 11; r += bits % 40 == 8 ? 1 : 4) {
			int e = cclr_aes_init((void *)c, m, ecb, bits, r);
			printf("lr %zu %zu init %d\n", bits, r, e);
			if (e) continue;
			fill(a, sizeof a, (unsigned)(bits + r));
			size_t n = cclr_block_nbytes((void *)c);
			e = cclr_encrypt_block((void *)c, n, b, a);
			hex("lr enc", e, b, n);
			e = cclr_decrypt_block((void *)c, n, d, b);
			hex("lr dec", e, d, n);
			printf("lr short %d\n", cclr_encrypt_block((void *)c, n - 1, b, a));
		}
}

static void ec_more(void)
{
	static uint64_t key[64], back_key[64];
	static uint8_t ent[2048], der[512], blob[512];
	static const size_t bits[] = { 192, 224, 256, 384, 521 };
	static const uint32_t flags[] = { 0, 1, 4, 5, 8, 9, 0x10, 0x11, 0x19, 0x59, 0x1d, 0xc };
	for (int i = 0; i < 5; i++) {
		ccec_const_cp_t cp = ccec_get_cp(bits[i]);
		size_t b = (bits[i] + 7) / 8, w = (bits[i] + 63) / 64 * 8;
		for (int f = 0; f < 12; f++)
			for (int l = 0; l < 7; l++) {
				size_t len = l == 0 ? b + 7 : l == 1 ? b + 8 : l == 2 ? w : l == 3 ? w - 1 : l == 4 ? 11 * w : l == 5 ? 11 * w - 1 : l == 6 ? 129 : 0;
				fill(ent, sizeof ent, (unsigned)(i * 100 + f * 7 + l));
				if (f % 3 == 2) memset(ent, 0xff, w + 3);	/* a first candidate above the order */
				det_seed = 40;
				/* macOS subtracts the skipped words from a shorter length and reads past the entropy; ours answers -10 */
				if ((flags[f] & 0x19) == 0x19 && len < w) continue;
				memset(key, 0, sizeof key);
				int e = ccec_generate_key_deterministic(cp, len, ent, &det, flags[f], (void *)key);
				printf("ecdet %zu flags %x len %zu rc %d", bits[i], flags[f], len, e);
				if (!e) {
					ccec_x963_export(1, blob, (void *)key);
					hex(" key", 0, blob, 1 + 3 * b);
				} else
					printf("\n");
			}
		/* ECPrivateKey with and without the public point */
		fill(ent, sizeof ent, 5);
		det_seed = 41;
		if (ccec_generate_key_deterministic(cp, 11 * w, ent, &det, 0x19, (void *)key)) continue;
		ccec_x963_export(1, blob, (void *)key);
		for (int v = 0; v < 6; v++) {
			size_t n = 0, pl = 2 * b + 1, kl = v == 3 ? b - 1 : b;
			uint8_t body[320];
			body[n++] = 2; body[n++] = 1; body[n++] = v == 4 ? 2 : 1;
			body[n++] = 4; body[n++] = (uint8_t)kl; memcpy(body + n, blob + pl, kl); n += kl;
			if (v != 1) { static const uint8_t oid[] = { 0xa0, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7 }; memcpy(body + n, oid, sizeof oid); n += sizeof oid; }
			if (v != 2) {
				size_t bl = v == 5 ? 3 : pl + 1;
				body[n++] = 0xa1;
				if (bl + 2 > 127) { body[n++] = 0x81; body[n++] = (uint8_t)(bl + 3); body[n++] = 3; body[n++] = 0x81; } else { body[n++] = (uint8_t)(bl + 2); body[n++] = 3; }
				body[n++] = (uint8_t)bl; body[n++] = 0;
				memcpy(body + n, blob, bl - 1); n += bl - 1;
			}
			size_t len = 0;
			der[len++] = 0x30;
			if (n > 127) der[len++] = 0x81;
			der[len++] = (uint8_t)n;
			memcpy(der + len, body, n); len += n;
			ccoid_t oid = { 0 };
			size_t kn = 0;
			int e = ccec_der_import_priv_keytype(len, der, &oid, &kn);
			printf("ecder %zu v%d type %d %zu oid %d\n", bits[i], v, e, e ? 0 : kn, !e && oid.oid ? oid.oid[1] : 0);
			memset(back_key, 0, sizeof back_key);
			e = ccec_der_import_priv(cp, len, der, (void *)back_key);
			printf("ecder %zu v%d import %d", bits[i], v, e);
			if (!e) {
				uint8_t out[256];
				ccec_x963_export(1, out, (void *)back_key);
				hex(" key", 0, out, 1 + 3 * b);
			} else
				printf("\n");
		}
	}
}
