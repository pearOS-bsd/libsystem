/* SPDX-License-Identifier: BSD-2-Clause */
/* ccsigma: both sides of the three key exchanges and the exclave session: the same lines from Apple's library and from ours. */
#include "sigma.h"
#include "corecrypto_show.h"

static uint64_t am[0x400 / 8], bm[0x400 / 8];
#define A ((struct ccsigma_ctx *)am)
#define B ((struct ccsigma_ctx *)bm)
static uint8_t x[300], y[300], z[300], tag[16], sig[128], key[97], pubkey[65];

static int mysign(void *arg, size_t dlen, const uint8_t *digest, size_t *siglen, uint8_t *s, struct ccrng_state *r)
{
	(void)arg; (void)r;
	show("to sign", (long)*siglen, digest, dlen);
	memset(s, 0x5a, *siglen);
	return 77;
}

static void sessions(void)
{
	const struct ccsigma_session_info *si = ccsigma_exclave_pairing_session_info();
	static uint64_t mem[4][16];
	struct ccsigma_session *s[4];
	for (int i = 0; i < 4; i++) s[i] = (void *)mem[i];
	static const size_t cl[] = { 0, 1, 19, 20 };
	for (int c = 0; c < 4; c++) {
		int r = ccsigma_session_init(A, 8, cl[c], "context of the sessions", si, s[0], s[1]);
		int q = ccsigma_session_init(B, 8, cl[c], "context of the sessions", si, s[2], s[3]);
		printf("session init %d %d\n", r, q);
		if (r || q) continue;
		for (int i = 0; i < 4; i++) {
			memset(x, 0, sizeof x);
			r = ccsigma_session_export(s[i], 54, x);
			show("export", r, x, 54);
		}
		printf("export short %d\n", ccsigma_session_export(s[0], 53, x));
		uint64_t seq = 9;
		for (int i = 0; i < 3; i++) {
			memset(y, 0, sizeof y);
			r = ccsigma_session_seal(s[0], 5, "aaaaa", 40 + i, "0123456789012345678901234567890123456789012", y, tag, &seq);
			show("sealed", r, y, 43);
			show("tag", (long)seq, tag, 16);
			memset(z, 7, sizeof z);
			if (i == 1) {
				tag[3] ^= 1;
				r = ccsigma_session_open(s[3], 5, "aaaaa", 40 + i, y, z, tag, seq);
				show("forged", r, z, 43);
				tag[3] ^= 1;
			}
			r = ccsigma_session_open(s[3], 5, "aaaaa", 40 + i, y, z, tag, seq);
			show("opened", r, z, 43);
			printf("again %d\n", ccsigma_session_open(s[3], 5, "aaaaa", 40 + i, y, z, tag, seq));
		}
		printf("wrong way %d %d\n", ccsigma_session_seal(s[1], 0, "", 4, "abcd", y, tag, &seq), ccsigma_session_open(s[0], 0, "", 4, y, z, tag, 0));
		r = ccsigma_session_export(s[0], 54, x);
		x[46] = 0x10;
		int e = ccsigma_session_import(si, s[2], 54, x);
		memset(y, 0, sizeof y);
		int f = ccsigma_session_export(s[2], 54, y);
		show("imported", r * 10000 + e * 100 + f, y, 54);
		int bad[3];
		bad[0] = ccsigma_session_import(si, s[2], 53, x);
		x[0] = 2;
		bad[1] = ccsigma_session_import(si, s[2], 54, x);
		x[0] = 1; x[1] = 2;
		bad[2] = ccsigma_session_import(si, s[2], 54, x);
		printf("import bad %d %d %d\n", bad[0], bad[1], bad[2]);
		x[1] = 0;
		memset(x + 46, 0xff, 8);
		ccsigma_session_import(si, s[2], 54, x);
		memset(y, 1, sizeof y);
		r = ccsigma_session_seal(s[2], 0, "", 8, "abcdefgh", y, tag, &seq);
		show("last", r, y, 16);
		ccsigma_session_clear(s[2]);
		show("cleared", 0, mem[2], 72);
	}
}

static void run(const char *name, const struct ccsigma_info *info, int custom)
{
	printf("== %s\n", name);
	memset(am, 0, sizeof am);
	memset(bm, 0, sizeof bm);
	seed = 100;
	int a = ccsigma_init(info, A, 0, &rng), b = ccsigma_init(info, B, 1, &rng);
	printf("init %d %d peer %d %d\n", a, b, ccsigma_peer_role(A), ccsigma_peer_role(B));
	size_t la = 32, lb = 100;
	memset(x, 3, sizeof x);
	a = ccsigma_export_key_share(A, &la, x);
	show("short share", a, x, 34);
	la = 100;
	a = ccsigma_export_key_share(A, &la, x);
	b = ccsigma_export_key_share(B, &lb, y);
	show("share a", a, x, la);
	show("share b", b, y, lb);
	printf("import %d %d short %d\n", ccsigma_import_peer_key_share(A, lb, y), ccsigma_import_peer_key_share(B, la, x), ccsigma_import_peer_key_share(B, la - 1, x));
	printf("import %d\n", ccsigma_import_peer_key_share(B, la, x));
	show("kex init", 0, (uint8_t *)ccsigma_kex_init_ctx(A) + 16, 96);
	show("kex resp", 0, (uint8_t *)ccsigma_kex_resp_ctx(B) + 16, 96);
	printf("derive big %d\n", ccsigma_derive_session_keys(A, 250, z, &rng));
	a = ccsigma_derive_session_keys(A, 11, "extra bytes", &rng);
	b = ccsigma_derive_session_keys(B, 11, "extra bytes", &rng);
	printf("derive %d %d\n", a, b);
	for (size_t i = 0; i < 16; i++) {
		memset(z, 0, 64);
		int r = ccsigma_compute_mac(A, i, 20, "identity of somebody", z);
		show("mac", r, z, 32);
		memset(z, 0, 64);
		r = ccsigma_compute_mac(B, i, 20, "identity of somebody", z);
		show("mac b", r, z, 32);
	}
	/* two signing keys, made once from the repeating generator */
	uint8_t *id = (uint8_t *)"the identity";
	for (int side = 0; side < 2; side++) {
		static uint64_t km[32];
		seed = 900 + side;
		ccec_generate_key_fips(ccec_cp_256(), &rng, (ccec_full_ctx_t)km);
		ccec_x963_export(1, key, (ccec_full_ctx_t)km);
		memcpy(pubkey, key, 65);
		struct ccsigma_ctx *me = side ? B : A, *peer = side ? A : B;
		printf("keys %d %d short %d %d\n", ccsigma_import_signing_key(me, 97, key), ccsigma_import_peer_verification_key(peer, 65, pubkey),
		    ccsigma_import_signing_key(me, 96, key), ccsigma_import_peer_verification_key(peer, 64, pubkey));
		ccsigma_import_signing_key(me, 97, key);
		ccsigma_import_peer_verification_key(peer, 65, pubkey);
		memset(sig, 0, sizeof sig);
		int r = ccsigma_sign(me, sig, 12, id, &rng);
		int v = ccsigma_verify(peer, sig, 12, id);
		printf("sign %d verify %d other id %d\n", r, v, ccsigma_verify(peer, sig, 11, id));
		sig[40] ^= 1;
		printf("bad signature %d\n", ccsigma_verify(peer, sig, 12, id));
		if (custom) {
			ccsigma_set_signing_function(me, mysign, NULL);
			memset(sig, 0, sizeof sig);
			r = ccsigma_sign(me, sig, 12, id, &rng);
			show("custom", r, sig, 80);
		}
	}
	static const size_t pair[][2] = { { 0, 1 }, { 2, 3 }, { 5, 6 }, { 12, 13 }, { 14, 1 }, { 0, 14 } };
	for (int p = 0; p < 6; p++) {
		size_t k = pair[p][0], v = pair[p][1];
		for (int n = 0; n < 2; n++) {
			memset(y, 0, 64);
			memset(tag, 0, 16);
			int r = ccsigma_seal(A, k, v, 3, "aad", 25, "the message to be sealed", y, tag);
			show("seal", r, y, 25);
			show("seal tag", r, tag, 16);
			if (r) continue;
			memset(z, 0, 64);
			tag[0] ^= 1;
			r = ccsigma_open(B, k, v, 3, "aad", 25, y, z, tag);
			show("forged", r, z, 25);
			tag[0] ^= 1;
			memset(z, 0, 64);
			r = ccsigma_open(B, k, v, 3, "aad", 25, y, z, tag);
			show("open", r, z, 25);
		}
	}
	if (info == ccsigma_exclave_pairing_info()) sessions();
	printf("clear key %d %d\n", ccsigma_clear_key(A, 4), ccsigma_clear_key(A, 40));
	int r = ccsigma_compute_mac(A, 4, 3, "abc", z);
	show("cleared key", r, z, 16);
	ccsigma_clear(A);
	show("cleared", 0, am, sizeof am);
}

int main(void)
{
	start();
	run("exclave", ccsigma_exclave_pairing_info(), 1);
	run("mfi", ccsigma_mfi_info(), 0);
	run("mfi nvm", ccsigma_mfi_nvm_info(), 1);
	return 0;
}
