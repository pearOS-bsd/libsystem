/* SPDX-License-Identifier: BSD-2-Clause */
/* Modes built from other modes, CCM's and SIV's calls, SHAKE, the CMAC KDF: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hex(const char *name, const void *p, size_t len) { printf("%s ", name); for (size_t i = 0; i < len; i++) printf("%02x", ((const uint8_t *)p)[i]); printf("\n"); }
/* room for any mode structure and any context, whatever its size in each library */
typedef struct { uint64_t w[32]; } mode_t_;
typedef uint64_t ctx_t[512];
#define M(f) const void *f(void)
M(ccaes_ecb_encrypt_mode); M(ccaes_ecb_decrypt_mode); M(ccaes_cbc_encrypt_mode); M(ccaes_ctr_crypt_mode); M(ccaes_gcm_encrypt_mode); M(ccaes_ccm_encrypt_mode); M(ccaes_ccm_decrypt_mode);
M(ccaes_siv_encrypt_mode); M(ccaes_siv_decrypt_mode); M(ccaes_siv_hmac_sha256_encrypt_mode); M(ccaes_siv_hmac_sha256_decrypt_mode);
M(ccsha1_di); M(ccsha224_di); M(ccsha256_di); M(ccsha384_di); M(ccsha512_di); M(ccshake128_xi); M(ccshake256_xi);
#define F(n) void ccmode_factory_##n(void *, const void *)
F(cbc_encrypt); F(cbc_decrypt); F(cfb_encrypt); F(cfb_decrypt); F(cfb8_encrypt); F(cfb8_decrypt); F(ofb_crypt); F(ctr_crypt); F(gcm_encrypt); F(gcm_decrypt); F(ccm_encrypt); F(ccm_decrypt);
void ccmode_factory_xts_encrypt(void *, const void *, const void *), ccmode_factory_xts_decrypt(void *, const void *, const void *);
void ccmode_factory_siv_encrypt(void *, const void *, const void *), ccmode_factory_siv_decrypt(void *, const void *, const void *);
int cccbc_one_shot(const void *, size_t, const void *, const void *, size_t, const void *, void *);
int cccfb_one_shot(const void *, size_t, const void *, const void *, size_t, const void *, void *), cccfb8_one_shot(const void *, size_t, const void *, const void *, size_t, const void *, void *),
	ccofb_one_shot(const void *, size_t, const void *, const void *, size_t, const void *, void *), ccctr_one_shot(const void *, size_t, const void *, const void *, size_t, const void *, void *);
int ccgcm_one_shot(const void *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, const void *, void *, size_t, void *);
int ccxts_one_shot(const void *, size_t, const void *, const void *, const void *, size_t, const void *, void *);
int ccecb_one_shot_explicit(const void *, size_t, size_t, size_t, const void *, const void *, void *);
int cccbc_one_shot_explicit(const void *, size_t, size_t, size_t, size_t, const void *, const void *, const void *, void *);
int ccgcm_init_with_iv(const void *, void *, size_t, const void *, const void *), ccgcm_inc_iv(const void *, void *, void *), ccgcm_reset(const void *, void *),
	ccgcm_update(const void *, void *, size_t, const void *, void *), ccgcm_finalize(const void *, void *, size_t, void *), ccgcm_aad(const void *, void *, size_t, const void *);
#define CCMA size_t, const void *, size_t, const void *, size_t, const void *, void *, size_t, const void *, size_t, void *
int ccccm_one_shot(const void *, CCMA), ccccm_one_shot_encrypt(const void *, CCMA), ccccm_one_shot_decrypt(const void *, CCMA);
size_t ccccm_context_size(const void *), ccccm_nonce_size(const void *), ccccm_block_size(const void *);
int ccccm_init(const void *, void *, size_t, const void *), ccccm_set_iv(const void *, void *, void *, size_t, const void *, size_t, size_t, size_t),
	ccccm_aad(const void *, void *, void *, size_t, const void *), ccccm_encrypt(const void *, void *, void *, size_t, const void *, void *),
	ccccm_decrypt(const void *, void *, void *, size_t, const void *, void *), ccccm_finalize_and_generate_tag(const void *, void *, void *, void *),
	ccccm_finalize_and_verify_tag(const void *, void *, void *, const void *);
size_t ccsiv_block_size(const void *), ccsiv_ciphertext_size(const void *, size_t);
int ccsiv_reset(const void *, void *), ccsiv_one_shot(const void *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, const void *, void *);
size_t ccsiv_hmac_block_size(const void *), ccsiv_hmac_ciphertext_size(const void *, size_t), ccsiv_hmac_plaintext_size(const void *, size_t);
int ccsiv_hmac_init(const void *, void *, size_t, const void *, size_t), ccsiv_hmac_aad(const void *, void *, size_t, const void *), ccsiv_hmac_set_nonce(const void *, void *, size_t, const void *),
	ccsiv_hmac_crypt(const void *, void *, size_t, const void *, void *), ccsiv_hmac_reset(const void *, void *),
	ccsiv_hmac_one_shot(const void *, size_t, const void *, size_t, size_t, const void *, size_t, const void *, size_t, const void *, void *);
void ccshake128(size_t, const void *, size_t, void *), ccshake256(size_t, const void *, size_t, void *),
	ccxof_init(const void *, void *), ccxof_absorb(const void *, void *, size_t, const void *), ccxof_squeeze(const void *, void *, size_t, void *);
int ccnistkdf_ctr_cmac(const void *, unsigned, size_t, const void *, size_t, const void *, size_t, const void *, size_t, size_t, void *),
	ccnistkdf_ctr_cmac_fixed(const void *, unsigned, size_t, const void *, size_t, const void *, size_t, void *);
typedef struct { const unsigned char *oid; } oid_t_;
const void *ccdigest_oid_lookup(oid_t_, ...);
int ccaes_unwind(size_t, const void *, void *);
const char *cc_impl_name(int);
void cc_try_abort_if(int, const char *);
int ccpost(uint64_t *);
struct ccrng_state { int (*generate)(struct ccrng_state *, size_t, void *); };
int cccurve25519_make_priv(struct ccrng_state *, uint8_t *), cccurve448_make_priv(struct ccrng_state *, uint8_t *);
int cced25519_make_pub(const void *, uint8_t *, const uint8_t *), cced25519_sign(const void *, uint8_t *, size_t, const void *, const uint8_t *, const uint8_t *),
	cced25519_verify(const void *, size_t, const void *, const uint8_t *, const uint8_t *);

static uint8_t key[128], iv[64], in[1024], out[1100], out2[1100], tag[64];
static uint8_t fill_byte = 0;
static int fill(struct ccrng_state *r, size_t n, void *p) { (void)r; memset(p, fill_byte, n); return 0; }

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	for (int i = 0; i < 1024; i++) in[i] = (uint8_t)(i * 7 + 3);
	for (int i = 0; i < 128; i++) key[i] = (uint8_t)(i * 11 + 1);
	for (int i = 0; i < 64; i++) iv[i] = (uint8_t)(i * 5 + 9);
	const void *ecb = ccaes_ecb_encrypt_mode(), *ecbd = ccaes_ecb_decrypt_mode();
	mode_t_ m;
	for (size_t kl = 16; kl <= 32; kl += 8) {
		struct { const char *n; void (*f)(void *, const void *); int (*run)(const void *, size_t, const void *, const void *, size_t, const void *, void *); const void *e; size_t len; } t[] = {
			{ "cbce", ccmode_factory_cbc_encrypt, cccbc_one_shot, ecb, 5 }, { "cbcd", ccmode_factory_cbc_decrypt, cccbc_one_shot, ecbd, 5 },
			{ "cfbe", ccmode_factory_cfb_encrypt, cccfb_one_shot, ecb, 77 }, { "cfbd", ccmode_factory_cfb_decrypt, cccfb_one_shot, ecb, 77 },
			{ "cfb8e", ccmode_factory_cfb8_encrypt, cccfb8_one_shot, ecb, 77 }, { "cfb8d", ccmode_factory_cfb8_decrypt, cccfb8_one_shot, ecb, 77 },
			{ "ofb", ccmode_factory_ofb_crypt, ccofb_one_shot, ecb, 77 }, { "ctr", ccmode_factory_ctr_crypt, ccctr_one_shot, ecb, 77 } };
		for (int i = 0; i < 8; i++) {
			memset(&m, 0, sizeof m);
			t[i].f(&m, t[i].e);
			memset(out, 0, sizeof out);
			int e = t[i].run(&m, kl, key, iv, t[i].len, in, out);
			printf("%s %zu %d ", t[i].n, kl, e); hex("", out, i < 2 ? t[i].len * 16 : t[i].len);
		}
		for (int d = 0; d < 2; d++) {
			memset(&m, 0, sizeof m);
			(d ? ccmode_factory_gcm_decrypt : ccmode_factory_gcm_encrypt)(&m, ecb);
			memset(tag, 0, sizeof tag);
			int e = ccgcm_one_shot(&m, kl, key, 12, iv, 7, in, 50, in, out, 16, tag);
			printf("gcm%d %d ", d, e); hex("", out, 50); hex("tag", tag, 16);
		}
		if (kl != 24) {
			for (int d = 0; d < 2; d++) {
				memset(&m, 0, sizeof m);
				(d ? ccmode_factory_xts_decrypt : ccmode_factory_xts_encrypt)(&m, d ? ecbd : ecb, ecb);
				int e = ccxts_one_shot(&m, kl, key, key + 32, iv, 4, in, out);
				printf("xts%d %d ", d, e); hex("", out, 64);
			}
		}
		for (size_t n = 0; n < 3; n++) {
			int e = ccecb_one_shot_explicit(ecb, kl, n == 2 ? 8 : 16, n + 1, key, in, out);
			printf("ecbx %d ", e); hex("", out, e ? 0 : 16 * (n + 1));
			size_t ivl[] = { 16, 0, 8 };
			memset(out, 0, sizeof out);
			e = cccbc_one_shot_explicit(ccaes_cbc_encrypt_mode(), kl, ivl[n], 16, 3, key, n == 1 ? NULL : iv, in, out);
			printf("cbcx %d ", e); hex("", out, e ? 0 : 48);
		}
		if (kl == 32) { memset(out, 0, 32); int e = ccaes_unwind(kl, key, out); printf("unwind %d ", e); hex("", out, 32); }
	}
	/* GCM with its own vector */
	{
		static ctx_t c;
		const void *g = ccaes_gcm_encrypt_mode();
		uint8_t v[12];
		printf("iv init %d\n", ccgcm_init_with_iv(g, c, 16, key, iv));
		memcpy(v, "000000000000", 12);
		printf("inc early %d\n", ccgcm_inc_iv(g, c, v));
		for (int i = 0; i < 4; i++) {
			ccgcm_aad(g, c, 3, in); ccgcm_update(g, c, 20, in, out);
			int e = ccgcm_finalize(g, c, 16, tag);
			printf("msg %d ", e); hex("", out, 20); hex("tag", tag, 16);
			ccgcm_reset(g, c);
			e = ccgcm_inc_iv(g, c, v);
			printf("inc %d ", e); hex("", v, 12);
		}
	}
	/* CCM */
	const void *ce = ccaes_ccm_encrypt_mode(), *cd = ccaes_ccm_decrypt_mode();
	mode_t_ fe, fd;
	ccmode_factory_ccm_encrypt(&fe, ecb); ccmode_factory_ccm_decrypt(&fd, ecb);
	printf("ccm sizes %zu %zu\n", ccccm_nonce_size(ce), ccccm_block_size(ce));
	for (int f = 0; f < 2; f++) {
		const void *e_ = f ? (const void *)&fe : ce, *d_ = f ? (const void *)&fd : cd;
		for (size_t len = 0; len < 70; len += 23) {
			memset(tag, 0, sizeof tag);
			int e = ccccm_one_shot_encrypt(e_, 16, key, 12, iv, len, in, out, 9, in, 8, tag);
			printf("ccm enc %d ", e); hex("", out, len); hex("tag", tag, 8);
			e = ccccm_one_shot_decrypt(d_, 16, key, 12, iv, len, out, out2, 9, in, 8, tag);
			printf("ccm dec %d ", e); hex("", out2, len);
			tag[0] ^= 1;
			e = ccccm_one_shot_decrypt(d_, 16, key, 12, iv, len, out, out2, 9, in, 8, tag);
			printf("ccm bad %d ", e); hex("", out2, len);
			tag[0] ^= 1;
			e = ccccm_one_shot(e_, 16, key, 12, iv, len, in, out, 9, in, 8, tag);
			printf("ccm os %d ", e); hex("", tag, 8);
		}
		printf("ccm wrong %d %d\n", ccccm_one_shot_encrypt(d_, 16, key, 12, iv, 5, in, out, 0, in, 8, tag), ccccm_one_shot_decrypt(e_, 16, key, 12, iv, 5, in, out, 0, in, 8, tag));
		static ctx_t c, n;
		printf("ccm %d %d\n", ccccm_init(e_, c, 16, key), ccccm_set_iv(e_, c, n, 12, iv, 16, 9, 40));
		printf("ccm %d %d %d\n", ccccm_aad(e_, c, n, 9, in), ccccm_encrypt(e_, c, n, 40, in, out), ccccm_decrypt(e_, c, n, 1, in, out2));
		memset(tag, 0, sizeof tag);
		printf("ccm %d %d\n", ccccm_finalize_and_verify_tag(e_, c, n, tag), ccccm_finalize_and_generate_tag(e_, c, n, tag));
		hex("ct", out, 40); hex("tag", tag, 16);
	}
	/* AES-SIV */
	{
		mode_t_ se, sd;
		ccmode_factory_siv_encrypt(&se, ccaes_cbc_encrypt_mode(), ccaes_ctr_crypt_mode());
		ccmode_factory_siv_decrypt(&sd, ccaes_cbc_encrypt_mode(), ccaes_ctr_crypt_mode());
		static ctx_t c;
		int e = ccsiv_one_shot(&se, 32, key, 16, iv, 9, in, 40, in, out);
		printf("siv %d %zu %zu ", e, ccsiv_block_size(&se), ccsiv_ciphertext_size(&se, 40)); hex("", out, 56);
		e = ccsiv_one_shot(&sd, 32, key, 16, iv, 9, in, 56, out, out2);
		printf("siv %d ", e); hex("", out2, 40);
		ccsiv_one_shot(&se, 32, key, 16, iv, 9, in, 40, in, out);
		printf("siv reset %d\n", ((int (*)(const void *, void *, size_t, const void *))((const void *const *)&se)[2])(&se, c, 32, key));
		printf("siv reset %d\n", ccsiv_reset(&se, c));
	}
	/* SIV with HMAC */
	{
		const void *e_ = ccaes_siv_hmac_sha256_encrypt_mode(), *d_ = ccaes_siv_hmac_sha256_decrypt_mode();
		printf("bs %zu\n", ccsiv_hmac_block_size(e_));
		size_t kls[] = { 16, 32, 48, 64, 80 }, tls[] = { 16, 20, 32, 40, 64 };
		for (int f = 0; f < 1; f++) for (int k = 0; k < 5; k++) for (int t = 0; t < 5; t++) {
			const void *me = e_, *md = d_;
			size_t kl = kls[k], tl = tls[t];
			static ctx_t c;
			int e = ccsiv_hmac_init(me, c, kl, key, tl);
			printf("sivh %d %zu %zu init %d\n", f, kl, tl, e);
			if (e) continue;
			printf("sizes %zu %zu %zu\n", ccsiv_hmac_ciphertext_size(c, 10), ccsiv_hmac_plaintext_size(c, 70), ccsiv_hmac_plaintext_size(c, 3));
			if (kl > 32) continue;	/* macOS takes a part of the message key from what is on its stack, and cannot read its own output */
			for (size_t len = 0; len < 60; len += 29) {
				memset(out, 0, sizeof out); memset(out2, 0, sizeof out2);
				e = ccsiv_hmac_one_shot(me, kl, key, tl, 16, iv, 9, in, len, in, out);
				printf("enc %d ", e); hex("", out, len + tl);
				e = ccsiv_hmac_one_shot(md, kl, key, tl, 16, iv, 9, in, len + tl, out, out2);
				printf("dec %d ", e); hex("", out2, len);
				out[len] ^= 1;
				e = ccsiv_hmac_one_shot(md, kl, key, tl, 16, iv, 9, in, len + tl, out, out2);
				printf("bad %d ", e); hex("", out2, len);
				e = ccsiv_hmac_one_shot(me, kl, key, tl, 0, iv, 0, in, len, in, out);
				printf("bare %d ", e); hex("", out, e ? 0 : len + tl);
				e = ccsiv_hmac_one_shot(md, kl, key, tl, 0, iv, 0, in, tl - 1, out, out2);
				printf("short %d\n", e);
			}
			printf("state %d %d %d ", ccsiv_hmac_init(me, c, kl, key, tl), ccsiv_hmac_aad(me, c, 0, in), ccsiv_hmac_set_nonce(me, c, 0, iv));
			printf("%d %d ", ccsiv_hmac_aad(me, c, 3, in), ccsiv_hmac_aad(me, c, 4, in));
			printf("%d %d %d ", ccsiv_hmac_set_nonce(me, c, 3, iv), ccsiv_hmac_set_nonce(me, c, 3, iv), ccsiv_hmac_aad(me, c, 3, iv));
			printf("%d %d ", ccsiv_hmac_crypt(me, c, 4, in, out), ccsiv_hmac_crypt(me, c, 4, in, out));
			printf("%d %d\n", ccsiv_hmac_reset(me, c), ccsiv_hmac_crypt(me, c, 4, in, out));
			hex("after", out, 4 + tl);
		}
	}
	/* SHAKE */
	size_t lens[] = { 0, 1, 135, 136, 137, 168, 400 };
	for (int i = 0; i < 7; i++) for (int j = 0; j < 7; j++) {
		ccshake128(lens[i], in, lens[j], out); hex("s128", out, lens[j]);
		ccshake256(lens[i], in, lens[j], out); hex("s256", out, lens[j]);
	}
	for (int which = 0; which < 2; which++) {
		const uint64_t *xi = which ? ccshake256_xi() : ccshake128_xi();
		printf("xi %llu %llu\n", (unsigned long long)xi[0], (unsigned long long)xi[1]);
		static ctx_t c;
		ccxof_init(xi, c);
		size_t a[] = { 3, 0, 200, 1, 135, 1 };
		for (int i = 0; i < 6; i++) ccxof_absorb(xi, c, a[i], in + i);
		for (int i = 0; i < 6; i++) { memset(out, 0, 256); ccxof_squeeze(xi, c, a[i], out); hex("sq", out, a[i]); }
	}
	/* KDF */
	for (unsigned r = 0; r <= 40; r += 8) {
		size_t dl[] = { 0, 10, 16, 80 };
		for (int i = 0; i < 4; i++) {
			memset(out, 0, 96);
			int e = ccnistkdf_ctr_cmac(ccaes_cbc_encrypt_mode(), r, 16, key, 5, in, 7, iv, dl[i], 4, out);
			printf("kdf %u %zu %d ", r, dl[i], e); hex("", out, dl[i]);
			e = ccnistkdf_ctr_cmac_fixed(ccaes_cbc_encrypt_mode(), r, 32, key, 33, in, dl[i], out);
			printf("fix %d ", e); hex("", out, dl[i]);
		}
	}
	for (int l = 0; l <= 5; l++) { memset(out, 0, 32); int e = ccnistkdf_ctr_cmac(ccaes_cbc_encrypt_mode(), 16, 16, key, 0, in, 0, iv, 32, l, out); printf("kdfl %d %d ", l, e); hex("", out, 32); }
	const void *dis[] = { ccsha1_di(), ccsha224_di(), ccsha256_di(), ccsha384_di(), ccsha512_di() };
	for (int i = 0; i < 5; i++) {
		oid_t_ o = { ((const unsigned char *const *)dis[i])[4] == 0 ? 0 : (const unsigned char *)((const uintptr_t *)dis[i])[4] };
		const void *r = ccdigest_oid_lookup(o, dis[0], dis[1], dis[2], dis[3], dis[4], NULL), *r2 = ccdigest_oid_lookup(o, dis[0], NULL);
		printf("oid %d %d\n", r == dis[i], r2 == NULL);
	}
	for (int i = -1; i < 64; i++) printf("name %d %s\n", i, cc_impl_name(i));
	cc_try_abort_if(0, "no");
	/* ccpost, the FIPS self test, is not called: macOS crashes outside its own module's start */
	struct ccrng_state rng = { fill };
	int e;
	for (int v = 0; v < 2; v++) {
		fill_byte = v ? 0xff : 0;
		e = cccurve25519_make_priv(&rng, out); printf("p %d ", e); hex("", out, 32);
		e = cccurve448_make_priv(&rng, out); printf("p %d ", e); hex("", out, 56);
	}
	uint8_t pk[32], sig[64];
	e = cced25519_make_pub(ccsha512_di(), pk, key); printf("ed %d ", e); hex("", pk, 32);
	e = cced25519_sign(ccsha512_di(), sig, 20, in, pk, key); printf("sign %d verify %d\n", e, cced25519_verify(ccsha512_di(), 20, in, sig, pk));
	return 0;
}
