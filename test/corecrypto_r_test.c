/* SPDX-License-Identifier: BSD-2-Clause */
/* RSA's whole operations, components and DER: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "rsa_test_keys.h"
struct ccrng_state { int (*generate)(struct ccrng_state *, size_t, void *); };
static uint64_t seed = 7;
static int det(struct ccrng_state *r, size_t n, void *p)
{
	(void)r;
	for (size_t i = 0; i < n; i++) { seed = seed * 6364136223846793005ULL + 1; ((uint8_t *)p)[i] = (uint8_t)(seed >> 56); }
	return 0;
}
static struct ccrng_state rng = { det };
static void show(const char *name, long e, const void *p, size_t len)
{
	uint64_t h = 1469598103934665603ULL;
	for (size_t i = 0; i < len; i++) h = (h ^ ((const uint8_t *)p)[i]) * 1099511628211ULL;
	printf("%s %ld %zu %016llx ", name, e, len, (unsigned long long)h);
	for (size_t i = 0; i < len && i < 16; i++) printf("%02x", ((const uint8_t *)p)[i]);
	printf("\n");
}
typedef uint64_t key_t_[800];
typedef struct { const unsigned char *oid; } oid_t_;
const void *ccsha1_di(void), *ccsha256_di(void), *ccsha384_di(void);
size_t ccrsa_import_priv_n(size_t, const uint8_t *), ccrsa_block_size(void *), ccrsa_n_from_size(size_t), ccrsa_sizeof_n_from_size(size_t), ccrsa_pubkeylength(void *);
int ccrsa_import_priv(void *, size_t, const uint8_t *), ccrsa_import_pub(void *, size_t, const uint8_t *);
int ccrsa_sign_pkcs1v15(void *, const uint8_t *, size_t, const uint8_t *, size_t *, uint8_t *), ccrsa_sign_pkcs1v15_msg(void *, const void *, size_t, const void *, size_t *, uint8_t *),
	ccrsa_sign_pss(void *, const void *, const void *, size_t, struct ccrng_state *, size_t, const uint8_t *, size_t *, uint8_t *),
	ccrsa_sign_pss_msg(void *, const void *, const void *, size_t, struct ccrng_state *, size_t, const void *, size_t *, uint8_t *),
	ccrsa_verify_pss_digest(void *, const void *, const void *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *),
	ccrsa_verify_pss_msg(void *, const void *, const void *, size_t, const void *, size_t, const uint8_t *, size_t, uint8_t *),
	ccrsa_verify_pkcs1v15_msg(void *, const void *, size_t, const void *, size_t, const uint8_t *, uint8_t *),
	ccrsa_encrypt_eme_pkcs1v15(void *, struct ccrng_state *, size_t *, uint8_t *, size_t, const uint8_t *),
	ccrsa_decrypt_eme_pkcs1v15(void *, size_t *, uint8_t *, size_t, const uint8_t *),
	ccrsa_encrypt_oaep(void *, const void *, struct ccrng_state *, size_t *, uint8_t *, size_t, const uint8_t *, size_t, const void *),
	ccrsa_decrypt_oaep(void *, const void *, size_t *, uint8_t *, size_t, const uint8_t *, size_t, const void *),
	ccrsa_oaep_encode_parameter(const void *, struct ccrng_state *, size_t, uint64_t *, size_t, const uint8_t *, size_t, const void *),
	ccrsa_oaep_decode_parameter(const void *, size_t *, uint8_t *, size_t, uint64_t *, size_t, const void *),
	ccrsa_init_pub(void *, const uint64_t *, const uint64_t *),
	ccrsa_get_pubkey_components(void *, uint8_t *, size_t *, uint8_t *, size_t *),
	ccrsa_get_fullkey_components(void *, uint8_t *, size_t *, uint8_t *, size_t *, uint8_t *, size_t *, uint8_t *, size_t *),
	ccrsa_generate_key(size_t, void *, size_t, const void *, struct ccrng_state *);
void *ccrsa_block_start(size_t, uint8_t *, int);
extern const uint8_t CCRSA_PSS_FAULT_CANARY[16], CCRSA_PKCS1_FAULT_CANARY[16];
const uint8_t *ccder_decode_rsa_pub(void *, const uint8_t *, const uint8_t *), *ccder_decode_rsa_pub_x509(void *, const uint8_t *, const uint8_t *),
	*ccder_decode_rsa_priv(void *, const uint8_t *, const uint8_t *);
size_t ccder_decode_rsa_pub_x509_n(const uint8_t *, const uint8_t *), ccder_decode_rsa_priv_n(const uint8_t *, const uint8_t *), ccder_decode_rsa_pub_n(const uint8_t *, const uint8_t *),
	ccder_encode_rsa_pub_size(void *), ccder_encode_rsa_priv_size(void *);
uint8_t *ccder_encode_rsa_pub(void *, uint8_t *, uint8_t *), *ccder_encode_rsa_priv(void *, uint8_t *, uint8_t *);

static uint8_t msg[300], sig[1024], out[1024], can[16], der[4096], md[64], m1[600], m2[600], m3[600], m4[600];
static key_t_ full, full2, pub;

static void comps(void)
{
	size_t a = sizeof m1, b = sizeof m2, c = sizeof m3, d = sizeof m4;
	int e = ccrsa_get_pubkey_components(full, m1, &a, m2, &b); printf("pubc %d %zu %zu\n", e, a, b); show("n", 0, m1, a); show("e", 0, m2, b);
	a = sizeof m1, b = sizeof m2;
	e = ccrsa_get_fullkey_components(full, m1, &a, m2, &b, m3, &c, m4, &d);
	printf("fullc %d %zu %zu %zu %zu\n", e, a, b, c, d); show("n", 0, m1, a); show("e", 0, m2, b); show("p", 0, m3, c); show("q", 0, m4, d);
	a = 3; printf("pubc short %d\n", ccrsa_get_pubkey_components(full, m1, &a, m2, &b));
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	for (int i = 0; i < 300; i++) msg[i] = (uint8_t)(i * 3 + 1);
	for (int i = 0; i < 64; i++) md[i] = (uint8_t)(i * 9 + 2);
	const uint8_t *keys[] = { rsa1024_der, rsa2048_der };
	size_t lens[] = { sizeof rsa1024_der, sizeof rsa2048_der };
	for (int k = 0; k < 2; k++) {
		size_t n = ccrsa_import_priv_n(lens[k], keys[k]);
		full[0] = n;
		printf("import %d n %zu\n", ccrsa_import_priv(full, lens[k], keys[k]), n);
		size_t bs = ccrsa_block_size(full), sl, ol;
		printf("sizes %zu %zu %zu\n", bs, ccrsa_pubkeylength(full), ccrsa_n_from_size(bs - 1));
		comps();
		const void *dis[] = { ccsha1_di(), ccsha256_di(), ccsha384_di() };
		for (int d = 0; d < 3; d++) {
			const void *di = dis[d];
			size_t hl = *(const size_t *)di;
			const uint8_t *oid = (const uint8_t *)((const uintptr_t *)di)[4];
			sl = sizeof sig; int e = ccrsa_sign_pkcs1v15(full, oid, hl, md, &sl, sig); show("v15", e, sig, sl);
			sl = sizeof sig; e = ccrsa_sign_pkcs1v15_msg(full, di, 200, msg, &sl, sig); show("v15msg", e, sig, sl);
			memset(can, 0, 16); e = ccrsa_verify_pkcs1v15_msg(full, di, 200, msg, sl, sig, can); show("v15ver", e, can, 16);
			sig[3] ^= 1; e = ccrsa_verify_pkcs1v15_msg(full, di, 200, msg, sl, sig, can); printf("v15bad %d %d\n", e, !memcmp(can, CCRSA_PKCS1_FAULT_CANARY, 16));
			sl = bs - 1; printf("v15small %d\n", ccrsa_sign_pkcs1v15(full, oid, hl, md, &sl, sig));
			for (size_t salt = 0; salt <= hl; salt += hl) {
				seed = 3 + d; sl = sizeof sig; e = ccrsa_sign_pss(full, di, di, salt, &rng, hl, md, &sl, sig); show("pss", e, sig, sl);
				memset(can, 0, 16); e = ccrsa_verify_pss_digest(full, di, di, hl, md, sl, sig, salt, can); show("pssver", e, can, 16);
				e = ccrsa_verify_pss_digest(full, di, di, hl, md, sl, sig, salt + 1, can); printf("psssalt %d %d\n", e != 0, !memcmp(can, CCRSA_PSS_FAULT_CANARY, 16));
				seed = 3 + d; sl = sizeof sig; e = ccrsa_sign_pss_msg(full, di, di, salt, &rng, 100, msg, &sl, sig); show("pssmsg", e, sig, sl);
				memset(can, 0, 16); e = ccrsa_verify_pss_msg(full, di, di, 100, msg, sl, sig, salt, can); show("pssmsgver", e, can, 16);
				sig[5] ^= 1; e = ccrsa_verify_pss_msg(full, di, di, 100, msg, sl, sig, salt, can); printf("pssbad %d %d\n", e != 0, !memcmp(can, CCRSA_PSS_FAULT_CANARY, 16));
			}
			seed = 9; ol = sizeof out; e = ccrsa_encrypt_eme_pkcs1v15(full, &rng, &ol, out, 30, msg); show("enc", e, out, ol);
			sl = sizeof sig; e = ccrsa_decrypt_eme_pkcs1v15(full, &sl, sig, ol, out); show("dec", e, sig, e ? 0 : sl);
			out[7] ^= 1; sl = sizeof sig; e = ccrsa_decrypt_eme_pkcs1v15(full, &sl, sig, ol, out); show("decbad", e, sig, e ? 0 : sl);
			for (int t = 0; t < 8; t++) { out[11 + t] ^= 1; sl = sizeof sig; e = ccrsa_decrypt_eme_pkcs1v15(full, &sl, sig, ol, out); show("decbad", e, sig, e ? 0 : sl); }
			sl = bs - 1; printf("decroom %d\n", ccrsa_decrypt_eme_pkcs1v15(full, &sl, sig, ol, out));
			for (size_t ll = 0; ll <= 9; ll += 9) {
				seed = 11; ol = sizeof out; e = ccrsa_encrypt_oaep(full, di, &rng, &ol, out, 20, msg, ll, msg + 100); show("oaep", e, out, ol);
				sl = sizeof sig; e = ccrsa_decrypt_oaep(full, di, &sl, sig, ol, out, ll, msg + 100); show("oaepdec", e, sig, e ? 0 : sl);
				sl = sizeof sig; e = ccrsa_decrypt_oaep(full, di, &sl, sig, ol, out, 3, msg); printf("oaeplabel %d\n", e);
				sl = 5; e = ccrsa_decrypt_oaep(full, di, &sl, sig, ol, out, ll, msg + 100); printf("oaeproom %d\n", e);
				sl = 25; e = ccrsa_decrypt_oaep(full, di, &sl, sig, ol, out, ll, msg + 100); printf("oaeproom25 %d\n", e);
				static uint64_t num[80];
				seed = 13; e = ccrsa_oaep_encode_parameter(di, &rng, bs, num, 20, msg, ll, msg + 100); show("oaepenc", e, num, bs);
				sl = sizeof sig; e = ccrsa_oaep_decode_parameter(di, &sl, sig, bs, num, ll, msg + 100); show("oaeppar", e, sig, e ? 0 : sl);
			}
			ol = bs - 1; printf("small %d %d\n", ccrsa_encrypt_oaep(full, di, &rng, &ol, out, 20, msg, 0, 0), ccrsa_encrypt_eme_pkcs1v15(full, &rng, &ol, out, 20, msg));
		}
		/* DER */
		size_t pl = ccder_encode_rsa_pub_size(full), sl2 = ccder_encode_rsa_priv_size(full);
		printf("der sizes %zu %zu\n", pl, sl2);
		uint8_t *p = ccder_encode_rsa_priv(full, der, der + sizeof der);
		show("derpriv", p ? der + sizeof der - p : -1, p, sl2);
		printf("privn %zu\n", ccder_decode_rsa_priv_n(p, der + sizeof der));
		full2[0] = n; const uint8_t *q = ccder_decode_rsa_priv(full2, p, der + sizeof der); printf("priv %ld\n", q ? (long)(q - p) : -1);
		p = ccder_encode_rsa_pub(full, der, der + sizeof der);
		show("derpub", p ? der + sizeof der - p : -1, p, pl);
		pub[0] = n; q = ccder_decode_rsa_pub(pub, p, der + sizeof der); printf("pub %ld %zu\n", q ? (long)(q - p) : -1, ccder_decode_rsa_pub_n(p, der + sizeof der));
		uint8_t x[700] = { 0x30, 0x82, 0, 0, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0, 0, 0x00 };
		x[2] = (pl + 20) >> 8; x[3] = (pl + 20) & 255; x[21] = (pl + 1) >> 8; x[22] = (pl + 1) & 255; memcpy(x + 24, p, pl);
		pub[0] = n; q = ccder_decode_rsa_pub_x509(pub, x, x + 24 + pl); printf("x509 %ld %zu\n", q ? (long)(q - x) : -1, ccder_decode_rsa_pub_x509_n(x, x + 24 + pl));
		static uint64_t mod[40], ex[40];
		memcpy(mod, (uint64_t *)full + 3, n * 8); memset(ex, 0, sizeof ex); ex[0] = 65537;
		memset(pub, 0, sizeof pub); pub[0] = n; int e = ccrsa_init_pub(pub, mod, ex);
		printf("init %d %zu\n", e, ccrsa_block_size(pub));
		show("initkey", 0, (uint64_t *)pub + 3, 8 * (3 * n + 1));
	}
	uint8_t b[32];
	memset(b, 7, 32);
	uint8_t *r = ccrsa_block_start(13, b, 1); show("start", r - b, b, 32);
	memset(b, 7, 32); r = ccrsa_block_start(16, b, 0); show("start", r - b, b, 32);
	printf("sizeof %zu %zu\n", ccrsa_sizeof_n_from_size(13), ccrsa_sizeof_n_from_size(16));
	show("canary", 0, CCRSA_PSS_FAULT_CANARY, 16);
	full[0] = 16; int e = ccrsa_generate_key(1024, full, 3, "\1\0\1", &rng); printf("gen %d %zu %zu\n", e, ccrsa_block_size(full), ccrsa_pubkeylength(full));
	return 0;
}
