/* SPDX-License-Identifier: BSD-2-Clause */
/* Keys from seeds, X-Wing, ML-DSA with mu and canaries: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
struct ccrng_state { int (*generate)(struct ccrng_state *, size_t, void *); };
static uint64_t seed = 7;
static int det(struct ccrng_state *r, size_t n, void *p)
{
	(void)r;
	for (size_t i = 0; i < n; i++) { seed = seed * 6364136223846793005ULL + 1; ((uint8_t *)p)[i] = (uint8_t)(seed >> 56); }
	return 0;
}
static struct ccrng_state rng = { det };
/* long outputs as their length, a sum and the first bytes */
static void show(const char *name, int e, const void *p, size_t len)
{
	uint64_t h = 1469598103934665603ULL;
	for (size_t i = 0; i < len; i++) h = (h ^ ((const uint8_t *)p)[i]) * 1099511628211ULL;
	printf("%s %d %zu %016llx ", name, e, len, (unsigned long long)h);
	for (size_t i = 0; i < len && i < 16; i++) printf("%02x", ((const uint8_t *)p)[i]);
	printf("\n");
}
typedef const void *info_t;
info_t cckem_mlkem768(void), cckem_mlkem1024(void), cckem_kyber768(void), cckem_kyber1024(void), cckem_xwing_mlkem768x25519(void), ccmldsa65(void), ccmldsa87(void);
size_t cckem_sizeof_full_ctx(info_t), cckem_sizeof_pub_ctx(info_t), cckem_pubkey_nbytes_info(info_t), cckem_privkey_nbytes_info(info_t), cckem_encapsulated_key_nbytes_info(info_t),
	cckem_shared_key_nbytes_info(info_t), cckem_seed_nbytes_info(info_t), cckem_seed_nbytes_ctx(const void *);
void cckem_full_ctx_init(void *, info_t), cckem_pub_ctx_init(void *, info_t);
void *cckem_public_ctx(void *);
int cckem_derive_key_from_seed(void *, size_t, const uint8_t *, struct ccrng_state *), cckem_generate_key_with_seed(void *, size_t, uint8_t *, struct ccrng_state *), cckem_generate_key(void *, struct ccrng_state *),
	cckem_export_pubkey(const void *, size_t *, void *), cckem_export_privkey(const void *, size_t *, void *), cckem_import_privkey(info_t, size_t, const void *, void *),
	cckem_import_pubkey(info_t, size_t, const void *, void *), cckem_encapsulate(const void *, size_t, void *, size_t, void *, struct ccrng_state *), cckem_decapsulate(const void *, size_t, const void *, size_t, void *);
size_t ccmldsa_pubkey_nbytes_params(info_t), ccmldsa_privkey_nbytes_params(info_t), ccmldsa_signature_nbytes_params(info_t), ccmldsa_seed_nbytes_params(info_t), ccmldsa_hash_nbytes_params(info_t),
	ccmldsa_seed_nbytes_ctx(const void *), ccmldsa_hash_nbytes_ctx(const void *), ccmldsa_sizeof_pub_ctx(info_t);
void ccmldsa_full_ctx_init(void *, info_t), ccmldsa_pub_ctx_init(void *, info_t);
int ccmldsa_derive_key_from_seed(void *, size_t, const uint8_t *, struct ccrng_state *), ccmldsa_generate_key_with_seed(void *, size_t, uint8_t *, struct ccrng_state *),
	ccmldsa_export_pubkey(const void *, size_t, void *), ccmldsa_export_privkey(const void *, size_t, void *), ccmldsa_import_pubkey(info_t, size_t, const void *, void *),
	ccmldsa_prehash(const void *, size_t, void *, size_t, const void *), ccmldsa_prehash_with_context(const void *, size_t, void *, size_t, const void *, size_t, const void *),
	ccmldsa_sign(const void *, size_t, void *, size_t, const void *, struct ccrng_state *),
	ccmldsa_sign_with_context(const void *, size_t, void *, size_t, const void *, size_t, const void *, struct ccrng_state *),
	ccmldsa_sign_prehashed(const void *, size_t, void *, size_t, const void *, struct ccrng_state *),
	ccmldsa_verify_prehashed(const void *, size_t, const void *, size_t, const void *), ccmldsa_verify_prehashed_with_canary(const void *, size_t, const void *, size_t, const void *, void *),
	ccmldsa_verify_with_canary(const void *, size_t, const void *, size_t, const void *, void *),
	ccmldsa_verify_with_context_and_canary(const void *, size_t, const void *, size_t, const void *, size_t, const void *, void *);
extern const uint8_t CCMLDSA_FAULT_CANARY[16];

static uint64_t a[4096], b[4096];
static uint8_t pk[8192], sk[8192], ct[8192], ss[64], ss2[64], sd[64], sig[8192], msg[300], mu[64], can[16];

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	for (int i = 0; i < 300; i++) msg[i] = (uint8_t)(i * 3 + 1);
	info_t (*kems[])(void) = { cckem_mlkem768, cckem_mlkem1024, cckem_kyber768, cckem_kyber1024, cckem_xwing_mlkem768x25519 };
	for (int k = 0; k < 5; k++) {
		info_t in = kems[k]();
		size_t pl = cckem_pubkey_nbytes_info(in), sl = cckem_privkey_nbytes_info(in), cl = cckem_encapsulated_key_nbytes_info(in), kl = cckem_shared_key_nbytes_info(in),
		    n = cckem_seed_nbytes_info(in), len;
		printf("kem %zu %zu %zu %zu %zu %zu seed %zu\n", cckem_sizeof_full_ctx(in), cckem_sizeof_pub_ctx(in), pl, sl, cl, kl, n);
		cckem_full_ctx_init(a, in);
		printf("seed ctx %zu\n", cckem_seed_nbytes_ctx(a));
		for (int r = 0; r < 3; r++) {
			seed = 100 + r;
			int e = r == 0 ? cckem_generate_key_with_seed(a, n, sd, &rng) : r == 1 ? cckem_derive_key_from_seed(a, n, sd, &rng) : cckem_generate_key(a, &rng);
			show(r == 0 ? "genseed" : r == 1 ? "derive" : "gen", e, sd, n);
			len = sizeof pk; e = cckem_export_pubkey(a, &len, pk); show("pk", e, pk, len);
			len = sizeof sk; e = cckem_export_privkey(a, &len, sk); show("sk", e, sk, len);
		}
		int e = cckem_encapsulate(cckem_public_ctx(a), cl, ct, kl, ss, &rng);
		show("ct", e, ct, cl); show("ss", e, ss, kl);
		e = cckem_decapsulate(a, cl, ct, kl, ss2); show("dec", e, ss2, kl);
		cckem_full_ctx_init(b, in);
		e = cckem_import_privkey(in, sl, sk, b); printf("imp %d\n", e);
		e = cckem_decapsulate(b, cl, ct, kl, ss2); show("dec imported", e, ss2, kl);
		cckem_pub_ctx_init(b, in);
		e = cckem_import_pubkey(in, pl, pk, b); printf("imp pub %d\n", e);
		seed = 1234; e = cckem_encapsulate(b, cl, ct, kl, ss, &rng); show("ct pub", e, ct, cl); show("ss", e, ss, kl);
		ct[1] ^= 1; e = cckem_decapsulate(a, cl, ct, kl, ss2); show("dec bad", e, ss2, kl);
		printf("short %d %d\n", cckem_derive_key_from_seed(a, n - 1, sd, &rng), cckem_generate_key_with_seed(a, n + 1, sd, &rng));
	}
	info_t (*dsas[])(void) = { ccmldsa65, ccmldsa87 };
	for (int k = 0; k < 2; k++) {
		info_t p = dsas[k]();
		size_t pl = ccmldsa_pubkey_nbytes_params(p), sl = ccmldsa_privkey_nbytes_params(p), gl = ccmldsa_signature_nbytes_params(p);
		printf("dsa seed %zu hash %zu\n", ccmldsa_seed_nbytes_params(p), ccmldsa_hash_nbytes_params(p));
		ccmldsa_full_ctx_init(a, p);
		printf("ctx %zu %zu\n", ccmldsa_seed_nbytes_ctx(a), ccmldsa_hash_nbytes_ctx(a));
		int e = ccmldsa_generate_key_with_seed(a, 32, sd, &rng); show("genseed", e, sd, 32);
		e = ccmldsa_export_pubkey(a, pl, pk); show("pk", e, pk, pl);
		ccmldsa_full_ctx_init(a, p);
		e = ccmldsa_derive_key_from_seed(a, 32, sd, &rng); show("derive", e, sd, 32);
		e = ccmldsa_export_privkey(a, sl, sk); show("sk", e, sk, sl);
		e = ccmldsa_prehash(a, 64, mu, 100, msg); show("mu", e, mu, 64);
		seed = 99; e = ccmldsa_sign_prehashed(a, gl, sig, 64, mu, &rng); show("sig mu", e, sig, gl);
		seed = 99; e = ccmldsa_sign(a, gl, sig, 100, msg, &rng); show("sig msg", e, sig, gl);
		memset(can, 0, 16); e = ccmldsa_verify_prehashed(a, gl, sig, 64, mu); printf("verify mu %d\n", e);
		e = ccmldsa_verify_prehashed_with_canary(a, gl, sig, 64, mu, can); show("canary", e, can, 16);
		memset(can, 0, 16); e = ccmldsa_verify_with_canary(a, gl, sig, 100, msg, can); show("canary msg", e, can, 16);
		memset(can, 0, 16); e = ccmldsa_verify_with_canary(a, gl, sig, 99, msg, can); printf("canary bad %d %d\n", e, memcmp(can, CCMLDSA_FAULT_CANARY, 16) != 0);
		e = ccmldsa_prehash_with_context(a, 64, mu, 100, msg, 9, msg + 200); show("mu ctx", e, mu, 64);
		seed = 5; e = ccmldsa_sign_with_context(a, gl, sig, 100, msg, 9, msg + 200, &rng); show("sig ctx", e, sig, gl);
		e = ccmldsa_verify_prehashed(a, gl, sig, 64, mu); printf("verify mu ctx %d\n", e);
		memset(can, 0, 16); e = ccmldsa_verify_with_context_and_canary(a, gl, sig, 100, msg, 9, msg + 200, can); show("canary ctx", e, can, 16);
		ccmldsa_pub_ctx_init(b, p);
		e = ccmldsa_import_pubkey(p, pl, pk, b); printf("imp %d %zu\n", e, ccmldsa_sizeof_pub_ctx(p));
		e = ccmldsa_verify_prehashed(b, gl, sig, 64, mu); printf("verify pub %d\n", e);
		printf("lens %d %d\n", ccmldsa_sign_prehashed(a, gl, sig, 63, mu, &rng), ccmldsa_verify_prehashed(a, gl, sig, 63, mu));
		show("canary value", 0, CCMLDSA_FAULT_CANARY, 16);
		printf("short %d\n", ccmldsa_derive_key_from_seed(a, 31, sd, &rng));	/* macOS wipes the context here */
	}
	return 0;
}
