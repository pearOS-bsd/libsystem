/* SPDX-License-Identifier: BSD-2-Clause */
/* RSA blind signatures: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include "corecrypto_show.h"
#include "rsa_test_keys.h"
extern const size_t ccrsabssa_ciphersuite_rsa2048_sha384[], ccrsabssa_ciphersuite_rsa3072_sha384[], ccrsabssa_ciphersuite_rsa4096_sha384[];
int ccrsabssa_blind_message(const void *, void *, const void *, size_t, uint8_t *, size_t, uint8_t *, size_t, void *),
	ccrsabssa_sign_blinded_message(const void *, void *, const uint8_t *, size_t, uint8_t *, size_t, void *),
	ccrsabssa_unblind_signature(const void *, void *, const uint8_t *, size_t, const uint8_t *, size_t, const void *, size_t, uint8_t *, size_t);
int ccrsa_import_priv(void *, size_t, const uint8_t *);
size_t ccrsa_import_priv_n(size_t, const uint8_t *);
static uint64_t full[1200];
static uint8_t msg[300], inv[600], bl[600], bsig[600], sig[600];

int main(void)
{
	start();
	setvbuf(stdout, NULL, _IONBF, 0);
	for (int i = 0; i < 300; i++) msg[i] = (uint8_t)(i * 3 + 1);
	const size_t *suites[] = { ccrsabssa_ciphersuite_rsa2048_sha384, ccrsabssa_ciphersuite_rsa3072_sha384, ccrsabssa_ciphersuite_rsa4096_sha384 };
	for (int i = 0; i < 3; i++) printf("suite %zu %zu\n", suites[i][0], suites[i][2]);
	const uint8_t *keys[] = { rsa2048_der, rsa3072_der };
	size_t lens[] = { sizeof rsa2048_der, sizeof rsa3072_der };
	for (int k = 0; k < 2; k++) {
		const size_t *s = suites[k];
		size_t bs = s[0] / 8;
		full[0] = ccrsa_import_priv_n(lens[k], keys[k]);
		printf("import %d\n", ccrsa_import_priv(full, lens[k], keys[k]));
		for (int i = 0; i < 5; i++) {
			memset(bsig, 0, sizeof bsig);
			memset(sig, 0, sizeof sig);
			int e = ccrsabssa_blind_message(s, full, msg, i * 70, inv, bs, bl, bs, &rng);
			show("inv", e, inv, bs);
			show("blinded", e, bl, bs);
			uint64_t keep = seed;
			e = ccrsabssa_sign_blinded_message(s, full, bl, bs, bsig, bs, &rng);
			show("bsig", e, bsig, bs);
			seed = keep;
			e = ccrsabssa_unblind_signature(s, full, bsig, bs, inv, bs, msg, i * 70, sig, bs);
			show("sig", e, sig, bs);
			bsig[7] ^= 1;
			printf("bad %d\n", ccrsabssa_unblind_signature(s, full, bsig, bs, inv, bs, msg, i * 70, sig, bs) != 0);	/* macOS gives a different number each time */
		}
		printf("errs %d %d %d %d\n", ccrsabssa_blind_message(s, full, msg, 1, inv, bs - 1, bl, bs, &rng), ccrsabssa_blind_message(s, full, msg, 1, inv, bs, bl, bs + 1, &rng),
			ccrsabssa_sign_blinded_message(s, full, bl, bs - 1, bsig, bs, &rng), ccrsabssa_unblind_signature(s, full, bsig, bs, inv, bs, msg, 1, sig, bs - 1));
		memset(bl, 0xff, bs);
		printf("big %d\n", ccrsabssa_sign_blinded_message(s, full, bl, bs, bsig, bs, &rng));
		printf("suite %d %d\n", ccrsabssa_blind_message(suites[2], full, msg, 1, inv, 512, bl, 512, &rng), ccrsabssa_sign_blinded_message(suites[2], full, bl, 512, bsig, 512, &rng));
	}
	return 0;
}
