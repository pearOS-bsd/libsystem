/* SPDX-License-Identifier: BSD-2-Clause */
/* Hashing to the NIST curves: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include "corecrypto_show.h"
extern const char cch2c_p256_sha256_sswu_ro_info[], cch2c_p384_sha512_sswu_ro_info[], cch2c_p521_sha512_sswu_ro_info[];
const char *cch2c_name(const void *);
int cch2c(const void *, size_t, const void *, size_t, const void *, void *), map_to_curve_sswu(const void *, const uint64_t *, void *);
static uint64_t pub[64], u[16];
static uint8_t data[300];

int main(void)
{
	start();
	setvbuf(stdout, NULL, _IONBF, 0);
	for (int i = 0; i < 300; i++) data[i] = (uint8_t)(i * 7 + 1);
	const void *info[] = { cch2c_p256_sha256_sswu_ro_info, cch2c_p384_sha512_sswu_ro_info, cch2c_p521_sha512_sswu_ro_info };
	size_t words[] = { 4, 6, 9 }, lens[] = { 0, 1, 33, 200, 255, 256 };
	for (int c = 0; c < 3; c++) {
		printf("%s\n", cch2c_name(info[c]));
		size_t n = words[c];
		for (int i = 0; i < 6; i++) for (int k = 0; k < 3; k++) {
			memset(pub, 0, sizeof pub);
			int e = cch2c(info[c], 1 + i * 11 + k, data + 50 + k, lens[i], data + k * 3, pub);
			show("pub", e, pub + 2, e ? 0 : 3 * 8 * n);
		}
		printf("nodst %d\n", cch2c(info[c], 0, data, 1, data, pub));
		for (int i = 0; i < 8; i++) {
			memset(u, 0, sizeof u);
			if (i) rng.generate(&rng, c == 2 ? 64 : 8 * n - 2, u);	/* below p */
			if (i == 7) u[0] = 1, memset(u + 1, 0, 8 * n - 8);
			memset(pub, 0, sizeof pub);
			int e = map_to_curve_sswu(info[c], u, pub);
			printf("cp %d ", pub[0] != 0);
			show("x", e, pub + 2, 8 * n);
			show("y", e, pub + 2 + n, 8 * n);
			show("z", e, pub + 2 + 2 * n, 8 * n);
		}
	}
	return 0;
}
