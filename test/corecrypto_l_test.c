/* SPDX-License-Identifier: BSD-2-Clause */
/* ccrsa_generate_key_deterministic: the same keys from Apple's library and from ours (test/corecrypto.sh). */
#include "rsa.h"
#include "corecrypto_show.h"

static uint64_t k[1024];
static uint8_t ent[64], nonce[32], out[4096];
int ccrsa_export_priv(ccrsa_full_ctx_t, size_t, uint8_t *);
size_t ccrsa_export_priv_size(ccrsa_full_ctx_t);

int main(void)
{
	start();
	size_t bits[] = { 1024, 2048, 1025, 1536, 1027, 3072, 512 };
	for (int t = 0; t < 40; t++) {
		for (size_t i = 0; i < sizeof ent; i++) ent[i] = i * 7 + t;
		for (size_t i = 0; i < sizeof nonce; i++) nonce[i] = i + 3 * t;
		size_t b = bits[t % 7];
		const char *e = t % 3 == 2 ? "\0\3" : "\1\0\1";
		memset(k, 0, sizeof k);
		int r = ccrsa_generate_key_deterministic(b, (void *)k, t % 3 == 2 ? 2 : 3, e, 16 + t % 49, ent, t % 4 ? 8 + t % 25 : 0, nonce, 1, &rng);
		printf("-- %d %zu %d\n", t, b, r);
		if (!r) {
			size_t n = ccrsa_export_priv_size((void *)k);
			int x = ccrsa_export_priv((void *)k, n, out);
			show("key", x, out, n);
		}
	}
	printf("version %d\n", ccrsa_generate_key_deterministic(1024, (void *)k, 3, "\1\0\1", 32, ent, 16, nonce, 2, &rng));
	printf("even %d\n", ccrsa_generate_key_deterministic(1024, (void *)k, 1, "\4", 32, ent, 16, nonce, 1, &rng));
	printf("one %d\n", ccrsa_generate_key_deterministic(1024, (void *)k, 1, "\1", 32, ent, 16, nonce, 1, &rng));
	printf("big %d\n", ccrsa_generate_key_deterministic(8193, (void *)k, 3, "\1\0\1", 32, ent, 16, nonce, 1, &rng));
	printf("short %d\n", ccrsa_generate_key_deterministic(1024, (void *)k, 3, "\1\0\1", 15, ent, 16, nonce, 1, &rng));
	return 0;
}
