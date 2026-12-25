/* SPDX-License-Identifier: BSD-2-Clause */
/* Ascon: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include "corecrypto_show.h"
const size_t *ccascon_ascon128a(void), *ccascon_ascon128a_cmac(void);
int ccascon_ascon128a_encrypt(const void *, uint8_t *, uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, const uint8_t *, const uint8_t *),
	ccascon_ascon128a_decrypt(const void *, uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, const uint8_t *, const uint8_t *);
int ccascon_cmac_init(const void *, void *, size_t, const uint8_t *, const uint8_t *, const uint8_t *), ccascon_cmac_process(const void *, void *, size_t, const uint8_t *),
	ccascon_cmac_tag(const void *, void *, uint8_t *, const uint8_t *), ccascon_cmac_verify(const void *, void *, size_t, const uint8_t *, const uint8_t *);
static uint8_t in[300], out[300], back[300], tag[16], t2[16];
static uint64_t ctx[64];

int main(void)
{
	start();
	for (int i = 0; i < 300; i++) in[i] = (uint8_t)(i * 5 + 9);
	const size_t *a = ccascon_ascon128a(), *m = ccascon_ascon128a_cmac();
	printf("sizes %zu %zu %zu %zu %zu %zu\n", a[0], a[1], a[2], m[0], m[1], m[2]);
	size_t lens[] = { 0, 1, 15, 16, 17, 31, 32, 33, 200 };
	for (int i = 0; i < 9; i++) for (int j = 0; j < 9; j += 2) {
		size_t n = lens[i], an = lens[j];
		memset(out, 0, sizeof out);
		int e = ccascon_ascon128a_encrypt(a, out, tag, n, in, an, in + 3, in + 40, in + 60);
		printf("%zu %zu ", n, an); show("enc", e, out, n); show("tag", e, tag, 16);
		e = ccascon_ascon128a_decrypt(a, back, tag, n, out, an, in + 3, in + 40, in + 60);
		printf("dec %d %d\n", e, memcmp(back, in, n) != 0);
		tag[15] ^= 1;
		memset(back, 0xaa, sizeof back);
		e = ccascon_ascon128a_decrypt(a, back, tag, n, out, an, in + 3, in + 40, in + 60);
		show("bad", e, back, n);
		printf("init %d\n", ccascon_cmac_init(m, ctx, an, in + 3, in + 40, in + 60));
		printf("process %d %d\n", ccascon_cmac_process(m, ctx, n / 3, in), ccascon_cmac_process(m, ctx, n - n / 3, in + n / 3));
		e = ccascon_cmac_tag(m, ctx, t2, in + 60);
		show("mac", e, t2, 16);
		printf("verify %d %d", ccascon_cmac_verify(m, ctx, 16, t2, in + 60), ccascon_cmac_verify(m, ctx, 8, t2, in + 60));
		t2[0] ^= 1;
		printf(" %d\n", ccascon_cmac_verify(m, ctx, 16, t2, in + 60));
	}
	return 0;
}
