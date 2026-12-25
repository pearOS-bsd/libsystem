/* SPDX-License-Identifier: BSD-2-Clause */
/* Prints what the digest, HMAC and PBKDF2 calls answer; run with Apple's libcommonCrypto and with ours, the output must be the same (src/commoncrypto/mac.sh). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonKeyDerivation.h>

/* CommonDigestSPI.h is private: declared here */
typedef struct { unsigned char context[1032]; } CCDigestCtx;
extern int CCDigestInit(unsigned, CCDigestCtx *), CCDigestUpdate(CCDigestCtx *, const void *, size_t), CCDigestFinal(CCDigestCtx *, unsigned char *);
extern int CCDigest(unsigned, const unsigned char *, size_t, unsigned char *);
extern CCDigestCtx *CCDigestCreate(unsigned);
extern void CCDigestDestroy(CCDigestCtx *);
extern size_t CCDigestGetBlockSize(unsigned), CCDigestGetOutputSize(unsigned);

static void hex(const char *what, const unsigned char *p, size_t n)
{
	printf("%s ", what);
	for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
	printf("\n");
}

#define ONE(name, ctx, len)                                                                                        \
	do {                                                                                                       \
		ctx c; unsigned char md[len], md2[len];                                                            \
		int a = CC_##name##_Init(&c), b = CC_##name##_Update(&c, data, (CC_LONG)(n / 3));                  \
		CC_##name##_Update(&c, data + n / 3, (CC_LONG)(n - n / 3));                                        \
		int f = CC_##name##_Final(md, &c);                                                                 \
		unsigned char *r = CC_##name(data, (CC_LONG)n, md2);                                               \
		printf("%s %zu %d%d%d %d %d ", #name, n, a, b, f, r == md2, memcmp(md, md2, len)); hex("", md, len); \
	} while (0)

int main(void)
{
	static unsigned char data[5000];
	for (size_t i = 0; i < sizeof data; i++) data[i] = (unsigned char)(i * 131 + (i >> 8));
	const size_t sizes[] = { 0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 1000, 5000 };
	for (size_t s = 0; s < sizeof sizes / sizeof *sizes; s++) {
		size_t n = sizes[s];
		ONE(MD4, CC_MD4_CTX, 16); ONE(MD5, CC_MD5_CTX, 16); ONE(SHA1, CC_SHA1_CTX, 20); ONE(SHA224, CC_SHA256_CTX, 28);
		ONE(SHA256, CC_SHA256_CTX, 32); ONE(SHA384, CC_SHA512_CTX, 48); ONE(SHA512, CC_SHA512_CTX, 64);
		for (unsigned alg = 0; alg <= 12; alg++) {
			if (alg == 0 || alg == 1 || alg == 4 || alg == 5 || alg == 6 || alg == 7) continue;	/* 0 crashes in Apple's CCDigestFinal; MD2 is in the full test, no RIPEMD */
			unsigned char md[64] = { 0 }, md2[64] = { 0 };
			CCDigestCtx c;
			int i = CCDigestInit(alg, &c), u = CCDigestUpdate(&c, data, n), f = CCDigestFinal(&c, md), o = CCDigest(alg, data, n, md2);
			CCDigestCtx *h = CCDigestCreate(alg);
			printf("CCDigest %u %zu %d %d %d %d %zu %zu %d %d ", alg, n, i, u, f, o, CCDigestGetBlockSize(alg), CCDigestGetOutputSize(alg), h != NULL, memcmp(md, md2, 64));
			if (h) CCDigestDestroy(h);
			hex("", md, CCDigestGetOutputSize(alg));
		}
		const size_t keys[] = { 0, 20, 64, 65, 128, 129, 300 };
		const size_t outs[] = { 20, 16, 32, 48, 64, 28 };
		for (unsigned alg = 0; alg <= 5; alg++)
			for (size_t k = 0; k < sizeof keys / sizeof *keys; k++) {
				unsigned char a[64], b[64];
				CCHmacContext c;
				CCHmac(alg, data + 7, keys[k], data, n, a);
				CCHmacInit(&c, alg, data + 7, keys[k]);
				CCHmacUpdate(&c, data, n / 2);
				CCHmacUpdate(&c, data + n / 2, n - n / 2);
				CCHmacFinal(&c, b);
				printf("HMAC %u %zu %zu %d ", alg, keys[k], n, memcmp(a, b, outs[alg]));
				hex("", a, outs[alg]);
			}
	}
	for (unsigned prf = 1; prf <= 5; prf++)
		for (unsigned rounds = 1; rounds <= 1000; rounds *= 10) {
			unsigned char key[150];
			int r = CCKeyDerivationPBKDF(kCCPBKDF2, "password", 8, data, 16, prf, rounds, key, sizeof key);
			printf("PBKDF %u %u %d ", prf, rounds, r);
			hex("", key, sizeof key);
		}
	return 0;
}
