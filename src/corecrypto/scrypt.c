/* SPDX-License-Identifier: BSD-2-Clause */
/* scrypt, RFC 7914, in the caller's buffer of ccscrypt_storage_size bytes. */
#include "pear_cc_pk.h"

#define CCERR_OVERFLOW (-12)

int64_t ccscrypt_storage_size(uint64_t N, uint32_t r, uint32_t p)
{
	uint64_t block, v, b, all;
	if (!r || !N || (N & (N - 1)) || p > 0xffffffe0u / (uint32_t)(128 * r)) return CCERR_PARAMETER;
	block = 128ULL * r;
	if (__builtin_mul_overflow(block, (uint64_t)p, &b) || __builtin_mul_overflow(block, N, &v) || __builtin_add_overflow(v, 2 * block, &all)
		|| __builtin_add_overflow(all, b, &all) || (int64_t)all < 0) return CCERR_OVERFLOW;
	return (int64_t)all;
}

#define ROTL(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
#define QR(a, b, c, d) x[b] ^= ROTL(x[a] + x[d], 7); x[c] ^= ROTL(x[b] + x[a], 9); x[d] ^= ROTL(x[c] + x[b], 13); x[a] ^= ROTL(x[d] + x[c], 18);

static void salsa8(uint32_t b[16])
{
	uint32_t x[16];
	memcpy(x, b, sizeof x);
	for (int i = 0; i < 4; i++) {
		QR(0, 4, 8, 12) QR(5, 9, 13, 1) QR(10, 14, 2, 6) QR(15, 3, 7, 11)
		QR(0, 1, 2, 3) QR(5, 6, 7, 4) QR(10, 11, 8, 9) QR(15, 12, 13, 14)
	}
	for (int i = 0; i < 16; i++) b[i] += x[i];
}

static void block_mix(const uint32_t *in, uint32_t *out, uint32_t r)
{
	uint32_t x[16];
	memcpy(x, in + (2 * r - 1) * 16, sizeof x);
	for (uint32_t i = 0; i < 2 * r; i++) {
		for (int j = 0; j < 16; j++) x[j] ^= in[i * 16 + j];
		salsa8(x);
		memcpy(out + (i / 2 + (i & 1) * r) * 16, x, sizeof x);
	}
}

int ccscrypt(size_t password_len, const void *password, size_t salt_len, const void *salt, void *buffer, uint64_t N, uint32_t r, uint32_t p, size_t dk_len, void *dk)
{
	int64_t size = ccscrypt_storage_size(N, r, p);
	if (size <= 0) return (int)size;
	if (dk_len > 0xfffffffe0ULL) return CCERR_PARAMETER;
	size_t block = 128 * (size_t)r, words = 32 * (size_t)r;
	uint8_t *b = buffer;
	uint32_t *x = (uint32_t *)(b + block * p), *y = x + words, *v = y + words;
	if (ccpbkdf2_hmac(ccsha256_di(), password_len, password, salt_len, salt, 1, block * p, b)) return -1;
	for (uint32_t i = 0; i < p; i++) {
		memcpy(x, b + i * block, block);
		for (uint64_t n = 0; n < N; n++) {
			memcpy(v + n * words, x, block);
			block_mix(x, y, r);
			memcpy(x, y, block);
		}
		for (uint64_t n = 0; n < N; n++) {
			uint64_t j = (x[words - 16] | (uint64_t)x[words - 15] << 32) & (N - 1);
			for (size_t k = 0; k < words; k++) x[k] ^= v[j * words + k];
			block_mix(x, y, r);
			memcpy(x, y, block);
		}
		memcpy(b + i * block, x, block);
	}
	if (ccpbkdf2_hmac(ccsha256_di(), password_len, password, block * p, b, 1, dk_len, dk)) return -1;
	cc_clear((size_t)size, buffer);
	return 0;
}
