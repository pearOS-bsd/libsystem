/* SPDX-License-Identifier: BSD-2-Clause */
/* The digest framework and the digests.  MD5, SHA-1 and SHA-2 compress with BearSSL (upstream/bearssl, MIT), RIPEMD-160, MD2, MD4 and Keccak are written from their specifications. */
#include "inner.h"	/* BearSSL */
#include "pear_cc.h"
#include "md2_pi.h"

void ccdigest_init(const struct ccdigest_info *di, ccdigest_ctx_t ctx)
{
	memcpy(ccdigest_state(di, ctx), di->initial_state, di->state_size);
	ccdigest_nbits(di, ctx) = 0;
	ccdigest_num(di, ctx) = 0;
}

void ccdigest_update(const struct ccdigest_info *di, ccdigest_ctx_t ctx, size_t len, const void *data)
{
	const uint8_t *p = data;
	size_t bs = di->block_size, num = ccdigest_num(di, ctx), n;
	while (len) {
		if (num == 0 && len >= bs) {
			n = len / bs;
			di->compress(ccdigest_state(di, ctx), n, p);
			ccdigest_nbits(di, ctx) += (uint64_t)n * bs * 8;
			p += n * bs; len -= n * bs;
			continue;
		}
		n = bs - num < len ? bs - num : len;
		memcpy(ccdigest_data(di, ctx) + num, p, n);
		num += n; p += n; len -= n;
		if (num == bs) {
			di->compress(ccdigest_state(di, ctx), 1, ccdigest_data(di, ctx));
			ccdigest_nbits(di, ctx) += bs * 8;
			num = 0;
		}
	}
	ccdigest_num(di, ctx) = num;
}

void ccdigest(const struct ccdigest_info *di, size_t len, const void *data, void *digest)
{
	uint64_t ctx[CCDIGEST_MAX_CTX];
	ccdigest_init(di, ctx);
	ccdigest_update(di, ctx, len, data);
	di->final(di, ctx, digest);
	cc_clear(ccdigest_di_size(di), ctx);
}

int ccdigest_parallel(const struct ccdigest_info *di, size_t count, size_t len, const void *const *data, void *const *digests)
{
	for (size_t i = 0; i < count; i++) ccdigest(di, len, data[i], digests[i]);
	return 0;
}

/* Merkle-Damgard padding: 0x80, zeros, the bit length (64 bits; 128 for 128-byte blocks), then `words` state words of `width` bytes, big or little endian */
static void md_final(const struct ccdigest_info *di, void *ctx, unsigned char *out, int be)
{
	size_t bs = di->block_size, num = ccdigest_num(di, ctx), lf = bs == 128 ? 16 : 8;
	uint8_t *d = ccdigest_data(di, ctx), *s = ccdigest_state(di, ctx);
	uint64_t bits = ccdigest_nbits(di, ctx) + num * 8;
	size_t width = bs == 128 ? 8 : 4;

	d[num++] = 0x80;
	if (num > bs - lf) { memset(d + num, 0, bs - num); di->compress(s, 1, d); num = 0; }
	memset(d + num, 0, bs - num);
	if (be) br_enc64be(d + bs - 8, bits); else br_enc64le(d + bs - 8, bits);
	di->compress(s, 1, d);
	for (size_t i = 0; i < di->output_size; i++) out[i] = s[be ? (i / width) * width + width - 1 - i % width : i];
}
static void final_be(const struct ccdigest_info *di, void *ctx, unsigned char *out) { md_final(di, ctx, out, 1); }
static void final_le(const struct ccdigest_info *di, void *ctx, unsigned char *out) { md_final(di, ctx, out, 0); }

#define ROUNDS(fn, round, type, bs) static void fn(void *s, size_t n, const void *p) { for (const uint8_t *d = p; n--; d += bs) round(d, (type *)s); }
ROUNDS(md5_c, br_md5_round, uint32_t, 64)
ROUNDS(sha1_c, br_sha1_round, uint32_t, 64)
ROUNDS(sha256_c, br_sha2small_round, uint32_t, 64)
/* SHA-512 compression (FIPS 180-4; BearSSL's is private to its file): the constants are the fractional parts of the cube roots of the first 80 primes */
static const uint64_t k512[80] = {
	0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
	0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
	0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
	0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
	0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
	0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
	0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
	0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
	0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
	0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
	0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
	0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
	0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
	0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
	0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
	0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
	0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
	0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
	0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
	0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL };
#define ROR(x, n) ((x) >> (n) | (x) << (64 - (n)))
static void sha512_c(void *state, size_t n, const void *p)
{
	uint64_t *s = state, w[80], v[8];
	for (const uint8_t *d = p; n--; d += 128) {
		for (int i = 0; i < 16; i++) w[i] = br_dec64be(d + 8 * i);
		for (int i = 16; i < 80; i++) w[i] = w[i - 16] + w[i - 7] + (ROR(w[i - 15], 1) ^ ROR(w[i - 15], 8) ^ w[i - 15] >> 7) + (ROR(w[i - 2], 19) ^ ROR(w[i - 2], 61) ^ w[i - 2] >> 6);
		memcpy(v, s, 64);
		for (int i = 0; i < 80; i++) {
			uint64_t e = v[4], a = v[0];
			uint64_t t1 = v[7] + (ROR(e, 14) ^ ROR(e, 18) ^ ROR(e, 41)) + ((e & v[5]) ^ (~e & v[6])) + k512[i] + w[i];
			uint64_t t2 = (ROR(a, 28) ^ ROR(a, 34) ^ ROR(a, 39)) + ((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]));
			memmove(v + 1, v, 56);
			v[4] += t1; v[0] = t1 + t2;
		}
		for (int i = 0; i < 8; i++) s[i] += v[i];
	}
}

/* MD4 (RFC 1320) */
#define ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
static void md4_c(void *state, size_t n, const void *p)
{
	static const uint8_t ord[3][16] = { { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, { 0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15 }, { 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 } };
	static const uint8_t rot[3][4] = { { 3, 7, 11, 19 }, { 3, 5, 9, 13 }, { 3, 9, 11, 15 } };
	uint32_t *s = state, v[4], x[16];
	for (const uint8_t *d = p; n--; d += 64) {
		for (int i = 0; i < 16; i++) x[i] = br_dec32le(d + 4 * i);
		memcpy(v, s, 16);
		for (int r = 0; r < 3; r++)
			for (int i = 0; i < 16; i++) {
				int t = (16 - i) & 3;
				uint32_t a = v[t], b = v[(t + 1) & 3], c = v[(t + 2) & 3], e = v[(t + 3) & 3];
				a += r == 0 ? ((b & c) | (~b & e)) : r == 1 ? ((b & c) | (b & e) | (c & e)) + 0x5a827999 : (b ^ c ^ e) + 0x6ed9eba1;
				a += x[ord[r][i]];
				v[t] = ROL(a, rot[r][i & 3]);
			}
		for (int i = 0; i < 4; i++) s[i] += v[i];
	}
}

/* RIPEMD-160 (Dobbertin, Bosselaers, Preneel) */
static uint32_t rmd_f(int j, uint32_t x, uint32_t y, uint32_t z)
{
	return j == 0 ? x ^ y ^ z : j == 1 ? (x & y) | (~x & z) : j == 2 ? (x | ~y) ^ z : j == 3 ? (x & z) | (y & ~z) : x ^ (y | ~z);
}
static void rmd160_c(void *state, size_t n, const void *p)
{
	static const uint8_t r1[80] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15, 7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8, 3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12, 1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2, 4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13 };
	static const uint8_t r2[80] = { 5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12, 6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2, 15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13, 8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14, 12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11 };
	static const uint8_t s1[80] = { 11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8, 7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12, 11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5, 11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12, 9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6 };
	static const uint8_t s2[80] = { 8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6, 9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11, 9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5, 15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8, 8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11 };
	static const uint32_t k1[5] = { 0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e }, k2[5] = { 0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0 };
	uint32_t *s = state, x[16], t;
	for (const uint8_t *d = p; n--; d += 64) {
		uint32_t a = s[0], b = s[1], c = s[2], e = s[3], f = s[4], a2 = a, b2 = b, c2 = c, e2 = e, f2 = f;
		for (int i = 0; i < 16; i++) x[i] = br_dec32le(d + 4 * i);
		for (int j = 0; j < 80; j++) {
			t = a + rmd_f(j / 16, b, c, e) + x[r1[j]] + k1[j / 16]; t = ROL(t, s1[j]) + f;
			a = f; f = e; e = ROL(c, 10); c = b; b = t;
			t = a2 + rmd_f(4 - j / 16, b2, c2, e2) + x[r2[j]] + k2[j / 16]; t = ROL(t, s2[j]) + f2;
			a2 = f2; f2 = e2; e2 = ROL(c2, 10); c2 = b2; b2 = t;
		}
		t = s[1] + c + e2; s[1] = s[2] + e + f2; s[2] = s[3] + f + a2; s[3] = s[4] + a + b2; s[4] = s[0] + b + c2; s[0] = t;
	}
}

/* MD2 (RFC 1319): the state is X[48] then the checksum[16] */
static void md2_c(void *state, size_t n, const void *p)
{
	uint8_t *x = state, *c = x + 48;
	for (const uint8_t *d = p; n--; d += 16) {
		uint8_t l = c[15], t = 0;
		for (int i = 0; i < 16; i++) l = c[i] ^= md2_pi[d[i] ^ l];
		for (int i = 0; i < 16; i++) { x[16 + i] = d[i]; x[32 + i] = d[i] ^ x[i]; }
		for (int j = 0; j < 18; j++) {
			for (int k = 0; k < 48; k++) t = x[k] ^= md2_pi[t];
			t += j;
		}
	}
}
static void md2_final(const struct ccdigest_info *di, void *ctx, unsigned char *out)
{
	uint8_t *d = ccdigest_data(di, ctx), *s = ccdigest_state(di, ctx), sum[16];
	size_t num = ccdigest_num(di, ctx);
	memset(d + num, 16 - num, 16 - num);
	md2_c(s, 1, d);
	memcpy(sum, s + 48, 16);
	md2_c(s, 1, sum);
	memcpy(out, s, 16);
}

/* Keccak-f[1600] and the SHA-3 padding (FIPS 202) */
void pear_keccak(uint64_t *a);
void pear_keccak(uint64_t *a)
{
	static const uint8_t rot[24] = { 1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44 };
	static const uint8_t pi[24] = { 10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1 };
	uint64_t c[5], t, lfsr = 1;
	for (int round = 0; round < 24; round++) {
		for (int i = 0; i < 5; i++) c[i] = a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20];
		for (int i = 0; i < 5; i++) { t = c[(i + 4) % 5] ^ (c[(i + 1) % 5] << 1 | c[(i + 1) % 5] >> 63); for (int j = 0; j < 25; j += 5) a[j + i] ^= t; }
		t = a[1];
		for (int i = 0; i < 24; i++) { uint64_t u = a[pi[i]]; a[pi[i]] = t << rot[i] | t >> (64 - rot[i]); t = u; }
		for (int j = 0; j < 25; j += 5) {
			for (int i = 0; i < 5; i++) c[i] = a[j + i];
			for (int i = 0; i < 5; i++) a[j + i] = c[i] ^ (~c[(i + 1) % 5] & c[(i + 2) % 5]);
		}
		for (int j = 0; j < 7; j++) {	/* round constant from the LFSR x^8+x^6+x^5+x^4+1 */
			if (lfsr & 1) a[0] ^= 1ULL << ((1 << j) - 1);
			lfsr = lfsr & 0x80 ? ((lfsr << 1) ^ 0x71) & 0xff : lfsr << 1;
		}
	}
}
static void sha3_c(uint64_t *a, size_t n, const uint8_t *d, size_t rate)
{
	for (; n--; d += rate) {
		for (size_t i = 0; i < rate / 8; i++) a[i] ^= br_dec64le(d + 8 * i);
		pear_keccak(a);
	}
}
static void sha3_final(const struct ccdigest_info *di, void *ctx, unsigned char *out)
{
	uint8_t *d = ccdigest_data(di, ctx), *s = ccdigest_state(di, ctx);
	size_t num = ccdigest_num(di, ctx), bs = di->block_size;
	memset(d + num, 0, bs - num);
	d[num] = 0x06;
	d[bs - 1] |= 0x80;
	di->compress(s, 1, d);
	memcpy(out, s, di->output_size);
}

static const uint32_t iv_md5[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };	/* also MD4, SHA-1, RIPEMD-160 */
static const uint32_t iv224[8] = { 0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4 };
static const uint32_t iv256[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
static const uint64_t iv384[8] = { 0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL, 0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL };
static const uint64_t iv512[8] = { 0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };
static const uint64_t iv512_256[8] = { 0x22312194fc2bf72cULL, 0x9f555fa3c84c64c2ULL, 0x2393b86b6f53b151ULL, 0x963877195940eabdULL, 0x96283ee2a88effe3ULL, 0xbe5e1e2553863992ULL, 0x2b0199fc2c85b8aaULL, 0x0eb72ddc81c52ca2ULL };
static const uint64_t iv_zero[25];

#define OID2(x) (const unsigned char *)"\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02" x
#define OID_NIST(x) (const unsigned char *)"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02" x
#define OID_SHA1 (const unsigned char *)"\x06\x05\x2b\x0e\x03\x02\x1a"
#define DI(name, out, state, block, oidlen, oid, iv, c, f) const struct ccdigest_info name = { out, state, block, oidlen, oid, iv, c, f, 0 }
DI(ccmd2_ltc_di, 16, 64, 16, 10, OID2("\x02"), iv_zero, md2_c, md2_final);
DI(ccmd4_ltc_di, 16, 16, 64, 10, OID2("\x04"), iv_md5, md4_c, final_le);
DI(ccmd5_ltc_di, 16, 16, 64, 10, OID2("\x05"), iv_md5, md5_c, final_le);
DI(ccrmd160_ltc_di, 20, 20, 64, 7, (const unsigned char *)"\x06\x05\x2b\x24\x03\x02\x01", iv_md5, rmd160_c, final_le);
DI(ccsha1_ltc_di, 20, 20, 64, 7, OID_SHA1, iv_md5, sha1_c, final_be);
DI(ccsha1_eay_di, 20, 20, 64, 7, OID_SHA1, iv_md5, sha1_c, final_be);
DI(ccsha224_ltc_di, 28, 32, 64, 11, OID_NIST("\x04"), iv224, sha256_c, final_be);
DI(ccsha256_ltc_di, 32, 32, 64, 11, OID_NIST("\x01"), iv256, sha256_c, final_be);
DI(ccsha384_ltc_di, 48, 64, 128, 11, OID_NIST("\x02"), iv384, sha512_c, final_be);
DI(ccsha512_ltc_di, 64, 64, 128, 11, OID_NIST("\x03"), iv512, sha512_c, final_be);
DI(ccsha512_256_ltc_di, 32, 64, 128, 11, OID_NIST("\x06"), iv512_256, sha512_c, final_be);

#define GET(name, obj) const struct ccdigest_info *name(void) { return &obj; }
GET(ccmd5_di, ccmd5_ltc_di) GET(ccsha1_di, ccsha1_eay_di) GET(ccsha224_di, ccsha224_ltc_di) GET(ccsha256_di, ccsha256_ltc_di)
GET(ccsha384_di, ccsha384_ltc_di) GET(ccsha512_di, ccsha512_ltc_di) GET(ccsha512_256_di, ccsha512_256_ltc_di)
#define SHA3(bits, rate, id) \
	static void sha3_##bits##_c(void *s, size_t n, const void *p) { sha3_c(s, n, p, rate); } \
	static DI(sha3_##bits, bits / 8, 200, rate, 11, OID_NIST(id), iv_zero, sha3_##bits##_c, sha3_final); \
	GET(ccsha3_##bits##_di, sha3_##bits)
SHA3(224, 144, "\x07") SHA3(256, 136, "\x08") SHA3(384, 104, "\x09") SHA3(512, 72, "\x0a")

/* an OID is a pointer to its DER bytes */
typedef struct { const unsigned char *oid; } ccoid_t;
size_t ccoid_size(ccoid_t o) { return 2 + o.oid[1]; }
const unsigned char *ccoid_payload(ccoid_t o) { return o.oid + 2; }
bool ccoid_equal(ccoid_t a, ccoid_t b) { return a.oid == b.oid || (a.oid && b.oid && a.oid[1] == b.oid[1] && !memcmp(a.oid, b.oid, ccoid_size(a))); }

/* the first digest of the list (a NULL ends it) with this OID */
#include <stdarg.h>
const struct ccdigest_info *ccdigest_oid_lookup(ccoid_t oid, ...)
{
	va_list ap;
	const struct ccdigest_info *di;
	va_start(ap, oid);
	while ((di = va_arg(ap, const struct ccdigest_info *)) && !ccoid_equal((ccoid_t){ di->oid }, oid)) {}
	va_end(ap);
	return di;
}
