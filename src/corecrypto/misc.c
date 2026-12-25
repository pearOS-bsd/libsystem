/* SPDX-License-Identifier: BSD-2-Clause */
/* Small calls of libcorecrypto that belong to no larger group. */
#include <stdlib.h>
#include "pear_cc_pk.h"
#include "cipher.h"

void cc_abort(const char *msg);
void cc_try_abort_if(int condition, const char *msg) { if (condition) cc_abort(msg); }

/* clamped private keys (RFC 7748) */
int cccurve25519_make_priv(struct ccrng_state *rng, uint8_t *sk)
{
	int e = rng->generate(rng, 32, sk);
	if (!e) { sk[0] &= 0xf8; sk[31] = (sk[31] & 0x3f) | 0x40; }
	return e;
}
int cccurve448_make_priv(struct ccrng_state *rng, uint8_t *sk)
{
	int e = rng->generate(rng, 56, sk);
	if (!e) { sk[0] &= 0xfc; sk[55] |= 0x80; }
	return e;
}
int cced25519_make_pub(const struct ccdigest_info *di, uint8_t *pk, const uint8_t *sk)
{
	int e;
	struct ccrng_state *rng = ccrng(&e);
	return rng ? cced25519_make_pub_with_rng(di, rng, pk, sk) : e;
}
int cced25519_sign(const struct ccdigest_info *di, uint8_t *sig, size_t len, const void *msg, const uint8_t *pk, const uint8_t *sk)
{
	int e;
	struct ccrng_state *rng = ccrng(&e);
	return rng ? cced25519_sign_with_rng(di, rng, sig, len, msg, pk, sk) : e;
}

/* the last round keys of AES-256, from which the key schedule can be run backwards */
int ccaes_unwind(size_t key_len, const void *key, void *out)
{
	uint8_t w[240];
	if (key_len != 32) return CCERR_PARAMETER;
	memcpy(w, key, 32);
	static const uint8_t rcon[7] = { 1, 2, 4, 8, 16, 32, 64 };
	uint8_t sbox[256], p = 1, q = 1;	/* the S box, from the field's inverses */
	do {
		p = (uint8_t)(p ^ p << 1 ^ (p & 0x80 ? 0x1b : 0));
		q ^= (uint8_t)(q << 1); q ^= (uint8_t)(q << 2); q ^= (uint8_t)(q << 4);
		if (q & 0x80) q ^= 9;
		sbox[p] = (uint8_t)(q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4) ^ 0x63);
	} while (p != 1);
	sbox[0] = 0x63;
	for (int i = 8; i < 60; i++) {
		uint8_t t[4];
		memcpy(t, w + 4 * (i - 1), 4);
		if (i % 8 == 0) {
			uint8_t f = t[0];
			t[0] = sbox[t[1]] ^ rcon[i / 8 - 1]; t[1] = sbox[t[2]]; t[2] = sbox[t[3]]; t[3] = sbox[f];
		} else if (i % 8 == 4)
			for (int k = 0; k < 4; k++) t[k] = sbox[t[k]];
		for (int k = 0; k < 4; k++) w[4 * i + k] = w[4 * (i - 8) + k] ^ t[k];
	}
	memcpy(out, w + 224, 16);	/* the last round key first */
	memcpy((uint8_t *)out + 16, w + 208, 16);
	cc_clear(sizeof w, w);
	return 0;
}

/* the power on self test of FIPS: our library is not a validated module and has none to run */
int ccpost(uint64_t info[3])
{
	if (info) cc_clear(24, info);
	return 0;
}

/* ---- the KDF in counter mode of SP 800-108 with CMAC ---- */
int ccnistkdf_ctr_cmac_fixed(const struct ccmode_cbc *cbc, unsigned r, size_t kdk_len, const void *kdk, size_t fixed_len, const void *fixed, size_t dk_len, void *dk)
{
	size_t bs = cbc->block_size;
	if (!dk_len || !dk || (r != 8 && r != 16 && r != 24 && r != 32) || !fixed || !kdk) return CCERR_PARAMETER;
	size_t blocks = (dk_len + bs - 1) / bs;
	if ((uint64_t)blocks >> r) return CCERR_PARAMETER;
	uint8_t *in = malloc(r / 8 + fixed_len), t[16], *o = dk;
	int e = 0;
	if (!in) return CCERR_INTERNAL;
	memcpy(in + r / 8, fixed, fixed_len);
	for (size_t i = 1; !e && i <= blocks; i++) {
		for (unsigned k = 0; k < r / 8; k++) in[k] = (uint8_t)(i >> (r - 8 - 8 * k));
		e = cccmac_one_shot_generate(cbc, kdk_len, kdk, r / 8 + fixed_len, in, bs, t);
		size_t n = dk_len < bs ? dk_len : bs;
		memcpy(o, t, n);
		o += n; dk_len -= n;
	}
	cc_clear(sizeof t, t);
	free(in);
	return e;
}
/* the fixed part: label, a zero byte, context, the number of bits in l_len bytes */
int ccnistkdf_ctr_cmac(const struct ccmode_cbc *cbc, unsigned r, size_t kdk_len, const void *kdk, size_t label_len, const void *label, size_t context_len,
	const void *context, size_t dk_len, size_t l_len, void *dk)
{
	uint64_t bits = (uint64_t)dk_len * 8;
	if (l_len > 4 || (l_len < 8 && bits >> (8 * l_len))) return CCERR_PARAMETER;
	size_t n = label_len + 1 + context_len + l_len;
	uint8_t *f = calloc(1, n ? n : 1);
	if (!f) return CCERR_INTERNAL;
	if (label && label_len) memcpy(f, label, label_len);
	if (context && context_len) memcpy(f + label_len + 1, context, context_len);
	for (size_t k = 0; k < l_len; k++) f[n - 1 - k] = (uint8_t)(bits >> (8 * k));
	int e = ccnistkdf_ctr_cmac_fixed(cbc, r, kdk_len, kdk, n, f, dk_len, dk);
	cc_clear(n, f);
	free(f);
	return e;
}

/* the names of the implementations a program can ask a digest or a mode about */
const char *cc_impl_name(int impl)
{
	static const char *const names[] = {
		[1] = "SHA256_LTC", "SHA256_VNG_ARM", "SHA256_VNG_ARM64_NEON", "SHA256_VNG_INTEL_SUPPLEMENTAL_SSE3", "SHA256_VNG_INTEL_AVX1", "SHA256_VNG_INTEL_AVX2", "SHA256_ARMV6M",
		[11] = "AES_ECB_LTC", "AES_ECB_ARM", "AES_ECB_INTEL_OPT", "AES_ECB_INTEL_AESNI", "AES_ECB_SKG", "AES_ECB_TRNG",
		[21] = "AES_XTS_GENERIC", "AES_XTS_ARM", "AES_XTS_INTEL_OPT", "AES_XTS_INTEL_AESNI",
		[31] = "SHA1_LTC", "SHA1_VNG_ARM", "SHA1_VNG_INTEL_SUPPLEMENTAL_SSE3", "SHA1_VNG_INTEL_AVX1", "SHA1_VNG_INTEL_AVX2",
		[41] = "SHA384_LTC", "SHA384_VNG_ARM", "SHA384_VNG_INTEL_SUPPLEMENTAL_SSE3", "SHA384_VNG_INTEL_AVX1", "SHA384_VNG_INTEL_AVX2",
		[51] = "SHA512_LTC", "SHA512_VNG_ARM", "SHA512_VNG_INTEL_SUPPLEMENTAL_SSE3", "SHA512_VNG_INTEL_AVX1", "SHA512_VNG_INTEL_AVX2", "SHA512_VNG_ARM_HW", "SHA384_VNG_ARM_HW",
		"SHA3_C", "SHA3_VNG_INTEL", "SHA3_VNG_ARM", "SHA3_VNG_ARM_HW" };
	return impl > 0 && impl < (int)(sizeof names / sizeof *names) && names[impl] ? names[impl] : "UNKNOWN";
}
