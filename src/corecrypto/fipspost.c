/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The power-on self test entry cc_fips_test calls: known answers of SHA-256, HMAC-SHA256 (RFC 4231) and AES-GCM.  This library is not FIPS
 * validated; there is no image integrity test and no trace points.  Flag 4 skips the tests, 0x100 reports success whatever happens (as macOS).
 */
#include <stdio.h>
#include "pear_cc.h"

int ccgcm_one_shot(const struct ccmode_gcm *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, const void *, void *, size_t, void *);

void *fipspost_trace_vtable;	/* one pointer, NULL (macOS 26.7.2: 8 zero bytes in __DATA) */

static int sha(void)
{
	static const uint8_t want[4] = { 0xba, 0x78, 0x16, 0xbf };
	uint8_t h[32];
	ccdigest(ccsha256_di(), 3, "abc", h);
	return memcmp(h, want, 4);
}
static int hmac(void)
{
	static const uint8_t want[8] = { 0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e };
	uint8_t h[32];
	cchmac(ccsha256_di(), 4, "Jefe", 28, "what do ya want for nothing?", h);
	return memcmp(h, want, 8);
}
static int gcm(void)
{
	/* the GCM specification's test case 2: zero key, IV and block */
	static const uint8_t zero[16], want[4] = { 0x03, 0x88, 0xda, 0xce };
	uint8_t out[16], tag[16];
	return ccgcm_one_shot(ccaes_gcm_encrypt_mode(), 16, zero, 12, zero, 0, NULL, 16, zero, out, 16, tag) || memcmp(out, want, 4);
}

int fipspost_post(uint32_t flags, const void *image)
{
	static const struct { const char *name; int (*run)(void); } test[] = { { "sha256", sha }, { "hmac", hmac }, { "aes_gcm", gcm } };
	(void)image;
	if (flags & 4) return 0;
	int result = 0;
	for (size_t i = 0; i < sizeof test / sizeof *test; i++) {
		int failed = test[i].run() != 0;
		printf("FIPSPOST_USER %s: fipspost_post_%s\n", failed ? "FAILED" : "PASSED", test[i].name);
		if (failed) result = -1;
	}
	return flags & 0x100 ? 0 : result;
}
