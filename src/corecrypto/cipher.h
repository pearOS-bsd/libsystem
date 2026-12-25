/* SPDX-License-Identifier: BSD-2-Clause */
/* One block cipher as the modes use it: a key schedule of ks bytes, and one block at a time. */
#include "pear_cc.h"
struct pear_cipher {
	size_t bs, ks;
	int (*setkey)(void *ks, size_t len, const void *key, int dec);
	void (*block)(const void *ks, int dec, const void *in, void *out);
};
extern const struct pear_cipher pear_aes, pear_des, pear_des3, pear_blowfish, pear_cast, pear_rc2;
static inline void xor_to(uint8_t *o, const uint8_t *a, const uint8_t *b, size_t n) { while (n--) *o++ = *a++ ^ *b++; }
static inline void ctr_inc(uint8_t *c, size_t n) { while (n-- && ++c[n] == 0) {} }
