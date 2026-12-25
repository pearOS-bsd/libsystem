/* SPDX-License-Identifier: BSD-2-Clause */
/* What the differential tests of corecrypto share: a generator that repeats itself and one line per result. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef PEAR_CC_H
struct ccrng_state { int (*generate)(struct ccrng_state *, size_t, void *); };
#endif
static uint64_t seed = 7;
static int det(struct ccrng_state *r, size_t n, void *p)
{
	(void)r;
	for (size_t i = 0; i < n; i++) { seed = seed * 6364136223846793005ULL + 1; ((uint8_t *)p)[i] = (uint8_t)(seed >> 56); }
	return 0;
}
static struct ccrng_state rng = { det };
static inline void show(const char *name, long e, const void *p, size_t len)
{
	uint64_t h = 1469598103934665603ULL;
	for (size_t i = 0; i < len; i++) h = (h ^ ((const uint8_t *)p)[i]) * 1099511628211ULL;
	printf("%s %ld %zu %016llx ", name, e, len, (unsigned long long)h);
	for (size_t i = 0; i < len && i < 16; i++) printf("%02x", ((const uint8_t *)p)[i]);
	printf("\n");
}
static inline void start(void) { setvbuf(stdout, NULL, _IONBF, 0); seed = 7; (void)rng; }
