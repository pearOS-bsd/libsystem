/*
 * SPDX-License-Identifier: BSD-2-Clause
 * The two corecrypto calls Libc's arc4random.c makes, ccrng() and ccrng_uniform() (the interface is xnu's EXTERNAL_HEADERS/corecrypto/ccrng.h).
 * libcorecrypto is not ours: the generator here is the kernel's, getentropy(2) (which is what Apple's kernel generator, Fortuna seeded from the hardware, answers
 * on a Mac as well, so what arc4random() returns comes from the same source).  Not exported by libsystem_c (it is not in Apple's list for it).
 */
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

struct ccrng_state { int (*generate)(struct ccrng_state *rng, size_t outlen, void *out); };

static int pear_ccrng_generate(struct ccrng_state *rng, size_t outlen, void *out)
{
	(void)rng;
	/* getentropy(2) gives at most 256 bytes a call */
	while (outlen) {
		size_t n = outlen > 256 ? 256 : outlen;
		if (getentropy(out, n)) return -1;
		out = (char *)out + n; outlen -= n;
	}
	return 0;
}

static struct ccrng_state pear_ccrng = { pear_ccrng_generate };

struct ccrng_state *ccrng(int *error)
{
	if (error) *error = 0;
	return &pear_ccrng;
}

/* uniform in [0, bound): the smallest bit mask that covers bound - 1, and draw again when the value is not below bound */
int ccrng_uniform(struct ccrng_state *rng, uint64_t bound, uint64_t *rand)
{
	uint64_t mask, v;
	if (bound == 0) return -1;	/* CCERR_PARAMETER */
	mask = bound - 1;
	mask |= mask >> 1; mask |= mask >> 2; mask |= mask >> 4; mask |= mask >> 8; mask |= mask >> 16; mask |= mask >> 32;
	do {
		int e = rng->generate(rng, sizeof v, &v);
		if (e) return e;
		v &= mask;
	} while (v >= bound);
	*rand = v;
	return 0;
}
