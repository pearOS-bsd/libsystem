/* SPDX-License-Identifier: BSD-2-Clause */
/* Clearing, comparing, the fork handlers libSystem's initializer calls and the random generator (the kernel's: getentropy, as Apple's kernel generator answers ccrng too). */
#include <stdlib.h>
#include <unistd.h>
#include <sys/random.h>
#include "pear_cc.h"

void cc_clear(size_t len, void *dst) { memset(dst, 0, len); __asm__ volatile("" : : "r"(dst) : "memory"); }

int cc_cmp_safe(size_t num, const void *a, const void *b)
{
	const volatile uint8_t *x = a, *y = b;
	uint8_t d = 0;
	if (num == 0) return 1;
	while (num--) d |= *x++ ^ *y++;
	return d != 0;
}

/* the generator keeps no state in the process, so a fork needs nothing */
void cc_atfork_prepare(void) {}
void cc_atfork_parent(void) {}
void cc_atfork_child(void) {}

void cc_abort(const char *msg) { (void)msg; abort(); }
void cc_try_abort(const char *msg) { cc_abort(msg); }

static int rng_generate(struct ccrng_state *rng, size_t len, void *out)
{
	uint8_t *p = out;
	(void)rng;
	while (len) {
		size_t n = len > 256 ? 256 : len;
		if (getentropy(p, n)) return CCERR_OUT_OF_ENTROPY;
		p += n; len -= n;
	}
	return 0;
}
static struct ccrng_state rng_state = { rng_generate };

struct ccrng_state *ccrng(int *error) { if (error) *error = 0; return &rng_state; }
struct ccrng_state *ccrng_prng(int *error) { return ccrng(error); }
struct ccrng_state *ccrng_trng(int *error) { return ccrng(error); }

/* a value in [0, bound), by rejection */
int ccrng_uniform(struct ccrng_state *rng, uint64_t bound, uint64_t *rand)
{
	uint64_t v, mask;
	if (bound < 1) return CCERR_PARAMETER;
	if (bound == 1) { *rand = 0; return 0; }
	mask = ~0ULL >> __builtin_clzll(bound - 1);
	do {
		int e = rng->generate(rng, sizeof v, &v);
		if (e) return e;
		v &= mask;
	} while (v >= bound);
	*rand = v;
	return 0;
}
