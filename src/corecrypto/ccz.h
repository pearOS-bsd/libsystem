/* SPDX-License-Identifier: BSD-2-Clause */
/* ccz, corecrypto's signed numbers of any size, and the modular calls on a cczp: the layouts as macOS 26.7.2 has them. */
#ifndef PEAR_CCZ_H
#define PEAR_CCZ_H
#include "ec.h"

struct ccz_class {
	void *ctx;
	void *(*alloc)(void *ctx, size_t bytes);
	void *(*realloc)(void *ctx, size_t old_bytes, void *p, size_t new_bytes);
	void (*free)(void *ctx, size_t size, void *p);
};
/* n words are used; the sign of capacity is the sign of the number */
struct ccz { cc_size n; const struct ccz_class *isa; int32_t capacity; uint32_t pad; cc_unit *u; };
#endif
