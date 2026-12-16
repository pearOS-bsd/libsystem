/* SPDX-License-Identifier: BSD-2-Clause: dyld keeps Apple's libsystem_malloc whatever DYLD_LIBRARY_PATH says, so on a Mac ours is put in place by interposing
 * (DYLD_INSERT_LIBRARIES): every call to the public malloc entry points of every image goes to ours. Our dylib exports the same functions under a pear_ prefix
 * (ld -alias, see mac.sh) and this table maps Apple's names to them. */
#include <stddef.h>
#define P(n) extern char pear_##n[] __asm__("_pear_" #n); extern char apple_##n[] __asm__("_" #n);
#define LIST(X) X(malloc) X(free) X(calloc) X(realloc) X(valloc) X(posix_memalign) X(aligned_alloc) X(malloc_size) X(malloc_good_size) X(malloc_default_zone) \
	X(malloc_zone_malloc) X(malloc_zone_calloc) X(malloc_zone_free) X(malloc_zone_realloc) X(malloc_zone_valloc) X(malloc_zone_memalign) X(malloc_zone_from_ptr) X(malloc_create_zone)
LIST(P)
#define I(n) { (const void *)pear_##n, (const void *)apple_##n },
struct interpose { const void *replacement, *replacee; };
__attribute__((used)) static const struct interpose tuples[] __attribute__((section("__DATA,__interpose"))) = { LIST(I) };
