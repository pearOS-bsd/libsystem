/* SPDX-License-Identifier: BSD-2-Clause: dyld keeps Apple's libsystem_malloc whatever DYLD_LIBRARY_PATH says, so on a Mac ours is put in place by interposing
 * (DYLD_INSERT_LIBRARIES): every call to the public malloc entry points of every image goes to ours. Our dylib exports the same functions under a pear_ prefix
 * (ld -alias, see mac.sh) and this table maps Apple's names to them. */
#include <stddef.h>
/* The section must have type S_INTERPOSING (flags 0x0d); the C section attribute leaves it 0 and dyld skips the table, so the table is written in assembly. */
#define LIST(X) X(malloc) X(free) X(calloc) X(realloc) X(valloc) X(posix_memalign) X(aligned_alloc) X(malloc_size) X(malloc_good_size) X(malloc_default_zone) \
	X(malloc_zone_malloc) X(malloc_zone_calloc) X(malloc_zone_free) X(malloc_zone_realloc) X(malloc_zone_valloc) X(malloc_zone_memalign) X(malloc_zone_from_ptr) X(malloc_create_zone)
#define I(n) "\t.quad _pear_" #n ", _" #n "\n"
__asm__(".section __DATA,__interpose,interposing\n.p2align 3\n" LIST(I) ".text\n");
