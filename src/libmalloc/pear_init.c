/* SPDX-License-Identifier: BSD-2-Clause: when our libmalloc is not the one libSystem initialises (linked mode on a Mac), nothing calls its __malloc_init and the default
 * zone pointer stays zero. This constructor does what Apple's libSystem initializer does for its own copy: hand __malloc_init the apple[] strings
 * (executable_path first) taken from the process. Only in the pear copy; Apple's libSystem_initializer is the caller in the real image. */
#include <mach-o/dyld.h>
#include <stdlib.h>
#include <string.h>
extern void __malloc_init(const char *apple[]);
__attribute__((constructor(101))) static void pear_malloc_init(void) {
	static char path[1100]; uint32_t n = sizeof(path) - 16;
	static const char *apple[2];
	memcpy(path, "executable_path=", 16);
	if (_NSGetExecutablePath(path + 16, &n) != 0) path[16] = 0;
	apple[0] = path; apple[1] = NULL;
	__malloc_init(apple);
}
