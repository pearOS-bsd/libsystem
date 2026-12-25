/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The two kexts test/kxld_test.c links: -DDEPENDENCY is the one that offers pear_dep_value and pear_dep_data, the other one uses them
 * (a call, a pointer in data, a pointer to its own code) so that the linker has something to resolve and to relocate.
 */
#include <mach/kmod.h>

#ifdef DEPENDENCY
int pear_dep_data = 7;
int pear_dep_value(int x) { return x + pear_dep_data; }
#define NAME	"org.pearos.dep"
#else
extern int pear_dep_data;
extern int pear_dep_value(int);
static int twice(int x) { return 2 * x; }
int *pear_pointer = &pear_dep_data;
int (*pear_own)(int) = twice;
int (*pear_theirs)(int) = pear_dep_value;
int pear_use(int x) { return pear_dep_value(pear_own(x)) + *pear_pointer; }
#define NAME	"org.pearos.test"
#endif

static kern_return_t start(kmod_info_t *ki, void *data) { return 0; }
static kern_return_t stop(kmod_info_t *ki, void *data) { return 0; }

kmod_info_t kmod_info = { 0, KMOD_INFO_VERSION, (unsigned)-1, NAME, "1.0.0", -1, 0, 0, 0, 0, start, stop };
