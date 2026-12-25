/* SPDX-License-Identifier: BSD-2-Clause
 * Every workgroup symbol a program can bind to (Apple's libswiftos imports them from libSystem) resolves at load time, then a
 * parallel workgroup is made and asked how wide it is.  Strong references: a missing one stops the program before main.
 *   clang workgroup_test.c -o workgroup_test	(on a Mac; the program also runs in a root of tools/full.sh) */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#define SYMBOLS(X) \
	X(dispatch_workloop_set_os_workgroup) X(os_workgroup_attr_set_flags) X(os_workgroup_attr_set_interval_type) \
	X(os_workgroup_attr_set_telemetry_flavor) X(os_workgroup_cancel) X(os_workgroup_copy_port) X(os_workgroup_create_with_port) \
	X(os_workgroup_create_with_workgroup) X(os_workgroup_get_working_arena) X(os_workgroup_interval_data_set_flags) \
	X(os_workgroup_interval_data_set_telemetry) X(os_workgroup_interval_finish) X(os_workgroup_interval_start) \
	X(os_workgroup_interval_update) X(os_workgroup_join) X(os_workgroup_leave) X(os_workgroup_max_parallel_threads) \
	X(os_workgroup_parallel_create) X(os_workgroup_set_working_arena) X(os_workgroup_testcancel)

#define DECLARE(n) extern void n(void);
SYMBOLS(DECLARE)
extern char workgroup_class[] __asm__("_OBJC_CLASS_$_OS_os_workgroup");

int main(void)
{
#define PRINT(n) do { Dl_info i = { 0 }; void (*volatile p)(void) = n; dladdr((void *)p, &i); \
	const char *lib = i.dli_fname ? strrchr(i.dli_fname, '/') : NULL; printf("%s %s\n", #n, lib ? lib + 1 : "?"); } while (0);
	SYMBOLS(PRINT)
	printf("OS_os_workgroup class %d\n", (void *)workgroup_class != NULL);
	void *(*create)(const char *, void *) = (void *(*)(const char *, void *))(void *)os_workgroup_parallel_create;
	int (*threads)(void *, void *) = (int (*)(void *, void *))(void *)os_workgroup_max_parallel_threads;
	void *wg = create("pear", NULL);
	printf("parallel workgroup %d threads %s\n", wg != NULL, wg && threads(wg, NULL) > 0 ? "some" : "none");
	return 0;
}
