/* pearOS shim (BSD-2-Clause) for <os/alloc_once_private.h>.  Apple's os_alloc_once hands out a slot that libSystem keeps
 * per process under a fixed key; the system's libsystem_notify already owns OS_ALLOC_ONCE_KEY_LIBSYSTEM_NOTIFY in every
 * process.  A private build must NOT share that slot (it would share the system library's notification state), so
 * here the allocation is private to this image: a calloc-ed block made once. */
#ifndef PEAR_OS_ALLOC_ONCE_PRIVATE_H
#define PEAR_OS_ALLOC_ONCE_PRIVATE_H
#include <stdlib.h>
#include <stddef.h>
#include <dispatch/dispatch.h>
#define OS_ALLOC_ONCE_KEY_LIBSYSTEM_NOTIFY 0
static inline void *os_alloc_once(int key, size_t sz, void (*init)(void *)) {
	static void *slot; static dispatch_once_t once;
	dispatch_once(&once, ^{ slot = calloc(1, sz); if (init) init(slot); });
	return slot;
}
#endif
