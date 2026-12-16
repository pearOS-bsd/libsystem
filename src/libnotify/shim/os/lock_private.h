/* pearOS shim (BSD-2-Clause) for <os/lock_private.h>: the lock option Libnotify passes.  The value is the one of Apple's
 * os_unfair_lock_options_t (OS_UNFAIR_LOCK_DATA_SYNCHRONIZATION = 0x00010000), from memory, NOT yet verified. */
#ifndef PEAR_OS_LOCK_PRIVATE_H
#define PEAR_OS_LOCK_PRIVATE_H
#include <os/lock.h>
#include <stdint.h>
#ifndef OS_UNFAIR_LOCK_DATA_SYNCHRONIZATION
typedef uint32_t os_unfair_lock_options_t_pear;
#define OS_UNFAIR_LOCK_DATA_SYNCHRONIZATION 0x00010000
extern void os_unfair_lock_lock_with_options(os_unfair_lock_t lock, os_unfair_lock_options_t_pear options);
#endif
#endif
