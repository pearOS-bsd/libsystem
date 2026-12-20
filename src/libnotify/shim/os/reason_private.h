/* pearOS shim (BSD-2-Clause) for <os/reason_private.h>: used only on the fault path of libnotify.c.  The numbers are
 * placeholders (NOT Apple's), so a fault would be reported under the wrong namespace; no test reaches it. */
#ifndef PEAR_OS_REASON_PRIVATE_H
#define PEAR_OS_REASON_PRIVATE_H
#include <stdint.h>
#include <stddef.h>
#define OS_REASON_LIBSYSTEM 14
#define OS_REASON_LIBSYSTEM_CODE_FAULT 1
extern void os_fault_with_payload(uint32_t ns, uint64_t code, void *payload, uint32_t size, const char *msg, uint64_t flags);
#endif
