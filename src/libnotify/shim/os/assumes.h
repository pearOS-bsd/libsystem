/* pearOS shim (BSD-2-Clause) for <os/assumes.h>: os_assert and OS_BUG_CLIENT, as used by Libnotify.  Apple's versions
 * crash the process with a crash reason attached; here the process is aborted with the same text on stderr. */
#ifndef PEAR_OS_ASSUMES_H
#define PEAR_OS_ASSUMES_H
#include <stdio.h>
#include <stdlib.h>
#define os_assert(e) do { if (!(e)) { fprintf(stderr, "os_assert failed: %s (%s:%d)\n", #e, __FILE__, __LINE__); abort(); } } while (0)
#define OS_BUG_CLIENT(code, tag, msg) do { fprintf(stderr, "%s client bug: %s\n", (tag), (msg)); abort(); } while (0)
#define OS_BUG_INTERNAL(code, tag, msg) do { fprintf(stderr, "%s internal bug: %s\n", (tag), (msg)); abort(); } while (0)
#ifndef os_unlikely
#define os_unlikely(x) __builtin_expect(!!(x), 0)
#define os_likely(x) __builtin_expect(!!(x), 1)
#endif
#endif
