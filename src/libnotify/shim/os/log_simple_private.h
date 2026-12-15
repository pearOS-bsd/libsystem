/* pearOS shim (BSD-2-Clause) for <os/log_simple_private.h>: Libnotify takes ASL_LEVEL_* through it and logs with
 * os_log_simple_with_subsystem.  The private log is not observable by a client, so it is dropped here. */
#include <asl.h>
#define OS_LOG_SIMPLE_TYPE_DEFAULT 0
#define OS_LOG_SIMPLE_TYPE_ERROR 1
#define OS_LOG_SIMPLE_TYPE_FAULT 2
#define os_log_simple_with_subsystem(type, subsystem, fmt, ...) ((void)(type))
