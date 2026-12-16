/* pearOS shim (BSD-2-Clause) for <xpc/private.h>: only the declarations Libnotify uses on its notifyd side (the XPC
 * event publisher).  The client library never calls them.  Names are those used by upstream/Libnotify; the types are
 * opaque here, NOT verified against Apple's header. */
#ifndef PEAR_XPC_PRIVATE_H
#define PEAR_XPC_PRIVATE_H
#include <stdint.h>
#include <stdbool.h>
#include <xpc/xpc.h>
typedef struct _xpc_event_publisher_s *xpc_event_publisher_t;
typedef char event_name_t[128];
extern int xpc_event_publisher_fire_noboost(xpc_event_publisher_t, uint64_t token, xpc_object_t payload);
extern bool _xpc_runtime_is_app_sandboxed(void);
#endif
