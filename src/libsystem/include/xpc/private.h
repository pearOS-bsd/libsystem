/* SPDX-License-Identifier: BSD-2-Clause */
/* The one private libxpc call that libcopyfile uses (Apple's <xpc/private.h> is not public). */
#include <stdbool.h>
bool _xpc_runtime_is_app_sandboxed(void);
/* the private calls of libxpc that Libnotify uses; Apple's header is not open (names as Apple's exports, signatures from the calls) */
#include "xpc.h"
typedef xpc_object_t xpc_event_publisher_t;
typedef char event_name_t[128];
int xpc_event_publisher_fire_noboost(xpc_event_publisher_t, uint64_t token, xpc_object_t descriptor);
xpc_object_t xpc_copy_entitlement_for_token(const char *key, void *audit_token);
int xpc_get_service_identifier_for_token(uint64_t token, char *name);
