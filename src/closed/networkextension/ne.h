/* SPDX-License-Identifier: BSD-2-Clause */
/* libsystem_networkextension: what its source files share. */
#ifndef PEAR_NE_H
#define PEAR_NE_H
#include <dispatch/dispatch.h>
#include "ne_xpc.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct ne_notify {
	int token;
	uint64_t state;
};
#define NE_NOTIFY	{ -1, 0 }
uint64_t ne_notify_state(struct ne_notify *, const char *);

xpc_connection_t nehelper_copy_connection_for_delegate_class(uint64_t);
dispatch_queue_t nehelper_queue(void);
xpc_object_t NEHelperCopyResponse(xpc_object_t);

bool ne_session_set_socket_context_attribute(int, const char *);
bool ne_session_is_safeboot(void);
char *ne_session_copy_os_version_string(void);
bool ne_session_get_boot_session_uuid(unsigned char *);
void ne_force_reset_uuid_cache(void);
#endif
