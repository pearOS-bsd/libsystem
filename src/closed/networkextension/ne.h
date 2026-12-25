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

typedef struct ne_client *ne_session_t;
ne_session_t ne_session_create(const unsigned char *, int);
void ne_session_retain(ne_session_t);
void ne_session_release(ne_session_t);
void ne_session_cancel(ne_session_t);
void ne_session_get_status(ne_session_t, dispatch_queue_t, void (^)(int));
void ne_session_set_event_handler(ne_session_t, dispatch_queue_t, void (^)(int, void *));
__private_extern__ void ne_session_get_info_with_parameters(ne_session_t, int, xpc_object_t, bool, dispatch_queue_t,
    void (^)(xpc_object_t));
__private_extern__ bool ne_session_only_handle(ne_session_t);
#endif
