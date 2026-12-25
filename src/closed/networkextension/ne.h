/* SPDX-License-Identifier: BSD-2-Clause */
/* libsystem_networkextension: what its source files share. */
#ifndef PEAR_NE_H
#define PEAR_NE_H
#include <dispatch/dispatch.h>
#include <xpc/xpc.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

xpc_object_t xpc_create_from_plist(const void *, size_t);

struct ne_notify {
	int token;
	uint64_t state;
};
#define NE_NOTIFY	{ -1, 0 }
uint64_t ne_notify_state(struct ne_notify *, const char *);

bool ne_session_set_socket_context_attribute(int, const char *);
bool ne_session_is_safeboot(void);
#endif
