/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Inserted into networkextension_test: stands for every daemon.  Each message a library sends is printed (keys in
 * order, no addresses) and answered with ne_test_reply(request), or with "no daemon" when that is NULL.
 */
#include <Block.h>
#include <dispatch/dispatch.h>
#include <xpc/xpc.h>
#include <notify.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define INTERPOSE(new, old) \
	__attribute__((used)) static struct { const void *a, *b; } i_##old \
	__attribute__((section("__DATA,__interpose"))) = { (const void *)new, (const void *)old };

xpc_object_t (*ne_test_reply)(xpc_object_t);
__attribute__((visibility("default"))) void ne_test_set_reply(xpc_object_t (*f)(xpc_object_t)) { ne_test_reply = f; }

static int
by_name(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

__attribute__((visibility("default"))) void
ne_test_print(xpc_object_t o)
{
	if (o == NULL) {
		printf("-");
		return;
	}
	xpc_type_t t = xpc_get_type(o);
	if (t == XPC_TYPE_DICTIONARY) {
		const char **keys = calloc(xpc_dictionary_get_count(o) + 1, sizeof(*keys));
		__block size_t n = 0;
		xpc_dictionary_apply(o, ^bool(const char *k, xpc_object_t v) {
			keys[n++] = k;
			return true;
		});
		qsort(keys, n, sizeof(*keys), by_name);
		printf("{");
		for (size_t i = 0; i < n; i++) {
			printf(" %s=", keys[i]);
			ne_test_print(xpc_dictionary_get_value(o, keys[i]));
		}
		printf(" }");
		free(keys);
	} else if (t == XPC_TYPE_ARRAY) {
		printf("[");
		for (size_t i = 0; i < xpc_array_get_count(o); i++) {
			printf(" ");
			ne_test_print(xpc_array_get_value(o, i));
		}
		printf(" ]");
	} else if (t == XPC_TYPE_STRING)
		printf("\"%s\"", xpc_string_get_string_ptr(o));
	else if (t == XPC_TYPE_UINT64)
		printf("u%llu", xpc_uint64_get_value(o));
	else if (t == XPC_TYPE_INT64 && xpc_int64_get_value(o) == getpid())
		printf("pid");
	else if (t == XPC_TYPE_INT64)
		printf("i%lld", xpc_int64_get_value(o));
	else if (t == XPC_TYPE_BOOL)
		printf("b%d", xpc_bool_get_value(o));
	else if (t == XPC_TYPE_DATA) {
		printf("d%zu:", xpc_data_get_length(o));
		const unsigned char *p = xpc_data_get_bytes_ptr(o);
		for (size_t i = 0; i < xpc_data_get_length(o) && i < 64; i++)
			printf("%02x", p[i]);
	} else if (t == XPC_TYPE_UUID) {
		printf("uuid:");
		for (int i = 0; i < 16; i++)
			printf("%02x", xpc_uuid_get_bytes(o)[i]);
	} else if (t == XPC_TYPE_FD)
		printf("fd");
	else if (t == XPC_TYPE_NULL)
		printf("null");
	else if (t == XPC_TYPE_ENDPOINT)
		printf("endpoint");
	else
		printf("other");
}

static xpc_object_t
answer(xpc_connection_t c, xpc_object_t m, const char *how)
{
	printf("  %s %s ", how, xpc_connection_get_name(c) ?: "-");
	ne_test_print(m);
	printf("\n");
	return ne_test_reply != NULL ? ne_test_reply(m) : NULL;
}

static xpc_object_t
send_sync(xpc_connection_t c, xpc_object_t m)
{
	xpc_object_t r = answer(c, m, "sync");
	return r != NULL ? r : (xpc_object_t)XPC_ERROR_CONNECTION_INVALID;
}

static void
send_reply(xpc_connection_t c, xpc_object_t m, dispatch_queue_t q, xpc_handler_t h)
{
	xpc_object_t r = answer(c, m, "async");
	xpc_handler_t copy = Block_copy(h);

	if (r == NULL)
		r = (xpc_object_t)XPC_ERROR_CONNECTION_INVALID;
	dispatch_async(q ?: dispatch_get_global_queue(0, 0), ^{
		copy(r);
		Block_release(copy);
	});
}

static void
send_only(xpc_connection_t c, xpc_object_t m)
{
	answer(c, m, "send");
}

/* files the libraries read, taken from where the test puts them */
static int
open_other(const char *path, int flags, ...)
{
	va_list ap;
	va_start(ap, flags);
	int mode = va_arg(ap, int);
	va_end(ap);
	static const struct { const char *path, *variable; } others[] = {
	    { "/Library/Preferences/com.apple.networkextension.uuidcache.plist", "NE_TEST_UUIDCACHE" },
	    { "/Library/Preferences/com.apple.networkextension.necp.plist", "NE_TEST_NECP" },
	    { "/Library/Preferences/com.apple.alf.plist", "NE_TEST_ALF" },
	    { "/var/mobile/Library/terminus/com.apple.necp_drop_dest.plist", "NE_TEST_TERMINUS" },
	    { "/var/tmp/com.apple.neutil.necp_drop_dest.plist", "NE_TEST_NEUTIL" },
	    { "/private/var/db/com.apple.networkextension.tracker-info", "NE_TEST_TRACKER" },
	};
	for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++)
		if (strcmp(path, others[i].path) == 0 && getenv(others[i].variable) != NULL)
			path = getenv(others[i].variable);
	return open(path, flags, mode);
}

/* the tracker list's notification says what the test gives */
static int tracker_token = -1;
static uint64_t tracker_state;

__attribute__((visibility("default"))) void
ne_test_tracker_state(uint64_t state)
{
	tracker_state = state;
}

static uint32_t
register_other(const char *name, int *token)
{
	uint32_t r = notify_register_check(name, token);
	if (r == 0 && strcmp(name, "com.apple.nehelper.tracker-info-ready") == 0)
		tracker_token = *token;
	return r;
}

static uint32_t
check_other(int token, int *changed)
{
	if (token != tracker_token)
		return notify_check(token, changed);
	*changed = 1;
	return 0;
}

static uint32_t
state_other(int token, uint64_t *state)
{
	if (token != tracker_token)
		return notify_get_state(token, state);
	*state = tracker_state;
	return 0;
}

static int
option_other(int fd, int level, int name, const void *value, socklen_t length)
{
	if (level == SOL_SOCKET && name == 0x1125 && length == 4)
		printf("  mark %d\n", *(const int *)value);
	return setsockopt(fd, level, name, value, length);
}

INTERPOSE(register_other, notify_register_check)
INTERPOSE(check_other, notify_check)
INTERPOSE(state_other, notify_get_state)
INTERPOSE(option_other, setsockopt)

/* net.necp.* is the kernel's: the test gives what is read and sees what is written */
static unsigned char necp_table[0x144];
static int necp_fail;

__attribute__((visibility("default"))) void
ne_test_necp(const void *table, int fail)
{
	memcpy(necp_table, table, sizeof(necp_table));
	necp_fail = fail;
}

static int
sysctl_other(const char *name, void *old, size_t *oldlen, void *new, size_t newlen)
{
	if (strncmp(name, "net.necp.", 9) != 0)
		return sysctlbyname(name, old, oldlen, new, newlen);
	if (new != NULL) {
		printf("  set %s %zu ", name, newlen);
		unsigned char seen[sizeof(necp_table)];
		memcpy(seen, new, newlen <= sizeof(seen) ? newlen : sizeof(seen));
		/* what a table's entries do not use is whatever was on Apple's stack */
		for (size_t e = 4; newlen == sizeof(seen) && e < sizeof(seen); e += 40) {
			memset(seen + e + 4, 0, 4);
			size_t used = 9 + (seen[e + 9] <= 28 ? seen[e + 9] : 28);
			memset(seen + e + used, 0, 40 - used);
		}
		for (size_t i = 0; i < newlen; i++)
			printf("%02x", seen[i]);
		printf("\n");
		if (necp_fail & 2) {
			errno = EPERM;
			return -1;
		}
		return 0;
	}
	if (necp_fail & 1) {
		errno = ENOENT;
		return -1;
	}
	if (old != NULL)
		memcpy(old, necp_table, sizeof(necp_table));
	*oldlen = sizeof(necp_table);
	return 0;
}

INTERPOSE(sysctl_other, sysctlbyname)

/* what the daemon says by itself: the test hands it to the last nesessionmanager connection */
static xpc_handler_t session_events;
static dispatch_queue_t event_queue;

static void
set_handler(xpc_connection_t c, xpc_handler_t h)
{
	const char *name = xpc_connection_get_name(c);
	if (name != NULL && strstr(name, "nesessionmanager") != NULL)
		session_events = Block_copy(h);
	xpc_connection_set_event_handler(c, h);
}

__attribute__((visibility("default"))) void
ne_test_event(xpc_object_t e, dispatch_queue_t q)
{
	if (session_events != NULL)
		dispatch_sync(q, ^{ session_events(e); });
}

INTERPOSE(set_handler, xpc_connection_set_event_handler)
INTERPOSE(open_other, open)
INTERPOSE(send_sync, xpc_connection_send_message_with_reply_sync)
INTERPOSE(send_reply, xpc_connection_send_message_with_reply)
INTERPOSE(send_only, xpc_connection_send_message)
