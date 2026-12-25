/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Inserted into networkextension_test: stands for every daemon.  Each message a library sends is printed (keys in
 * order, no addresses) and answered with ne_test_reply(request), or with "no daemon" when that is NULL.
 */
#include <Block.h>
#include <dispatch/dispatch.h>
#include <xpc/xpc.h>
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

/* nehelper's UUID cache is read from the file the test names */
static int
open_other(const char *path, int flags, ...)
{
	va_list ap;
	va_start(ap, flags);
	int mode = va_arg(ap, int);
	va_end(ap);
	const char *other = getenv("NE_TEST_UUIDCACHE");
	if (other != NULL && strcmp(path, "/Library/Preferences/com.apple.networkextension.uuidcache.plist") == 0)
		path = other;
	return open(path, flags, mode);
}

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
