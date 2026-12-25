/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The other half of libsystem_symptoms: whether a background transfer should fall back from Wi-Fi to cellular, asked of
 * symptomsd's managed events service.  Written from the library of macOS 26.7.2.
 */
#include <Block.h>
#include <dispatch/dispatch.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "pear_closed.h"
#include "symptoms.h"

#define EXPORT	__attribute__((visibility("default")))

typedef void *xpc_connection_t;
extern xpc_connection_t xpc_connection_create_mach_service(const char *, dispatch_queue_t, uint64_t);
extern void xpc_connection_set_event_handler(xpc_connection_t, void (^)(xpc_object_t));
extern void xpc_connection_resume(xpc_connection_t);
extern void xpc_connection_cancel(xpc_connection_t);
extern void xpc_connection_send_message_with_reply(xpc_connection_t, xpc_object_t, dispatch_queue_t,
    void (^)(xpc_object_t));
extern void xpc_dictionary_set_uuid(xpc_object_t, const char *, const unsigned char *);
extern xpc_object_t xpc_array_get_value(xpc_object_t, size_t);
extern const struct _xpc_type_s _xpc_type_array, _xpc_type_error, _xpc_type_connection;
extern const char *getprogname(void);

static const char *const never[] = { "appstored", "itunesstored", "cloudd", "itunescloudd", "bird", "nsurlsessiond",
    "mstreamd" };
static const char *const preempt[] = { "com.apple.WebKit.Networking", "com.apple.WebKit.WebContent" };
#define COUNT(a)	(sizeof(a) / sizeof((a)[0]))

EXPORT bool
_symptoms_is_daemon_fallback_blacklisted(void *unused, const char *bundle)
{
	static dispatch_once_t once;
	static bool blacklisted, media;
	(void)unused;
	dispatch_once(&once, ^{
		const char *program = getprogname();
		if (program == NULL) return;
		for (size_t i = 0; i < COUNT(never); i++)
			if (strcmp(program, never[i]) == 0) blacklisted = true;
		media = strcmp(program, "mediaserverd") == 0 || strcmp(program, "mediaplaybackd") == 0;
	});
	if (blacklisted) return true;
	return bundle != NULL && media && strcasecmp(bundle, "com.apple.mobilesafari") == 0;
}

/* 0: no; 1: ask again with the flow's UUID; 2: preempt at once, after *bytes bytes */
EXPORT int
_symptoms_daemon_fallback_initial_disposition(void *a, void *b, void *c, uint64_t *bytes)
{
	static dispatch_once_t once;
	static int disposition = 1;
	(void)a, (void)b, (void)c;
	dispatch_once(&once, ^{
		const char *program = getprogname();
		if (program == NULL) return;
		size_t length = strlen(program);
		for (size_t i = 0; i < COUNT(never); i++)
			if (strlen(never[i]) <= length && strncasecmp(program, never[i], strlen(never[i])) == 0) {
				disposition = 0;
				return;
			}
		for (size_t i = 0; i < COUNT(preempt); i++)
			if (strlen(preempt[i]) <= length && strncasecmp(program, preempt[i], strlen(preempt[i])) == 0) {
				disposition = 2;
				return;
			}
	});
	if (disposition == 2) {
		if (bytes == NULL)
			disposition = 0;
		else
			*bytes = 0x2000000;
	}
	return disposition;
}

typedef void (^fallback_block_t)(int disposition, uint64_t bytes, uint64_t error);

static dispatch_queue_t
service_queue(void)
{
	static dispatch_once_t once;
	static dispatch_queue_t queue;
	dispatch_once(&once, ^{ queue = dispatch_queue_create("com.apple.symptoms.service.queue", NULL); });
	return queue;
}

static xpc_connection_t connection;

static xpc_connection_t
managed_connection(void)
{
	if (connection != NULL) return connection;
	connection = xpc_connection_create_mach_service(SYMPTOMS_MANAGED, service_queue(), 2);
	if (connection == NULL) return NULL;
	if (xpc_get_type(connection) != &_xpc_type_connection) {
		xpc_release(connection);
		return connection = NULL;
	}
	xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
		if (connection != NULL && xpc_get_type(event) == &_xpc_type_error) {
			xpc_connection_cancel(connection);
			xpc_release(connection);
			connection = NULL;
		}
	});
	xpc_connection_resume(connection);
	return connection;
}

static void
answer(xpc_object_t reply, fallback_block_t block)
{
	uint64_t error = 5;
	if (reply == NULL) {
		error = 90;
	} else if (xpc_get_type(reply) != &_xpc_type_dictionary) {
		error = 19;
	} else if ((error = xpc_dictionary_get_uint64(reply, "error")) == 0) {
		error = 5;
		xpc_object_t events = xpc_dictionary_get_value(reply, "event_data"), event;
		if (events != NULL && xpc_get_type(events) == &_xpc_type_array && xpc_array_get_count(events) == 1 &&
		    (event = xpc_array_get_value(events, 0)) != NULL && xpc_get_type(event) == &_xpc_type_dictionary) {
			uint64_t code = xpc_dictionary_get_uint64(event, "reason_code"), bytes = 0;
			int disposition = 0;
			if (code == UINT64_MAX) {
				disposition = 1;
			} else if (code != 0) {
				disposition = 2;
				bytes = code > 0x1000000 ? code : 0x1000000;
				if (bytes > 0x4000000) bytes = 0x4000000;
			}
			block(disposition, bytes, 0);
			return;
		}
	}
	block(0, 0, error);
}

EXPORT bool
_symptoms_daemon_fallback_subseq_disposition(void *a, void *b, const unsigned char *uuid, dispatch_queue_t queue,
    fallback_block_t block)
{
	(void)a, (void)b;
	if (queue == NULL || block == NULL) return false;
	fallback_block_t reply_to = Block_copy(block);
	xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(message, "type", 1);
	xpc_dictionary_set_uint64(message, "seqno", 6);
	xpc_dictionary_set_uint64(message, "howmany", 1);
	xpc_dictionary_set_uuid(message, "uuid", uuid);
	xpc_connection_t c = managed_connection();
	if (c == NULL) {
		dispatch_async(queue, ^{
			reply_to(0, 0, 19);
			Block_release(reply_to);
			xpc_release(message);
		});
		return true;
	}
	dispatch_sync(service_queue(), ^{
		xpc_connection_send_message_with_reply(c, message, queue, ^(xpc_object_t reply) {
			answer(reply, reply_to);
			Block_release(reply_to);
			xpc_release(message);
		});
	});
	return true;
}
