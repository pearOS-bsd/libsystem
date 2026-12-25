/* SPDX-License-Identifier: BSD-2-Clause
 * libsysmon (/usr/lib/libsysmon.dylib): the client side of sysmond, what pgrep and pkill call.  Our own code, written from the decompiled library of
 * macOS 26.7.2 (25G332) and from the replies of Apple's sysmond.
 * Wire (service com.apple.sysmond): the request is {Type: uint64 (1 process), Attributes: data, a bit per attribute, 10/5/2 bytes by type, Flags: uint64};
 * sysmond answers with a message on the same connection (not an XPC reply): {Header: data, the bits it filled, Table: array of rows, Timestamp: date}.
 * A row is an array with one value for every bit of Header, in ascending bit order.
 * Not done: the CPU percentages Apple's library computes between two samples (_sysmon_build_reply_with_diff, only sysmond and Activity Monitor use it);
 * the objects are plain C here, on the Mac they are also ObjC objects (OS_sysmon_*). */
#include <dispatch/dispatch.h>
#include <Block.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* libxpc's names; libxpc's headers are not part of the build */
typedef void *xpc_object_t, *xpc_connection_t;
extern const struct _xpc_type_s _xpc_type_array, _xpc_type_data, _xpc_type_dictionary;
extern const struct _xpc_dictionary_s _xpc_error_connection_invalid, _xpc_error_connection_interrupted;
#define XPC_TYPE_ARRAY (&_xpc_type_array)
#define XPC_TYPE_DATA (&_xpc_type_data)
#define XPC_TYPE_DICTIONARY (&_xpc_type_dictionary)
#define XPC_ERROR_CONNECTION_INVALID (&_xpc_error_connection_invalid)
#define XPC_ERROR_CONNECTION_INTERRUPTED (&_xpc_error_connection_interrupted)
#define XPC_CONNECTION_MACH_SERVICE_PRIVILEGED 2
extern const void *xpc_get_type(xpc_object_t);
extern xpc_object_t xpc_retain(xpc_object_t), xpc_dictionary_create(const char *const *, const xpc_object_t *, size_t), xpc_dictionary_get_value(xpc_object_t, const char *), xpc_array_get_value(xpc_object_t, size_t);
extern void xpc_release(xpc_object_t), xpc_dictionary_set_uint64(xpc_object_t, const char *, uint64_t), xpc_dictionary_set_data(xpc_object_t, const char *, const void *, size_t);
extern size_t xpc_array_get_count(xpc_object_t), xpc_data_get_length(xpc_object_t);
extern const void *xpc_data_get_bytes_ptr(xpc_object_t);
extern xpc_connection_t xpc_connection_create_mach_service(const char *, dispatch_queue_t, uint64_t);
extern void xpc_connection_set_event_handler(xpc_connection_t, void (^)(xpc_object_t)), xpc_connection_resume(xpc_connection_t), xpc_connection_cancel(xpc_connection_t), xpc_connection_send_message(xpc_connection_t, xpc_object_t);

const char *SYSMON_XPC_SERVICE_NAME = "com.apple.sysmond";
const char *SYSMON_XPC_KEY_TYPE = "Type";
const char *SYSMON_XPC_KEY_ATTRIBUTES = "Attributes";
const char *SYSMON_XPC_KEY_FLAGS = "Flags";
const char *SYSMON_XPC_REPLY_KEY_TIMESTAMP = "Timestamp";
const char *SYSMON_XPC_REPLY_KEY_HEADER = "Header";
const char *SYSMON_XPC_REPLY_KEY_TABLE = "Table";

enum { REQUEST, TABLE, ROW };
struct object { int refs; int kind; };
struct row { struct object o; xpc_object_t header, values; };
struct table { struct object o; size_t count; struct row **rows; xpc_object_t timestamp; };
typedef void (^handler_t)(struct table *table, const char *error);
struct request {
	struct object o;
	int type, done;
	uint8_t attributes[10];
	size_t length;
	uint64_t flags, interval_ms;
	dispatch_queue_t queue;
	handler_t handler;
	xpc_connection_t connection;
};

static void *object_new(size_t size, int kind)
{
	struct object *o = calloc(1, size);
	if (o) { o->refs = 1; o->kind = kind; }
	return o;
}

void *sysmon_retain(void *p)
{
	struct object *o = p;
	__atomic_fetch_add(&o->refs, 1, __ATOMIC_RELAXED);
	return p;
}

void sysmon_release(void *p)
{
	struct object *o = p;
	if (__atomic_fetch_sub(&o->refs, 1, __ATOMIC_ACQ_REL) != 1) return;
	if (o->kind == ROW) {
		struct row *r = p;
		if (r->header) xpc_release(r->header);
		if (r->values) xpc_release(r->values);
	} else if (o->kind == TABLE) {
		struct table *t = p;
		for (size_t i = 0; i < t->count; i++) sysmon_release(t->rows[i]);
		free(t->rows);
		if (t->timestamp) xpc_release(t->timestamp);
	} else {
		struct request *q = p;
		if (q->connection) xpc_release(q->connection);
		if (q->handler) Block_release(q->handler);
		dispatch_release(q->queue);
	}
	free(p);
}

struct request *sysmon_request_create_with_error(int type, handler_t handler)
{
	struct request *q = object_new(sizeof *q, REQUEST);
	if (!q) return NULL;
	char label[64];
	snprintf(label, sizeof label, "com.apple.sysmon.request.%p", (void *)q);
	q->type = type;
	q->queue = dispatch_queue_create(label, NULL);
	q->handler = Block_copy(handler);
	return q;
}

struct request *sysmon_request_create(int type, void (^handler)(struct table *table))
{
	return sysmon_request_create_with_error(type, ^(struct table *table, const char *error) { if (!error) handler(table); });
}

void sysmon_request_add_attribute(struct request *q, int attribute)
{
	static const size_t lengths[] = { 10, 5, 2 };
	if (!q->length) {
		if (q->type < 1 || q->type > 3) return;
		q->length = lengths[q->type - 1];
	}
	if ((size_t)(attribute >> 3) < q->length) q->attributes[attribute >> 3] |= 1 << (attribute & 7);
}

void sysmon_request_add_attributes(struct request *q, int first, ...)
{
	__builtin_va_list ap;
	__builtin_va_start(ap, first);
	for (int a = first; a; a = __builtin_va_arg(ap, int)) sysmon_request_add_attribute(q, a);
	__builtin_va_end(ap);
}

void sysmon_request_set_flags(struct request *q, uint64_t flags) { q->flags = flags; }

void sysmon_request_set_interval(struct request *q, uint64_t ms) { q->interval_ms = ms && ms < 500 ? 500 : ms; }

/* on q->queue: one answer; without an interval it is also the last one */
static void answer(struct request *q, struct table *t, const char *error)
{
	if (q->done) return;
	if (error || !q->interval_ms) q->done = 1;
	q->handler(t, error);
	if (q->done) xpc_connection_cancel(q->connection);	/* the reference of sysmon_request_execute goes with the last event, XPC_ERROR_CONNECTION_INVALID */
}

static struct table *table_from(xpc_object_t reply)
{
	xpc_object_t header = xpc_dictionary_get_value(reply, SYSMON_XPC_REPLY_KEY_HEADER), rows = xpc_dictionary_get_value(reply, SYSMON_XPC_REPLY_KEY_TABLE);
	if (!header || xpc_get_type(header) != XPC_TYPE_DATA || !rows || xpc_get_type(rows) != XPC_TYPE_ARRAY) return NULL;
	struct table *t = object_new(sizeof *t, TABLE);
	if (!t) return NULL;
	xpc_object_t stamp = xpc_dictionary_get_value(reply, SYSMON_XPC_REPLY_KEY_TIMESTAMP);
	if (stamp) t->timestamp = xpc_retain(stamp);
	t->rows = calloc(xpc_array_get_count(rows) + 1, sizeof *t->rows);
	for (size_t i = 0; t->rows && i < xpc_array_get_count(rows); i++) {
		struct row *r = object_new(sizeof *r, ROW);
		if (!r) break;
		r->header = xpc_retain(header);
		r->values = xpc_retain(xpc_array_get_value(rows, i));
		t->rows[t->count++] = r;
	}
	return t;
}

static void send(struct request *q)
{
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(m, SYSMON_XPC_KEY_TYPE, q->type);
	xpc_dictionary_set_data(m, SYSMON_XPC_KEY_ATTRIBUTES, q->attributes, q->length);
	xpc_dictionary_set_uint64(m, SYSMON_XPC_KEY_FLAGS, q->flags);
	xpc_connection_send_message(q->connection, m);
	xpc_release(m);
	if (!q->interval_ms) return;
	sysmon_retain(q);
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(q->interval_ms * NSEC_PER_MSEC)), q->queue, ^{
		if (!q->done) send(q);
		sysmon_release(q);
	});
}

void sysmon_request_execute(struct request *q)
{
	sysmon_retain(q);	/* until the last answer */
	q->connection = xpc_connection_create_mach_service(SYSMON_XPC_SERVICE_NAME, q->queue, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
	xpc_connection_set_event_handler(q->connection, ^(xpc_object_t event) {
		if (event == (xpc_object_t)XPC_ERROR_CONNECTION_INVALID) {
			answer(q, NULL, "sysmond service not found");	/* nothing when an answer has been given */
			q->done = 1;
			sysmon_release(q);
		} else if (q->done) return;
		else if (event == (xpc_object_t)XPC_ERROR_CONNECTION_INTERRUPTED) answer(q, NULL, "Disconnected by sysmond server, likely due to bad entitlements");
		else if (xpc_get_type(event) == XPC_TYPE_DICTIONARY) {
			struct table *t = table_from(event);
			answer(q, t, t ? NULL : "Unexpected sysmond XPC event");
			if (t) sysmon_release(t);
		} else
			answer(q, NULL, "Unexpected sysmond XPC event");
	});
	xpc_connection_resume(q->connection);
	dispatch_sync(q->queue, ^{ send(q); });
}

void sysmon_request_cancel(struct request *q)
{
	q->done = 1;
	if (q->connection) xpc_connection_cancel(q->connection);
}

size_t sysmon_table_get_count(struct table *t) { return t->count; }
xpc_object_t sysmon_table_get_timestamp(struct table *t) { return t->timestamp; }
struct row *sysmon_table_get_row(struct table *t, size_t i) { return i < t->count ? t->rows[i] : NULL; }
struct row *sysmon_table_copy_row(struct table *t, size_t i) { return i < t->count ? sysmon_retain(t->rows[i]) : NULL; }

void sysmon_table_apply(struct table *t, bool (^block)(struct row *row))
{
	for (size_t i = 0; i < t->count; i++)
		if (!block(t->rows[i])) break;
}

void sysmon_row_apply(struct row *r, bool (^block)(int attribute, xpc_object_t value))
{
	const uint8_t *bits = xpc_data_get_bytes_ptr(r->header);
	size_t index = 0;
	for (size_t a = 0; a < 8 * xpc_data_get_length(r->header); a++)
		if (bits[a / 8] & (1 << (a % 8))) {
			if (index >= xpc_array_get_count(r->values) || !block((int)a, xpc_array_get_value(r->values, index))) break;
			index++;
		}
}

xpc_object_t sysmon_row_get_value(struct row *r, int attribute)
{
	__block xpc_object_t value = NULL;
	sysmon_row_apply(r, ^bool(int a, xpc_object_t v) {
		if (a == attribute) value = v;
		return a < attribute;
	});
	return value;
}
