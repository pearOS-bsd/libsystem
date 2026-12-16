/*
 * Declarations of the XPC C API used by trustd and secd, written for pearOS (no Apple header is used).  The symbols bind at run time
 * to the libxpc of the system.  SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once
#include <dispatch/dispatch.h>
#include <os/object.h>
#include <mach/message.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <uuid/uuid.h>

typedef void *xpc_object_t;
typedef xpc_object_t xpc_connection_t;
typedef xpc_object_t xpc_endpoint_t;
typedef const struct _xpc_type_s *xpc_type_t;
typedef void (^xpc_handler_t)(xpc_object_t object);
typedef bool (^xpc_array_applier_t)(size_t index, xpc_object_t value);
typedef bool (^xpc_dictionary_applier_t)(const char *key, xpc_object_t value);
typedef xpc_object_t xpc_activity_t;
typedef long xpc_activity_state_t;
typedef void (^xpc_activity_handler_t)(xpc_activity_t activity);

#define XPC_TYPE(n) extern const struct _xpc_type_s n
XPC_TYPE(_xpc_type_connection); XPC_TYPE(_xpc_type_endpoint); XPC_TYPE(_xpc_type_null); XPC_TYPE(_xpc_type_bool); XPC_TYPE(_xpc_type_int64);
XPC_TYPE(_xpc_type_uint64); XPC_TYPE(_xpc_type_double); XPC_TYPE(_xpc_type_date); XPC_TYPE(_xpc_type_data); XPC_TYPE(_xpc_type_string);
XPC_TYPE(_xpc_type_uuid); XPC_TYPE(_xpc_type_fd); XPC_TYPE(_xpc_type_shmem); XPC_TYPE(_xpc_type_array); XPC_TYPE(_xpc_type_dictionary); XPC_TYPE(_xpc_type_error);
#define XPC_TYPE_CONNECTION (&_xpc_type_connection)
#define XPC_TYPE_ENDPOINT (&_xpc_type_endpoint)
#define XPC_TYPE_NULL (&_xpc_type_null)
#define XPC_TYPE_BOOL (&_xpc_type_bool)
#define XPC_TYPE_INT64 (&_xpc_type_int64)
#define XPC_TYPE_UINT64 (&_xpc_type_uint64)
#define XPC_TYPE_DOUBLE (&_xpc_type_double)
#define XPC_TYPE_DATE (&_xpc_type_date)
#define XPC_TYPE_DATA (&_xpc_type_data)
#define XPC_TYPE_STRING (&_xpc_type_string)
#define XPC_TYPE_UUID (&_xpc_type_uuid)
#define XPC_TYPE_ARRAY (&_xpc_type_array)
#define XPC_TYPE_DICTIONARY (&_xpc_type_dictionary)
#define XPC_TYPE_ERROR (&_xpc_type_error)

extern const struct _xpc_dictionary_s _xpc_error_connection_interrupted, _xpc_error_connection_invalid, _xpc_error_termination_imminent;
#define XPC_ERROR_CONNECTION_INTERRUPTED ((xpc_object_t)&_xpc_error_connection_interrupted)
#define XPC_ERROR_CONNECTION_INVALID ((xpc_object_t)&_xpc_error_connection_invalid)
#define XPC_ERROR_TERMINATION_IMMINENT ((xpc_object_t)&_xpc_error_termination_imminent)
extern const char *const _xpc_error_key_description;
#define XPC_ERROR_KEY_DESCRIPTION _xpc_error_key_description
#define XPC_CONNECTION_MACH_SERVICE_LISTENER (1 << 0)
#define XPC_CONNECTION_MACH_SERVICE_PRIVILEGED (1 << 1)
#define XPC_RETURNS_RETAINED
#define XPC_WARN_RESULT

xpc_object_t xpc_retain(xpc_object_t o);
void xpc_release(xpc_object_t o);
xpc_type_t xpc_get_type(xpc_object_t o);
bool xpc_equal(xpc_object_t a, xpc_object_t b);
size_t xpc_hash(xpc_object_t o);
char *xpc_copy_description(xpc_object_t o);
xpc_object_t xpc_null_create(void);
xpc_object_t xpc_bool_create(bool v);
bool xpc_bool_get_value(xpc_object_t o);
xpc_object_t xpc_int64_create(int64_t v);
int64_t xpc_int64_get_value(xpc_object_t o);
xpc_object_t xpc_uint64_create(uint64_t v);
uint64_t xpc_uint64_get_value(xpc_object_t o);
xpc_object_t xpc_double_create(double v);
double xpc_double_get_value(xpc_object_t o);
xpc_object_t xpc_date_create(int64_t interval);
int64_t xpc_date_get_value(xpc_object_t o);
xpc_object_t xpc_data_create(const void *bytes, size_t length);
xpc_object_t xpc_data_create_with_dispatch_data(dispatch_data_t d);
size_t xpc_data_get_length(xpc_object_t o);
const void *xpc_data_get_bytes_ptr(xpc_object_t o);
size_t xpc_data_get_bytes(xpc_object_t o, void *buffer, size_t off, size_t length);
xpc_object_t xpc_string_create(const char *s);
size_t xpc_string_get_length(xpc_object_t o);
const char *xpc_string_get_string_ptr(xpc_object_t o);
xpc_object_t xpc_uuid_create(const uuid_t uuid);
const uint8_t *xpc_uuid_get_bytes(xpc_object_t o);

xpc_object_t xpc_array_create(const xpc_object_t *objects, size_t count);
xpc_object_t xpc_array_create_empty(void);
void xpc_array_set_value(xpc_object_t a, size_t index, xpc_object_t value);
void xpc_array_append_value(xpc_object_t a, xpc_object_t value);
size_t xpc_array_get_count(xpc_object_t a);
xpc_object_t xpc_array_get_value(xpc_object_t a, size_t index);
bool xpc_array_apply(xpc_object_t a, xpc_array_applier_t applier);
#define XPC_ARRAY_APPEND ((size_t)(-1))
void xpc_array_set_bool(xpc_object_t a, size_t i, bool v);
void xpc_array_set_int64(xpc_object_t a, size_t i, int64_t v);
void xpc_array_set_uint64(xpc_object_t a, size_t i, uint64_t v);
void xpc_array_set_data(xpc_object_t a, size_t i, const void *bytes, size_t length);
void xpc_array_set_string(xpc_object_t a, size_t i, const char *s);
bool xpc_array_get_bool(xpc_object_t a, size_t i);
int64_t xpc_array_get_int64(xpc_object_t a, size_t i);
uint64_t xpc_array_get_uint64(xpc_object_t a, size_t i);
const void *xpc_array_get_data(xpc_object_t a, size_t i, size_t *length);
const char *xpc_array_get_string(xpc_object_t a, size_t i);
xpc_object_t xpc_array_get_dictionary(xpc_object_t a, size_t i);

xpc_object_t xpc_dictionary_create(const char *const *keys, const xpc_object_t *values, size_t count);
xpc_object_t xpc_dictionary_create_empty(void);
xpc_object_t xpc_dictionary_create_reply(xpc_object_t original);
void xpc_dictionary_set_value(xpc_object_t d, const char *key, xpc_object_t value);
xpc_object_t xpc_dictionary_get_value(xpc_object_t d, const char *key);
size_t xpc_dictionary_get_count(xpc_object_t d);
bool xpc_dictionary_apply(xpc_object_t d, xpc_dictionary_applier_t applier);
void xpc_dictionary_set_bool(xpc_object_t d, const char *key, bool v);
void xpc_dictionary_set_int64(xpc_object_t d, const char *key, int64_t v);
void xpc_dictionary_set_uint64(xpc_object_t d, const char *key, uint64_t v);
void xpc_dictionary_set_double(xpc_object_t d, const char *key, double v);
void xpc_dictionary_set_date(xpc_object_t d, const char *key, int64_t v);
void xpc_dictionary_set_data(xpc_object_t d, const char *key, const void *bytes, size_t length);
void xpc_dictionary_set_string(xpc_object_t d, const char *key, const char *s);
void xpc_dictionary_set_uuid(xpc_object_t d, const char *key, const uuid_t uuid);
bool xpc_dictionary_get_bool(xpc_object_t d, const char *key);
int64_t xpc_dictionary_get_int64(xpc_object_t d, const char *key);
uint64_t xpc_dictionary_get_uint64(xpc_object_t d, const char *key);
double xpc_dictionary_get_double(xpc_object_t d, const char *key);
int64_t xpc_dictionary_get_date(xpc_object_t d, const char *key);
const void *xpc_dictionary_get_data(xpc_object_t d, const char *key, size_t *length);
const char *xpc_dictionary_get_string(xpc_object_t d, const char *key);
const uint8_t *xpc_dictionary_get_uuid(xpc_object_t d, const char *key);
xpc_object_t xpc_dictionary_get_dictionary(xpc_object_t d, const char *key);
xpc_object_t xpc_dictionary_get_array(xpc_object_t d, const char *key);

xpc_connection_t xpc_connection_create(const char *name, dispatch_queue_t targetq);
xpc_connection_t xpc_connection_create_mach_service(const char *name, dispatch_queue_t targetq, uint64_t flags);
xpc_connection_t xpc_connection_create_from_endpoint(xpc_endpoint_t endpoint);
xpc_endpoint_t xpc_endpoint_create(xpc_connection_t connection);
void xpc_connection_set_target_queue(xpc_connection_t c, dispatch_queue_t q);
void xpc_connection_set_event_handler(xpc_connection_t c, xpc_handler_t handler);
void xpc_connection_activate(xpc_connection_t c);
void xpc_connection_resume(xpc_connection_t c);
void xpc_connection_suspend(xpc_connection_t c);
void xpc_connection_cancel(xpc_connection_t c);
void xpc_connection_send_message(xpc_connection_t c, xpc_object_t message);
void xpc_connection_send_barrier(xpc_connection_t c, dispatch_block_t barrier);
void xpc_connection_send_message_with_reply(xpc_connection_t c, xpc_object_t message, dispatch_queue_t replyq, xpc_handler_t handler);
xpc_object_t xpc_connection_send_message_with_reply_sync(xpc_connection_t c, xpc_object_t message);
const char *xpc_connection_get_name(xpc_connection_t c);
pid_t xpc_connection_get_pid(xpc_connection_t c);
uid_t xpc_connection_get_euid(xpc_connection_t c);
gid_t xpc_connection_get_egid(xpc_connection_t c);
void xpc_connection_set_context(xpc_connection_t c, void *context);
void *xpc_connection_get_context(xpc_connection_t c);
void xpc_connection_set_finalizer_f(xpc_connection_t c, void (*finalizer)(void *));
xpc_object_t xpc_connection_copy_entitlement_value(xpc_connection_t c, const char *entitlement);
void xpc_transaction_begin(void);
void xpc_transaction_end(void);
void xpc_transaction_exit_clean(void);
void xpc_track_activity(void);
void xpc_set_event_stream_handler(const char *stream, dispatch_queue_t q, xpc_handler_t handler);
void xpc_main(void (*handler)(xpc_connection_t)) __attribute__((noreturn));

#define XPC_ACTIVITY_STATE_CHECK_IN 0
#define XPC_ACTIVITY_STATE_WAIT 1
#define XPC_ACTIVITY_STATE_RUN 2
#define XPC_ACTIVITY_STATE_DEFER 3
#define XPC_ACTIVITY_STATE_CONTINUE 4
#define XPC_ACTIVITY_STATE_DONE 5
extern const xpc_object_t XPC_ACTIVITY_CHECK_IN;
extern const char *XPC_ACTIVITY_INTERVAL, *XPC_ACTIVITY_REPEATING, *XPC_ACTIVITY_PRIORITY, *XPC_ACTIVITY_PRIORITY_MAINTENANCE, *XPC_ACTIVITY_PRIORITY_UTILITY,
	*XPC_ACTIVITY_ALLOW_BATTERY, *XPC_ACTIVITY_GRACE_PERIOD, *XPC_ACTIVITY_DELAY, *XPC_ACTIVITY_REQUIRE_NETWORK_CONNECTIVITY;
void xpc_activity_register(const char *identifier, xpc_object_t criteria, xpc_activity_handler_t handler);
xpc_object_t xpc_activity_copy_criteria(xpc_activity_t activity);
void xpc_activity_set_criteria(xpc_activity_t activity, xpc_object_t criteria);
xpc_activity_state_t xpc_activity_get_state(xpc_activity_t activity);
bool xpc_activity_set_state(xpc_activity_t activity, xpc_activity_state_t state);
bool xpc_activity_should_defer(xpc_activity_t activity);
void xpc_activity_unregister(const char *identifier);
#define XPC_MALLOC __attribute__((malloc))
xpc_object_t xpc_create_reply_with_format(xpc_object_t original, const char *format, ...);
xpc_object_t xpc_create_with_format(const char *format, ...);
void *_CFXPCPlaceholder(void);
void xpc_dictionary_set_fd(xpc_object_t d, const char *key, int fd);
int xpc_dictionary_dup_fd(xpc_object_t d, const char *key);

/* the two boolean singletons, as Apple's <xpc/xpc.h> (libxpc exports _xpc_bool_true / _xpc_bool_false) */
struct _xpc_bool_s;
extern const struct _xpc_bool_s _xpc_bool_true, _xpc_bool_false;
#define XPC_BOOL_TRUE ((xpc_object_t)&_xpc_bool_true)
#define XPC_BOOL_FALSE ((xpc_object_t)&_xpc_bool_false)
