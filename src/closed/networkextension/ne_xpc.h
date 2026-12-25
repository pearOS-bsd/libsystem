/* SPDX-License-Identifier: BSD-2-Clause */
/* libxpc as this library uses it (the Mach-O build on FreeBSD has no xpc headers). */
#ifndef PEAR_NE_XPC_H
#define PEAR_NE_XPC_H
#include <sys/types.h>
#include <dispatch/dispatch.h>
#include <stdbool.h>
#include <stdint.h>

typedef void *xpc_object_t;
typedef void *xpc_connection_t;
typedef const struct _xpc_type_s *xpc_type_t;
extern const struct _xpc_type_s _xpc_type_array, _xpc_type_data, _xpc_type_dictionary, _xpc_type_error,
    _xpc_type_fd, _xpc_type_string, _xpc_type_uint64, _xpc_type_endpoint;
extern const struct _xpc_dictionary_s _xpc_error_connection_interrupted, _xpc_error_connection_invalid;
#define XPC_TYPE_ARRAY		(&_xpc_type_array)
#define XPC_TYPE_DATA		(&_xpc_type_data)
#define XPC_TYPE_DICTIONARY	(&_xpc_type_dictionary)
#define XPC_TYPE_ENDPOINT	(&_xpc_type_endpoint)
#define XPC_TYPE_ERROR		(&_xpc_type_error)
#define XPC_TYPE_FD		(&_xpc_type_fd)
#define XPC_TYPE_STRING		(&_xpc_type_string)
#define XPC_ERROR_CONNECTION_INTERRUPTED	((xpc_object_t)&_xpc_error_connection_interrupted)
#define XPC_ERROR_CONNECTION_INVALID		((xpc_object_t)&_xpc_error_connection_invalid)
#define XPC_CONNECTION_MACH_SERVICE_PRIVILEGED	2

xpc_object_t xpc_retain(xpc_object_t);
void xpc_release(xpc_object_t);
xpc_object_t xpc_copy(xpc_object_t);
xpc_type_t xpc_get_type(xpc_object_t);
xpc_object_t xpc_create_from_plist(const void *, size_t);
int64_t xpc_int64_get_value(xpc_object_t);
void xpc_dictionary_set_mach_send(xpc_object_t, const char *, unsigned int);
unsigned int xpc_dictionary_copy_mach_send(xpc_object_t, const char *);

xpc_connection_t xpc_connection_create_mach_service(const char *, dispatch_queue_t, uint64_t);
void xpc_connection_set_target_queue(xpc_connection_t, dispatch_queue_t);
void xpc_connection_set_event_handler(xpc_connection_t, void (^)(xpc_object_t));
void xpc_connection_resume(xpc_connection_t);
void xpc_connection_cancel(xpc_connection_t);
pid_t xpc_connection_get_pid(xpc_connection_t);
void xpc_connection_send_message(xpc_connection_t, xpc_object_t);
void xpc_connection_send_barrier(xpc_connection_t, void (^)(void));
void xpc_connection_send_message_with_reply(xpc_connection_t, xpc_object_t, dispatch_queue_t, void (^)(xpc_object_t));
xpc_object_t xpc_connection_send_message_with_reply_sync(xpc_connection_t, xpc_object_t);

xpc_object_t xpc_dictionary_create(const char *const *, const xpc_object_t *, size_t);
void xpc_dictionary_set_value(xpc_object_t, const char *, xpc_object_t);
void xpc_dictionary_set_bool(xpc_object_t, const char *, bool);
void xpc_dictionary_set_int64(xpc_object_t, const char *, int64_t);
void xpc_dictionary_set_uint64(xpc_object_t, const char *, uint64_t);
void xpc_dictionary_set_string(xpc_object_t, const char *, const char *);
void xpc_dictionary_set_data(xpc_object_t, const char *, const void *, size_t);
void xpc_dictionary_set_uuid(xpc_object_t, const char *, const unsigned char *);
void xpc_dictionary_set_fd(xpc_object_t, const char *, int);
xpc_object_t xpc_dictionary_get_value(xpc_object_t, const char *);
xpc_object_t xpc_dictionary_get_dictionary(xpc_object_t, const char *);
xpc_object_t xpc_dictionary_get_array(xpc_object_t, const char *);
bool xpc_dictionary_get_bool(xpc_object_t, const char *);
int64_t xpc_dictionary_get_int64(xpc_object_t, const char *);
uint64_t xpc_dictionary_get_uint64(xpc_object_t, const char *);
const char *xpc_dictionary_get_string(xpc_object_t, const char *);
const void *xpc_dictionary_get_data(xpc_object_t, const char *, size_t *);
const uint8_t *xpc_dictionary_get_uuid(xpc_object_t, const char *);
int xpc_dictionary_dup_fd(xpc_object_t, const char *);
bool xpc_dictionary_apply(xpc_object_t, bool (^)(const char *, xpc_object_t));
size_t xpc_dictionary_get_count(xpc_object_t);

xpc_object_t xpc_array_create(const xpc_object_t *, size_t);
size_t xpc_array_get_count(xpc_object_t);
void xpc_array_append_value(xpc_object_t, xpc_object_t);
void xpc_array_set_string(xpc_object_t, size_t, const char *);
void xpc_array_set_uuid(xpc_object_t, size_t, const unsigned char *);
xpc_object_t xpc_array_get_value(xpc_object_t, size_t);
const char *xpc_array_get_string(xpc_object_t, size_t);
const uint8_t *xpc_array_get_uuid(xpc_object_t, size_t);
bool xpc_array_apply(xpc_object_t, bool (^)(size_t, xpc_object_t));
xpc_object_t xpc_string_create(const char *);
const char *xpc_string_get_string_ptr(xpc_object_t);
xpc_object_t xpc_uuid_create(const unsigned char *);
int xpc_fd_dup(xpc_object_t);
xpc_object_t xpc_data_create(const void *, size_t);
const void *xpc_data_get_bytes_ptr(xpc_object_t);
size_t xpc_data_get_length(xpc_object_t);
#endif
