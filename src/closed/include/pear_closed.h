/* SPDX-License-Identifier: BSD-2-Clause */
/* Declarations the closed libraries of /usr/lib/system need and that have no open header.  Only libSystem names. */
#ifndef PEAR_CLOSED_H
#define PEAR_CLOSED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef void *xpc_object_t;
typedef void *xpc_pipe_t;
typedef const struct _xpc_type_s *xpc_type_t;
extern const struct _xpc_type_s _xpc_type_dictionary;
extern const struct _xpc_type_s _xpc_type_data;

xpc_object_t xpc_dictionary_create(const char *const *, const xpc_object_t *, size_t);
xpc_object_t xpc_dictionary_create_empty(void);
void xpc_dictionary_set_value(xpc_object_t, const char *, xpc_object_t);
void xpc_dictionary_set_uint64(xpc_object_t, const char *, uint64_t);
void xpc_dictionary_set_bool(xpc_object_t, const char *, bool);
void xpc_dictionary_set_string(xpc_object_t, const char *, const char *);
void xpc_dictionary_set_data(xpc_object_t, const char *, const void *, size_t);
xpc_object_t xpc_dictionary_get_value(xpc_object_t, const char *);
xpc_object_t xpc_dictionary_get_array(xpc_object_t, const char *);
uint64_t xpc_dictionary_get_uint64(xpc_object_t, const char *);
int64_t xpc_dictionary_get_int64(xpc_object_t, const char *);
bool xpc_dictionary_get_bool(xpc_object_t, const char *);
const char *xpc_dictionary_get_string(xpc_object_t, const char *);
const void *xpc_dictionary_get_data(xpc_object_t, const char *, size_t *);
xpc_object_t xpc_array_create(const xpc_object_t *, size_t);
void xpc_array_set_string(xpc_object_t, size_t, const char *);
size_t xpc_array_get_count(xpc_object_t);
bool xpc_array_apply(xpc_object_t, bool (^)(size_t, xpc_object_t));
xpc_object_t xpc_data_create(const void *, size_t);
const void *xpc_data_get_bytes_ptr(xpc_object_t);
size_t xpc_data_get_length(xpc_object_t);
const char *xpc_string_get_string_ptr(xpc_object_t);
xpc_type_t xpc_get_type(xpc_object_t);
void xpc_release(xpc_object_t);
xpc_object_t xpc_copy_entitlements_for_self(void);
xpc_pipe_t xpc_pipe_create(const char *, uint64_t);
int xpc_pipe_routine(xpc_pipe_t, xpc_object_t, xpc_object_t *);
void _xpc_runtime_process_has_entered_sandbox(void);

int __sandbox_ms(const char *, int, void *);
int64_t sandbox_extension_consume(const char *);
bool os_variant_allows_internal_security_policies(const char *);
int *_NSGetArgc(void);
char ***_NSGetArgv(void);
const char **_NSGetProgname(void);
int _NSGetExecutablePath(char *, uint32_t *);
uint32_t _dyld_image_count(void);
const char *_dyld_get_image_name(uint32_t);
const struct mach_header *_dyld_get_image_header(uint32_t);
void abort_with_reason(uint32_t, uint64_t, const char *, uint64_t) __attribute__((noreturn));
#define OS_REASON_LIBSYSTEM 18	/* sys/reason.h */

#endif
