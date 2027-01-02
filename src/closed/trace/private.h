// SPDX-License-Identifier: BSD-2-Clause
// Between the files of libsystem_trace, and the SPI of other libraries it uses.
#ifndef PEAR_TRACE_PRIVATE_H
#define PEAR_TRACE_PRIVATE_H
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach-o/loader.h>
#include <dispatch/dispatch.h>
#include "trace.h"

enum { ENV_STDERR = 1, ENV_DT_MODE = 2, ENV_PRIVATE = 4, ENV_NO_FAULT_REPORTS = 8 };
extern uint32_t g_mode, g_env_flags HIDDEN;
extern uint8_t g_client_type HIDDEN;

extern int bootstrap_look_up2(mach_port_t, const char *, mach_port_t *, pid_t, uint64_t);
extern int proc_pidinfo(int, int, uint64_t, void *, int);
extern bool _dyld_get_shared_cache_uuid(uint8_t *);
extern const void *_dyld_get_shared_cache_range(size_t *);
extern const struct mach_header *dyld_image_header_containing_address(const void *);
extern bool dyld_sdk_at_least(const struct mach_header *, uint64_t);
extern mach_msg_header_t *dispatch_mach_msg_get_msg(void *, size_t *);

struct trace_image_info { uuid_b uuid; uint64_t text_size, load; };
HIDDEN bool image_info(const void *mh, struct trace_image_info *);
HIDDEN void prefs_load(void), prefs_changed(void);
HIDDEN void pipes_fork_child(void);
HIDDEN void log_foreach_subsystem(blob_t *);
HIDDEN void os_trace_set_mode_internal(uint32_t);
HIDDEN void os_trace_commpage_setup(void);

// preferences, as read from the files
struct log_prefs { int level, persist, privacy, signpost; };
HIDDEN void prefs_for(const char *subsystem, const char *category, struct log_prefs *);
HIDDEN xpc_object_t logd_pipe_send(xpc_object_t);
HIDDEN void diagnosticd_pipe_send(xpc_object_t);

// live streaming (stream.c): one message, or an activity (type 0x201), as diagnosticd gets it
struct stream_message {
	uint32_t type;				// 0x400 log message, 0x201 activity create
	uint64_t trace_id, stamp, activity;	// activity: the new one (0: the current one)
	const void *dso, *ret;
	uint32_t format_offset;
	const char *format, *subsystem, *category;
	const void *pub, *priv;
	size_t publen, privlen;
	uint8_t ttl, persisted;
};
HIDDEN bool stream_possible(void);
HIDDEN uint64_t stream_bits(const char *subsystem, const char *category);
HIDDEN void stream_send(const struct stream_message *);

// libxpc
extern xpc_object_t xpc_create_from_plist(const void *, size_t);
extern const void *xpc_get_type(xpc_object_t);
extern const char _xpc_type_dictionary[], _xpc_type_bool[], _xpc_type_string[];
extern xpc_object_t xpc_dictionary_get_value(xpc_object_t, const char *);
extern const char *xpc_string_get_string_ptr(xpc_object_t);
extern bool xpc_bool_get_value(xpc_object_t);
extern void xpc_release(xpc_object_t);
extern xpc_object_t xpc_dictionary_create(const char *const *, const xpc_object_t *, size_t);
extern xpc_object_t xpc_array_create(const xpc_object_t *, size_t);
extern void xpc_array_set_data(xpc_object_t, size_t, const void *, size_t);
extern void xpc_dictionary_set_uint64(xpc_object_t, const char *, uint64_t), xpc_dictionary_set_int64(xpc_object_t, const char *, int64_t),
	xpc_dictionary_set_string(xpc_object_t, const char *, const char *), xpc_dictionary_set_uuid(xpc_object_t, const char *, const uint8_t *),
	xpc_dictionary_set_value(xpc_object_t, const char *, xpc_object_t);
extern xpc_object_t xpc_pipe_create(const char *, uint64_t);
extern int xpc_pipe_simpleroutine(xpc_object_t, xpc_object_t);
#endif
