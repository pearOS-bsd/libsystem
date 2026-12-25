// SPDX-License-Identifier: BSD-2-Clause
// libsystem_trace.dylib, written from the behaviour and disassembly of macOS 26.7.2 (names, constants, file formats).
// Firehose tracepoint values are those of xnu's libkern/firehose headers; the logd transport itself is libdispatch's.
#ifndef PEAR_TRACE_H
#define PEAR_TRACE_H
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/uio.h>

#define EXPORT __attribute__((visibility("default")))
#define HIDDEN __attribute__((visibility("hidden")))
#define CLIENT_CRASH(msg) do { crash_message("BUG IN CLIENT OF LIBTRACE: " msg); __builtin_trap(); } while (0)
HIDDEN void crash_message(const char *);

// ---- libSystem / libdispatch / libxpc / libobjc, declared here (most are private)
typedef void *xpc_object_t;
typedef void *voucher_t;
typedef uint64_t firehose_activity_id_t;
typedef struct { unsigned char b[16]; } uuid_b;
#define VOUCHER_CURRENT ((voucher_t)(void *)~2ul)
#define VOUCHER_NONE ((voucher_t)0)
extern void *_os_object_alloc_realized(const void *cls, size_t size);
extern void *os_retain(void *), os_release(void *);
extern voucher_t voucher_adopt(voucher_t), voucher_copy(void);
extern firehose_activity_id_t voucher_get_activity_id(voucher_t, firehose_activity_id_t *parent);
extern voucher_t voucher_activity_create_with_data_2(uint64_t *trace_id, voucher_t base, unsigned long flags, const void *pub, size_t publen, uint32_t append);
extern firehose_activity_id_t voucher_activity_id_allocate(unsigned long flags);
extern uint64_t voucher_activity_trace_v_2(uint8_t stream, uint64_t ftid, uint64_t stamp, const struct iovec *iov, size_t publen, size_t privlen, uint32_t flags);
extern void voucher_activity_initialize_4libtrace(const void *hooks);
extern uint64_t mach_continuous_time(void);

// ---- firehose tracepoint ids (xnu libkern/firehose)
enum { NS_ACTIVITY = 2, NS_TRACE = 3, NS_LOG = 4, NS_METADATA = 5, NS_SIGNPOST = 6, NS_METRIC = 8 };
enum { STREAM_PERSIST, STREAM_SPECIAL, STREAM_DEBUG, STREAM_TRACE, STREAM_SIGNPOST, STREAM_METRIC = 7 };
enum { PC_MAIN_EXE = 1 << 1, PC_SHARED_CACHE = 2 << 1, PC_ABSOLUTE = 4 << 1, PC_UUID_REL = 5 << 1, PC_LARGE_SHARED_CACHE = 6 << 1, PC_LARGE_OFFSET = 0x20 };
enum { F_HAS_PRIVATE = 0x100, F_HAS_SUBSYSTEM = 0x200, F_HAS_RULES = 0x400, F_HAS_OVERSIZE = 0x800, F_HAS_NAME = 0x8000 };
#define FTID(ns, type, flags, code) ((uint64_t)(uint8_t)(ns) | (uint64_t)(uint8_t)(type) << 8 | (uint64_t)(uint16_t)(flags) << 16 | (uint64_t)(uint32_t)(code) << 32)

// ---- process mode (the word Apple keeps in its globals and in the commpage)
enum { MODE_INFO = 0x1, MODE_DEBUG = 0x2, MODE_STREAM_LIVE = 0x8, MODE_OFF = 0x100, MODE_NO_SIGNPOST = 0x400 };
HIDDEN uint32_t trace_mode(void);
HIDDEN uint32_t trace_commpage(void);

// ---- log objects
struct log_subsystem { uint16_t id; uint8_t sublen, catlen; char names[]; };	// the record logd is sent: "sub\0cat\0"
struct OS_os_log_s {
	const void *isa; int ref, xref;
	struct OS_os_log_s *next;
	const struct log_subsystem *sub;	// NULL: the default log
	uint32_t generation;
	uint32_t prefs;				// PREF_*
};
typedef struct OS_os_log_s *os_log_t;
enum { PREF_ENABLE_MASK = 7, PREF_ENABLE_DEFAULT = 1, PREF_ENABLE_INFO = 2, PREF_ENABLE_DEBUG = 3, PREF_ENABLE_OFF = 4,
	PREF_PERSIST_SHIFT = 3, PREF_PRIVATE_DATA = 0x1000, PREF_SIGNPOST_OFF = 0x10000, PREF_SIGNPOST_SCOPE_THREAD = 0x8000, PREF_SIGNPOST_SCOPE_PROCESS = 0x10000 };
HIDDEN void log_apply_prefs(os_log_t);
HIDDEN uint32_t prefs_generation(void);
HIDDEN bool log_is_static_disabled(os_log_t);

// ---- growable text buffer
// the layout of the blob os_log_fmt_compose and os_log_backtrace_serialize_to_blob take (measured on 26.7.2)
typedef struct blob_s { char *p; uint32_t len, cap, max; uint8_t heap:1, truncated:1; bool binary; } blob_t;
#define BLOB_ON(b, stack) blob_t b = { stack, 0, sizeof(stack), 0x10000, false, false, false }; (stack)[0] = 0
HIDDEN uint32_t blob_add(blob_t *, const void *, size_t);
HIDDEN void blob_adds(blob_t *, const char *);
HIDDEN void blob_addf(blob_t *, const char *, ...);
HIDDEN void blob_vaddf(blob_t *, const char *, va_list);
HIDDEN void blob_hexdump(blob_t *, const void *, size_t);
HIDDEN void blob_localtime(blob_t *, long sec, long sub, int style);
HIDDEN char *blob_detach(blob_t *, size_t *len);

// ---- format buffers (the layout clang's __builtin_os_log_format writes)
typedef struct { blob_t pub, priv; } flat_t;
HIDDEN void fmt_compose(blob_t *out, const char *fmt, const uint8_t *buf, size_t len, const uint8_t *priv, size_t privlen, const uint8_t *pub, size_t publen, bool reveal);
// Copies the arguments out of a buffer of pointers into one that stands alone: strings and data go to pub or priv and the item keeps {offset, length}.
HIDDEN bool fmt_flatten(flat_t *, const char *fmt, const uint8_t *buf, uint32_t len, int saved_errno, bool private_on);

// ---- emission
struct emit_args {
	const void *dso; os_log_t log; uint8_t type; const char *fmt; const uint8_t *buf; uint32_t len; const void *ret; int err;
	// signposts
	int ns; uint64_t spid; const char *name;
	// send_and_compose
	char **compose_into; size_t compose_cap; char *compose_fixed;
};
HIDDEN void log_emit(struct emit_args *);
HIDDEN uint64_t code_location(const void *dso, const void *addr, uint16_t *pcflags, uint32_t *pc, uint16_t *pc_hi);
HIDDEN uint32_t string_offset(const void *dso, const char *s);
HIDDEN bool logd_possible(void);
HIDDEN void trace_init_once(void);
HIDDEN const char *hook_category(os_log_t), *hook_subsystem(os_log_t);
#endif
