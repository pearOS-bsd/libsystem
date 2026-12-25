// SPDX-License-Identifier: BSD-2-Clause
// Signposts, state dump handlers, metrics.
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdlib.h>
#include <time.h>
#include <Block.h>
#include <dispatch/dispatch.h>
#include <mach-o/dyld.h>
#include <os/lock.h>
#include "private.h"

extern struct OS_os_log_s _os_log_default;
extern void arc4random_buf(void *, size_t);
extern int debug_control_port_for_pid(mach_port_t, int, mach_port_t *);
extern os_log_t os_log_create(const char *, const char *);

// ---- signposts
static void *introspection_hook;
EXPORT void *os_signpost_set_introspection_hook_4Perf(void *h) { return __atomic_exchange_n(&introspection_hook, h, __ATOMIC_ACQ_REL); }

EXPORT bool os_signpost_enabled(os_log_t log)
{
	uint32_t m = trace_mode() | trace_commpage();
	if (m & (MODE_OFF | MODE_NO_SIGNPOST) || log_is_static_disabled(log)) return false;
	log_apply_prefs(log);
	return !(log->prefs & PREF_SIGNPOST_OFF && (log->prefs & PREF_ENABLE_MASK) == PREF_ENABLE_OFF) && (log->prefs & PREF_ENABLE_MASK) != PREF_ENABLE_OFF;
}

EXPORT uint64_t os_signpost_id_generate(os_log_t log)
{
	static uint64_t next = 1;
	if (!os_signpost_enabled(log)) return 0;
	return __atomic_fetch_add(&next, 1, __ATOMIC_RELAXED);
}

// an id from a pointer: the pointer plus a random slide, so that addresses do not leak (none when the program is not slid)
EXPORT uint64_t os_signpost_id_make_with_pointer(os_log_t log, const void *p)
{
	static uint64_t slide = ~0ull;
	if (!os_signpost_enabled(log)) return 0;
	uint64_t s = __atomic_load_n(&slide, __ATOMIC_RELAXED);
	if (s == ~0ull) {
		uint64_t r = 0, expect = ~0ull;
		if (_dyld_get_image_vmaddr_slide(0)) arc4random_buf(&r, sizeof r);
		r &= ~(uint64_t)0xffff000000000000ull;
		__atomic_compare_exchange_n(&slide, &expect, r, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
		s = expect == ~0ull ? r : expect;
	}
	return s + (uintptr_t)p;
}

static void signpost(void *dso, os_log_t log, uint8_t type, uint64_t spid, const char *name, const char *fmt, const uint8_t *buf, uint32_t len, const void *ret)
{
	if (!spid || spid == ~0ull || !os_signpost_enabled(log)) return;
	uint8_t scope = 0;
	if (log->prefs & PREF_SIGNPOST_SCOPE_THREAD) scope |= 0x40;
	if (log->prefs & PREF_SIGNPOST_SCOPE_PROCESS) scope |= 0x80;
	struct emit_args a = { .dso = dso, .log = log, .type = (uint8_t)(scope | type), .fmt = fmt ? fmt : "", .buf = buf, .len = len, .ret = ret, .err = errno,
		.ns = NS_SIGNPOST, .spid = spid, .name = name };
	log_emit(&a);
	errno = a.err;
}
EXPORT void _os_signpost_emit_with_name_impl(void *dso, os_log_t log, uint8_t type, uint64_t spid, const char *name, const char *fmt, uint8_t *buf, uint32_t size)
{
	signpost(dso, log, type, spid, name, fmt, buf, size, __builtin_return_address(0));
}
EXPORT void _os_signpost_emit_impl(void *dso, os_log_t log, uint8_t type, uint64_t spid, const char *name, const char *fmt, uint8_t *buf, uint32_t size)
{
	signpost(dso, log, type, spid, name, fmt, buf, size, __builtin_return_address(0));
}
EXPORT void _os_signpost_emit_unreliably_with_name_impl(void *dso, os_log_t log, uint8_t type, uint64_t spid, const char *name, const char *fmt, uint8_t *buf, uint32_t size)
{
	signpost(dso, log, type, spid, name, fmt, buf, size, __builtin_return_address(0));
}

EXPORT uint8_t *_os_signpost_pack_fill(void *pack, size_t size, int saved_errno, const void *dso, const char *fmt, const char *name, uint64_t spid)
{
	uint64_t *w = pack;
	if (!fmt) fmt = name + strlen(name);
	if (size > 0xffff) CLIENT_CRASH("Absurdly large size");
	memset(pack, 0, 0x44);
	w[3] = (uintptr_t)dso;
	w[4] = (uintptr_t)__builtin_return_address(0);
	w[5] = (uintptr_t)fmt;
	w[6] = (uintptr_t)name;
	w[7] = spid;
	uint16_t e = (uint16_t)saved_errno, n = (uint16_t)(size - 0x48);
	memcpy((uint8_t *)pack + 0x40, &e, 2);
	memcpy((uint8_t *)pack + 0x42, &n, 2);
	return (uint8_t *)pack + 0x44;
}
EXPORT void _os_signpost_pack_send(void *pack, os_log_t log, uint8_t type)
{
	const uint64_t *w = pack;
	uint16_t n; memcpy(&n, (uint8_t *)pack + 0x42, 2);
	signpost((void *)w[3], log, type, w[7], (const char *)w[6], (const char *)w[5], (uint8_t *)pack + 0x44, n, (const void *)w[4]);
}

// ---- state handlers: blocks that describe the process when a state dump is asked for
struct state_entry { struct state_entry *next; uint64_t handle; void *block; dispatch_queue_t queue; };
static struct state_entry *states;
static uint64_t next_handle = 1;
static os_unfair_lock state_lock = OS_UNFAIR_LOCK_INIT;

EXPORT uint64_t os_state_add_handler(dispatch_queue_t q, void *block)
{
	trace_init_once();
	if (!logd_possible()) return 0;
	struct state_entry *e = calloc(1, sizeof *e);
	if (!e) return 0;
	e->block = Block_copy(block); e->queue = q;
	dispatch_retain(q);
	os_unfair_lock_lock(&state_lock);
	e->handle = next_handle++;
	e->next = states; states = e;
	os_unfair_lock_unlock(&state_lock);
	return e->handle;
}
EXPORT void os_state_remove_handler(uint64_t handle)
{
	if (!handle) return;
	os_unfair_lock_lock(&state_lock);
	for (struct state_entry **p = &states; *p; p = &(*p)->next)
		if ((*p)->handle == handle) {
			struct state_entry *e = *p; *p = e->next;
			os_unfair_lock_unlock(&state_lock);
			Block_release(e->block); dispatch_release(e->queue); free(e);
			return;
		}
	os_unfair_lock_unlock(&state_lock);
}

// ask other processes for their state: a message (id 50002) to each one's debug control port
EXPORT void _os_state_request_for_pidlist(const pid_t *pids, uint32_t n)
{
	for (uint32_t i = 0; i < n; i++) {
		mach_port_t p = MACH_PORT_NULL;
		if (debug_control_port_for_pid(mach_task_self(), pids[i], &p) || !p) continue;
		struct { mach_msg_header_t h; uint64_t pad[2]; } m = { { .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), .msgh_size = 0x28, .msgh_remote_port = p, .msgh_id = 50002 }, { 0, 0 } };
		mach_msg(&m.h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, 0x28, 0, 0, 50, 0);
		mach_port_deallocate(mach_task_self(), p);
	}
}

// ---- metrics: values kept in the process, each change traced as a metric tracepoint
struct OS_os_metric_s {
	const void *isa; int ref, xref;
	os_log_t log; const void *dso; const char *name; uint32_t kind;	// 0 unsigned, 1 signed, 2 double
	uint8_t unit, scale;
	uint64_t value; double dvalue;
};
typedef struct OS_os_metric_s *os_metric_t;
extern const char OBJC_CLASS_metric[] __asm__("_OBJC_CLASS_$_OS__os_metric");
extern const char OBJC_CLASS_label[] __asm__("_OBJC_CLASS_$_OS_os_metric_label");
extern const char OBJC_CLASS_dims[] __asm__("_OBJC_CLASS_$_OS_os_metric_dimensions");
extern const char OBJC_CLASS_group[] __asm__("_OBJC_CLASS_$_OS_os_metric_group");
static os_unfair_lock metric_lock = OS_UNFAIR_LOCK_INIT;

static os_metric_t metric_create(void *dso, os_log_t log, const char *name, uint32_t kind)
{
	os_metric_t m = _os_object_alloc_realized(OBJC_CLASS_metric, sizeof *m);
	if (!m) return NULL;
	m->dso = dso; m->log = log ? log : &_os_log_default; m->name = name; m->kind = kind;
	return m;
}
EXPORT os_metric_t _os_metric_uint64_create_impl(void *dso, os_log_t log, const char *name) { return metric_create(dso, log, name, 0); }
EXPORT os_metric_t _os_metric_int64_create_impl(void *dso, os_log_t log, const char *name) { return metric_create(dso, log, name, 1); }
EXPORT os_metric_t _os_metric_double_create_impl(void *dso, os_log_t log, const char *name) { return metric_create(dso, log, name, 2); }
EXPORT void _os_metric_set_unit_impl(os_metric_t m, uint8_t unit) { m->unit = unit; }
EXPORT void _os_metric_set_scale_impl(os_metric_t m, uint8_t scale) { m->scale = scale; }

static void metric_emit(os_metric_t m, const void *ret)
{
	if (!logd_possible()) return;
	uint16_t fl; uint32_t pc; uint16_t hi;
	code_location(m->dso, ret, &fl, &pc, &hi);
	uint8_t pub[24]; size_t n = 0;
	memcpy(pub, &pc, 4); n = 4;
	if (fl & PC_LARGE_OFFSET) { memcpy(pub + n, &hi, 2); n += 2; }
	if (m->log->sub) { memcpy(pub + n, &m->log->sub->id, 2); n += 2; fl |= F_HAS_SUBSYSTEM; }
	uint64_t v = m->kind == 2 ? 0 : m->value;
	if (m->kind == 2) memcpy(&v, &m->dvalue, 8);
	memcpy(pub + n, &v, 8); n += 8;
	struct iovec iov = { pub, n };
	voucher_activity_trace_v_2(STREAM_PERSIST, FTID(NS_METRIC, m->kind == 2, fl, string_offset(m->dso, m->name)), mach_continuous_time(), &iov, n, 0, 0);
}
// op 0 add, 1 subtract, 2 set
#define OP(type, field) do { os_unfair_lock_lock(&metric_lock); if (op == 0) m->field += (type)v; else if (op == 1) m->field -= (type)v; else if (op == 2) m->field = (type)v; \
	metric_emit(m, __builtin_return_address(0)); os_unfair_lock_unlock(&metric_lock); } while (0)
EXPORT void _os_metric_uint64_op_impl(os_metric_t m, uint8_t op, uint64_t v) { OP(uint64_t, value); }
EXPORT void _os_metric_int64_op_impl(os_metric_t m, uint8_t op, int64_t v) { OP(uint64_t, value); }
EXPORT void _os_metric_double_op_impl(os_metric_t m, uint8_t op, double v) { OP(double, dvalue); }
EXPORT void _os_metric_reset_impl(os_metric_t m)
{
	os_unfair_lock_lock(&metric_lock);
	m->value = 0; m->dvalue = 0;
	metric_emit(m, __builtin_return_address(0));
	os_unfair_lock_unlock(&metric_lock);
}

// labels and dimensions name a series
struct OS_os_metric_label_s { const void *isa; int ref, xref; char *text; };
static struct OS_os_metric_label_s *label(const char *fmt, va_list ap)
{
	struct OS_os_metric_label_s *l = _os_object_alloc_realized(OBJC_CLASS_label, sizeof *l);
	if (l && fmt && vasprintf(&l->text, fmt, ap) < 0) l->text = NULL;
	return l;
}
EXPORT void *_os_metric_label_create_v(const char *fmt, va_list ap) { return label(fmt, ap); }
EXPORT void *_os_metric_label_create_impl(const char *fmt, ...) { va_list ap; va_start(ap, fmt); void *l = label(fmt, ap); va_end(ap); return l; }
struct OS_os_metric_dimensions_s { const void *isa; int ref, xref; uint8_t cap, count; void **labels; };
EXPORT struct OS_os_metric_dimensions_s *os_metric_dimensions_create(uint8_t cap)
{
	struct OS_os_metric_dimensions_s *d = _os_object_alloc_realized(OBJC_CLASS_dims, sizeof *d);
	if (!d) return NULL;
	d->cap = cap; d->count = 0; d->labels = calloc(cap ? cap : 1, sizeof *d->labels);
	return d;
}
EXPORT bool os_metric_dimensions_add(struct OS_os_metric_dimensions_s *d, void *lbl)
{
	if (d->count == d->cap || !lbl) return false;
	d->labels[d->count++] = os_retain(lbl);
	return true;
}
struct OS_os_metric_group_s { const void *isa; int ref, xref; os_log_t log; void *dims; };
EXPORT struct OS_os_metric_group_s *os_metric_group_create(const char *subsystem, const char *category, void *dims)
{
	struct OS_os_metric_group_s *g = _os_object_alloc_realized(OBJC_CLASS_group, sizeof *g);
	if (!g) return NULL;
	g->log = os_log_create(subsystem, category);
	g->dims = dims ? os_retain(dims) : NULL;
	return g;
}
