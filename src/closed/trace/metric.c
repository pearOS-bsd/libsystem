// SPDX-License-Identifier: BSD-2-Clause
// Metrics (SPI): counters, gauges and histograms.  Arguments, object layout, arithmetic and the tracepoint are those of
// macOS 26.7.2 (disassembly, and test/metric_test.c with both libraries).  libswiftos is the caller.
#include <pthread.h>
#include <stdarg.h>
#include <os/lock.h>
#include "private.h"

extern struct OS_os_log_s _os_log_default, _os_log_disabled;
extern os_log_t os_log_create(const char *, const char *);
extern char __dso_handle[];

extern const char OBJC_CLASS_metric[] __asm__("_OBJC_CLASS_$_OS__os_metric");
extern const char OBJC_CLASS_label[] __asm__("_OBJC_CLASS_$_OS_os_metric_label");
extern const char OBJC_CLASS_dims[] __asm__("_OBJC_CLASS_$_OS_os_metric_dimensions");
extern const char OBJC_CLASS_group[] __asm__("_OBJC_CLASS_$_OS_os_metric_group");

// ---- labels: a list of values, flattened to {uint16 type << 12 | length, bytes} each
enum { LABEL_STRING, LABEL_OFFSET, LABEL_LARGE_OFFSET };
struct metric_entry { uint8_t type; uint64_t value; };
struct OS_os_metric_label_s {
	const void *isa; int ref, xref;
	uint8_t *data; uint64_t len;		// static strings as offsets: what is traced
	uint8_t *full; uint64_t full_len;	// the same with the strings themselves; only when there was a static one
};

static bool flatten(const struct metric_entry *e, size_t n, uint8_t **out, uint64_t *outlen)
{
	size_t total = 0;
	for (size_t i = 0; i < n; i++) {
		size_t len = e[i].type == LABEL_STRING ? strlen((const char *)e[i].value) :
		    e[i].type == LABEL_OFFSET ? 4 : e[i].type == LABEL_LARGE_OFFSET ? 6 : 0;
		if (len > 0xfff || total + len + 0xe >= 0x801) return false;
		total += len + 2;
	}
	uint8_t *p = calloc(1, total ? total : 1);
	if (!p) return false;
	*out = p; *outlen = total;
	for (size_t i = 0; i < n; i++) {
		size_t len = e[i].type == LABEL_STRING ? strlen((const char *)e[i].value) :
		    e[i].type == LABEL_OFFSET ? 4 : e[i].type == LABEL_LARGE_OFFSET ? 6 : 0;
		uint16_t h = (uint16_t)(e[i].type << 12 | len);
		memcpy(p, &h, 2);
		memcpy(p + 2, e[i].type == LABEL_STRING ? (const void *)e[i].value : (const void *)&e[i].value, len);
		p += len + 2;
	}
	return true;
}

static struct OS_os_metric_label_s *label_create(const void *dso, size_t n, const struct metric_entry *in)
{
	struct metric_entry *packed = calloc(n ? n : 1, sizeof *packed), *full = calloc(n ? n : 1, sizeof *full);
	struct OS_os_metric_label_s *l = NULL;
	uint8_t *data = NULL, *fdata = NULL;
	uint64_t len = 0, flen = 0;
	bool had_static = false;
	if (!packed || !full) goto out;
	size_t dsc_size = 0;
	uintptr_t dsc = (uintptr_t)_dyld_get_shared_cache_range(&dsc_size), base = (uintptr_t)dso;
	if (base >= dsc && base < dsc + dsc_size) base = dsc;
	for (size_t i = 0; i < n; i++) {
		full[i].type = LABEL_STRING;
		full[i].value = in[i].value;
		if (in[i].type != LABEL_OFFSET) {
			packed[i].type = LABEL_STRING; packed[i].value = in[i].value;
			continue;
		}
		had_static = true;
		uint64_t off = in[i].value ? in[i].value - base : 0;	// a NULL one: offset 0, and empty (Apple's crashes)
		packed[i].type = off >> 31 ? LABEL_LARGE_OFFSET : LABEL_OFFSET;
		packed[i].value = off >> 31 ? (off & 0x7fffffff) | (off >> 31) << 32 : off;
		if (!in[i].value) full[i].value = (uintptr_t)"";
	}
	if (!flatten(packed, n, &data, &len) || (had_static && !flatten(full, n, &fdata, &flen))) goto out;
	l = _os_object_alloc_realized(OBJC_CLASS_label, sizeof *l);
	if (l) {
		l->data = data; l->len = len; l->full = fdata; l->full_len = flen;
		data = fdata = NULL;
	}
out:
	free(data); free(fdata); free(packed); free(full);
	return l;
}

EXPORT void *_os_metric_label_create_v(const void *dso, size_t n, const struct metric_entry *entries) { return label_create(dso, n, entries); }
EXPORT void *_os_metric_label_create_impl(const void *dso, size_t n, struct metric_entry first, ...)
{
	struct metric_entry *e = calloc(n ? n : 1, sizeof *e);
	if (!e) return NULL;
	va_list ap;
	va_start(ap, first);
	for (size_t i = 0; i < n; i++) e[i] = i ? va_arg(ap, struct metric_entry) : first;
	va_end(ap);
	void *l = label_create(dso, n, e);
	free(e);
	return l;
}

// ---- dimensions and groups
struct OS_os_metric_dimensions_s { const void *isa; int ref, xref; uint8_t cap, count; struct OS_os_metric_label_s **labels; };
EXPORT struct OS_os_metric_dimensions_s *os_metric_dimensions_create(uint8_t cap)
{
	struct OS_os_metric_dimensions_s *d = _os_object_alloc_realized(OBJC_CLASS_dims, sizeof *d);
	if (!d) return NULL;
	d->cap = cap; d->count = 0; d->labels = calloc(cap ? cap : 1, sizeof *d->labels);
	return d;
}
// one dimension is a label of two strings, the key and the value
EXPORT bool os_metric_dimensions_add(struct OS_os_metric_dimensions_s *d, const char *key, const char *value)
{
	if (d->count == d->cap) return false;
	struct metric_entry e[2] = { { LABEL_STRING, (uintptr_t)key }, { LABEL_STRING, (uintptr_t)value } };
	struct OS_os_metric_label_s *l = label_create(__dso_handle, 2, e);
	if (l) d->labels[d->count++] = l;
	return l != NULL;
}
struct OS_os_metric_group_s { const void *isa; int ref, xref; os_log_t log; struct OS_os_metric_dimensions_s *dims; };
EXPORT struct OS_os_metric_group_s *os_metric_group_create(const char *subsystem, const char *category, struct OS_os_metric_dimensions_s *dims)
{
	struct OS_os_metric_group_s *g = _os_object_alloc_realized(OBJC_CLASS_group, sizeof *g);
	if (!g) return NULL;
	g->log = os_log_create(subsystem, category);
	g->dims = dims ? os_retain(dims) : NULL;
	return g;
}

// ---- metrics.  The values follow the object: the statistics of its level, then the bins.
enum { KIND_INT64, KIND_DOUBLE, KIND_UINT64 };
enum { LEVEL_NONE, LEVEL_BASIC, LEVEL_DETAIL };
union num { int64_t i; uint64_t u; double d; };
struct metric_stats {
	union num value;			// all levels
	uint64_t count; union num min, max, sum; uint64_t unused;	// basic
	double alpha, weight, average, mean, m2;	// detail
};
struct OS_os_metric_s {
	const void *isa; int ref, xref;
	struct OS_os_metric_group_s *group;
	struct OS_os_metric_label_s *label;
	struct OS_os_metric_dimensions_s *dims;
	uint8_t type, kind, level, unit; int8_t scale; uint8_t bins; uint16_t pad0;	// 0x28
	uint32_t interval; uint8_t flags, pad1[3];	// 0x30; these 16 bytes are traced
	struct metric_stats s;			// 0x38
};
typedef struct OS_os_metric_s *os_metric_t;
static os_unfair_lock metric_lock = OS_UNFAIR_LOCK_INIT;

static size_t stats_size(uint8_t level)
{
	return level == LEVEL_NONE ? 8 : level == LEVEL_BASIC ? offsetof(struct metric_stats, alpha) : level == LEVEL_DETAIL ? sizeof(struct metric_stats) : 0;
}
static uint64_t *metric_bins(os_metric_t m) { return (uint64_t *)((uint8_t *)&m->s + stats_size(m->level)); }

static void reset_data(os_metric_t m)
{
	os_unfair_lock_lock(&metric_lock);
	struct metric_stats z = { .alpha = 0.9 };
	if (m->kind == KIND_INT64) { z.min.i = INT64_MAX; z.max.i = INT64_MIN; }
	else if (m->kind == KIND_DOUBLE) { z.min.d = __builtin_inf(); z.max.d = -__builtin_inf(); }
	else z.min.u = UINT64_MAX;
	if (m->level == LEVEL_NONE) m->s.value.u = 0;
	else memcpy(&m->s, &z, stats_size(m->level));
	if (m->bins) memset(metric_bins(m), 0, m->bins * 8u);
	os_unfair_lock_unlock(&metric_lock);
}

static os_metric_t metric_create(struct OS_os_metric_group_s *group, const char *name, struct OS_os_metric_dimensions_s *dims,
    uint8_t type, uint8_t kind, uint8_t level, uint8_t bins, uint32_t interval, uint8_t flags)
{
	if (!name) CLIENT_CRASH("label cannot be NULL");
	if (bins > 128) CLIENT_CRASH("histogram cannot have greater than 128 bins.");
	os_metric_t m = _os_object_alloc_realized(OBJC_CLASS_metric, offsetof(struct OS_os_metric_s, s) + stats_size(level) + bins * 8u);
	if (!m) return NULL;
	m->group = group ? os_retain(group) : NULL;
	struct metric_entry e = { LABEL_STRING, (uintptr_t)name };
	m->label = label_create(__dso_handle, 1, &e);
	if (dims) m->dims = os_retain(dims);
	m->type = type; m->kind = kind; m->level = level; m->bins = bins; m->interval = interval; m->flags = flags;
	reset_data(m);
	return m;
}

#define CREATE(name, kind) EXPORT os_metric_t name(struct OS_os_metric_group_s *group, const char *label, \
	struct OS_os_metric_dimensions_s *dims, uint8_t type, uint8_t level, uint8_t bins, uint32_t interval, uint8_t flags) \
{ return metric_create(group, label, dims, type, kind, level, bins, interval, flags); }
CREATE(_os_metric_int64_create_impl, KIND_INT64)
CREATE(_os_metric_uint64_create_impl, KIND_UINT64)
CREATE(_os_metric_double_create_impl, KIND_DOUBLE)

EXPORT void _os_metric_set_unit_impl(os_metric_t m, uint8_t unit) { m->unit = unit; }
EXPORT void _os_metric_set_scale_impl(os_metric_t m, int8_t scale) { m->scale = scale; }

// A tracepoint of namespace metric: location, subsystem, the value, an argument buffer of one empty private item, and the
// metric itself (the 16 bytes of its description, statistics, bins, label, dimensions of the group, its own).
static void emit(os_metric_t m, const void *ret, const void *dso, uint64_t value)
{
	if (!m->group) return;
	os_log_t log = m->group->log;
	if ((trace_mode() | trace_commpage()) & (MODE_OFF | MODE_NO_SIGNPOST) || log_is_static_disabled(log)) return;
	log_apply_prefs(log);

	const struct OS_os_metric_dimensions_s *dims[2] = { m->group->dims, m->dims };
	size_t fixed = 16 + stats_size(m->level) + m->bins * 8u, len = fixed + (m->label ? m->label->len : 0);
	for (int i = 0; i < 2; i++)
		for (unsigned j = 0; dims[i] && j < dims[i]->count; j++) len += dims[i]->labels[j]->len;
	uint8_t *data = malloc(len), *p = data;
	if (!data) return;
#define ADD(src, n) do { memcpy(p, (src), (n)); p += (n); } while (0)
	ADD(&m->type, 16);
	ADD(&m->s, fixed - 16);
	if (m->label) ADD(m->label->data, m->label->len);
	for (int i = 0; i < 2; i++)
		for (unsigned j = 0; dims[i] && j < dims[i]->count; j++) ADD(dims[i]->labels[j]->data, dims[i]->labels[j]->len);

	uint16_t pcflags, pc_hi; uint32_t pc;
	code_location(dso, ret, &pcflags, &pc, &pc_hi);
	uint16_t flags = pcflags | (log->sub ? F_HAS_SUBSYSTEM : 0) | 0x1000;
	uint8_t head[32];
	p = head;
	ADD(&pc, 4);
	if (pcflags & PC_LARGE_OFFSET) ADD(&pc_hi, 2);
	if (log->sub) ADD(&log->sub->id, 2);
	ADD(&value, 8);
	static const uint8_t args[10] = { 0x23, 0x01, 0x21, 0x04, 0, 0, 0, 0, 0x02, 0x00 };
	ADD(args, sizeof args);
#undef ADD
	struct iovec iov[2] = { { head, (size_t)(p - head) }, { data, len } };
	if (logd_possible() && g_client_type != 2)
		voucher_activity_trace_v_2(STREAM_METRIC, FTID(NS_METRIC, m->kind, flags, string_offset(dso, "%s")), mach_continuous_time(),
		    iov, iov[0].iov_len + len, 0, 0);
	free(data);
}

static bool before(uint8_t kind, union num a, union num b)
{
	return kind == KIND_INT64 ? a.i < b.i : kind == KIND_UINT64 ? a.u < b.u : a.d < b.d;
}
static double real(uint8_t kind, union num v) { return kind == KIND_INT64 ? (double)v.i : kind == KIND_UINT64 ? (double)v.u : v.d; }

// bins of a fixed width, or powers of two when the width is 0; the last one takes the rest
static uint32_t bin_of(os_metric_t m)
{
	union num v = m->s.value;
	uint32_t i = 0;
	if (m->kind == KIND_DOUBLE) {
		if (!m->interval && v.d >= 1) i = (uint32_t)(int64_t)(__builtin_floor(__builtin_log2(v.d)) + 1);
		else if (m->interval) i = v.d < 0 ? 0 : (uint32_t)(int64_t)(v.d / m->interval);
	} else {
		bool negative = m->kind == KIND_INT64 && v.i < 0;
		if (m->interval) i = negative ? 0 : (uint32_t)(v.u / m->interval);
		else i = negative || !v.u ? 0 : 64u - (uint32_t)__builtin_clzll(v.u);
	}
	return i < m->bins ? i : m->bins - 1u;
}

// op 0 adds, 1 subtracts, 2 sets
static void update(os_metric_t m, uint8_t op, union num v, const void *ret, const void *dso)
{
	if (m->level > LEVEL_DETAIL) __builtin_trap();
	os_unfair_lock_lock(&metric_lock);
	union num *x = &m->s.value;
	if (op == 2) *x = v;
	else if (op <= 1 && m->kind == KIND_DOUBLE) x->d += op ? -v.d : v.d;
	else if (op <= 1) x->u += op ? 0 - v.u : v.u;
	if (m->level != LEVEL_NONE) {
		if (m->kind == KIND_DOUBLE) m->s.sum.d += x->d; else m->s.sum.u += x->u;
		m->s.count++;
		if (before(m->kind, m->s.max, *x)) m->s.max = *x;
		if (before(m->kind, *x, m->s.min)) m->s.min = *x;
	}
	if (m->level == LEVEL_DETAIL) {
		double d = real(m->kind, *x), old = m->s.mean;
		if (m->s.count < 2) { m->s.mean = d; m->s.m2 = 0; }
		else {
			m->s.mean = old + (d - old) / (double)m->s.count;
			m->s.m2 += (d - old) * (d - m->s.mean);
		}
		if (m->s.weight > 0) {
			m->s.weight = m->s.weight * m->s.alpha + 1;
			double a = 1 / m->s.weight;
			m->s.average = (1 - a) * m->s.average + a * d;
		} else {
			m->s.weight = 1; m->s.average = d;
		}
	}
	if (m->bins) metric_bins(m)[bin_of(m)]++;
	// a counter (type 0) traces the change, gauges and histograms the value
	uint64_t traced = x->u;
	if (!m->type) {
		traced = m->kind == KIND_DOUBLE ? (v.d >= 0x1p63 ? (uint64_t)v.d : (uint64_t)(int64_t)v.d) : v.u;
		if (op == 1) traced = 0 - traced;
	}
	emit(m, ret, dso, traced);
	os_unfair_lock_unlock(&metric_lock);
}
EXPORT void _os_metric_int64_op_impl(os_metric_t m, uint8_t op, int64_t v, const void *dso) { update(m, op, (union num){ .i = v }, __builtin_return_address(0), dso); }
EXPORT void _os_metric_uint64_op_impl(os_metric_t m, uint8_t op, uint64_t v, const void *dso) { update(m, op, (union num){ .u = v }, __builtin_return_address(0), dso); }
EXPORT void _os_metric_double_op_impl(os_metric_t m, uint8_t op, double v, const void *dso) { update(m, op, (union num){ .d = v }, __builtin_return_address(0), dso); }

EXPORT void _os_metric_reset_impl(os_metric_t m, const void *dso)
{
	uint64_t old = m->s.value.u;
	reset_data(m);
	emit(m, __builtin_return_address(0), dso, m->type ? m->s.value.u : 0 - old);
}
