// SPDX-License-Identifier: BSD-2-Clause
// os_log: log objects, enablement, the tracepoint, and everything that sees a message in process (stderr, hooks, streams).
#include <Block.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/time.h>
#include <mach-o/dyld.h>
#include <os/lock.h>
#include "private.h"

extern const char *getprogname(void);
extern struct OS_os_log_s _os_log_default, _os_log_disabled, _os_log_debug, _os_log_error, _os_log_fault, _os_log_release;
extern const char OBJC_CLASS_os_log[] __asm__("_OBJC_CLASS_$_OS_os_log");

#define STATIC_LOG(name, pref) struct OS_os_log_s name __asm__("_" #name) = { OBJC_CLASS_os_log, 0x7fffffff, 0x7fffffff, NULL, NULL, 0, pref }
EXPORT STATIC_LOG(_os_log_default, 0);
EXPORT STATIC_LOG(_os_log_disabled, PREF_ENABLE_OFF);
EXPORT STATIC_LOG(_os_log_debug, 0);
EXPORT STATIC_LOG(_os_log_error, 0);
EXPORT STATIC_LOG(_os_log_fault, 0);
EXPORT STATIC_LOG(_os_log_release, 0);
bool log_is_static_disabled(os_log_t l) { return !l || l == &_os_log_disabled; }

// ---- subsystem objects: one per (subsystem, category), never freed
#define BUCKETS 16
static os_log_t registry[BUCKETS];
static os_unfair_lock registry_lock = OS_UNFAIR_LOCK_INIT;
static uint16_t next_id = 1;

static void send_subsystem(const struct log_subsystem *s)
{
	// metadata tracepoint: logd learns what the 16-bit id in later log tracepoints stands for
	struct iovec iov = { (void *)s, 4u + s->sublen + s->catlen };
	voucher_activity_trace_v_2(STREAM_PERSIST, FTID(NS_METADATA, 2, 0, 0), mach_continuous_time(), &iov, iov.iov_len, 0, 0);
}

EXPORT os_log_t os_log_create(const char *subsystem, const char *category)
{
	if (!subsystem || !category) CLIENT_CRASH("os_log_create() with a NULL subsystem or category");
	trace_init_once();
	size_t sl = strnlen(subsystem, 254) + 1, cl = strnlen(category, 254) + 1;
	unsigned h = 5381;
	for (size_t i = 0; i + 1 < sl; i++) h = h * 33 + (unsigned char)subsystem[i];
	for (size_t i = 0; i + 1 < cl; i++) h = h * 33 + (unsigned char)category[i];
	os_unfair_lock_lock(&registry_lock);
	os_log_t l = registry[h % BUCKETS];
	for (; l; l = l->next)
		if (l->sub->sublen == sl && l->sub->catlen == cl && !strncmp(l->sub->names, subsystem, sl - 1) && !strncmp(l->sub->names + sl, category, cl - 1)) break;
	if (!l) {
		struct log_subsystem *s = calloc(1, sizeof *s + sl + cl);
		l = _os_object_alloc_realized(OBJC_CLASS_os_log, sizeof *l);
		if (!s || !l) { os_unfair_lock_unlock(&registry_lock); return &_os_log_default; }
		s->id = next_id++; s->sublen = (uint8_t)sl; s->catlen = (uint8_t)cl;
		memcpy(s->names, subsystem, sl - 1); memcpy(s->names + sl, category, cl - 1);
		l->ref = l->xref = 0x7fffffff;		// cached for the life of the process
		l->sub = s; l->generation = 0; l->prefs = 0;
		l->next = registry[h % BUCKETS]; registry[h % BUCKETS] = l;
		if (logd_possible()) send_subsystem(s);
	}
	os_unfair_lock_unlock(&registry_lock);
	return l;
}
EXPORT void *_os_log_create(void *dso, const char *subsystem, const char *category) { (void)dso; return os_log_create(subsystem, category); }

void log_foreach_subsystem(blob_t *b)
{
	uint64_t zero = 0;
	os_unfair_lock_lock(&registry_lock);
	for (int i = 0; i < BUCKETS; i++)
		for (os_log_t l = registry[i]; l; l = l->next) {
			uint32_t h[2] = { 2, 4u + l->sub->sublen + l->sub->catlen };
			blob_add(b, h, 8); blob_add(b, l->sub, h[1]);
			if (h[1] & 7) blob_add(b, &zero, 8 - (h[1] & 7));
		}
	os_unfair_lock_unlock(&registry_lock);
}

void log_apply_prefs(os_log_t l)
{
	if (!l->sub || l->generation == prefs_generation()) return;
	struct log_prefs p;
	prefs_for(l->sub->names, l->sub->names + l->sub->sublen, &p);
	l->prefs = (uint32_t)p.level | (uint32_t)p.persist << PREF_PERSIST_SHIFT | (p.privacy ? PREF_PRIVATE_DATA : 0) | (p.signpost == 1 ? PREF_SIGNPOST_SCOPE_THREAD : p.signpost == 2 ? PREF_SIGNPOST_SCOPE_PROCESS : 0);
	l->generation = prefs_generation();
}

const char *hook_subsystem(os_log_t l) { return l->sub ? l->sub->names : NULL; }
const char *hook_category(os_log_t l) { return l->sub ? l->sub->names + l->sub->sublen : NULL; }

// ---- hooks
typedef struct os_log_message_s {
	uint64_t trace_id;			// the tracepoint id: namespace, type, flags, format offset
	uint64_t mach_time;			// 0x08
	uint64_t thread;
	uint64_t image_uuid_ptr;
	const char *image_path;
	struct timeval tv;			// 0x28
	struct timezone tz;
	uint64_t pad0, activity;		// 0x40
	uint64_t flags;				// 0x50: 1 = private arguments may be shown
	const char *format;			// 0x58
	const uint8_t *buffer;			// 0x60
	size_t buffer_sz;			// 0x68
	const uint8_t *privdata;		// 0x70
	size_t privdata_sz;			// 0x78
	const char *subsystem, *category;	// 0x80
} os_log_message_s, *os_log_message_t;
typedef void (^os_log_hook_t)(uint8_t type, os_log_message_t msg);
typedef void (^os_log_test_t)(uint8_t type, os_log_message_t msg);

static os_log_hook_t hook;
static uint8_t hook_level = 0xff;		// none
static uint64_t hook_params;
static os_log_test_t test_callback;
static uint32_t n_errors, n_faults;
static pthread_key_t in_hook, unreliable_key;
static pthread_once_t keys_once = PTHREAD_ONCE_INIT;
static void make_keys(void) { pthread_key_create(&in_hook, NULL); pthread_key_create(&unreliable_key, NULL); }

static int enablement(uint8_t type)
{
	switch (type) { case 0: return 2; case 1: return 1; case 2: return 0; case 0x10: return 3; case 0x11: return 4; }
	CLIENT_CRASH("Unknown log type");
}
EXPORT int os_log_compare_enablement(uint8_t a, uint8_t b) { return enablement(a) - enablement(b); }

static os_log_hook_t set_hook(uint8_t level, uint64_t params, os_log_hook_t h)
{
	if (!h) CLIENT_CRASH("os_log_set_hook() with a NULL hook");
	pthread_once(&keys_once, make_keys);
	if (hook_level == 0xff || enablement(level) <= enablement(hook_level)) hook_level = level;
	hook_params |= params;
	return (os_log_hook_t)__atomic_exchange_n((void **)&hook, (void *)Block_copy(h), __ATOMIC_ACQ_REL);	// the caller chains to the previous one
}
EXPORT os_log_hook_t os_log_set_hook(uint8_t level, os_log_hook_t h) { return set_hook(level, 0, h); }
EXPORT os_log_hook_t os_log_set_hook_with_params(uint8_t level, uint64_t params, os_log_hook_t h) { return set_hook(level, params, h); }
EXPORT void os_log_set_test_callback(os_log_test_t cb)
{
	os_log_test_t c = cb ? Block_copy(cb) : NULL;
	__atomic_store_n((void **)&test_callback, (void *)c, __ATOMIC_RELEASE);
}

typedef void (*os_log_fault_callback_t)(const char *subsystem, const char *category, uint8_t type, const char *fmt, void *ptr, void *dso, const void *ret, const uint8_t *buf, uint32_t len);
static os_log_fault_callback_t fault_callback;
EXPORT void os_log_fault_default_callback(const char *s, const char *c, uint8_t t, const char *f, void *p, void *d, const void *r, const uint8_t *b, uint32_t l)
{ (void)s; (void)c; (void)t; (void)f; (void)p; (void)d; (void)r; (void)b; (void)l; }
EXPORT os_log_fault_callback_t os_log_set_fault_callback(os_log_fault_callback_t cb)
{
	return __atomic_exchange_n(&fault_callback, cb, __ATOMIC_ACQ_REL);
}
EXPORT uint32_t os_log_errors_count(void) { return n_errors; }
EXPORT uint32_t os_log_faults_count(void) { return n_faults; }
EXPORT uint8_t os_log_get_type(os_log_message_t m) { return ((const uint8_t *)m)[1]; }

EXPORT const char *os_log_type_get_name(uint8_t type)
{
	switch (type) { case 0: return "Default"; case 1: return "Info"; case 2: return "Debug"; case 0x10: return "Error"; case 0x11: return "Fault"; }
	CLIENT_CRASH("Unknown log type");
}

EXPORT char *os_log_copy_message_string(os_log_message_t m)
{
	if (!m->buffer) return strdup(m->format);
	char stack[1024]; BLOB_ON(out, stack);
	fmt_compose(&out, m->format, m->buffer, m->buffer_sz, m->privdata ? m->privdata : (const uint8_t *)"", m->privdata_sz, NULL, 0, m->flags & 1);
	return blob_detach(&out, NULL);
}

EXPORT char *os_log_copy_decorated_message(uint8_t type, os_log_message_t m)
{
	char stack[1024]; BLOB_ON(out, stack);
	blob_localtime(&out, m->tv.tv_sec, m->tv.tv_usec, 1);
	blob_addf(&out, " %s %s[%d:%llx]", os_log_type_get_name(type), getprogname(), getpid(), (unsigned long long)m->thread);
	if (m->subsystem && m->category) blob_addf(&out, "[%s:%s]", m->subsystem, m->category);
	else if (m->subsystem || m->category) blob_addf(&out, "[%s]", m->subsystem ? m->subsystem : m->category);
	char *s = os_log_copy_message_string(m);
	blob_addf(&out, " %s\n", s);
	free(s);
	return blob_detach(&out, NULL);
}

// ---- enablement
static uint32_t live_mode(void) { return trace_mode() | trace_commpage(); }

// the level a streaming client asks of this log (its messages: bit 2 of the types)
static uint32_t stream_mode(os_log_t l)
{
	uint64_t b = stream_bits(l->sub ? l->sub->names : NULL, l->sub ? l->sub->names + l->sub->sublen : NULL);
	return (b >> 16) & 4 ? (uint32_t)(b >> 32) : 0;
}

static bool hook_wants(uint8_t type)
{
	if (!hook || !(hook_level < 3 || hook_level == 0x10 || hook_level == 0x11)) return false;
	return enablement(type) >= enablement(hook_level);
}

static bool type_enabled(os_log_t l, uint8_t type)
{
	uint32_t m = live_mode();
	if (log_is_static_disabled(l) || (m & MODE_OFF)) return false;
	log_apply_prefs(l);
	if (hook_wants(type)) return true;
	unsigned e = l->prefs & PREF_ENABLE_MASK;
	if (e == PREF_ENABLE_OFF) return false;
	if ((type == 1 || type == 2) && (stream_mode(l) & (type == 2 ? MODE_DEBUG : MODE_INFO | MODE_DEBUG))) return true;
	firehose_activity_id_t aid;
	switch (type) {
	case 2:
		if (e >= 1 && e <= 3) return e == PREF_ENABLE_DEBUG;
		if (m & MODE_DEBUG) return true;
		aid = voucher_get_activity_id(VOUCHER_CURRENT, NULL);
		return (aid >> 57) & 1;		// the activity asks for debug
	case 1:
		if (e >= 1 && e <= 3) return e >= PREF_ENABLE_INFO;
		if (m & (MODE_INFO | MODE_DEBUG)) return true;
		aid = voucher_get_activity_id(VOUCHER_CURRENT, NULL);
		return (aid & (3ull << 56)) != 0;
	default:
		return true;
	}
}
EXPORT bool os_log_type_enabled(os_log_t l, uint8_t type) { trace_init_once(); return type_enabled(l, type); }
EXPORT bool os_log_is_enabled(os_log_t l) { return type_enabled(l, 0); }
EXPORT bool os_log_is_debug_enabled(os_log_t l) { return type_enabled(l, 2); }
EXPORT void os_log_set_enabled(os_log_t l, bool on) { (void)l; (void)on; }	// Apple's is empty too

// ---- where a call site is: the format "offset" and the program counter of a tracepoint
uint32_t string_offset(const void *dso, const char *s)
{
	size_t dsc_size = 0; uintptr_t dsc = (uintptr_t)_dyld_get_shared_cache_range(&dsc_size), p = (uintptr_t)s;
	uintptr_t base = (uintptr_t)dso >= dsc && (uintptr_t)dso < dsc + dsc_size ? dsc : (uintptr_t)dso;
	// a string outside its image (built at run time) has no offset: the top bit marks it
	struct trace_image_info ii;
	if (base != dsc && (!image_info(dso, &ii) || p < base || p >= base + 0x40000000)) return 0x80000000u;
	if (base == dsc && (p < dsc || p >= dsc + dsc_size)) return 0x80000000u;
	return (uint32_t)(p - base) & 0x7fffffffu;
}

uint64_t code_location(const void *dso, const void *addr, uint16_t *flags, uint32_t *pc, uint16_t *pc_hi)
{
	size_t dsc_size = 0; uintptr_t dsc = (uintptr_t)_dyld_get_shared_cache_range(&dsc_size);
	uint64_t off; *pc_hi = 0;
	if ((uintptr_t)dso >= dsc && (uintptr_t)dso < dsc + dsc_size) {
		off = (uintptr_t)addr - dsc;
		*flags = off >> 32 ? PC_LARGE_SHARED_CACHE | PC_LARGE_OFFSET : PC_SHARED_CACHE;
	} else if (dso && ((const struct mach_header *)dso)->filetype == MH_EXECUTE) {
		off = (uintptr_t)addr - (uintptr_t)dso; *flags = PC_MAIN_EXE;
	} else {
		off = (uintptr_t)addr; *flags = PC_ABSOLUTE;
	}
	*pc = (uint32_t)off; *pc_hi = (uint16_t)(off >> 32);
	return off;
}

// ---- in process consumers
static void to_stderr(struct emit_args *a, const char *msg)
{
	struct timeval tv; gettimeofday(&tv, NULL);
	char stack[1024]; BLOB_ON(out, stack);
	uint64_t tid = 0; pthread_threadid_np(NULL, &tid);
	struct tm tm; time_t t = tv.tv_sec; localtime_r(&t, &tm);
	char d[32]; strftime(d, sizeof d, "%Y-%m-%d %H:%M:%S", &tm);
	char z[8]; strftime(z, sizeof z, "%z", &tm);
	blob_addf(&out, "%s.%06d%s %s[%d:%llu] ", d, (int)tv.tv_usec, z, getprogname(), getpid(), (unsigned long long)tid);
	if (a->log->sub) blob_addf(&out, "[%s] ", hook_category(a->log));
	blob_adds(&out, msg);
	blob_adds(&out, "\n");
	(void)write(STDERR_FILENO, out.p, out.len);
	if (out.heap) free(out.p);
}

static void deliver(struct emit_args *a, const flat_t *f, uint64_t ftid, uint64_t stamp)
{
	os_log_hook_t h = hook_wants(a->type) ? hook : NULL;
	os_log_test_t t = test_callback;
	bool on_stderr = (g_env_flags & ENV_STDERR) != 0;
	if (!h && !t && !on_stderr) return;
	if (pthread_getspecific(in_hook)) return;	// a hook that logs
	os_log_message_s m;
	memset(&m, 0, sizeof m);
	m.trace_id = ftid;
	pthread_threadid_np(NULL, &m.thread);
	gettimeofday(&m.tv, &m.tz);
	m.mach_time = stamp;
	m.activity = voucher_get_activity_id(VOUCHER_CURRENT, NULL);
	m.flags = (g_env_flags & ENV_PRIVATE) || (a->log->prefs & PREF_PRIVATE_DATA) ? 1 : 0;
	m.format = a->fmt;
	m.buffer = (const uint8_t *)f->pub.p; m.buffer_sz = f->pub.len;
	m.privdata = (const uint8_t *)f->priv.p; m.privdata_sz = f->priv.len;
	m.subsystem = hook_subsystem(a->log); m.category = hook_category(a->log);
	Dl_info info;
	if (dladdr(a->ret, &info)) m.image_path = info.dli_fname;
	pthread_setspecific(in_hook, (void *)1);
	if (on_stderr) { char *s = os_log_copy_message_string(&m); to_stderr(a, s); free(s); }
	if (h) h(a->type, &m);
	if (t) t(a->type, &m);
	pthread_setspecific(in_hook, NULL);
}

// the caller's buffer when the message fits in it, else a copy of its own
static char *compose_result(blob_t *b, char *fixed, size_t cap)
{
	if (fixed && b->len < cap) { memcpy(fixed, b->p, b->len + 1); if (b->heap) free(b->p); return fixed; }
	return blob_detach(b, NULL);
}

// ---- the tracepoint
void log_emit(struct emit_args *a)
{
	trace_init_once();
	pthread_once(&keys_once, make_keys);
	os_log_t l = a->log ? a->log : &_os_log_default;
	a->log = l;
	bool compose = a->compose_into != NULL;
	bool enabled = a->ns == NS_SIGNPOST || type_enabled(l, a->type);
	if (!enabled && !compose) return;
	if (a->ns == NS_LOG && enabled) {
		if (a->type == 0x10) __atomic_add_fetch(&n_errors, 1, __ATOMIC_RELAXED);
		if (a->type == 0x11) __atomic_add_fetch(&n_faults, 1, __ATOMIC_RELAXED);
	}
	log_apply_prefs(l);
	bool private_on = (g_env_flags & ENV_PRIVATE) || (l->prefs & PREF_PRIVATE_DATA);
	char pubstack[512], privstack[512];
	flat_t f = { { pubstack, 0, sizeof pubstack, 0x8000, false, false, true }, { privstack, 0, sizeof privstack, 0x8000, false, false, true } };
	// in process the arguments are always read; what goes to logd keeps private data only when allowed
	fmt_flatten(&f, a->fmt, a->buf, a->len, a->err, true);
	if (compose) {
		char stack[1024]; BLOB_ON(out, stack);
		errno = a->err;
		fmt_compose(&out, a->fmt, (const uint8_t *)f.pub.p, f.pub.len, (const uint8_t *)f.priv.p, f.priv.len, NULL, 0, private_on);
		*a->compose_into = compose_result(&out, a->compose_fixed, a->compose_cap);
	}
	if (enabled) {
		uint64_t stamp = mach_continuous_time();
		uint16_t pcflags, pc_hi; uint32_t pc;
		code_location(a->dso, a->ret, &pcflags, &pc, &pc_hi);
		uint16_t flags = pcflags | (l->sub ? F_HAS_SUBSYSTEM : 0);
		uint8_t head[32]; size_t hl = 0;
#define PUT(v) do { memcpy(head + hl, &(v), sizeof(v)); hl += sizeof(v); } while (0)
		PUT(pc);
		if (pcflags & PC_LARGE_OFFSET) PUT(pc_hi);
		uint32_t fmtoff = string_offset(a->dso, a->fmt);
		if (a->ns == NS_SIGNPOST) PUT(a->spid);
		if (l->sub) PUT(l->sub->id);
		if (a->ns == NS_SIGNPOST && a->name) { uint32_t no = string_offset(a->dso, a->name); PUT(no); flags |= F_HAS_NAME; }
#undef PUT
		struct iovec iov[3]; size_t publen = hl + f.pub.len, privlen = 0;
		iov[0].iov_base = head; iov[0].iov_len = hl;
		iov[1].iov_base = f.pub.p; iov[1].iov_len = f.pub.len;
		if (private_on && f.priv.len) { iov[2].iov_base = f.priv.p; iov[2].iov_len = f.priv.len; privlen = f.priv.len; }
		uint8_t stream = a->ns == NS_SIGNPOST ? STREAM_SIGNPOST : a->type == 1 || a->type == 2 ? STREAM_DEBUG :
			a->type == 0x11 || a->type == 0x10 ? STREAM_PERSIST : STREAM_PERSIST;
		uint64_t ftid = FTID(a->ns ? a->ns : NS_LOG, a->type, flags, fmtoff);
		if (logd_possible() && g_client_type != 2 && publen + privlen < 3000)
			voucher_activity_trace_v_2(stream, ftid, stamp, iov, publen, privlen, pthread_getspecific(unreliable_key) ? 1 : 0);
		if ((a->ns == NS_LOG || !a->ns) && stream_possible()) {
			struct stream_message m = { .type = 0x400, .trace_id = ftid, .stamp = stamp, .dso = a->dso, .ret = a->ret, .format_offset = fmtoff,
				.format = a->fmt, .subsystem = hook_subsystem(l), .category = hook_category(l), .pub = f.pub.p, .publen = f.pub.len,
				.priv = privlen ? f.priv.p : NULL, .privlen = privlen, .ttl = a->type == 0x11 ? 14 : 0, .persisted = stream == STREAM_PERSIST };
			stream_send(&m);
		}
		if (a->ns == NS_LOG || !a->ns) deliver(a, &f, ftid, stamp);
		if (a->type == 0x11 && a->ns != NS_SIGNPOST && fault_callback && !(g_env_flags & ENV_NO_FAULT_REPORTS))
			fault_callback(hook_subsystem(l), hook_category(l), a->type, a->fmt, NULL, (void *)a->dso, a->ret, a->buf, a->len);
	}
	if (f.pub.heap) free(f.pub.p);
	if (f.priv.heap) free(f.priv.p);
}

#define EMIT(t, f, b, l, lg) do { struct emit_args a = { .dso = dso, .log = (lg), .type = (t), .fmt = (f), .buf = (b), .len = (l), .ret = __builtin_return_address(0), .err = errno, .ns = NS_LOG }; log_emit(&a); errno = a.err; } while (0)
EXPORT void _os_log_impl(void *dso, os_log_t log, uint8_t type, const char *fmt, uint8_t *buf, uint32_t size) { EMIT(type, fmt, buf, size, log); }
EXPORT void _os_log_debug_impl(void *dso, os_log_t log, uint8_t type, const char *fmt, uint8_t *buf, uint32_t size) { EMIT(type, fmt, buf, size, log); }
EXPORT void _os_log_error_impl(void *dso, os_log_t log, uint8_t type, const char *fmt, uint8_t *buf, uint32_t size) { EMIT(type, fmt, buf, size, log); }
EXPORT void _os_log_fault_impl(void *dso, os_log_t log, uint8_t type, const char *fmt, uint8_t *buf, uint32_t size) { EMIT(type, fmt, buf, size, log); }
EXPORT void _os_log_unreliable_impl(void *dso, os_log_t log, uint8_t type, const char *fmt, uint8_t *buf, uint32_t size)
{
	pthread_once(&keys_once, make_keys);
	void *was = pthread_getspecific(unreliable_key);
	pthread_setspecific(unreliable_key, (void *)1);
	EMIT(type, fmt, buf, size, log);
	pthread_setspecific(unreliable_key, was);
}
EXPORT void os_set_logging_unreliable_for_current_thread(bool on) { pthread_once(&keys_once, make_keys); pthread_setspecific(unreliable_key, on ? (void *)1 : NULL); }

// ---- packs: the caller fills the argument buffer, we send it later
typedef struct os_log_pack_s {
	uint64_t pack_continuous_time;
	uint64_t pack_tv_sec, pack_tv_usec;		// the timespec of the fill
	const void *dso, *pc;
	const char *format;
	uint64_t pack_reserved[2];
	int32_t pack_errno_unused_pad;
} os_log_pack_t_;
EXPORT size_t _os_log_pack_size(size_t buf_size) { return buf_size + 0x48; }
EXPORT uint8_t *_os_log_pack_fill(void *pack, size_t size, int saved_errno, const void *dso, const char *fmt)
{
	uint64_t *w = pack;
	if (size > 0xffff) CLIENT_CRASH("Absurdly large size");
	memset(pack, 0, 0x44);
	w[3] = (uintptr_t)dso;
	w[4] = (uintptr_t)__builtin_return_address(0);
	w[5] = (uintptr_t)fmt;
	uint16_t e = (uint16_t)saved_errno, n = (uint16_t)(size - 0x48);
	memcpy((uint8_t *)pack + 0x40, &e, 2);
	memcpy((uint8_t *)pack + 0x42, &n, 2);
	return (uint8_t *)pack + 0x44;
}

static void send_pack(void *pack, os_log_t log, uint8_t type, char **into, char *fixed, size_t cap)
{
	const uint64_t *w = pack;
	uint16_t e, n;
	memcpy(&e, (uint8_t *)pack + 0x40, 2); memcpy(&n, (uint8_t *)pack + 0x42, 2);
	struct emit_args a = { .dso = (void *)w[3], .log = log, .type = type, .fmt = (const char *)w[5], .buf = (uint8_t *)pack + 0x44,
		.len = n, .ret = (void *)w[4], .err = e, .ns = NS_LOG, .compose_into = into, .compose_fixed = fixed, .compose_cap = cap };
	log_emit(&a);
}
EXPORT void os_log_pack_send(void *pack, os_log_t log, uint8_t type) { send_pack(pack, log, type, NULL, NULL, 0); }
EXPORT char *os_log_pack_compose(void *pack, os_log_t log, uint8_t type, char *buf, size_t size)
{
	(void)type;
	const uint64_t *w = pack;
	uint16_t n; memcpy(&n, (uint8_t *)pack + 0x42, 2);
	uint16_t e; memcpy(&e, (uint8_t *)pack + 0x40, 2);
	log_apply_prefs(log);
	char stack[1024]; BLOB_ON(b, stack);
	int saved = errno; errno = e;
	fmt_compose(&b, (const char *)w[5], (uint8_t *)pack + 0x44, n, NULL, 0, NULL, 0, (g_env_flags & ENV_PRIVATE) || (log->prefs & PREF_PRIVATE_DATA));
	errno = saved;
	return compose_result(&b, buf && size ? buf : NULL, size);
}
EXPORT char *os_log_pack_send_and_compose(void *pack, os_log_t log, uint8_t type, char *buf, size_t size)
{
	char *out = NULL;
	send_pack(pack, log, type, &out, buf && size ? buf : NULL, size);
	return out;
}

// flags: 1 send to the log, 2 compose and return the message
EXPORT char *_os_log_send_and_compose_impl(uint32_t flags, uint64_t *ident, char *buf, size_t size, void *dso, os_log_t log, uint8_t type, const char *fmt, uint8_t *args, uint32_t len)
{
	char *out = NULL;
	if (ident) *ident = 0;
	struct emit_args a = { .dso = dso, .log = log, .type = type, .fmt = fmt, .buf = args, .len = len, .ret = __builtin_return_address(0), .err = errno, .ns = NS_LOG };
	if (flags & 2) { a.compose_into = &out; a.compose_fixed = buf && size ? buf : NULL; a.compose_cap = size; }
	if (!(flags & 1)) a.log = &_os_log_disabled;
	log_emit(&a);
	if ((flags & 2) && !out) out = strdup("");
	return out;
}

// ---- printf style entries (NSLog, syslog and CFLog end here): the message is formatted now and logged as "%{public}s"
static void emit_string(void *dso, os_log_t log, uint8_t type, const char *msg, const void *ret, bool public)
{
	uint8_t buf[12] = { public ? 2 : 2, 1, public ? 0x22 : 0x20, 8 };
	memcpy(buf + 4, &msg, 8);
	struct emit_args a = { .dso = dso, .log = log, .type = type, .fmt = public ? "%{public}s" : "%s", .buf = buf, .len = sizeof buf, .ret = ret, .err = errno, .ns = NS_LOG };
	log_emit(&a);
}
EXPORT void os_log_with_args(os_log_t log, uint8_t type, const char *fmt, va_list ap, void *ret_addr)
{
	if (!fmt || !type_enabled(log, type)) return;
	char *s = NULL;
	if (vasprintf(&s, fmt, ap) < 0) return;
	const struct mach_header *mh = dyld_image_header_containing_address(ret_addr);
	emit_string((void *)mh, log, type, s, ret_addr, strstr(fmt, "{public}") != NULL || !strchr(fmt, '%'));
	free(s);
}
EXPORT void os_log_with_args_4syslog(os_log_t log, uint8_t type, const char *fmt, va_list ap, void *ret_addr) { os_log_with_args(log, type, fmt, ap, ret_addr); }

EXPORT bool os_log_shim_enabled(void *addr)
{
	if ((live_mode() & 0x60000000) || (trace_mode() & MODE_OFF)) return false;
	if (!addr) return true;
	const struct mach_header *mh = dyld_image_header_containing_address(addr);
	return mh ? dyld_sdk_at_least(mh, 0x07e00901ffffffffull) : true;
}
EXPORT bool os_log_shim_legacy_logging_enabled(void) { trace_init_once(); return (live_mode() & 0x20000000) != 0; }
EXPORT bool os_log_shim_to_stdout(void) { trace_init_once(); return (g_env_flags & ENV_DT_MODE) && isatty(STDOUT_FILENO); }

static void shim_cfstring(void *ret, uint8_t type, void *format, va_list ap, os_log_t log)
{
	extern void *objc_getClass(const char *), *sel_registerName(const char *), *objc_msgSend(void);
	extern void *objc_autoreleasePoolPush(void); extern void objc_autoreleasePoolPop(void *);
	void *cls = objc_getClass("NSString");
	if (!cls || !format) return;
	void *pool = objc_autoreleasePoolPush();
	void *s = ((void *(*)(void *, void *))objc_msgSend)(cls, sel_registerName("alloc"));
	s = ((void *(*)(void *, void *, void *, va_list))objc_msgSend)(s, sel_registerName("initWithFormat:arguments:"), format, ap);
	const char *u = s ? ((const char *(*)(void *, void *))objc_msgSend)(s, sel_registerName("UTF8String")) : NULL;
	if (u) emit_string((void *)dyld_image_header_containing_address(ret), log, type, u, ret, false);
	if (s) ((void (*)(void *, void *))objc_msgSend)(s, sel_registerName("release"));
	objc_autoreleasePoolPop(pool);
}
EXPORT void os_log_shim_with_CFString(void *addr, os_log_t log, uint8_t type, void *format, va_list ap) { shim_cfstring(addr ? addr : __builtin_return_address(0), type, format, ap, log); }
EXPORT void os_log_shim_with_CFString_4NSLog(void *addr, os_log_t log, uint8_t type, void *format, va_list ap) { os_log_shim_with_CFString(addr, log, type, format, ap); }

// os_log_internal / os_trace(): the old entry points with a printf format
EXPORT void _os_log_internal(void *dso, os_log_t log, uint8_t type, const char *fmt, ...)
{
	va_list ap; va_start(ap, fmt);
	char *s = NULL;
	if (type_enabled(log, type) && vasprintf(&s, fmt, ap) >= 0) { emit_string(dso, log, type, s, __builtin_return_address(0), false); free(s); }
	va_end(ap);
}

static void *nscf_formatter;
EXPORT void *_os_log_set_nscf_formatter(void *f) { return __atomic_exchange_n(&nscf_formatter, f, __ATOMIC_ACQ_REL); }
EXPORT void *_os_log_get_nscf_formatter(void) { return nscf_formatter; }
