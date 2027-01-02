// SPDX-License-Identifier: BSD-2-Clause
// Live streaming (`log stream`, Console): while the stream bit of the comm page is set (diagnosticd sets it), every enabled message is also
// sent to diagnosticd through an xpc pipe as {action: 6, version: 2, entryData}.  entryData is a 0xec byte header followed by the strings
// it names (offsets from the header's end).  What is wanted comes from com.apple.diagnosticd.filter.plist.  Layouts and rules as measured
// on macOS 26.7.2 (libsystem_trace: _os_activity_stream_reflect, _os_activity_stream_entry_encode_v2, _os_log_matches_filter).
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/time.h>
#include <mach-o/dyld.h>
#include <os/lock.h>
#include "private.h"

extern void *_os_trace_read_plist_at(int, const char *);
extern const char *_os_trace_prefsdir_path(void);
extern uint32_t notify_check(int, int *);
extern uint32_t notify_register_check(const char *, int *);
extern int64_t xpc_int64_get_value(xpc_object_t);
extern uint64_t xpc_uint64_get_value(xpc_object_t);
extern size_t xpc_array_get_count(xpc_object_t);
extern xpc_object_t xpc_array_get_value(xpc_object_t, size_t);
extern bool xpc_dictionary_apply(xpc_object_t, bool (^)(const char *, xpc_object_t));
extern void xpc_dictionary_set_data(xpc_object_t, const char *, const void *, size_t);
extern const char _xpc_type_int64[], _xpc_type_uint64[], _xpc_type_array[];

static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
static xpc_object_t filter;			// the plist, NULL: none
static int token = -1, loaded;
static pthread_key_t busy;			// a message logged while one is being sent is not sent
static pthread_once_t busy_once = PTHREAD_ONCE_INIT;
static void make_busy(void) { pthread_key_create(&busy, NULL); }

bool stream_possible(void)
{
	return ((trace_commpage() | g_mode) & MODE_STREAM_LIVE) && !(g_mode & MODE_OFF) && getpid() != 1;
}

static void reload(void)		// locked
{
	int changed = 0;
	if (token == -1 && notify_register_check("com.apple.system.logging.prefschanged", &token)) token = -1;
	if (token != -1) notify_check(token, &changed);
	if (loaded && !changed) return;
	if (filter) xpc_release(filter);
	char path[PATH_MAX];
	snprintf(path, sizeof path, "%s/com.apple.diagnosticd.filter.plist", _os_trace_prefsdir_path());
	filter = access(path, R_OK) ? NULL : _os_trace_read_plist_at(AT_FDCWD, path);
	loaded = 1;
}

struct who { const char *path, *process, *subsystem, *category; char pid[16], uid[16]; };

static uint64_t number(xpc_object_t v)
{
	if (!v) return 0;
	if (xpc_get_type(v) == _xpc_type_int64) return (uint64_t)xpc_int64_get_value(v);
	return xpc_get_type(v) == _xpc_type_uint64 ? xpc_uint64_get_value(v) : 0;
}

static xpc_object_t dict_of(xpc_object_t d, const char *key)
{
	xpc_object_t v = xpc_dictionary_get_value(d, key);
	return v && xpc_get_type(v) == _xpc_type_dictionary ? v : NULL;
}

// one key of a leaf: {name: number}; bit 0 of the number asks for "contains" (without case)
static bool match_key(xpc_object_t f, const char *key, const char *s, uint64_t *bits)
{
	xpc_object_t d = dict_of(f, key);
	if (!d || !s) return false;
	__block bool hit = false;
	__block uint64_t got = 0;
	xpc_dictionary_apply(d, ^bool(const char *name, xpc_object_t value) {
		uint64_t v = number(value);
		if (v & 1 ? strcasestr(s, name) != NULL : !strcmp(s, name)) { hit = true; got |= v; }
		return true;
	});
	*bits |= got;
	return hit;
}

static bool match(xpc_object_t f, const struct who *w, uint64_t *bits)
{
	xpc_object_t exp = dict_of(f, "logicalExp");
	if (!exp) {
		bool r = match_key(f, "subsystem", w->subsystem, bits);
		r |= match_key(f, "category", w->category, bits);
		r |= match_key(f, "processImagePath", w->path, bits);
		r |= match_key(f, "process", w->process, bits);
		r |= match_key(f, "pid", w->pid, bits);
		r |= match_key(f, "uid", w->uid, bits);
		return r;
	}
	xpc_object_t subs = xpc_dictionary_get_value(exp, "subfilters");
	if (!subs || xpc_get_type(subs) != _xpc_type_array || !xpc_array_get_count(subs)) return false;
	xpc_object_t o = xpc_dictionary_get_value(exp, "operator");
	uint64_t op = o ? number(o) : 2, got = 0;
	bool any = false, all = true;
	for (size_t i = 0; i < xpc_array_get_count(subs); i++) {
		bool r = match(xpc_array_get_value(subs, i), w, &got);
		any |= r; all &= r;
		if (op == 0) { if (r) return false; *bits |= got; return true; }
	}
	bool r = op == 1 ? all : any;
	if (r) *bits |= got;
	return r;
}

// what the clients of diagnosticd ask of this message: types << 16 | mode << 32 (0: nothing known)
uint64_t stream_bits(const char *subsystem, const char *category)
{
	if (!stream_possible()) return 0;
	struct who w = { 0 };
	char path[PATH_MAX];
	uint32_t n = sizeof path;
	if (!_NSGetExecutablePath(path, &n)) {
		const char *s = strrchr(path, '/');
		w.path = path; w.process = s ? s + 1 : path;
	}
	w.subsystem = subsystem; w.category = category;
	snprintf(w.pid, sizeof w.pid, "%u", (unsigned)getpid());
	snprintf(w.uid, sizeof w.uid, "%u", (unsigned)geteuid());
	os_unfair_lock_lock(&lock);
	reload();
	uint64_t bits = 0, matched = 0;
	if (filter) {
		bits = number(xpc_dictionary_get_value(filter, "global"));
		if (match(filter, &w, &matched)) bits |= matched;
	}
	os_unfair_lock_unlock(&lock);
	return bits;
}

#define HEADER 0xec
static void put32(uint8_t *p, size_t at, uint32_t v) { memcpy(p + at, &v, 4); }
static void put64(uint8_t *p, size_t at, uint64_t v) { memcpy(p + at, &v, 8); }

// appends bytes to the area after the header and returns their offset
static uint64_t add(uint8_t *area, size_t *len, size_t cap, const void *data, size_t n)
{
	uint64_t off = *len;
	if (n > cap - *len) n = cap - *len;
	if (data && n) memcpy(area + *len, data, n);
	*len += n;
	return off;
}

void stream_send(const struct stream_message *m)
{
	if (!stream_possible()) return;
	pthread_once(&busy_once, make_busy);
	if (pthread_getspecific(busy)) return;
	pthread_setspecific(busy, (void *)1);
	uint8_t *buf = calloc(1, HEADER + 0x4000);
	if (buf) {
		uint8_t *area = buf + HEADER;
		size_t len = 0, cap = 0x4000 - 1;		// the last byte stays 0
		struct { uuid_b uuid; uint64_t uniqueid, puniqueid, r[3]; } info;
		memset(&info, 0, sizeof info);
		proc_pidinfo(getpid(), 17 /* PROC_PIDUNIQIDENTIFIERINFO */, 0, &info, sizeof info);
		char path[PATH_MAX];
		uint32_t n = sizeof path;
		if (_NSGetExecutablePath(path, &n)) path[0] = 0;
		struct trace_image_info ii;
		memset(&ii, 0, sizeof ii);
		image_info(m->dso, &ii);
		Dl_info dl;
		const char *image = dladdr(m->ret, &dl) && dl.dli_fname ? dl.dli_fname : path;
		struct timeval tv;
		struct tm tm;
		gettimeofday(&tv, NULL);
		time_t sec = tv.tv_sec;
		localtime_r(&sec, &tm);
		uint64_t tid = 0, parent = 0;
		pthread_threadid_np(NULL, &tid);
		uint64_t aid = voucher_get_activity_id(VOUCHER_CURRENT, &parent);
		if (m->activity) { parent = aid; aid = m->activity; }
		bool dynamic = m->format_offset & 0x80000000u;

		put32(buf, 0x00, m->type);
		put32(buf, 0x04, (uint32_t)getpid());
		put64(buf, 0x08, info.uniqueid);
		put32(buf, 0x10, geteuid());
		put64(buf, 0x14, add(area, &len, cap, &info.uuid, 16));
		put64(buf, 0x1c, add(area, &len, cap, path, strlen(path) + 1));
		put64(buf, 0x24, aid);
		put64(buf, 0x2c, parent);
		put64(buf, 0x34, m->trace_id);
		put64(buf, 0x3c, m->stamp);
		put64(buf, 0x44, tid);
		put64(buf, 0x4c, add(area, &len, cap, &ii.uuid, 16));
		put64(buf, 0x54, add(area, &len, cap, image, strlen(image) + 1));
		put64(buf, 0x5c, (uint64_t)tv.tv_sec);
		put32(buf, 0x64, (uint32_t)tv.tv_usec);
		put32(buf, 0x6c, (uint32_t)(tm.tm_isdst * 60 - tm.tm_gmtoff / 60));
		put32(buf, 0x70, (uint32_t)tm.tm_isdst);
		put64(buf, 0x74, (uint64_t)((uintptr_t)m->ret - (uintptr_t)m->dso));
		put64(buf, 0x7c, (m->format_offset & 0x7fffffffu) | (dynamic ? 1ull << 63 : 0));
		if (m->format) put64(buf, 0x8c, add(area, &len, cap, m->format, strlen(m->format) + 1));
		if (m->type == 0x400) {
			put64(buf, 0x94, add(area, &len, cap, m->pub, m->publen));
			put64(buf, 0x9c, m->publen);
			put64(buf, 0xa4, add(area, &len, cap, m->priv, m->privlen));
			put64(buf, 0xac, m->privlen);
			if (m->subsystem) {
				put64(buf, 0xb4, add(area, &len, cap, m->subsystem, strlen(m->subsystem) + 1));
				put64(buf, 0xbc, add(area, &len, cap, m->category, strlen(m->category) + 1));
			}
			buf[0xc8] = m->ttl;
			buf[0xc9] = m->persisted;
		}
		xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
		xpc_dictionary_set_uint64(d, "action", 6);
		xpc_dictionary_set_uint64(d, "version", 2);
		xpc_dictionary_set_data(d, "entryData", buf, HEADER + len);
		diagnosticd_pipe_send(d);
		xpc_release(d);
	}
	free(buf);
	pthread_setspecific(busy, NULL);
}
