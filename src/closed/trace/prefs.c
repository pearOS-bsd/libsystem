// SPDX-License-Identifier: BSD-2-Clause
// The logging preference plists and the two daemons' pipes.
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>
#include <os/lock.h>
#include "private.h"

extern const char *getprogname(void);
extern void *_os_trace_read_plist_at(int, const char *);

extern uint32_t notify_register_check(const char *, int *);

static const char *const pref_dirs[] = { "/System/Library/Preferences/Logging", "/System/Cryptexes/OS/System/Library/Preferences/Logging",
	"/System/Cryptexes/App/System/Library/Preferences/Logging", "/AppleInternal/Library/Preferences/Logging", "/Library/Preferences/Logging" };

static int level_word(xpc_object_t v)
{
	if (!v || xpc_get_type(v) != _xpc_type_string) return 0;
	const char *s = xpc_string_get_string_ptr(v);
	if (!strcasecmp(s, "Off") || !strcasecmp(s, "None")) return PREF_ENABLE_OFF;
	if (!strcasecmp(s, "Default")) return PREF_ENABLE_DEFAULT;
	if (!strcasecmp(s, "Info")) return PREF_ENABLE_INFO;
	if (!strcasecmp(s, "Debug")) return PREF_ENABLE_DEBUG;
	return 0;
}

static xpc_object_t dict_in(xpc_object_t d, const char *key)
{
	xpc_object_t v = d ? xpc_dictionary_get_value(d, key) : NULL;
	return v && xpc_get_type(v) == _xpc_type_dictionary ? v : NULL;
}

static void apply(xpc_object_t cat, struct log_prefs *p)
{
	if (!cat) return;
	xpc_object_t level = dict_in(cat, "Level");
	int v;
	if (level) {
		if ((v = level_word(xpc_dictionary_get_value(level, "Enable")))) p->level = v;
		if ((v = level_word(xpc_dictionary_get_value(level, "Persist")))) p->persist = v;
	}
	xpc_object_t b = xpc_dictionary_get_value(cat, "Enable-Private-Data");
	if (b && xpc_get_type(b) == _xpc_type_bool) p->privacy = xpc_bool_get_value(b);
	xpc_object_t s = xpc_dictionary_get_value(cat, "Default-Privacy-Setting");
	if (s && xpc_get_type(s) == _xpc_type_string) p->privacy = !strcasecmp(xpc_string_get_string_ptr(s), "Public");
	s = xpc_dictionary_get_value(cat, "Signpost-Scope");
	if (s && xpc_get_type(s) == _xpc_type_string) p->signpost = !strcasecmp(xpc_string_get_string_ptr(s), "Thread") ? 1 : !strcasecmp(xpc_string_get_string_ptr(s), "Process") ? 2 : 0;
}

static void apply_file(const char *kind, const char *name, const char *category, struct log_prefs *p)
{
	if (!name || !*name || strchr(name, '/')) return;
	for (unsigned i = 0; i < sizeof pref_dirs / sizeof *pref_dirs; i++) {
		char path[PATH_MAX];
		snprintf(path, sizeof path, "%s/%s/%s.plist", pref_dirs[i], kind, name);
		if (access(path, R_OK)) continue;
		xpc_object_t d = _os_trace_read_plist_at(AT_FDCWD, path);
		if (!d) continue;
		apply(dict_in(d, "DEFAULT-OPTIONS"), p);
		if (category) apply(dict_in(d, category), p);
		xpc_release(d);
	}
}

void prefs_for(const char *subsystem, const char *category, struct log_prefs *p)
{
	memset(p, 0, sizeof *p);
	apply_file("Processes", getprogname(), NULL, p);
	if (subsystem) apply_file("Subsystems", subsystem, category, p);
}

EXPORT void _os_log_preferences_merge(xpc_object_t, xpc_object_t, const char *);
static int notify_tok = -1;
void prefs_load(void)
{
	if (notify_tok == -1 && notify_register_check("com.apple.system.logging.prefschanged", &notify_tok)) notify_tok = -1;
}

// ---- pipes
static os_unfair_lock pipe_lock = OS_UNFAIR_LOCK_INIT;
static xpc_object_t logd_pipe, diagnosticd_pipe;

// one way message to logd's events port; a second try with a new pipe after a restart (EPIPE)
xpc_object_t logd_pipe_send(xpc_object_t msg)
{
	if (!logd_possible()) return NULL;
	os_unfair_lock_lock(&pipe_lock);
	for (int i = 0; i < 2; i++) {
		if (!logd_pipe) logd_pipe = xpc_pipe_create("com.apple.logd.events", 6);
		if (!logd_pipe || xpc_pipe_simpleroutine(logd_pipe, msg) != 32 /* EPIPE */) break;
		xpc_release(logd_pipe); logd_pipe = NULL;
	}
	os_unfair_lock_unlock(&pipe_lock);
	return NULL;
}

// one entry to diagnosticd (live streaming); a second try with a new pipe after its restart
void diagnosticd_pipe_send(xpc_object_t msg)
{
	os_unfair_lock_lock(&pipe_lock);
	for (int i = 0; i < 2; i++) {
		if (!diagnosticd_pipe) diagnosticd_pipe = xpc_pipe_create("com.apple.diagnosticd", 2);
		if (!diagnosticd_pipe || xpc_pipe_simpleroutine(diagnosticd_pipe, msg) != 32 /* EPIPE */) break;
		xpc_release(diagnosticd_pipe); diagnosticd_pipe = NULL;
	}
	os_unfair_lock_unlock(&pipe_lock);
}

void pipes_fork_child(void) { pipe_lock = OS_UNFAIR_LOCK_INIT; logd_pipe = diagnosticd_pipe = NULL; notify_tok = -1; }

// ---- the preference SPI (logd and the log tool use it): merged dictionaries of a subsystem's files
typedef bool (^dict_applier)(const char *, xpc_object_t);
extern bool xpc_dictionary_apply(xpc_object_t, dict_applier);
extern xpc_object_t xpc_copy(xpc_object_t);
extern int64_t xpc_int64_get_value(xpc_object_t);
extern const char _xpc_type_int64[];

static void override(xpc_object_t dst, xpc_object_t src)
{
	xpc_dictionary_apply(src, ^bool(const char *k, xpc_object_t v) {
		xpc_object_t old = xpc_dictionary_get_value(dst, k);
		if (old && xpc_get_type(old) == _xpc_type_dictionary) { if (xpc_get_type(v) == _xpc_type_dictionary) override(old, v); return true; }
		if (old && xpc_get_type(v) == _xpc_type_string && !strcasecmp(xpc_string_get_string_ptr(v), "inherit")) return true;
		xpc_dictionary_set_value(dst, k, v);
		return true;
	});
}
static void merge_category(xpc_object_t dst, xpc_object_t src, const char *category)
{
	xpc_object_t s = dict_in(src, category), d = dict_in(dst, category);
	if (!s) return;
	if (!d) xpc_dictionary_set_value(dst, category, s);
	else override(d, s);
}
EXPORT void _os_log_preferences_merge(xpc_object_t dst, xpc_object_t src, const char *category)
{
	if (!category) { xpc_dictionary_apply(src, ^bool(const char *k, xpc_object_t v) { (void)v; merge_category(dst, src, k); return true; }); return; }
	merge_category(dst, src, "DEFAULT-OPTIONS");
	merge_category(dst, src, category);
}

static xpc_object_t load(const char *subsystem, const char *category, int first, int last)
{
	static const int order[] = { 0, 1, 2, 3, 4 };	// system, cryptexes, internal, /Library: later ones override
	xpc_object_t res = NULL;
	if (!subsystem || strchr(subsystem, '/')) return NULL;
	for (int i = first; i <= last; i++) {
		char path[PATH_MAX];
		snprintf(path, sizeof path, "%s/Subsystems/%s.plist", pref_dirs[order[i]], subsystem);
		if (access(path, R_OK)) continue;
		xpc_object_t d = _os_trace_read_plist_at(AT_FDCWD, path);
		if (!d) continue;
		if (!res) res = d;
		else { _os_log_preferences_merge(res, d, category); xpc_release(d); }
	}
	return res;
}
EXPORT xpc_object_t _os_log_preferences_load(const char *subsystem, const char *category) { return load(subsystem, category, 0, 4); }
EXPORT xpc_object_t _os_log_preferences_load_sysprefs(const char *subsystem, const char *category) { return load(subsystem, category, 0, 3); }

static uint8_t option(xpc_object_t d, const char *key) { return d ? (uint8_t)level_word(xpc_dictionary_get_value(d, key)) : 0; }
static uint8_t ttl(xpc_object_t a, xpc_object_t b, const char *key)
{
	xpc_object_t v = a ? xpc_dictionary_get_value(a, key) : NULL;
	if (!v && b) v = xpc_dictionary_get_value(b, key);
	return v && xpc_get_type(v) == _xpc_type_int64 ? (uint8_t)xpc_int64_get_value(v) : 0;
}
// out: the three time-to-live bytes, enable, persist, install log level
EXPORT void _os_log_preferences_compute(xpc_object_t dict, const char *category, uint8_t *out)
{
	xpc_object_t all = dict_in(dict, "DEFAULT-OPTIONS"), cat = category ? dict_in(dict, category) : NULL;
	xpc_object_t al = dict_in(all, "Level"), cl = dict_in(cat, "Level"), at = dict_in(all, "TTL"), ct = dict_in(cat, "TTL");
	memset(out, 0, 8);
	out[0] = ttl(ct, at, "Default"); out[1] = ttl(ct, at, "Info"); out[2] = ttl(ct, at, "Debug");
	out[3] = option(cl, "Enable") ? option(cl, "Enable") : option(al, "Enable");
	out[4] = option(cl, "Persist") ? option(cl, "Persist") : option(al, "Persist");
	out[5] = option(cat, "Install-Log-Persist-Level") ? option(cat, "Install-Log-Persist-Level") : option(all, "Install-Log-Persist-Level");
}
// the binary cache of all preferences is logd's; without logd there is none
extern void *voucher_activity_get_logging_preferences(size_t *);
EXPORT void *_os_log_preferences_copy_cache(size_t *size)
{
	*size = 0;
	if (!logd_possible()) return NULL;
	size_t n = 0;
	uint32_t *p = voucher_activity_get_logging_preferences(&n);
	void *copy = NULL;
	if (p && n >= 4 && *p == 6 && (copy = malloc(n))) { memcpy(copy, p, n); *size = n; }
	if (p) mach_vm_deallocate(mach_task_self(), (mach_vm_address_t)p, n);
	return copy;
}
