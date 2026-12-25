// SPDX-License-Identifier: BSD-2-Clause
// Process mode, preference files, subsystem registry and the hooks libdispatch's voucher code calls (logd port,
// metadata buffer, debug channel).  Preferences: <dir>/Logging/Subsystems/<subsystem>.plist and
// <dir>/Logging/Processes/<process>.plist, dictionaries category -> { Level = { Enable, Persist }, ... }, DEFAULT-OPTIONS for all.
#include <crt_externs.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <dispatch/dispatch.h>
#include <os/lock.h>
#include "trace.h"
#include "private.h"

static const char *s_crash;
void crash_message(const char *m) { s_crash = m; fprintf(stderr, "%s\n", m); }

uint32_t g_mode;			// this process's own part
uint32_t g_env_flags;			// ENV_*
static uint32_t g_generation = 1;
static mach_port_t g_logd_port, g_control_port;
uint8_t g_client_type;
static void *g_metadata;

uint32_t trace_commpage(void)
{
#ifdef __x86_64__
	return *(volatile uint32_t *)0x7fffffe00048ull;
#else
	return 0;
#endif
}
uint32_t trace_mode(void) { trace_init_once(); return g_mode; }
uint32_t prefs_generation(void) { return __atomic_load_n(&g_generation, __ATOMIC_RELAXED); }

static void env_init(void)
{
	const char *m = getenv("OS_ACTIVITY_MODE"), *e;
	if (m) {
		if (!strcasecmp(m, "info")) g_mode |= MODE_INFO;
		else if (!strcasecmp(m, "debug")) g_mode |= MODE_INFO | MODE_DEBUG;
		else if (!strcasecmp(m, "off") || !strcasecmp(m, "disable")) g_mode |= MODE_OFF;
		else if (!strcasecmp(m, "stream")) fputs("use OS_ACTIVITY_STREAM for configuring streaming.\n", stderr);
	}
	if ((e = getenv("OS_ACTIVITY_STREAM")) && !strcasecmp(e, "live")) g_mode |= MODE_STREAM_LIVE;
	if (getenv("ACTIVITY_LOG_STDERR") || getenv("CFLOG_FORCE_STDERR")) g_env_flags |= ENV_STDERR;
	if (getenv("OS_ACTIVITY_DT_MODE")) g_env_flags |= ENV_STDERR | ENV_DT_MODE;
	if (getenv("OS_ACTIVITY_TOOLS_PRIVACY")) g_env_flags |= ENV_PRIVATE;
	if ((e = getenv("OS_LOG_FAULT_REPORTS"))) g_env_flags |= !strcasecmp(e, "off") ? ENV_NO_FAULT_REPORTS : 0;
}

// ---- logd
bool logd_possible(void) { return !(g_mode & MODE_OFF) && !(trace_commpage() & MODE_OFF); }

static mach_port_t get_logd_port(void)
{
	if (!logd_possible() || g_client_type == 2) return MACH_PORT_NULL;
	if (!g_logd_port && bootstrap_look_up2(bootstrap_port, "com.apple.logd", &g_logd_port, 0, 8 /* BOOTSTRAP_PRIVILEGED_SERVER */)) g_logd_port = MACH_PORT_NULL;
	return g_logd_port;
}

// the 0x800 bytes of metadata logd keeps per process: path length, unique id, shared cache uuid, executable path
static void metadata_init(void *buf, size_t size)
{
	if (size != 0x800) return;
	g_metadata = buf;
	uint8_t *p = buf;
	struct { uuid_b uuid; uint64_t uniqueid, puniqueid, r[3]; } info;
	if (proc_pidinfo(getpid(), 17 /* PROC_PIDUNIQIDENTIFIERINFO */, 0, &info, sizeof info) == sizeof info) memcpy(p + 8, &info.uuid, 16);
	_dyld_get_shared_cache_uuid(p + 0x18);
	p[0x28] = 0;
	const char *r = getenv("OSLogRateLimit");
	if (r) { int16_t v = (int16_t)atoi(r); memcpy(p + 6, &v, 2); p[0x28] = 1; }
	char path[1024]; uint32_t n = sizeof path;
	if (_NSGetExecutablePath(path, &n)) path[0] = 0;
	strlcpy((char *)p + 0x29, path, 0x400);
	uint16_t l = (uint16_t)((strlen((char *)p + 0x29) & ~1ul) + 2);
	memcpy(p + 4, &l, 2); memcpy(p + 2, &l, 2);
}

// what a restarted logd needs again: images outside the shared cache and the registered subsystems
static kern_return_t get_reconnect_info(mach_vm_address_t *addr, mach_vm_size_t *size)
{
	char stack[1024];
	blob_t b = { stack, 0, sizeof stack, 0x100000, false, false, true };
	size_t dsc_size = 0; uintptr_t dsc = (uintptr_t)_dyld_get_shared_cache_range(&dsc_size);
	uint64_t zero = 0;
	for (uint32_t i = 0; i < _dyld_image_count(); i++) {
		const struct mach_header *mh = _dyld_get_image_header(i);
		const char *name = _dyld_get_image_name(i);
		if (!mh || !name || ((uintptr_t)mh >= dsc && (uintptr_t)mh < dsc + dsc_size) || mh->filetype == MH_DYLINKER) continue;
		struct { uint64_t load, size; uuid_b uuid; } r;
		struct trace_image_info ii;
		if (!image_info(mh, &ii)) continue;
		r.load = (uintptr_t)mh; r.size = ii.text_size; r.uuid = ii.uuid;
		uint32_t h[2] = { 3, (uint32_t)strlen(name) + 0x21 };
		blob_add(&b, h, 8); blob_add(&b, &r, sizeof r); blob_add(&b, name, strlen(name) + 1);
		if (h[1] & 7) blob_add(&b, &zero, 8 - (h[1] & 7));
	}
	log_foreach_subsystem(&b);
	*size = (b.len + vm_page_size - 1) & ~(mach_vm_size_t)(vm_page_size - 1);
	*addr = 0;
	kern_return_t kr = KERN_SUCCESS;
	if (*size && !(kr = mach_vm_allocate(mach_task_self(), addr, *size, VM_FLAGS_ANYWHERE))) memcpy((void *)*addr, b.p, b.len);
	if (b.heap) free(b.p);
	return kr;
}

// ---- debug control port: message 50000 carries a new mode for this process (os_trace_set_mode_for_pid)
static void debug_channel_handler(void *context, unsigned long reason, void *msg, int err)
{
	(void)context; (void)err;
	if (reason != 2 /* DISPATCH_MACH_MESSAGE_RECEIVED */ || !msg) return;
	mach_msg_header_t *h = dispatch_mach_msg_get_msg(msg, NULL);
	if (h->msgh_id == 50000 && h->msgh_size >= 0x2c) {
		uint32_t mode; memcpy(&mode, (uint8_t *)h + 0x20, 4);
		os_trace_set_mode_internal(mode);
		__atomic_add_fetch(&g_generation, 1, __ATOMIC_RELAXED);
	}
}

static const struct {
	long version;
	mach_port_t (*get_logd_port)(void);
	void (*debug_channel_handler)(void *, unsigned long, void *, int);
	kern_return_t (*get_reconnect_info)(mach_vm_address_t *, mach_vm_size_t *);
	void (*metadata_init)(void *, size_t);
} hooks = { 4, get_logd_port, debug_channel_handler, get_reconnect_info, metadata_init };

static dispatch_once_t init_once;
static void init_slow(void *x) { (void)x; env_init(); prefs_load(); }
void trace_init_once(void) { dispatch_once_f(&init_once, NULL, init_slow); }
void prefs_changed(void) { __atomic_add_fetch(&g_generation, 1, __ATOMIC_RELAXED); prefs_load(); }

// libSystem's initializer
EXPORT void _libtrace_init(void)
{
	if (getpid() == 1) os_trace_commpage_setup();
	const char *t = getenv("OSLogClientType");
	if (t) { char *e; long v = strtol(t, &e, 10); if (e != t && v >= 0 && v < 3) g_client_type = (uint8_t)v; }
	mach_port_options_t o = { .flags = MPO_QLIMIT | MPO_INSERT_SEND_RIGHT | MPO_CONTEXT_AS_GUARD, .mpl = { 16 } };
	if (mach_port_construct(mach_task_self(), &o, 0x71b75ace, &g_control_port) || task_set_special_port(mach_task_self(), 10 /* TASK_DEBUG_CONTROL_PORT */, g_control_port))
		g_control_port = MACH_PORT_NULL;
	if (g_client_type != 2) voucher_activity_initialize_4libtrace(&hooks);
}

EXPORT void _libtrace_fork_child(void)
{
	g_logd_port = MACH_PORT_NULL; g_control_port = MACH_PORT_NULL; g_metadata = NULL;
	pipes_fork_child();
}

EXPORT void os_log_set_client_type(uint8_t type)
{
	if (pthread_is_threaded_np() || init_once) CLIENT_CRASH("os_log_set_client_type() called too late");
	g_client_type = type;
}
