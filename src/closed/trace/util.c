// SPDX-License-Identifier: BSD-2-Clause
// The _os_trace_* helpers other system libraries and tools use: files, memory, times, images, fmt utilities, process modes, AMFI.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ctype.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/xattr.h>
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <libkern/OSByteOrder.h>
#include "private.h"

extern int __sandbox_ms(const char *, int, void *);
extern int _simple_asl_log(int, const char *, const char *);
extern void *os_fault_with_payload(void);

// memory: never fails, waits when the system is short
static void shortage(void) { sleep(1); }
EXPORT void _os_trace_temporary_resource_shortage(void) { shortage(); }
EXPORT void *_os_trace_malloc_typed(size_t n, uint64_t id) { (void)id; void *p; while (!(p = malloc(n)) && n) shortage(); return p; }
EXPORT void *_os_trace_calloc_typed(size_t c, size_t n, uint64_t id) { (void)id; void *p; while (!(p = calloc(c, n)) && c && n) shortage(); return p; }
EXPORT void *_os_trace_zalloc_typed(size_t n, uint64_t id) { return _os_trace_calloc_typed(1, n, id); }
EXPORT void *_os_trace_realloc_typed(void *o, size_t n, uint64_t id) { (void)id; void *p; while (!(p = realloc(o, n)) && n) shortage(); return p; }
EXPORT void *_os_trace_memdup(const void *s, size_t n) { void *p = _os_trace_malloc_typed(n, 0); return memcpy(p, s, n); }
EXPORT char *_os_trace_strdup(const char *s) { return _os_trace_memdup(s, strlen(s) + 1); }

// writes: all of it or -1, and what was written of a regular file is cut off again
static void undo_write(int fd, ssize_t done)
{
	int e = errno;
	off_t at = done ? lseek(fd, 0, SEEK_CUR) : -1;
	if (at >= done && !ftruncate(fd, at - done)) lseek(fd, at - done, SEEK_SET);
	errno = e;
}
EXPORT ssize_t _os_trace_write(int fd, const void *p, size_t n)
{
	size_t done = 0;
	while (n) {
		ssize_t r = write(fd, (const char *)p + done, n);
		if (r < 0) { if (errno == EINTR) continue; undo_write(fd, (ssize_t)done); return -1; }
		done += (size_t)r; n -= (size_t)r;
	}
	return (ssize_t)done;
}
EXPORT ssize_t _os_trace_writev(int fd, const struct iovec *iov, int cnt)
{
	ssize_t done = 0;
	for (int i = 0; i < cnt; i++) {
		ssize_t r = _os_trace_write(fd, iov[i].iov_base, iov[i].iov_len);
		if (r < 0) { undo_write(fd, done); return -1; }
		done += r;
	}
	return done;
}

static int close_checked(int fd)
{
	if (close(fd) == -1 && errno == EBADF) CLIENT_CRASH("don't close random fds");
	return 0;
}
EXPORT void *_os_trace_mmap(int fd, off_t *size)
{
	off_t n = lseek(fd, 0, SEEK_END);
	void *p = NULL;
	if (n > 0) { p = mmap(NULL, (size_t)n, PROT_READ, MAP_PRIVATE | 0x2000 /* MAP_RESILIENT_CODESIGN */, fd, 0); if (p == MAP_FAILED) p = NULL; }
	else if (n == 0) errno = ERANGE;
	*size = p ? n : 0;
	return p;
}
EXPORT void *_os_trace_mmap_at(int dfd, const char *path, int flags, off_t *size)
{
	int fd = openat(dfd, path, flags | O_CLOEXEC | 4 /* O_NONBLOCK */);
	if (fd < 0) { *size = 0; return NULL; }
	void *p = _os_trace_mmap(fd, size);
	int e = errno; close_checked(fd); errno = e;
	return p;
}
EXPORT void *_os_trace_mmap_offset(int fd, size_t n, off_t off)
{
	void *p = mmap(NULL, n, PROT_READ, MAP_PRIVATE | 0x2000, fd, off);
	return p == MAP_FAILED ? NULL : p;
}
EXPORT ssize_t _os_trace_getxattr_at(int dfd, const char *path, int flags, const char *name, void *val, size_t n)
{
	int fd = openat(dfd, path, flags | O_CLOEXEC | 4);
	if (fd < 0) return -1;
	ssize_t r = fgetxattr(fd, name, val, n, 0, 0);
	int e = errno; close_checked(fd); errno = e;
	return r;
}
EXPORT void *_os_trace_read_file_at(int dfd, const char *path, off_t max, off_t *size)
{
	int e = 0; void *p = NULL;
	int fd = openat(dfd, path, O_CLOEXEC | 4 | 0x100 /* O_NOFOLLOW */);
	if (fd < 0) { *size = 0; return NULL; }
	off_t n = lseek(fd, 0, SEEK_END);
	if (n < 0) e = errno;
	else if (n > max) e = ERANGE;
	else {
		p = _os_trace_malloc_typed((size_t)n, 0);
		for (off_t at = 0; at < n; ) {
			ssize_t r = pread(fd, (char *)p + at, (size_t)(n - at), at);
			if (r < 0 && errno == EINTR) continue;
			if (r <= 0) { e = r ? errno : ESTALE; free(p); p = NULL; break; }
			at += r;
		}
	}
	close_checked(fd);
	*size = p ? n : 0;
	if (!p) errno = e;
	return p;
}
EXPORT void *_os_trace_read_plist_at(int dfd, const char *path)
{
	off_t n;
	void *p = _os_trace_read_file_at(dfd, path, 0x10000, &n);
	if (!p) return NULL;
	xpc_object_t x = xpc_create_from_plist(p, (size_t)n);
	free(p);
	if (x && xpc_get_type(x) != _xpc_type_dictionary) { xpc_release(x); x = NULL; }
	return x;
}

EXPORT void _os_trace_scandir_free_namelist(int n, struct dirent **list)
{
	for (int i = 0; i < n; i++) free(list[i]);
	free(list);
}
static __thread int (^sort_block)(const struct dirent **, const struct dirent **);
static int sort_tramp(const void *a, const void *b) { return sort_block((const struct dirent **)a, (const struct dirent **)b); }
EXPORT int _os_trace_fdscandir_b(int dfd, struct dirent ***out, int (^filter)(const struct dirent *), int (^compar)(const struct dirent **, const struct dirent **))
{
	int fd = dup(dfd);
	*out = NULL;
	if (fd < 0) return -1;
	lseek(fd, 0, SEEK_SET);
	DIR *d = fdopendir(fd);
	if (!d) { int e = errno; close_checked(fd); errno = e; return -1; }
	rewinddir(d);
	struct dirent **list = NULL; size_t n = 0, cap = 0; struct dirent *e;
	while ((e = readdir(d))) {
		if (filter && !filter(e)) continue;
		if (n == cap) { cap = cap ? cap * 2 : 32; list = _os_trace_realloc_typed(list, cap * sizeof *list, 0); }
		size_t sz = (size_t)e->d_namlen + 0x16;
		list[n] = _os_trace_malloc_typed(sz, 0);
		memcpy(list[n++], e, sz);
	}
	closedir(d);
	if (compar && n) { sort_block = compar; qsort(list, n, sizeof *list, sort_tramp); }
	*out = list;
	return (int)n;
}

// times: mach continuous time, nanoseconds of wall clock, zone
EXPORT void _os_trace_get_times_now(uint64_t *mach, uint64_t *wall, struct timezone *tz)
{
	struct timeval tv;
	gettimeofday(&tv, NULL);
	*mach = mach_continuous_time();
	if (wall) *wall = (uint64_t)tv.tv_sec * 1000000000ull + (uint64_t)tv.tv_usec * 1000;
	if (tz) {
		struct tm tm; time_t t = tv.tv_sec; localtime_r(&t, &tm);
		tz->tz_dsttime = tm.tm_isdst;
		tz->tz_minuteswest = tm.tm_isdst * 60 - (int)(tm.tm_gmtoff / 60);
	}
}

EXPORT void _os_trace_log_simple(const char *fmt, ...)
{
	va_list ap; va_start(ap, fmt);
	char *s = NULL;
	if (vasprintf(&s, fmt, ap) < 0) s = NULL;
	va_end(ap);
	_simple_asl_log(5 /* notice */, "com.apple.trace", s ? s : "");
	free(s);
}

// ---- images
bool image_info(const void *mh_, struct trace_image_info *ii)
{
	const struct mach_header *mh = mh_;
	memset(ii, 0, sizeof *ii);
	if (!mh || (mh->magic != MH_MAGIC_64 && mh->magic != MH_MAGIC)) return false;
	const struct load_command *lc = (const void *)((const char *)mh + (mh->magic == MH_MAGIC_64 ? sizeof(struct mach_header_64) : sizeof *mh));
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const char *)lc + lc->cmdsize)) {
		if (lc->cmd == LC_UUID) memcpy(&ii->uuid, ((const struct uuid_command *)lc)->uuid, 16);
		else if (lc->cmd == LC_SEGMENT_64 && !strncmp(((const struct segment_command_64 *)lc)->segname, "__TEXT", 16)) ii->text_size = ((const struct segment_command_64 *)lc)->vmsize;
		else if (lc->cmd == LC_SEGMENT && !strncmp(((const struct segment_command *)lc)->segname, "__TEXT", 16)) ii->text_size = ((const struct segment_command *)lc)->vmsize;
	}
	ii->load = (uintptr_t)mh;
	return true;
}
EXPORT bool _os_trace_get_image_info(const void *mh, const void *slide, uuid_b *uuid, void *extra, uint32_t flags)
{
	struct trace_image_info ii;
	(void)slide; (void)flags;
	if (extra) memset(extra, 0, 0x50);
	if (!image_info(mh, &ii)) return false;
	if (uuid) *uuid = ii.uuid;
	return ii.text_size != 0;
}

// calls back for every slice of a (fat) Mach-O in memory
EXPORT bool _os_trace_macho_for_each_slice(const void *p, size_t n, bool (^cb)(const struct mach_header *, size_t))
{
	const struct fat_header *f = p;
	if (n < sizeof(struct mach_header)) return false;
	uint32_t magic = *(const uint32_t *)p;
	if (magic == MH_MAGIC || magic == MH_MAGIC_64) return cb(p, n);
	if (magic != FAT_CIGAM && magic != FAT_CIGAM_64) return false;
	bool wide = magic == FAT_CIGAM_64;
	uint32_t na = OSSwapBigToHostInt32(f->nfat_arch);
	size_t es = wide ? sizeof(struct fat_arch_64) : sizeof(struct fat_arch);
	if (na > (n - sizeof *f) / es) return false;
	for (uint32_t i = 0; i < na; i++) {
		const char *a = (const char *)(f + 1) + i * es;
		uint64_t off = wide ? OSSwapBigToHostInt64(((const struct fat_arch_64 *)a)->offset) : OSSwapBigToHostInt32(((const struct fat_arch *)a)->offset);
		uint64_t len = wide ? OSSwapBigToHostInt64(((const struct fat_arch_64 *)a)->size) : OSSwapBigToHostInt32(((const struct fat_arch *)a)->size);
		if (off > n || len > n - off || len < sizeof(struct mach_header)) return false;
		if (!cb((const void *)((const char *)p + off), (size_t)len)) return false;
	}
	return true;
}

// ---- where preferences live
EXPORT const char *_os_trace_sysprefsdir_path(void) { return "/System/Library/Preferences/Logging"; }
EXPORT const char *_os_trace_os_cryptex_sysprefsdir_path(void) { return "/System/Cryptexes/OS/System/Library/Preferences/Logging"; }
EXPORT const char *_os_trace_app_cryptex_sysprefsdir_path(void) { return "/System/Cryptexes/App/System/Library/Preferences/Logging"; }
EXPORT const char *_os_trace_intprefsdir_path(void) { return "/AppleInternal/Library/Preferences/Logging"; }
EXPORT const char *_os_trace_prefsdir_path(void) { return "/Library/Preferences/Logging"; }

EXPORT const char *_os_trace_get_boot_uuid(void)
{
	static char uuid[0x25];
	static dispatch_once_t once;
	dispatch_once(&once, ^{ size_t n = sizeof uuid; sysctlbyname("kern.bootsessionuuid", uuid, &n, NULL, 0); });
	return uuid;
}
EXPORT bool _os_trace_is_development_build(void) { uint32_t c = trace_commpage(); return !(c & 0x80000000u) && (c & 0x10000000u); }
EXPORT bool _os_trace_basesystem_storage_available(void)
{
	struct stat st;
	return !stat("/private/var/db/.com.apple.logd.basesystem_storage", &st);
}
EXPORT bool _os_trace_atm_diagnostic_config(uint32_t *out)
{
	char args[1024]; size_t n = sizeof args;
	if (sysctlbyname("kern.bootargs", args, &n, NULL, 0)) return false;
	const char *s = strcasestr(args, "atm_diagnostic_config=");
	if (!s) return false;
	char *e; unsigned long v = strtoul(s + 22, &e, 16);
	if (e && *e && !isspace((unsigned char)*e)) return false;
	*out = (uint32_t)v;
	return true;
}
extern kern_return_t host_set_atm_diagnostic_flag(mach_port_t, uint32_t);
EXPORT kern_return_t _os_trace_set_diagnostic_flags(uint32_t flags)
{
	mach_port_t h = mach_host_self();
	kern_return_t kr = host_set_atm_diagnostic_flag(h, flags);
	mach_port_deallocate(mach_task_self(), h);
	return kr;
}

// ---- process modes
void os_trace_set_mode_internal(uint32_t m)
{
	if (!(g_mode & MODE_OFF) && !(trace_commpage() & MODE_OFF)) g_mode = m & 0xffffff;
}
EXPORT void os_trace_set_mode(uint32_t m) { os_trace_set_mode_internal(m); }
EXPORT uint32_t os_trace_get_mode(void) { return trace_mode(); }
extern int debug_control_port_for_pid(mach_port_t, int, mach_port_t *);
EXPORT bool _os_trace_set_mode_for_pid(pid_t pid, uint32_t mode)
{
	mach_port_t p = MACH_PORT_NULL;
	if (debug_control_port_for_pid(mach_task_self(), pid, &p) || !p) return false;
	struct { mach_msg_header_t h; NDR_record_t ndr; uint32_t mode; } m;
	memset(&m, 0, sizeof m);
	m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0); m.h.msgh_size = sizeof m; m.h.msgh_remote_port = p; m.h.msgh_id = 50000;
	m.ndr = NDR_record; m.mode = mode;
	bool ok = mach_msg(&m.h, MACH_SEND_MSG, sizeof m, 0, 0, 0, 0) == 0;
	mach_port_deallocate(mach_task_self(), p);
	return ok;
}
// Apple's ignores the answer and returns 0 as well
EXPORT uint32_t _os_trace_get_mode_for_pid(pid_t pid)
{
	mach_port_t p = MACH_PORT_NULL;
	if (!debug_control_port_for_pid(mach_task_self(), pid, &p) && p) mach_port_deallocate(mach_task_self(), p);
	return 0;
}

// the os_trace() type of a log type
EXPORT uint8_t os_trace_get_type(const uint8_t *msg)
{
	switch (msg[1]) { case 0: return 1; case 1: return 4; case 2: return 2; case 0x10: return 0x41; case 0x11: return 0xc1; }
	return 0;
}
static bool mode_match(uint32_t bits)
{
	if ((trace_mode() & bits) || (trace_commpage() & bits)) return true;
	return (bits & 0xff) && (bits & (uint32_t)(voucher_get_activity_id(VOUCHER_CURRENT, NULL) >> 56));
}
EXPORT bool os_trace_info_enabled(void) { return mode_match(MODE_INFO | MODE_DEBUG); }
EXPORT bool os_trace_debug_enabled(void) { return mode_match(MODE_DEBUG); }
EXPORT bool _os_trace_mode_match_4tests(uint32_t bits) { return mode_match(bits); }
EXPORT uint64_t _os_trace_prefs_latest_version_4tests(void) { return prefs_generation(); }
EXPORT void _os_trace_lazy_init_completed_4libxpc(void) { trace_init_once(); }
EXPORT void _os_trace_lazy_init_completed_4swift(void) { trace_init_once(); }
EXPORT void _os_trace_update_with_datavolume_4launchd(void) { prefs_changed(); }

// the commpage word launchd writes at boot (the system-wide part of the mode)
EXPORT uint32_t _os_trace_commpage_compute(uint32_t flags)
{
	uint32_t m = 0, atm;
	if (_os_trace_atm_diagnostic_config(&atm)) m |= atm & (MODE_INFO | MODE_DEBUG | MODE_OFF);
	return m | flags;
}
void os_trace_commpage_setup(void) { }		// writing the commpage is the kernel's part (mach call of PID 1)

// ---- AMFI questions, asked through the MAC syscall
EXPORT int amfi_check_dyld_policy_self(uint64_t in, uint64_t *out)
{
	if (!out) return EINVAL;
	struct { uint64_t in; uint64_t *out; } a = { in, out };
	*out = 0;
	return __sandbox_ms("AMFI", 0x5a, &a) ? errno : 0;
}
EXPORT int amfi_check_dyld_policy_for_pid(pid_t pid, uint64_t in, uint64_t *out)
{
	if (!out) return EINVAL;
	struct { uint64_t pid, in; uint64_t *out; } a = { (uint64_t)pid, in, out };
	*out = 0;
	return __sandbox_ms("AMFI", 0x5b, &a) ? errno : 0;
}
EXPORT int amfi_load_trust_cache(uint8_t type, const void *cache, uint32_t cache_len, const void *manifest, uint32_t manifest_len, const void *aux, uint32_t aux_len)
{
	struct { uint32_t type; const void *cache; uint64_t cache_len; const void *manifest; uint64_t manifest_len; const void *aux; uint64_t aux_len; } a =
		{ type, cache, cache_len, manifest, manifest_len, aux, aux_len };
	return __sandbox_ms("AMFI", 0x65, &a);
}
EXPORT int amfi_unload_trust_cache(const void *arg) { return __sandbox_ms("AMFI", 0x69, (void *)arg); }

// ---- blob helpers for os_log_fmt users
EXPORT uint8_t *os_log_fmt_convert_trace(uint8_t *out, const uint8_t *args, size_t len)
{
	// os_trace(): argument bytes, then one size byte per argument, then their count
	if (!len) { out[0] = 0; out[1] = 0; return out; }
	unsigned n = args[len - 1];
	if (n + 1 > len) return NULL;
	out[0] = 0; out[1] = (uint8_t)n;
	const uint8_t *src = args, *sizes = args + len - 1 - n;
	uint8_t *d = out + 2;
	for (unsigned i = 0; i < n; i++) {
		unsigned s = sizes[i] & 0x3f;
		if (src + s > sizes) return NULL;
		d[0] = 0; d[1] = (uint8_t)s; memcpy(d + 2, src, s);
		d += 2 + s; src += s;
	}
	return out;
}
// splits a flattened buffer into the items and the data area that follows them
EXPORT const uint8_t *os_log_fmt_extract_pubdata(const uint8_t *buf, size_t len, const uint8_t **data, uint16_t *datalen)
{
	static const uint8_t empty[2];
	*data = NULL; *datalen = 0;
	if (!len) return empty;
	if (len < 2) return NULL;
	const uint8_t *p = buf + 2; size_t left = len - 2;
	for (unsigned i = 0; i < buf[1]; i++) {
		if (left < 2 || left < (size_t)p[1] + 2) return NULL;
		left -= (size_t)p[1] + 2; p += p[1] + 2;
	}
	*data = p; *datalen = (uint16_t)left;
	return buf;
}
EXPORT bool os_log_fmt_extract_symptom(const uint8_t *buf, size_t len, uint32_t *type, uint64_t *value)
{
	(void)buf; (void)len; (void)type; (void)value;
	return false;
}
EXPORT void *os_log_fmt_get_plugin(const char *name, size_t len) { (void)name; (void)len; return NULL; }

// os_log_fmt_compose as exported: a flattened buffer (the items name data in pubdata and privdata) into a caller's blob.
// style 2 is os_log's; from level 2 private arguments are shown.  The signature is the one of 26.7.2, measured.
EXPORT void os_log_fmt_compose(blob_t *out, const char *fmt, int style, int level, int err, const uint8_t *buf,
	const uint8_t *pubdata, uint16_t publen, const uint8_t *privdata, uint16_t privlen)
{
	(void)style;
	size_t len = 2;
	for (unsigned i = 0; i < buf[1]; i++) len += 2 + buf[len + 1];
	errno = err;
	fmt_compose(out, fmt, buf, len, privdata ? privdata : (const uint8_t *)"", privdata ? privlen : 0, pubdata, publen, level >= 2);
}


// ---- os_trace(): the arguments follow a u8 size list, see os_log_fmt_convert_trace
EXPORT void _os_trace_with_buffer(void *dso, const char *fmt, uint8_t type, const void *buf, size_t len, void (^payload)(xpc_object_t))
{
	trace_init_once();
	(void)payload;
	if (!logd_possible()) return;
	uint32_t pc; uint16_t hi, fl;
	code_location(dso, __builtin_return_address(0), &fl, &pc, &hi);
	struct iovec iov[2] = { { &pc, 4 }, { (void *)buf, len } };
	if (len < 2048) voucher_activity_trace_v_2(type == 2 ? STREAM_DEBUG : STREAM_PERSIST, FTID(NS_TRACE, type, fl, string_offset(dso, fmt)), mach_continuous_time(), iov, 4 + len, 0, 0);
}

// ---- diagnosticd stream entries as xpc (version 1 of the entry: pid, procid, type, timestamp)
extern void xpc_dictionary_set_data(xpc_object_t, const char *, const void *, size_t), xpc_dictionary_set_bool(xpc_object_t, const char *, bool);
struct stream_entry { uint32_t type; int32_t pid; uint64_t procid; uint32_t uid; uint8_t procuuid_ptr[8]; uint64_t procpath, aid, paid; };
EXPORT xpc_object_t _os_activity_stream_entry_encode(const struct stream_entry *e, long version)
{
	if (version != 1 && version != 2) CLIENT_CRASH("Invalid stream object version");
	const uint32_t *w = (const uint32_t *)e;
	xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
	uint64_t q;
#define Q(i) (memcpy(&q, w + (i), 8), q)
	xpc_dictionary_set_uint64(d, "pid", w[1]);
	xpc_dictionary_set_uint64(d, "procid", Q(2));
	xpc_dictionary_set_uint64(d, "uid", w[4]);
	if (Q(5)) xpc_dictionary_set_uuid(d, "procuuid", (const uint8_t *)(uintptr_t)q);
	if (Q(7)) xpc_dictionary_set_string(d, "procpath", (const char *)(uintptr_t)q);
	if (Q(9)) xpc_dictionary_set_uint64(d, "aid", q);
	if (Q(11)) xpc_dictionary_set_uint64(d, "paid", q);
	xpc_dictionary_set_uint64(d, "type", w[0]);
	if (w[0x21] & 1) xpc_dictionary_set_bool(d, "32bits", true);
	if (Q(0x17)) { xpc_dictionary_set_int64(d, "timeGMTsec", (int64_t)q); xpc_dictionary_set_int64(d, "timeGMTusec", (int32_t)w[0x19]); }
	if (w[0x1c]) xpc_dictionary_set_int64(d, "timezoneDSTflag", (int32_t)w[0x1c]);
	if (w[0x1b]) xpc_dictionary_set_int64(d, "timezoneMinutesWest", (int32_t)w[0x1b]);
	if (w[0] >= 0x200) {
		xpc_dictionary_set_uint64(d, "traceid", Q(0xd));
		xpc_dictionary_set_uint64(d, "thread", Q(0x11));
		xpc_dictionary_set_uint64(d, "timestamp", Q(0xf));
		xpc_dictionary_set_uint64(d, "offset", Q(0x1d));
		xpc_dictionary_set_uint64(d, "formatoffset", Q(0x1f));
		if (Q(0x13)) xpc_dictionary_set_uuid(d, "imageuuid", (const uint8_t *)(uintptr_t)q);
		if (Q(0x15)) xpc_dictionary_set_string(d, "imagepath", (const char *)(uintptr_t)q);
		if (Q(0x23)) xpc_dictionary_set_string(d, "name", (const char *)(uintptr_t)q);
		if (w[0] >= 0x300 && Q(0x25)) { const void *p = (const void *)(uintptr_t)q; uint64_t l = Q(0x27); if (l) xpc_dictionary_set_data(d, "buffer", p, l); }
		if (w[0] >= 0x400 && Q(0x29)) { const void *p = (const void *)(uintptr_t)q; uint64_t l = Q(0x2b); if (l) xpc_dictionary_set_data(d, "privdata", p, l); }
	}
#undef Q
	return d;
}
EXPORT const char _os_trace_sect_names[5][16] = { "__cstring", "__oslogstring", "__asan_cstring", "__ctf", "__string" };
