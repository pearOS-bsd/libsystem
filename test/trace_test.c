// SPDX-License-Identifier: BSD-2-Clause
// Differential test of libsystem_trace: run with the path of the library to test (Apple's /usr/lib/system one, or ours)
// and compare the two outputs.  Everything is called through dlsym on that library.
#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <syslog.h>
#include <wchar.h>
#include <dispatch/dispatch.h>
#include <mach-o/loader.h>

static void *lib;
#define F(ret, name, ...) ret (*name)(__VA_ARGS__) = (ret (*)(__VA_ARGS__))dlsym(lib, #name); if (!name) { printf("missing %s\n", #name); exit(1); }
extern struct mach_header_64 __dso_handle;
typedef struct log_s *os_log_t;

static os_log_t (*l_create)(const char *, const char *);
static char *(*l_send)(uint32_t, uint64_t *, char *, size_t, void *, os_log_t, uint8_t, const char *, uint8_t *, uint32_t);
static os_log_t dflt;

// compose a message the way os_log() does, without sending it
#define C(fmt, ...) do { uint8_t b_[__builtin_os_log_format_buffer_size(fmt, ##__VA_ARGS__)]; \
	errno = 0; __builtin_os_log_format(b_, fmt, ##__VA_ARGS__); \
	char *s_ = l_send(2, NULL, NULL, 0, &__dso_handle, dflt, 0, fmt, b_, sizeof b_); \
	printf("%-44s |%s|\n", fmt, s_ ? s_ : "(nil)"); free(s_); } while (0)

static void formats(void)
{
	puts("== formats");
	C("plain text");
	C("int %d %i %u %x %X %o %c %%", -5, 7, 3000000000u, 255, 255, 8, 'z');
	C("wide %5d|%-5d|%05d|%+d|%#x|% d", 42, 42, 42, 42, 42, 42);
	C("star %*d|%-*d|%.*f", 6, 1, 6, 2, 3, 3.14159);
	C("long %ld %lu %lld %llx %zu %zd %jd %td", -1L, 2UL, -3LL, 0xdeadbeefcafeULL, (size_t)10, (ssize_t)-10, (intmax_t)11, (ptrdiff_t)12);
	C("short %hd %hu %hhd %hhu", 70000, 70000, 300, 300);
	C("float %f %.2f %e %g %a %Lf", 1.5, 2.25, 12345.678, 0.0001, 1.0, (long double)2.5);
	C("string public %{public}s and %{public}10s|%{public}-10s|%{public}.3s", "hello", "ab", "cd", "abcdef");
	C("string private %s", "secret");
	C("string marked private %{private}s %{private}d", "secret", 5);
	C("sensitive %{sensitive}s %{sensitive}d", "secret", 5);
	C("int public %{public}d, private int %{private}d", 1, 2);
	C("null %{public}s", (char *)0);
	C("precision %{public}.*s|", 3, "abcdef");
	C("char pointer %p %{public}p", (void *)0x1234, (void *)0);
	C("wide string %{public}S %{public}ls", L"wide", L"ls");
	C("errno %d %{public}d %m", 1, 2);
	C("bool %{bool}d %{bool}d BOOL %{BOOL}d %{BOOL}d", 1, 0, 1, 0);
	C("errno type %{darwin.errno}d / %{darwin.errno}d", 2, 0);
	C("signal %{darwin.signal}d %{darwin.signal}d", 9, 99);
	C("mode %{darwin.mode}d %{darwin.mode}d %{darwin.mode}d", 0100644, 041777, 0104755);
	C("mach %{mach.errno}d %{mach.errno}d %{mach.errno}d", 0, 4, 1102);
	C("bytes %{bytes}d %{bytes}d %{bytes}d %{bytes}lld", 0, 999, 1500, 123456789LL);
	C("iec %{iec-bytes}d %{iec-bytes}d rate %{bitrate}d %{iec-bitrate}d", 1024, 1536, 2500000, 2048);
	C("time %{time_t}ld", 1000000000L);
	struct timeval tv = { 1000000000, 123456 }; struct timespec ts = { 1000000000, 5 };
	C("timeval %{public,timeval}.*P timespec %{public,timespec}.*P", (int)sizeof tv, &tv, (int)sizeof ts, &ts);
	unsigned char u[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
	C("uuid %{public,uuid_t}.16P", u);
	C("data %{public}.4P and %{public}.*P", u, 8, u);
	C("data private %.4P", u);
	C("unknown annotation %{public,xyz}d %{xyz}s", 3, "q");
	C("trailing space   \n\n");
	C("two  %{public}s%{public}s %d", "a", "b", 3);
}

static void packs(void)
{
	puts("== packs");
	F(size_t, _os_log_pack_size, size_t)
	F(uint8_t *, _os_log_pack_fill, void *, size_t, int, const void *, const char *)
	F(char *, os_log_pack_compose, void *, os_log_t, uint8_t, char *, size_t)
	F(char *, os_log_pack_send_and_compose, void *, os_log_t, uint8_t, char *, size_t)
	printf("pack size %zu %zu\n", _os_log_pack_size(0), _os_log_pack_size(100) - 100);
#define FMT "pack %d %{public}s %m"
	size_t n = _os_log_pack_size(__builtin_os_log_format_buffer_size(FMT, 7, "x"));
	uint64_t mem[64];
	uint8_t *args = _os_log_pack_fill(mem, n, ENOENT, &__dso_handle, FMT);
	printf("args at +%td\n", args - (uint8_t *)mem);
	__builtin_os_log_format(args, FMT, 7, "x");
	char *s = os_log_pack_compose(mem, dflt, 0, NULL, 0);
	printf("compose |%s|\n", s); free(s);
	char buf[8];
	s = os_log_pack_compose(mem, dflt, 0, buf, sizeof buf);
	printf("compose small |%s| %d\n", s, s == buf);
	s = os_log_pack_send_and_compose(mem, dflt, 0, NULL, 0);
	printf("send_and_compose |%s|\n", s); free(s);
}

static void enablement(void)
{
	puts("== enablement");
	F(bool, os_log_type_enabled, os_log_t, uint8_t)
	F(const char *, os_log_type_get_name, uint8_t)
	F(int, os_log_compare_enablement, uint8_t, uint8_t)
	F(bool, os_log_is_enabled, os_log_t)
	F(bool, os_log_is_debug_enabled, os_log_t)
	F(bool, os_trace_info_enabled, void)
	F(bool, os_trace_debug_enabled, void)
	F(bool, os_signpost_enabled, os_log_t)
	os_log_t disabled = dlsym(lib, "_os_log_disabled"), custom = l_create("com.pearos.test", "cat");
	os_log_t again = l_create("com.pearos.test", "cat"), other = l_create("com.pearos.test", "other");
	printf("same object %d, other category %d, default %d\n", custom == again, custom != other, custom != dflt);
	uint8_t types[] = { 0, 1, 2, 16, 17 };
	for (int i = 0; i < 5; i++)
		printf("%-8s default %d custom %d disabled %d null %d\n", os_log_type_get_name(types[i]), os_log_type_enabled(dflt, types[i]),
			os_log_type_enabled(custom, types[i]), os_log_type_enabled(disabled, types[i]), 0);
	for (int i = 0; i < 5; i++) for (int j = 0; j < 5; j++) printf("%d%s", os_log_compare_enablement(types[i], types[j]), j == 4 ? "\n" : " ");
	printf("is_enabled %d debug %d trace info %d debug %d signpost %d %d\n", os_log_is_enabled(dflt), os_log_is_debug_enabled(dflt),
		os_trace_info_enabled(), os_trace_debug_enabled(), os_signpost_enabled(dflt), os_signpost_enabled(disabled));
}

struct msg { uint64_t trace_id, mach; uint64_t thread, uuid; const char *path; struct timeval tv; struct timezone tz;
	uint64_t pad0, activity, flags; const char *format; const uint8_t *buffer; size_t buffer_sz; const uint8_t *priv; size_t priv_sz; const char *subsystem, *category; };

#define dbg(s) do { if (getenv("TRACE_TEST_DEBUG")) fprintf(stderr, "at %s\n", s); } while (0)
static void hooks(void)
{
	puts("== hooks");
	F(void *, os_log_set_hook, uint8_t, void (^)(uint8_t, struct msg *))
	F(char *, os_log_copy_message_string, struct msg *)
	F(char *, os_log_copy_decorated_message, uint8_t, struct msg *)
	F(void, _os_log_impl, void *, os_log_t, uint8_t, const char *, uint8_t *, uint32_t)
	F(void, _os_log_internal, void *, os_log_t, uint8_t, const char *, ...)
	F(uint32_t, os_log_errors_count, void)
	F(uint32_t, os_log_faults_count, void)
	__block int n = 0;
	dbg("set_hook");
	void *prev = os_log_set_hook(1, ^(uint8_t type, struct msg *m) {
		if (strncmp(m->format, "hook", 4) && strcmp(m->format, "%s") && strcmp(m->format, "%{public}s")) return;
		dbg("copy");
		char *s = os_log_copy_message_string(m);
		dbg("copied");
		printf("hook type %d ns %d ttype %d flags %#x time %d thread %d sub %s cat %s act %d fmt '%s' msg '%s'\n", type, (int)(m->trace_id & 0xff), (int)(m->trace_id >> 8 & 0xff), (int)(m->trace_id >> 16 & 0x2ff) /* not 0x1400: the context data and rules Apple adds to faults */, m->mach != 0, m->thread != 0, m->subsystem ? m->subsystem : "-",
			m->category ? m->category : "-", m->activity != 0, m->format, s);
		dbg("decorate");
		char *d = os_log_copy_decorated_message(type, m), *p = strstr(d, " trace_test"), *t = strstr(d, "] ");
		printf("decorated has name %d, tail '%s", p != NULL, strrchr(d, ']') ? strrchr(d, ']') + 1 : "?");
		(void)t; free(s); free(d); n++;
	});
	printf("previous hook %d\n", prev != NULL);
	dbg("set");
	os_log_t c = l_create("com.pearos.test", "hook");
	dbg("created");
#define L(log, type, fmt, ...) do { uint8_t b_[__builtin_os_log_format_buffer_size(fmt, ##__VA_ARGS__)]; __builtin_os_log_format(b_, fmt, ##__VA_ARGS__); \
	_os_log_impl(&__dso_handle, log, type, fmt, b_, sizeof b_); } while (0)
	uint32_t e = os_log_errors_count();
	uint32_t f = os_log_faults_count();
	L(dflt, 0, "hook default %d %{public}s %s", 1, "pub", "priv");
	L(c, 16, "hook error %{public}@", (void *)0);
	L(c, 1, "hook info %d", 3);
	L(c, 2, "hook debug %d (below the hook level)", 4);
	L(c, 17, "hook fault %{private}d", 5);
	// In a child: the system's counter crashes on macOS 26.7.2 when its libsystem_trace is used through dlopen.  mac.sh
	// leaves the "errors" line out of the comparison.
	pid_t child = fork();
	if (!child) {
		printf("errors +%u faults +%u\n", os_log_errors_count() - e, os_log_faults_count() - f);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	printf("delivered %d\n", n);
}

static void activities(void)
{
	puts("== activities");
	F(void *, _os_activity_create, void *, const char *, void *, uint32_t)
	F(void, os_activity_scope_enter, void *, uint64_t *)
	F(void, os_activity_scope_leave, uint64_t *)
	F(void, os_activity_apply, void *, void (^)(void))
	F(void, _os_activity_initiate, void *, const char *, uint32_t, void (^)(void))
	F(uint64_t, os_activity_get_identifier, void *, uint64_t *)
	F(uint32_t, os_activity_get_active, uint64_t *, uint32_t *)
	F(uint64_t, _os_activity_start, void *, const char *, uint32_t)
	F(void, os_activity_end, uint64_t)
	F(void, _os_activity_label_useraction, void *, const char *)
	void *none = dlsym(lib, "_os_activity_none"), *cur = dlsym(lib, "_os_activity_current");
	uint64_t parent = 1;
	printf("outside: %d, none %d\n", os_activity_get_identifier(cur, &parent) != 0, os_activity_get_identifier(none, NULL) != 0);
	void *a = _os_activity_create(&__dso_handle, "first", cur, 0);
	uint64_t ida = os_activity_get_identifier(a, NULL), st[2];
	printf("created %d, id %d, top byte clear %d\n", a != NULL, ida != 0, ida >> 56 == 0);
	os_activity_scope_enter(a, st);
	printf("entered: current is it %d\n", os_activity_get_identifier(cur, NULL) == ida);
	void *b = _os_activity_create(&__dso_handle, "second", cur, 0);
	uint64_t p = 0, idb = os_activity_get_identifier(b, &p);
	printf("child: new id %d, parent is first %d\n", idb != ida, p == ida);
	os_activity_apply(b, ^{
		uint64_t ids[4]; uint32_t n = 4;
		uint32_t r = os_activity_get_active(ids, &n);
		printf("in apply: active %u %u first is child %d second is parent %d\n", r, n, ids[0] == idb, ids[1] == ida);
		n = 1; r = os_activity_get_active(ids, &n);
		printf("one: %u %u\n", r, n);
	});
	void *d = _os_activity_create(&__dso_handle, "detached", cur, 1);
	p = 5; os_activity_get_identifier(d, &p);
	printf("detached: parent 0 %d\n", p == 0);
	void *i = _os_activity_create(&__dso_handle, "if none", cur, 2);
	printf("if none present keeps current %d\n", os_activity_get_identifier(i, NULL) == ida);
	os_activity_scope_leave(st);
	printf("left: %d\n", os_activity_get_identifier(cur, NULL) != 0);
	_os_activity_initiate(&__dso_handle, "block", 0, ^{ printf("initiate: inside %d\n", os_activity_get_identifier(cur, NULL) != 0); });
	printf("after %d\n", os_activity_get_identifier(cur, NULL) != 0);
	uint64_t t = _os_activity_start(&__dso_handle, "old", 0);
	printf("start token %d, in it %d\n", t != 0, os_activity_get_identifier(cur, NULL) != 0);
	os_activity_end(t);
	printf("ended %d\n", os_activity_get_identifier(cur, NULL) != 0);
	_os_activity_label_useraction(&__dso_handle, "click");
}

static void signposts(void)
{
	puts("== signposts");
	F(uint64_t, os_signpost_id_generate, os_log_t)
	F(uint64_t, os_signpost_id_make_with_pointer, os_log_t, const void *)
	F(void, _os_signpost_emit_with_name_impl, void *, os_log_t, uint8_t, uint64_t, const char *, const char *, uint8_t *, uint32_t)
	F(uint8_t *, _os_signpost_pack_fill, void *, size_t, int, const void *, const char *, const char *, uint64_t)
	F(void, _os_signpost_pack_send, void *, os_log_t, uint8_t)
	os_log_t disabled = dlsym(lib, "_os_log_disabled");
	uint64_t a = os_signpost_id_generate(dflt), b = os_signpost_id_generate(dflt);
	printf("ids %d distinct %d disabled %llu\n", a && b, a != b, os_signpost_id_generate(disabled));
	uint64_t x = os_signpost_id_make_with_pointer(dflt, &a), y = os_signpost_id_make_with_pointer(dflt, (char *)&a + 8);
	printf("pointer ids %d differ by 8 %d\n", x != 0, y - x == 8);
	uint8_t buf[2] = { 0, 0 };
	_os_signpost_emit_with_name_impl(&__dso_handle, dflt, 1, a, "interval", "", buf, sizeof buf);
	_os_signpost_emit_with_name_impl(&__dso_handle, dflt, 2, a, "interval", "", buf, sizeof buf);
	uint64_t mem[64];
	uint8_t *args = _os_signpost_pack_fill(mem, 0x48 + 2, 0, &__dso_handle, "", "packed", a);
	printf("signpost args at +%td\n", args - (uint8_t *)mem);
	memset(args, 0, 2);
	_os_signpost_pack_send(mem, dflt, 0);
	puts("emitted");
}

static void helpers(const char *self)
{
	puts("== helpers");
	F(ssize_t, _os_trace_write, int, const void *, size_t)
	F(ssize_t, _os_trace_writev, int, const struct iovec *, int)
	F(void *, _os_trace_read_file_at, int, const char *, off_t, off_t *)
	F(void *, _os_trace_mmap_at, int, const char *, int, off_t *)
	F(void *, _os_trace_memdup, const void *, size_t)
	F(char *, _os_trace_strdup, const char *)
	F(void *, _os_trace_zalloc_typed, size_t, uint64_t)
	F(int, _os_trace_fdscandir_b, int, struct dirent ***, int (^)(const struct dirent *), int (^)(const struct dirent **, const struct dirent **))
	F(void, _os_trace_scandir_free_namelist, int, struct dirent **)
	F(const char *, _os_trace_sysprefsdir_path, void)
	F(const char *, _os_trace_prefsdir_path, void)
	F(const char *, _os_trace_intprefsdir_path, void)
	F(const char *, _os_trace_os_cryptex_sysprefsdir_path, void)
	F(const char *, _os_trace_app_cryptex_sysprefsdir_path, void)
	F(const char *, _os_trace_get_boot_uuid, void)
	F(bool, _os_trace_is_development_build, void)
	F(uint32_t, os_trace_get_mode, void)
	F(uint32_t, _os_trace_get_mode_for_pid, pid_t)
	F(uint8_t, os_trace_get_type, const uint8_t *)
	F(void, _os_trace_get_times_now, uint64_t *, uint64_t *, struct timezone *)
	printf("%s\n%s\n%s\n%s\n%s\n", _os_trace_sysprefsdir_path(), _os_trace_prefsdir_path(), _os_trace_intprefsdir_path(), _os_trace_os_cryptex_sysprefsdir_path(), _os_trace_app_cryptex_sysprefsdir_path());
	char bu[64]; size_t bl = sizeof bu;
	if (!sysctlbyname("kern.bootsessionuuid", bu, &bl, NULL, 0)) printf("boot uuid %zu\n", strlen(_os_trace_get_boot_uuid()));
	printf("dev build %d, mode %#x, mode of self %u\n", _os_trace_is_development_build(), os_trace_get_mode(), _os_trace_get_mode_for_pid(getpid()));
	for (int t = 0; t < 4; t++) { uint8_t m[2] = { 0, t == 3 ? 17 : t }; printf("%d ", os_trace_get_type(m)); }
	puts("");
	uint64_t mach = 0, wall = 0; struct timezone tz = { 9, 9 };
	_os_trace_get_times_now(&mach, &wall, &tz);
	printf("times %d %d zone %d %d\n", mach != 0, wall / 1000000000 >= (uint64_t)time(NULL) - 2, tz.tz_minuteswest, tz.tz_dsttime);
	unlink("trace_test.tmp");
	int fd = open("trace_test.tmp", O_RDWR | O_CREAT, 0600);
	struct iovec v[2] = { { "de", 2 }, { "fgh", 3 } };
	printf("write %zd %zd\n", _os_trace_write(fd, "abc", 3), _os_trace_writev(fd, v, 2));
	off_t n = 0;
	char *p = _os_trace_read_file_at(AT_FDCWD, "trace_test.tmp", 100, &n);
	printf("read %lld %.*s\n", (long long)n, (int)n, p); free(p);
	p = _os_trace_read_file_at(AT_FDCWD, "trace_test.tmp", 4, &n);
	printf("too big %d errno %d size %lld\n", p == NULL, errno, (long long)n);
	p = _os_trace_mmap_at(AT_FDCWD, "trace_test.tmp", O_RDONLY, &n);
	printf("mmap %lld %.*s\n", (long long)n, (int)n, p);
	printf("closed fd write %zd\n", _os_trace_write(1000, "x", 1));
	close(fd); unlink("trace_test.tmp");
	char *d = _os_trace_memdup("xyz", 4), *e = _os_trace_strdup("copy"), *z = _os_trace_zalloc_typed(16, 0);
	printf("%s %s %d\n", d, e, z[15]); free(d); free(e); free(z);
	mkdir("trace_dir", 0700);
	close(open("trace_dir/b", O_CREAT, 0600)); close(open("trace_dir/a", O_CREAT, 0600)); close(open("trace_dir/c", O_CREAT, 0600));
	int dfd = open("trace_dir", O_RDONLY);
	struct dirent **list;
	int count = _os_trace_fdscandir_b(dfd, &list, ^int(const struct dirent *x) { return x->d_name[0] != '.'; },
		^int(const struct dirent **x, const struct dirent **y) { return strcmp((*x)->d_name, (*y)->d_name); });
	printf("scandir %d", count);
	for (int k = 0; k < count; k++) printf(" %s", list[k]->d_name);
	puts("");
	_os_trace_scandir_free_namelist(count, list);
	close(dfd); unlink("trace_dir/a"); unlink("trace_dir/b"); unlink("trace_dir/c"); rmdir("trace_dir");
	(void)self;
}

struct ring { uint32_t a[2]; uint64_t b; void *c, *d, *e; };
static void rtlog(void)
{
	puts("== rtlog");
	F(int, RTLogRingBufferInit, struct ring *, uint32_t *, uint32_t *, void *, uint32_t, uint64_t)
	F(int, RTLogRingBufferCreateManaged, struct ring *, void *, uint32_t, uint64_t)
	F(bool, RTLogRingBufferJoinManaged, struct ring *, const void *, void *)
	F(uint64_t, RTLogRingBufferDataSize, uint32_t, uint64_t)
	F(uint32_t, RTLogRingBufferGetSegmentCount, struct ring *)
	F(uint64_t, RTLogRingBufferGetSegmentSize, struct ring *)
	F(int, RTLogRingBufferWriteBuffer, struct ring *, const void *, size_t)
	F(bool, RTLogRingBufferReadAt, struct ring *, void (^)(void), void *, uint32_t *, int *)
	F(bool, RTLogRingBufferIsDataAvailable, struct ring *, uint32_t)
	F(void, RTLogBufferInitialize, void *, uint64_t)
	F(int, RTLogBufferCheckStatus, void *)
	F(void *, RTLogBufferAllocateResource, void *, uint32_t, uint64_t)
	F(void *, RTLogBufferGetResource, void *, uint32_t)
	F(uint64_t, RTLogBufferGetResourceSize, void *, uint32_t)
	F(uint64_t, RTLogBufferRequiredStorageSize, const uint64_t *, uint64_t)
	F(int, RTBinIndexForType, int)
	F(int, RTLogConnectMemoryConfigFromString, const char *)
	static uint32_t mem[1024];
	struct ring r, j;
	printf("data size %llu %llu\n", RTLogRingBufferDataSize(8, 16), RTLogRingBufferDataSize(64, 64));
	printf("create %d bad %d\n", RTLogRingBufferCreateManaged(&r, mem, 8, 16), RTLogRingBufferCreateManaged(&j, mem, 7, 16));
	struct { uint32_t c, p; uint64_t s; } info = { 8, 0, 16 };
	RTLogRingBufferCreateManaged(&r, mem, 8, 16);
	printf("join %d segments %u x %llu first index %u\n", RTLogRingBufferJoinManaged(&j, &info, mem), RTLogRingBufferGetSegmentCount(&j), RTLogRingBufferGetSegmentSize(&j), mem[0]);
	uint32_t pos = mem[0];
	RTLogRingBufferWriteBuffer(&r, "hello", 5);
	RTLogRingBufferWriteBuffer(&r, "0123456789abcdefghij", 20);
	printf("write too big %d errno %d\n", RTLogRingBufferWriteBuffer(&r, mem, 1000), errno);
	printf("available %d next %u table %u %u %u\n", RTLogRingBufferIsDataAvailable(&r, pos), mem[0], mem[1 + (pos & 7)], mem[1 + ((pos + 1) & 7)], mem[1 + ((pos + 2) & 7)]);
	for (int k = 0; k < 4; k++) {
		int lost = -1;
		// the callback gets (index, data, length, context)
		void (*cb)(uint32_t, const void *, uint32_t, void *) = NULL; (void)cb;
		struct block { void *isa; int flags, reserved; void *invoke; void *desc; };
		extern void trace_ring_cb(uint32_t, const void *, uint32_t, void *);
		bool got = ((bool (*)(struct ring *, void *, void *, uint32_t *, int *))RTLogRingBufferReadAt)(&r, (void *)trace_ring_cb, NULL, &pos, &lost);
		printf("read %d lost %d\n", got, lost);
		if (!got) break;
	}
	static uint64_t store[2048];
	RTLogBufferInitialize(store, sizeof store);
	printf("status %d marker %.31s\n", RTLogBufferCheckStatus(store), (char *)store);
	void *a = RTLogBufferAllocateResource(store, 7, 100), *b = RTLogBufferAllocateResource(store, 9, 8);
	printf("resources at +%td +%td get %d %d size %llu missing %d\n", (char *)a - (char *)store, (char *)b - (char *)store,
		RTLogBufferGetResource(store, 7) == a, RTLogBufferGetResource(store, 9) == b, RTLogBufferGetResourceSize(store, 7), RTLogBufferGetResource(store, 8) == NULL);
	uint64_t sizes[3] = { 100, 8, 24 };
	printf("required %llu %llu %llu\n", RTLogBufferRequiredStorageSize(sizes, 1), RTLogBufferRequiredStorageSize(sizes, 3), RTLogBufferRequiredStorageSize(sizes, 20));
	printf("bins %d %d %d %d %d\n", RTBinIndexForType(0), RTBinIndexForType(1), RTBinIndexForType(2), RTBinIndexForType(16), RTBinIndexForType(17));
	printf("config %d %d %d %d %d %d\n", RTLogConnectMemoryConfigFromString("default"), RTLogConnectMemoryConfigFromString("small"),
		RTLogConnectMemoryConfigFromString("Medium"), RTLogConnectMemoryConfigFromString("large"), RTLogConnectMemoryConfigFromString("x"), RTLogConnectMemoryConfigFromString(NULL));
}
void trace_ring_cb(uint32_t idx, const void *p, uint32_t n, void *c) { (void)c; printf("  segment %u len %u '%.*s'\n", idx, n, (int)(n < 20 ? n : 20), (const char *)p); }

static void backtraces(void)
{
	puts("== backtrace");
	F(void *, os_log_backtrace_create_from_pcs, void *const *, int)
	F(void *, os_log_backtrace_copy_serialized_buffer, void *, size_t *)
	F(void *, os_log_backtrace_create_from_buffer, const void **, size_t *)
	F(uint32_t, os_log_backtrace_get_length, void *)
	F(void *, os_log_backtrace_get_frames, void *)
	F(void, os_log_backtrace_destroy, void *)
	F(char *, os_log_backtrace_copy_description, void *)
	void *pcs[3] = { (void *)&backtraces, (void *)&rtlog, (void *)&printf };
	void *b = os_log_backtrace_create_from_pcs(pcs, 3);
	size_t n = 0;
	uint8_t *s = os_log_backtrace_copy_serialized_buffer(b, &n);
	printf("length %u serialized %zu:", os_log_backtrace_get_length(b), n);
	for (size_t i = 0; i < 4; i++) printf(" %02x", s[i]);
	printf(" indices %02x %02x %02x\n", s[n - 3], s[n - 2], s[n - 1]);
	const void *at = s; size_t left = n, little = 3;
	void *c = os_log_backtrace_create_from_buffer(&at, &left);
	printf("back %d equal %d, consumed %zu left %zu\n", c != NULL, c && !memcmp(os_log_backtrace_get_frames(c), os_log_backtrace_get_frames(b), 3 * 20), (size_t)((const uint8_t *)at - s), left);
	at = s;
	printf("short buffer %d\n", os_log_backtrace_create_from_buffer(&at, &little) == NULL);
	char *d = os_log_backtrace_copy_description(b);
	printf("description:\n%s\n", d);
	os_log_backtrace_destroy(b); os_log_backtrace_destroy(c);
}

static void misc(void)
{
	puts("== misc");
	F(const uint8_t *, os_log_fmt_extract_pubdata, const uint8_t *, size_t, const uint8_t **, uint16_t *)
	F(uint8_t *, os_log_fmt_convert_trace, uint8_t *, const uint8_t *, size_t)
	F(bool, os_log_shim_enabled, void *)
	F(bool, os_log_shim_legacy_logging_enabled, void)
	F(uint32_t, os_log_errors_count, void)
	uint8_t buf[] = { 0, 1, 0, 4, 1, 2, 3, 4, 'a', 'b' };
	const uint8_t *data; uint16_t n;
	const uint8_t *r = os_log_fmt_extract_pubdata(buf, sizeof buf, &data, &n);
	printf("pubdata %d +%td %u\n", r == buf, data - buf, n);
	uint8_t args[] = { 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 4, 8, 2 }, out[64] = { 0 };
	os_log_fmt_convert_trace(out, args, sizeof args);
	printf("trace args:"); for (int i = 0; i < 18; i++) printf(" %02x", out[i]); puts("");
	printf("shim %d legacy %d\n", os_log_shim_enabled(NULL), os_log_shim_legacy_logging_enabled());
}

// The blob the two exported writers fill: {data, length, capacity, limit, flags (1 on the heap, 2 truncated), binary}.
struct blob { char *p; uint32_t len, cap, max; uint8_t flags[4]; };
static void show_blob(const char *what, struct blob *b, const char *stack, size_t n)
{
	// the capacity after growing is each library's own
	printf("%s len %u max %u flags %02x own %d:", what, b->len, b->max, b->flags[0], b->p == stack);
	for (size_t i = 0; i < n && i < b->len; i++) printf(" %02x", (uint8_t)b->p[i]);
	printf("\n");
}
static void blobs(void)
{
	puts("== blobs");
	F(void, os_log_fmt_compose, struct blob *, const char *, int, int, int, const uint8_t *, const uint8_t *, uint16_t, const uint8_t *, uint16_t)
	F(void *, os_log_backtrace_create_from_pcs, void *const *, int)
	F(void, os_log_backtrace_serialize_to_blob, void *, struct blob *)
	// a flattened buffer: 7, a public string at 0 of the public data, a string at 0 of the private data, a number
#define CFMT "blob %d %{public}s %s %d|"
	static const uint8_t args[] = { 3, 4, 0, 4, 7, 0, 0, 0, 0x22, 4, 0, 0, 3, 0, 0x21, 4, 0, 0, 7, 0, 0, 4, 5, 0, 0, 0 };
	static const uint8_t pub[] = "pu", priv[] = "secret";
	const struct { uint32_t cap, max; int level; } t[] = { { 128, 0x10000, 0 }, { 128, 0x10000, 2 }, { 4, 0x10000, 2 }, { 8, 12, 2 }, { 8, 8, 2 } };
	for (int i = 0; i < 5; i++) {
		char stack[128] = { 0 };
		struct blob b = { stack, 0, t[i].cap, t[i].max, { 0 } };
		os_log_fmt_compose(&b, CFMT, 2, t[i].level, 0, args, pub, sizeof pub, priv, sizeof priv);
		show_blob("compose", &b, stack, 64);
	}
	void *pcs[3] = { (void *)&blobs, (void *)&show_blob, NULL };
	void *bt = os_log_backtrace_create_from_pcs(pcs, 3);
	const struct { uint32_t cap, max; } u[] = { { 128, 0x10000 }, { 8, 0x10000 }, { 8, 16 } };
	for (int i = 0; i < 3; i++) {
		char stack[128] = { 0 };
		struct blob b = { stack, 0, u[i].cap, u[i].max, { 0 } };
		os_log_backtrace_serialize_to_blob(bt, &b);
		show_blob("backtrace", &b, stack, 4);
	}
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	setenv("TZ", "UTC", 1);
	if (argc < 2) return 2;
	// The system's log runs once first: ours is a second copy here, and libdispatch's firehose buffer asks the system's libsystem_trace
	// for its metadata, which crashes when that copy never logged.
	syslog(LOG_ERR, "trace_test");
	lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
	if (!lib) { puts(dlerror()); return 1; }
	l_create = dlsym(lib, "os_log_create");
	l_send = dlsym(lib, "_os_log_send_and_compose_impl");
	dflt = dlsym(lib, "_os_log_default");
	if (!l_create || !l_send || !dflt) { puts("missing"); return 1; }
	const char *only = argc > 2 ? argv[2] : NULL;
#define RUN(n, call) if (!only || !strcmp(only, n)) call
	RUN("formats", formats()); RUN("packs", packs()); RUN("enablement", enablement()); RUN("hooks", hooks()); RUN("activities", activities());
	RUN("signposts", signposts()); RUN("helpers", helpers(argv[0])); RUN("rtlog", rtlog()); RUN("backtrace", backtraces()); RUN("misc", misc()); RUN("blobs", blobs());
	puts("done");
	return 0;
}
