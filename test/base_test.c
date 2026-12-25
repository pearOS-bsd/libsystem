/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Differential test of the libraries that had no behaviour test of their own:
 * libdispatch, libsystem_pthread, libsystem_platform, libsystem_c, libremovefile,
 * libunwind and the object API of libxpc.  Build it on a Mac, run the same binary
 * there and on pearOS and compare the output (test/expected.sh).
 */
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <glob.h>
#include <libkern/OSAtomic.h>
#include <notify.h>
#include <os/lock.h>
#include <pthread.h>
#include <regex.h>
#include <removefile.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <unwind.h>
#include <uuid/uuid.h>
#include <wchar.h>
#include <xpc/xpc.h>
#include <xlocale.h>

static int counter;
static pthread_key_t key;
static pthread_once_t once = PTHREAD_ONCE_INIT;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int destroyed;

static void destroy(void *p) { destroyed += (int)(long)p; }
static void init_once(void) { counter += 100; pthread_key_create(&key, destroy); }

static void *
worker(void *arg)
{
	pthread_once(&once, init_once);
	pthread_setspecific(key, (void *)1);
	for (int i = 0; i < 1000; i++) {
		pthread_mutex_lock(&mutex);
		counter++;
		pthread_mutex_unlock(&mutex);
	}
	char name[64] = "";
	pthread_setname_np("pear worker");
	pthread_getname_np(pthread_self(), name, sizeof(name));
	return (void *)(long)(strcmp(name, "pear worker") == 0 ? (long)arg * 2 : -1);
}

static void
threads(void)
{
	pthread_t t[8];
	long sum = 0;

	for (long i = 0; i < 8; i++)
		pthread_create(&t[i], NULL, worker, (void *)i);
	for (int i = 0; i < 8; i++) {
		void *r;
		pthread_join(t[i], &r);
		sum += (long)r;
	}
	printf("threads: counter %d sum %ld destroyed %d main %d\n", counter, sum, destroyed, pthread_main_np());
	printf("stack %d size>=8M %d\n", pthread_get_stackaddr_np(pthread_self()) != NULL,
	    pthread_get_stacksize_np(pthread_self()) >= 8u << 20);

	pthread_mutexattr_t a;
	pthread_mutex_t r;
	pthread_mutexattr_init(&a);
	pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ERRORCHECK);
	pthread_mutex_init(&r, &a);
	int x = pthread_mutex_lock(&r), y = pthread_mutex_lock(&r), z = pthread_mutex_unlock(&r), w = pthread_mutex_unlock(&r);
	printf("errorcheck %d %d %d %d\n", x, y, z, w);

	struct timespec past = { 1, 0 };
	pthread_mutex_lock(&mutex);
	printf("timedwait %d\n", pthread_cond_timedwait(&cond, &mutex, &past));
	pthread_mutex_unlock(&mutex);

	pthread_rwlock_t l = PTHREAD_RWLOCK_INITIALIZER;
	int r1 = pthread_rwlock_rdlock(&l), r2 = pthread_rwlock_tryrdlock(&l), r3 = pthread_rwlock_trywrlock(&l);
	printf("rwlock %d %d %d\n", r1, r2, r3);
}

static void
queues(void)
{
	dispatch_queue_t serial = dispatch_queue_create("pear.serial", DISPATCH_QUEUE_SERIAL);
	dispatch_queue_t many = dispatch_queue_create("pear.many", DISPATCH_QUEUE_CONCURRENT);
	__block long total = 0;
	__block int order = 0;

	for (int i = 1; i <= 100; i++)
		dispatch_async(serial, ^{ order = order * 31 + i; });
	dispatch_sync(serial, ^{ printf("serial order %d label %s\n", order, dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL)); });

	dispatch_apply(1000, many, ^(size_t i) { __sync_fetch_and_add(&total, (long)i); });
	printf("apply %ld\n", total);

	dispatch_group_t g = dispatch_group_create();
	total = 0;
	for (int i = 0; i < 64; i++)
		dispatch_group_async(g, many, ^{ __sync_fetch_and_add(&total, 1); });
	dispatch_barrier_sync(many, ^{ printf("barrier sees %ld\n", total); });
	printf("group wait %ld\n", (long)dispatch_group_wait(g, DISPATCH_TIME_FOREVER));

	dispatch_semaphore_t s = dispatch_semaphore_create(0);
	printf("semaphore timeout %d\n", dispatch_semaphore_wait(s, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_MSEC)) != 0);
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC), dispatch_get_global_queue(0, 0), ^{ dispatch_semaphore_signal(s); });
	printf("after %ld\n", (long)dispatch_semaphore_wait(s, DISPATCH_TIME_FOREVER));

	__block int ticks = 0;
	dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, serial);
	dispatch_source_set_timer(t, DISPATCH_TIME_NOW, 5 * NSEC_PER_MSEC, 0);
	dispatch_source_set_event_handler(t, ^{ if (++ticks == 3) dispatch_source_cancel(t); });
	dispatch_source_set_cancel_handler(t, ^{ dispatch_semaphore_signal(s); });
	dispatch_resume(t);
	dispatch_semaphore_wait(s, DISPATCH_TIME_FOREVER);
	printf("timer %d\n", ticks);

	int p[2];
	pipe(p);
	int in = p[0];
	dispatch_source_t rd = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, p[0], 0, serial);
	dispatch_source_set_event_handler(rd, ^{
		char b[16];
		printf("read source %lu %zd\n", dispatch_source_get_data(rd), read(in, b, sizeof(b)));
		dispatch_semaphore_signal(s);
	});
	dispatch_resume(rd);
	write(p[1], "pear", 4);
	dispatch_semaphore_wait(s, DISPATCH_TIME_FOREVER);
	dispatch_source_cancel(rd);

	dispatch_data_t d1 = dispatch_data_create("hello ", 6, serial, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
	dispatch_data_t d2 = dispatch_data_create("world", 5, serial, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
	const void *bytes;
	size_t len;
	dispatch_data_t m = dispatch_data_create_map(dispatch_data_create_concat(d1, d2), &bytes, &len);
	printf("data %zu %.*s %d\n", len, (int)len, (const char *)bytes, m != NULL);
}

static void
platform(void)
{
	char b[24], pat[4] = { 'a', 'b', 'c', 'd' };

	memset_pattern4(b, pat, 11);
	printf("pattern %.11s\n", b);
	printf("strlcpy %zu %s", strlcpy(b, "abcdefgh", 5), b);
	printf(" strlcat %zu %s\n", strlcat(b, "XYZ", 7), b);
	printf("memccpy %d ffs %d %d fls %d\n", memccpy(b, "a:b", ':', 3) != NULL, ffs(0x50), ffsll(1LL << 40), fls(0x50));
	os_unfair_lock u = OS_UNFAIR_LOCK_INIT;
	int a = os_unfair_lock_trylock(&u), c = os_unfair_lock_trylock(&u);
	os_unfair_lock_unlock(&u);
	printf("unfair %d %d\n", a, c);
	volatile int32_t v = 5;
	int32_t r1 = OSAtomicAdd32(3, &v);
	bool r2 = OSAtomicCompareAndSwap32(8, 9, &v);
	printf("atomic %d %d %d\n", r1, r2, v);
}

static int by_value(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

static void
libc(void)
{
	char b[256];
	int n[10] = { 5, 3, 9, 1, 7, 2, 8, 4, 6, 0 }, k = 7;

	qsort(n, 10, sizeof(*n), by_value);
	printf("qsort %d%d%d%d%d%d%d%d%d%d bsearch %ld\n", n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7], n[8], n[9],
	    (long)((int *)bsearch(&k, n, 10, sizeof(*n), by_value) - n));
	printf("printf %5.2f|%-6s|%06d|%#x|%+.10g|%a|%'d|%zu\n", 3.14159, "ab", 42, 255u, 1.0 / 3, 1.5, 1234567, sizeof(b));
	char *end;
	double d = strtod("  -0x1.8p3tail", &end);
	printf("strtod %g %s %g %g\n", d, end, strtod("inf", NULL), strtod("1e400", NULL));
	errno = 0;
	long l = strtol("99999999999999999999", NULL, 10);
	printf("strtol %ld %d %ld %llu\n", l, errno == ERANGE, strtol("0777", NULL, 0), strtoull("-1", NULL, 10));

	regex_t re;
	regmatch_t m[3];
	int r = regcomp(&re, "([a-z]+)-([0-9]+)", REG_EXTENDED);
	int x = regexec(&re, "xx pear-26 yy", 3, m, 0);
	printf("regex %d %d %lld-%lld %lld-%lld", r, x, m[1].rm_so, m[1].rm_eo, m[2].rm_so, m[2].rm_eo);
	regerror(regcomp(&re, "(", REG_EXTENDED), &re, b, sizeof(b));
	printf(" %s\n", b);
	printf("fnmatch %d %d %d\n", fnmatch("a*.c", "abc.c", 0), fnmatch("a*", "a/b", FNM_PATHNAME), fnmatch("[[:digit:]]?", "4x", 0));
	glob_t g;
	int gr = glob("/usr/lib/dyl?", 0, NULL, &g);
	printf("glob %d %zu %s\n", gr, gr == 0 ? g.gl_pathc : 0, gr == 0 ? g.gl_pathv[0] : "");

	time_t when = 1700000000;
	struct tm tm, back;
	gmtime_r(&when, &tm);
	strftime(b, sizeof(b), "%a %d %b %Y %H:%M:%S %j %U %%", &tm);
	printf("time %s %ld\n", b, (long)timegm(&tm));
	memset(&back, 0, sizeof(back));
	char *p = strptime("2026-12-25 13:14:15", "%Y-%m-%d %H:%M:%S", &back);
	printf("strptime %d %d %d %d\n", p != NULL && *p == 0, back.tm_year, back.tm_yday, back.tm_wday);
	setenv("TZ", "Europe/Bucharest", 1);
	tzset();
	localtime_r(&when, &tm);
	printf("local %d %ld %s\n", tm.tm_hour, tm.tm_gmtoff, tm.tm_zone);

	locale_t loc = newlocale(LC_ALL_MASK, "ro_RO.UTF-8", NULL);
	printf("locale %d", loc != NULL);
	if (loc != NULL) {
		strftime_l(b, sizeof(b), "%A %B", &tm, loc);
		printf(" %s", b);
		snprintf_l(b, sizeof(b), loc, "%.2f", 1.5);
		printf(" %s coll %d", b, strcoll_l("a", "B", loc) < 0);
	}
	printf("\n");
	uselocale(newlocale(LC_CTYPE_MASK, "UTF-8", NULL));
	wchar_t w[16];
	size_t wl = mbstowcs(w, "p\xc8\x99\xe6\xa2\xa8\xf0\x9f\x8d\x90", 16);
	printf("wide %zu width %d %d %d\n", wl, wcwidth(w[1]), wcwidth(w[2]), wcwidth(w[3]));

	uuid_t id;
	uuid_string_t us;
	int ur = uuid_parse("12345678-9abc-def0-1234-56789abcdef0", id);
	uuid_unparse_upper(id, us);
	printf("uuid %d %s\n", ur, us);
	printf("errno %s|%s|%s\n", strerror(ENOENT), strerror(ENOTSUP), strerror(200));
	printf("progname %s page %d ncpu>0 %d\n", getprogname(), getpagesize(), sysconf(_SC_NPROCESSORS_ONLN) > 0);
}

static void
rmf(void)
{
	mkdir("/tmp/pear_base", 0755);
	mkdir("/tmp/pear_base/a", 0755);
	mkdir("/tmp/pear_base/a/b", 0755);
	close(open("/tmp/pear_base/a/b/f", O_CREAT | O_WRONLY, 0644));
	symlink("/etc", "/tmp/pear_base/a/link");
	int r = removefile("/tmp/pear_base", NULL, 0);
	int e = errno;
	printf("removefile flat %d %s\n", r, r ? strerror(e) : "");
	r = removefile("/tmp/pear_base", NULL, REMOVEFILE_RECURSIVE);
	printf("removefile recursive %d gone %d etc %d\n", r, access("/tmp/pear_base", F_OK) != 0, access("/etc", F_OK) == 0);
	r = removefile("/tmp/pear_base", NULL, REMOVEFILE_RECURSIVE);
	printf("removefile missing %d %s\n", r, strerror(errno));
}

static _Unwind_Reason_Code
frame(struct _Unwind_Context *c, void *n)
{
	++*(int *)n;
	return _URC_NO_REASON;
}

__attribute__((noinline)) static int
depth(int k)
{
	if (k > 0)
		return depth(k - 1) + 0 * printf("%s", "");
	int n = 0;
	_Unwind_Backtrace(frame, &n);
	return n;
}

static void
show(const char *what, xpc_object_t o)
{
	char *s = xpc_copy_description(o);
	printf("%s %d\n", what, s != NULL);
	free(s);
}

static void
xpc(void)
{
	xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0), a = xpc_array_create(NULL, 0);

	xpc_dictionary_set_string(d, "s", "pear");
	xpc_dictionary_set_int64(d, "i", -5);
	xpc_dictionary_set_uint64(d, "u", 5);
	xpc_dictionary_set_double(d, "d", 2.5);
	xpc_dictionary_set_bool(d, "b", true);
	xpc_dictionary_set_data(d, "raw", "\1\2\3", 3);
	xpc_array_set_string(a, XPC_ARRAY_APPEND, "x");
	xpc_array_set_int64(a, XPC_ARRAY_APPEND, 9);
	xpc_dictionary_set_value(d, "a", a);
	size_t len = 0;
	xpc_dictionary_get_data(d, "raw", &len);
	printf("xpc %zu %s %lld %llu %g %d %zu %zu %lld\n", xpc_dictionary_get_count(d), xpc_dictionary_get_string(d, "s"),
	    xpc_dictionary_get_int64(d, "i"), xpc_dictionary_get_uint64(d, "u"), xpc_dictionary_get_double(d, "d"),
	    xpc_dictionary_get_bool(d, "b"), len, xpc_array_get_count(a), xpc_array_get_int64(a, 1));
	xpc_object_t c = xpc_copy(d);
	printf("xpc copy equal %d hash %d missing %lld %d\n", xpc_equal(c, d), xpc_hash(c) == xpc_hash(d),
	    xpc_dictionary_get_int64(d, "none"), xpc_dictionary_get_value(d, "none") == NULL);
	printf("xpc type %d %d %s\n", xpc_get_type(d) == XPC_TYPE_DICTIONARY, xpc_get_type(a) == XPC_TYPE_ARRAY,
	    xpc_type_get_name(xpc_get_type(a)));
	show("xpc description", d);
	xpc_release(c);
	xpc_release(a);
	xpc_release(d);
}

/* needs notifyd: under darwinator start it with launchd of d, else these calls answer errors */
static void
notifications(void)
{
	int t = 0, t2 = 0, v = -1, w = -1, x = -1;
	uint64_t state = 0;
	dispatch_semaphore_t s = dispatch_semaphore_create(0);

	uint32_t a = notify_register_check("org.pearos.base_test", &t);
	notify_check(t, &v);
	notify_check(t, &w);
	uint32_t b = notify_post("org.pearos.base_test");
	for (int i = 0; i < 100 && (notify_check(t, &x), x != 1); i++)
		usleep(10000);
	printf("notify %u %d %d %u %d\n", a, v, w, b, x);
	uint32_t c = notify_set_state(t, 42), d = notify_get_state(t, &state);
	printf("notify state %u %u %llu\n", c, d, state);
	uint32_t e = notify_register_dispatch("org.pearos.base_test", &t2, dispatch_get_global_queue(0, 0), ^(int token) { dispatch_semaphore_signal(s); });
	notify_post("org.pearos.base_test");
	printf("notify dispatch %u %d\n", e, dispatch_semaphore_wait(s, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
	uint32_t f = notify_cancel(t), g = notify_cancel(t2), h = notify_cancel(t);
	printf("notify cancel %u %u %u\n", f, g, h);
}

int
main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	threads();
	queues();
	platform();
	libc();
	rmf();
	printf("unwind %d\n", depth(20) - depth(10));
	xpc();
	notifications();
	printf("done\n");
	return 0;
}
