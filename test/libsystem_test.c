/* SPDX-License-Identifier: BSD-2-Clause
 * What of libSystem works on our own build (run with kern.darwinator.use_cache=0 in a root that holds only our files).  Exit status = failed checks. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <dlfcn.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <dirent.h>
#include <regex.h>
#include <glob.h>
#include <spawn.h>
#include <math.h>
#include <signal.h>
#include <sys/time.h>
/* the header tree of the build has no <spawn.h> with the functions */
extern int posix_spawn(pid_t *, const char *, const void *, const void *, char *const [], char *const []);
#include <uuid/uuid.h>
#include <arpa/inet.h>
#include <pwd.h>
#include <grp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <mach/mach.h>
#include <mach/exc.h>
#include <mach/message.h>
extern boolean_t exc_server(mach_msg_header_t *, mach_msg_header_t *);
unsigned os_inet_checksum(const void *, unsigned, unsigned); int proc_listpidspath(unsigned, unsigned, const char *, unsigned, void *, int);
extern kern_return_t host_get_exception_ports(host_priv_t, exception_mask_t, exception_mask_t *, mach_msg_type_number_t *, mach_port_t *, exception_behavior_t *, thread_state_flavor_t *);
static int exc_seen; static exception_type_t exc_type; static exception_data_type_t exc_code0;
/* found by exc_server through dlsym(RTLD_DEFAULT, "catch_exception_raise"), as in Apple's exc_catcher.c */
kern_return_t catch_exception_raise(mach_port_t p, mach_port_t t, mach_port_t k, exception_type_t e, exception_data_t c, mach_msg_type_number_t n)
{ exc_seen = 1; exc_type = e; exc_code0 = n ? c[0] : -1; return KERN_SUCCESS; }

static int failed;
#define CHECK(name, c) do { int res_ = !!(c); printf("%-4s %s\n", res_ ? "ok" : "FAIL", name); fflush(stdout); failed += !res_; } while (0)

static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static int counter;
static void *worker(void *a) { for (int i = 0; i < 10000; i++) { pthread_mutex_lock(&m); counter++; pthread_mutex_unlock(&m); } return a; }
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

/* the library that holds a function, by the name Apple's split layout gives it */
static int from(const void *f, const char *lib) { Dl_info d; return dladdr(f, &d) && strstr(d.dli_fname, lib); }

static void on_alrm(int sig) { (void)sig; }
static int cmp_int(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "child"))
		return 9;
	char b[128];
	CHECK("printf/snprintf integers and strings", snprintf(b, sizeof b, "%d %s %x", 42, "pear", 255) == 10 && !strcmp(b, "42 pear ff"));
	CHECK("snprintf double", (snprintf(b, sizeof b, "%.3f %g", 3.14159, 0.5), !strcmp(b, "3.142 0.5")));
	CHECK("strtod", strtod("2.5", NULL) == 2.5);
	CHECK("argv", argc >= 1 && argv[0] != NULL);
	setenv("PEAR", "1", 1);
	CHECK("setenv/getenv", getenv("PEAR") && !strcmp(getenv("PEAR"), "1"));

	void *p[512]; int ok = 1;
	for (int r = 0; r < 20; r++) {
		for (int i = 0; i < 512; i++) { size_t n = 1 + (size_t)((i * 7919 + r) % 40000); p[i] = malloc(n); if (!p[i]) ok = 0; else memset(p[i], i, n); }
		for (int i = 0; i < 512; i++) free(p[i]);
	}
	CHECK("malloc many blocks", ok);
	void *big = realloc(malloc(100), 8 << 20);
	CHECK("realloc to 8 MB", big != NULL); free(big);

	int v[5] = { 5, 3, 1, 4, 2 }; qsort(v, 5, sizeof *v, cmp);
	CHECK("qsort", v[0] == 1 && v[4] == 5);

	FILE *f = fopen("/tmp/libsystem_test", "w+"); long n = 0;
	if (f) { fprintf(f, "%d\n", 1234); rewind(f); if (fscanf(f, "%ld", &n) != 1) n = 0; fclose(f); unlink("/tmp/libsystem_test"); }
	CHECK("stdio file write/scan", n == 1234);
	CHECK("errno", open("/nonexistent", O_RDONLY) < 0 && errno == ENOENT && strlen(strerror(errno)) > 0);

	time_t t = time(NULL); struct tm tm;
	CHECK("time/gmtime_r", t > 1700000000 && gmtime_r(&t, &tm) && tm.tm_year >= 123);

	pthread_t th[4]; ok = 1;
	for (int i = 0; i < 4; i++) ok &= !pthread_create(&th[i], NULL, worker, NULL);
	for (int i = 0; i < 4 && ok; i++) ok &= !pthread_join(th[i], NULL);
	CHECK("pthread create/join/mutex", ok && counter == 40000);

	pid_t pid = fork();
	if (pid == 0) { void *q = malloc(64); free(q); _exit(7); }
	int st = 0;
	CHECK("fork/waitpid", pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 7);

	CHECK("dlopen/dlsym", ({ void *h = dlopen("/usr/lib/libSystem.B.dylib", RTLD_NOW); h && dlsym(h, "printf"); }));
	CHECK("split: malloc from libsystem_malloc", from((void *)malloc, "libsystem_malloc"));
	CHECK("split: getpid from libsystem_kernel", from((void *)getpid, "libsystem_kernel"));
	CHECK("split: fprintf from libsystem_c", from((void *)fprintf, "libsystem_c"));
	CHECK("split: memcpy/strlen from libsystem_platform", from((void *)strlen, "libsystem_platform"));
	CHECK("split: pthread_create from libsystem_pthread", from((void *)pthread_create, "libsystem_pthread"));

	struct stat sb;
	CHECK("stat$INODE64", stat("/usr/lib/libSystem.B.dylib", &sb) == 0 && sb.st_size > 0 && S_ISREG(sb.st_mode));
	DIR *d = opendir("/usr/lib/system"); struct dirent *de; int libs = 0;
	while (d && (de = readdir(d))) libs += strstr(de->d_name, ".dylib") != NULL;
	if (d) closedir(d);
	CHECK("opendir/readdir$INODE64", libs >= 9);
	regex_t re; regmatch_t rm[2];
	CHECK("regcomp/regexec", regcomp(&re, "pe(a+)r", REG_EXTENDED) == 0 && regexec(&re, "a peaar", 2, rm, 0) == 0 && rm[1].rm_eo - rm[1].rm_so == 2);
	glob_t gl;
	CHECK("glob", glob("/usr/lib/system/libsystem_[cm]*.dylib", 0, NULL, &gl) == 0 && gl.gl_pathc >= 3);
	uuid_t u; uuid_string_t us, us2; uuid_generate(u); uuid_unparse(u, us);
	CHECK("uuid", uuid_parse(us, u) == 0 && (uuid_unparse(u, us2), !strcmp(us, us2)));
	struct in_addr ia;
	CHECK("inet_pton", inet_pton(AF_INET, "10.1.2.3", &ia) == 1 && ntohl(ia.s_addr) == 0x0a010203);
	time_t before = time(NULL);
	CHECK("usleep", usleep(1100000) == 0 && time(NULL) > before);
	/* sleep() asks for the time left: nanosleep() calls clock_get_time() on the clock service (darwinator answers it since the clock MIG) */
	struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
	CHECK("sleep", sleep(1) == 0 && (clock_gettime(CLOCK_MONOTONIC, &t1), (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 >= 990));
	struct timespec rq = { 0, 50000000 }, rm2; CHECK("nanosleep", nanosleep(&rq, &rm2) == 0);
	/* nanosleep() interrupted by a signal returns the time left (clock_get_time of the clock service) */
	{
		struct itimerval it = { { 0, 0 }, { 0, 100000 } }; struct timespec rq3 = { 2, 0 }, rm3 = { 0, 0 };
		signal(SIGALRM, on_alrm); setitimer(ITIMER_REAL, &it, NULL);
		int r3 = nanosleep(&rq3, &rm3);
		CHECK("nanosleep interrupted: EINTR and the time left", r3 == -1 && errno == EINTR && rm3.tv_sec == 1 && rm3.tv_nsec > 700000000);
	}
	{	/* the plain _select and _pselect of libsystem_kernel (Apple exports them besides select$1050 and select$DARWIN_EXTSN); legacy: at least 10 ms for a smaller timeout */
		int (*sel)(int, void *, void *, void *, struct timeval *) = dlsym(RTLD_DEFAULT, "select");
		struct timeval tv = { 0, 1000 }, t0, t1; gettimeofday(&t0, NULL);
		int r4 = sel ? sel(0, NULL, NULL, NULL, &tv) : -2; gettimeofday(&t1, NULL);
		CHECK("plain select(): timeout, at least 10 ms (legacy)", r4 == 0 && (t1.tv_sec - t0.tv_sec) * 1000000 + (t1.tv_usec - t0.tv_usec) >= 9000 && dlsym(RTLD_DEFAULT, "pselect") && dlsym(RTLD_DEFAULT, "getaudit"));
	}
	/* the objects that need libdispatch, libxpc or libnotify exist only when tools/split.py ran with PEAR_EXTERNAL=1 and the root has those libraries */
	if (dlsym(RTLD_DEFAULT, "psort") && dlsym(RTLD_DEFAULT, "dispatch_group_create")) {
		int a[2000]; for (int i = 0; i < 2000; i++) a[i] = (i * 7919) % 2003;
		void (*ps)(void *, size_t, size_t, int (*)(const void *, const void *)) = dlsym(RTLD_DEFAULT, "psort");
		ps(a, 2000, sizeof a[0], cmp_int);
		int ok = 1; for (int i = 1; i < 2000; i++) ok &= a[i - 1] <= a[i];
		CHECK("psort (libsystem_c with libdispatch)", ok);
		void *(*fi)(void) = dlsym(RTLD_DEFAULT, "filesec_init"); void (*ff)(void *) = dlsym(RTLD_DEFAULT, "filesec_free");
		CHECK("filesec_init/free", fi && ff && ({ void *fs = fi(); fs ? (ff(fs), 1) : 0; }));
		CHECK("libsystem_info NIS: yp_get_default_domain exists", dlsym(RTLD_DEFAULT, "yp_get_default_domain") != NULL);
	}
	/* libsystem_m: Apple's Libm, built from source */
	volatile double two = 2.0, half = 0.5, e25 = 2.5;
	CHECK("split: sin from libsystem_m", from((void *)sin, "libsystem_m"));
	CHECK("libm: sqrt, pow, exp, log", sqrt(two) == 1.4142135623730951 && pow(two, 10) == 1024.0 && exp(0) == 1.0 && log(1) == 0 && fabs(log(two) - 0.6931471805599453) < 1e-15);
	CHECK("libm: sin, cos, atan2", fabs(sin(half) - 0.479425538604203) < 1e-15 && fabs(cos(half) - 0.8775825618903728) < 1e-15 && fabs(atan2(1, 1) * 4 - 3.141592653589793) < 1e-15);
	CHECK("libm: nearbyint (comm page capability word)", nearbyint(e25) == 2.0 && nearbyint(-e25) == -2.0 && rint(3.5) == 4.0 && floor(-e25) == -3.0 && ceil(e25) == 3.0);
	CHECK("libm: fma, fpclassify, frexp", fma(two, two, 1) == 5.0 && fpclassify(0.0) == FP_ZERO && fpclassify(1e-310) == FP_SUBNORMAL && ({ int ex; double m = frexp(8.0, &ex); m == 0.5 && ex == 4; }));
	/* Libinfo, on the files run.sh puts in ROOT/etc */
	struct passwd *pw = getpwnam("pear");
	CHECK("getpwnam (Libinfo, /etc)", pw && pw->pw_uid == 501 && !strcmp(pw->pw_dir, "/Users/pear"));
	CHECK("split: getpwnam from libsystem_info", from((void *)getpwnam, "libsystem_info"));
	pw = getpwuid(0);
	CHECK("getpwuid", pw && !strcmp(pw->pw_name, "root"));
	struct group *gr = getgrnam("staff");
	CHECK("getgrnam", gr && gr->gr_gid == 20 && gr->gr_mem[0] && !strcmp(gr->gr_mem[0], "pear"));
	struct addrinfo hint = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *ai = NULL;
	CHECK("getaddrinfo numeric", getaddrinfo("10.1.2.3", "80", &hint, &ai) == 0 && ai &&
	    ntohl(((struct sockaddr_in *)ai->ai_addr)->sin_addr.s_addr) == 0x0a010203 && ntohs(((struct sockaddr_in *)ai->ai_addr)->sin_port) == 80);
	if (ai) freeaddrinfo(ai);
	ai = NULL;
	CHECK("getaddrinfo from /etc/hosts", getaddrinfo("pearhost", NULL, &hint, &ai) == 0 && ai &&
	    ntohl(((struct sockaddr_in *)ai->ai_addr)->sin_addr.s_addr) == 0xc0000207);
	if (ai) freeaddrinfo(ai);
	struct sockaddr_in sa = { .sin_len = sizeof sa, .sin_family = AF_INET, .sin_port = htons(80), .sin_addr.s_addr = htonl(0x0a010203) };
	char h[64], sv[32];
	CHECK("getnameinfo numeric", getnameinfo((struct sockaddr *)&sa, sizeof sa, h, sizeof h, sv, sizeof sv, NI_NUMERICHOST | NI_NUMERICSERV) == 0 &&
	    !strcmp(h, "10.1.2.3") && !strcmp(sv, "80"));
	pid_t sp; char *av[] = { argv[0], "child", NULL }, *ev[] = { NULL }; st = 0;
	CHECK("posix_spawn", posix_spawn(&sp, argv[0], NULL, NULL, av, ev) == 0 && waitpid(sp, &st, 0) == sp && WEXITSTATUS(st) == 9);
	{	/* exc_server (MIG server of exc.defs, libsystem_kernel) dispatches a crafted exception_raise request to catch_exception_raise */
		struct { mach_msg_header_t h; mach_msg_body_t b; mach_msg_port_descriptor_t th, tk; NDR_record_t ndr; exception_type_t ex; mach_msg_type_number_t cn; exception_data_type_t code[2]; } rq;
		union { mach_msg_header_t h; char pad[256]; } rp;
		memset(&rq, 0, sizeof rq); memset(&rp, 0, sizeof rp);
		rq.h.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
		rq.h.msgh_size = sizeof rq; rq.h.msgh_id = 2401; rq.b.msgh_descriptor_count = 2;
		rq.th.name = 0x103; rq.th.disposition = MACH_MSG_TYPE_MOVE_SEND; rq.th.type = MACH_MSG_PORT_DESCRIPTOR;
		rq.tk.name = 0x203; rq.tk.disposition = MACH_MSG_TYPE_MOVE_SEND; rq.tk.type = MACH_MSG_PORT_DESCRIPTOR;
		rq.ndr = NDR_record; rq.ex = EXC_BAD_ACCESS; rq.cn = 2; rq.code[0] = 77; rq.code[1] = 5;
		boolean_t ok = exc_server(&rq.h, &rp.h);
		CHECK("exc_server dispatches exception_raise", ok && exc_seen && exc_type == EXC_BAD_ACCESS && exc_code0 == 77 && rp.h.msgh_id == 2501);
		boolean_t bad = exc_server(&(mach_msg_header_t){ .msgh_size = sizeof(mach_msg_header_t), .msgh_id = 9999 }, &rp.h);
		CHECK("exc_server refuses an unknown id", !bad);
		CHECK("host_get_exception_ports is exported", (void *)host_get_exception_ports != NULL);
		/* libsyscall's skywalk checksum (Apple's source, built as is): the RFC 1071 example, 00 01 f2 03 f4 f5 f6 f7 sums to 0xddf2 in network order; the function returns the folded sum (not its complement) as host-order 16-bit words: 0xf2dd */
		{ static const unsigned char d[8] = { 0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7 }; unsigned r = os_inet_checksum(d, 8, 0);
		  printf("     os_inet_checksum = %#x\n", r); CHECK("os_inet_checksum (RFC 1071 example)", r == 0xf2dd); }
		CHECK("proc_listpidspath is exported", (void *)proc_listpidspath != NULL);
	}
	printf("%d check(s) failed\n", failed);
	return failed;
}
