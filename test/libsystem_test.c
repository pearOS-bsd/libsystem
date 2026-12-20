/* SPDX-License-Identifier: BSD-2-Clause
 * What of libSystem works on our own build (run with kern.darwinator.use_cache=0 in a root that holds only our files).  Exit status = failed checks. */
#include <stdio.h>
#include <stdint.h>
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

static volatile int got;
static void bsd_hnd(int sg) { got = sg; }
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
	/* libsystem_c: the variants Apple's Libc builds besides the base names (INODE32, PRE1050, cancelable, $DARWIN_EXTSN), the emulated calls, the aliases, arc4random */
	{
		const char *names[] = { "opendir", "readdir", "readdir_r", "rewinddir", "seekdir", "telldir", "scandir", "scandir_b", "fdopendir", "alphasort", "fts_open", "fts_read", "glob", "glob_b", "ftw", "nftw",
			"getmntinfo", "daemon", "popen$DARWIN_EXTSN", "lockf", "system", "sigpause", "brk", "sbrk", "bsd_signal", "lchflags", "lchmod", "lutimes", "tcgetsid",
			"setrunelocale", "__getonlyClocaleconv", "__setonlyClocaleconv", "arc4random_stir", "arc4random_addrandom", "memcpy", "memset_pattern4", "memset_pattern8", "memset_pattern16", "strlen", "bzero", "bcmp", NULL };
		/* the utmpx objects need libsystem_asl, statx_np and psort libxpc and libdispatch: kept only when the root is built with PEAR_EXTERNAL=1 */
		const char *utmpx[] = {	"statx_np", "lstatx_np", "fstatx_np", "psort", "getutxent", "setutxent", "endutxent", "pututxline", "getutxid", "getutxline", "utmpxname", "getlastlogx", "getutmp", "getutmpx", "login", "logout", "logwtmp", NULL };
		int miss = 0; for (int i = 0; names[i]; i++) if (!dlsym(RTLD_DEFAULT, names[i])) { printf("   missing: %s\n", names[i]); miss++; }
		CHECK("libsystem_c: variant, emulated and alias names are all exported", miss == 0);
		if (dlsym(RTLD_DEFAULT, "psort")) { miss = 0; for (int i = 0; utmpx[i]; i++) if (!dlsym(RTLD_DEFAULT, utmpx[i])) { printf("   missing: %s\n", utmpx[i]); miss++; }
			CHECK("libsystem_c: utmpx names are all exported", miss == 0); }
		else printf("skip utmpx names (root built without PEAR_EXTERNAL)\n");
		struct d32 { uint32_t ino; uint16_t reclen; uint8_t type, namlen; char name[256]; };
		void *(*od)(const char *) = dlsym(RTLD_DEFAULT, "opendir"), *(*od64)(const char *) = dlsym(RTLD_DEFAULT, "opendir$INODE64");
		struct d32 *(*rd)(void *) = dlsym(RTLD_DEFAULT, "readdir"); struct dirent *(*rd64)(void *) = dlsym(RTLD_DEFAULT, "readdir$INODE64");
		int (*cd)(void *) = dlsym(RTLD_DEFAULT, "closedir");
		if (od && od64 && rd && rd64 && cd) {
			void *a = od("/etc"), *b = od64("/etc"); int same = a && b, n = 0;
			while (same) {
				struct d32 *x = rd(a); struct dirent *y = rd64(b);
				if (!x || !y) { same = !x && !y; break; }
				same = !strcmp(x->name, y->d_name) && x->ino == (uint32_t)y->d_ino && x->namlen == y->d_namlen; n++;
			}
			CHECK("opendir/readdir (32-bit inode) and the $INODE64 pair list /etc alike", same && n > 3);
			if (a) cd(a); if (b) cd(b);
		}
		{ uint32_t seen[8] = { 0 }; int ok = 1; for (int i = 0; i < 200; i++) { uint32_t v = arc4random_uniform(8); ok &= v < 8; seen[v]++; }
		  int all = 1; for (int i = 0; i < 8; i++) all &= seen[i] > 0;
		  unsigned char z[40] = { 0 }; arc4random_buf(z, sizeof z); int nz = 0; for (int i = 0; i < 40; i++) nz += z[i] != 0;
		  CHECK("arc4random_uniform stays below the bound and reaches every value; arc4random_buf fills", ok && all && nz > 20 && arc4random_uniform(1) == 0 && arc4random() != arc4random()); }
		{ unsigned char b[12]; void (*mp)(void *, const void *, size_t) = dlsym(RTLD_DEFAULT, "memset_pattern4"); const char p4[4] = { 1, 2, 3, 4 };
		  if (mp) { mp(b, p4, 10); CHECK("memset_pattern4 (alias of libsystem_platform)", !memcmp(b, "\1\2\3\4\1\2\3\4\1\2", 10)); } }
		{ void *(*bs)(int, void (*)(int)) = dlsym(RTLD_DEFAULT, "bsd_signal"); 
		  if (bs) { bs(SIGUSR1, bsd_hnd); raise(SIGUSR1); CHECK("bsd_signal installs a handler", got == SIGUSR1); } }
		{ int (*ts)(int) = dlsym(RTLD_DEFAULT, "tcgetsid"); if (ts) CHECK("tcgetsid(-1) fails with EBADF", ts(-1) == -1 && errno == EBADF); }
		{ int (*gs)(void) = dlsym(RTLD_DEFAULT, "__getonlyClocaleconv"), (*ss)(int) = dlsym(RTLD_DEFAULT, "__setonlyClocaleconv");
		  if (gs && ss) CHECK("__setonlyClocaleconv returns the old value", gs() == 0 && ss(1) == 0 && gs() == 1 && ss(0) == 1); }
		{ int (*lk)(int, int, long) = dlsym(RTLD_DEFAULT, "lockf"); int fd = open("/tmp/lockf_t", O_RDWR | O_CREAT, 0600);
		  if (lk && fd >= 0) { CHECK("lockf (cancelable variant): lock and unlock", lk(fd, 1 /* F_LOCK */, 0) == 0 && lk(fd, 0 /* F_ULOCK */, 0) == 0); close(fd); unlink("/tmp/lockf_t"); } }
		{ int (*sy)(const char *) = dlsym(RTLD_DEFAULT, "system"); if (sy && access("/bin/sh", X_OK) == 0) CHECK("system (cancelable variant) runs a shell", ((sy("exit 7") >> 8) & 255) == 7); }
	}
	printf("%d check(s) failed\n", failed);
	return failed;
}
