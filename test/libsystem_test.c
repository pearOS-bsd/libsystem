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
/* the header tree of the build has no <spawn.h> with the functions */
extern int posix_spawn(pid_t *, const char *, const void *, const void *, char *const [], char *const []);
#include <uuid/uuid.h>
#include <arpa/inet.h>
#include <pwd.h>
#include <grp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

static int failed;
#define CHECK(name, c) do { int res_ = !!(c); printf("%-4s %s\n", res_ ? "ok" : "FAIL", name); fflush(stdout); failed += !res_; } while (0)

static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static int counter;
static void *worker(void *a) { for (int i = 0; i < 10000; i++) { pthread_mutex_lock(&m); counter++; pthread_mutex_unlock(&m); } return a; }
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

/* the library that holds a function, by the name Apple's split layout gives it */
static int from(const void *f, const char *lib) { Dl_info d; return dladdr(f, &d) && strstr(d.dli_fname, lib); }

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
	CHECK("opendir/readdir$INODE64", libs == 8);
	regex_t re; regmatch_t rm[2];
	CHECK("regcomp/regexec", regcomp(&re, "pe(a+)r", REG_EXTENDED) == 0 && regexec(&re, "a peaar", 2, rm, 0) == 0 && rm[1].rm_eo - rm[1].rm_so == 2);
	glob_t gl;
	CHECK("glob", glob("/usr/lib/system/libsystem_[cm]*.dylib", 0, NULL, &gl) == 0 && gl.gl_pathc == 2);
	uuid_t u; uuid_string_t us, us2; uuid_generate(u); uuid_unparse(u, us);
	CHECK("uuid", uuid_parse(us, u) == 0 && (uuid_unparse(u, us2), !strcmp(us, us2)));
	struct in_addr ia;
	CHECK("inet_pton", inet_pton(AF_INET, "10.1.2.3", &ia) == 1 && ntohl(ia.s_addr) == 0x0a010203);
	time_t before = time(NULL);
	/* not sleep(): it asks for the time left, and nanosleep() then calls clock_get_time(), which darwinator does not answer yet */
	CHECK("usleep", usleep(1100000) == 0 && time(NULL) > before);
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
	printf("%d check(s) failed\n", failed);
	return failed;
}
