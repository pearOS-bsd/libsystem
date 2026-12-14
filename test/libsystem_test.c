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

static int failed;
#define CHECK(name, c) do { int res_ = !!(c); printf("%-4s %s\n", res_ ? "ok" : "FAIL", name); fflush(stdout); failed += !res_; } while (0)

static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static int counter;
static void *worker(void *a) { for (int i = 0; i < 10000; i++) { pthread_mutex_lock(&m); counter++; pthread_mutex_unlock(&m); } return a; }
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

int main(int argc, char **argv)
{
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
	printf("%d check(s) failed\n", failed);
	return failed;
}
