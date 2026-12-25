/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The Quarantine and Sandbox policies of the kernel through /usr/lib/libsandbox.1.dylib and __mac_syscall: the same program on macOS 26.7.2 (with
 * Apple's libsandbox or ours) and on darwinator prints the same lines.      policy_test SECTION [LIBSANDBOX]
 * SECTION: compile (libsandbox alone), quarantine, apply (the state of a sandboxed process; nothing is asked about an operation).
 * It works in a new folder of the current one (else /tmp).
 */
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

int __mac_syscall(const char *, int, void *);
int sandbox_check(pid_t, const char *, int, ...);
int sandbox_init(const char *, uint64_t, char **);

#define	ATTR	"com.apple.quarantine"

/* what the attribute of a path is; a time that a quarantined process wrote is printed as NOW */
static void
show(const char *path)
{
	char b[5000];
	ssize_t n = getxattr(path, ATTR, b, sizeof(b) - 1, 0, XATTR_NOFOLLOW);

	if (n < 0) {
		printf("  %s: none (%d)\n", path, errno);
		return;
	}
	b[n] = 0;
	char *t = strchr(b, ';');
	if (t != NULL && strlen(t) > 9 && t[9] == ';') {
		long when = strtol(t + 1, NULL, 16);

		if (labs(when - (long)time(NULL)) < 120)
			memcpy(t + 1, "NOW_NOW_", 8);
	}
	printf("  %s: [%zd] %.60s\n", path, n, b);
}

static void
apply(int call, const char *path, int fd, const char *text, size_t len)
{
	struct { uint64_t what, len; const char *data; } a = { path != NULL ? (uint64_t)(uintptr_t)path : (uint64_t)fd, len, text };
	int r;

	errno = 0;
	r = __mac_syscall("Quarantine", call, &a);
	printf("apply %#x %s '%.40s' %zu: %d %d\n", call, path != NULL ? path : "fd", text, len, r, r != 0 ? errno : 0);
	if (path != NULL)
		show(path);
}
#define	AP(path, text)	apply(0x51, path, 0, text, strlen(text) + 1)

static void
get(int call, const char *path, int fd, uint64_t size)
{
	char buf[5000];
	uint64_t len = size;
	struct { uint64_t what; uint64_t *len; char *data; } a = { path != NULL ? (uint64_t)(uintptr_t)path : (uint64_t)fd, &len, buf };
	int r;

	memset(buf, 0, sizeof(buf));
	errno = 0;
	r = __mac_syscall("Quarantine", call, &a);
	printf("read %#x %s %llu: %d %d %llu '%.60s'\n", call, path != NULL ? path : "fd", size, r, r != 0 ? errno : 0, len, buf);
}

static void
proc_show(void)
{
	char id[257] = { 0 }, md[65] = { 0 }, tr[64] = { 0 };
	struct { uint64_t is; char *i; uint64_t ms; char *m; uint64_t ts; char *t; uint64_t flags, pid; } a = { 0, id, 0, md, 0, tr, 0, 0 };
	int r;

	errno = 0;
	r = __mac_syscall("Quarantine", 0x54, &a);
	printf("proc self: %d %d %llu '%s' %llu '%s' %llu %#llx\n", r, r != 0 ? errno : 0, a.is, id, a.ms, md, a.ts, a.flags);
	a.pid = getpid();
	errno = 0;
	r = __mac_syscall("Quarantine", 0x55, &a);
	printf("proc pid: %d %d\n", r, r != 0 ? errno : 0);
}

static void
proc_set(const char *id, const char *md, uint64_t flags)
{
	struct { uint64_t pid; const char *id; uint64_t ms; const void *m, *t; uint64_t ts; const void *p; uint64_t ps, flags; } a =
	    { 0, id, strlen(md), md, "", 0, 0, 0, flags };
	int r;

	errno = 0;
	r = __mac_syscall("Quarantine", 0x57, &a);
	printf("proc set '%s' '%s' %#llx: %d %d\n", id, md, flags, r, r != 0 ? errno : 0);
}

static void
touch(const char *path)
{
	int fd = open(path, O_CREAT | O_WRONLY, 0644);

	if (fd < 0)
		printf("open %s: %d\n", path, errno);
	else
		close(fd);
}

static void
quarantine(const char *self)
{
	static const char *const texts[] = { "q/", "q/;;;", "q/1;;;", "q/0040;;;", "q/0100;1;a", "q/0081", "q/0081;", "q/0081;x", "q/0081;5f;a;b;c",
	    "q/zzzz;1;a;b", "x/0081;1;a;b", "q/0081;zz;a;b", "q/81;1;a;b", "q/00081;1;a;b", "0081;1;a;b", "q/2000;1;a;b", "q/10000;1;a;b",
	    "q/0000;1;a;b", "q/0003;1;a;b", "q/0004;1;a;b", "q/0005;1;a;b", "q/003f;1;a;b", "q/0101;1;a;b", "q/1001;1;a;b", "q/ffff;1;a;b" };
	static const int pflags[] = { 1, 2, 3, 4, 5, 6, 8, 0, 0x20, 0x24, 0x3f, 0x41, 0x42, 0x200, 0x2000 };
	static char big[6000];

	touch("f");
	touch("pre");
	mkdir("d", 0755);
	symlink("f", "l");
	get(0x50, "f", 0, 4096);
	get(0x50, "nothere", 0, 4096);
	get(0x58, "/", 0, 4096);
	get(0x58, "f", 0, 4096);
	for (int i = 0; i < (int)(sizeof(texts) / sizeof(texts[0])); i++) {
		unlink("g");
		touch("g");
		AP("g", texts[i]);
	}
	AP("f", "q/0081;5f000000;Safari;ABCD-1234");
	get(0x50, "f", 0, 4096);
	get(0x50, "f", 0, 32);
	get(0x50, "f", 0, 31);
	get(0x50, "l", 0, 4096);
	int fd = open("f", O_RDONLY);
	get(0x52, NULL, fd, 4096);
	apply(0x53, NULL, fd, "q/0041;2;b;c", 13);
	show("f");
	close(fd);
	get(0x52, NULL, 999, 100);
	int p[2];
	pipe(p);
	get(0x52, NULL, p[0], 100);
	apply(0x53, NULL, p[0], "q/0001;1;a;b", 13);
	AP("d", "q/0001;1;a;b");
	AP("l", "q/0001;1;a;b");
	AP("nothere", "q/0001;1;a;b");
	apply(0x59, ".", 0, "q/0001;1;a;b", 13);
	apply(0x51, "f", 0, "q/0001;1;a;b", 4);
	apply(0x51, "f", 0, "q/0001;1;a;b", 0);
	memset(big, 'a', sizeof(big) - 1);
	memcpy(big, "q/0001;1;", 9);
	apply(0x51, "g", 0, big, 4097);
	big[4095] = 0;
	apply(0x51, "g", 0, big, 4096);
	touch("ro");
	chmod("ro", 0400);
	AP("ro", "q/0001;1;a;b");
	AP("f", "q/");
	AP("f", "q/");

	proc_show();
	for (int i = 0; i < (int)(sizeof(pflags) / sizeof(pflags[0])); i++) {
		if (fork() == 0) {
			printf("== process flags %#x\n", pflags[i]);
			proc_set("org.pearos.agent", i == 0 ? "me;ta" : "", pflags[i]);
			proc_show();
			touch("new");
			show("new");
			mkdir("newdir", 0755);
			show("newdir");
			symlink("new", "newl");
			show("newl");
			mkfifo("fifo", 0600);
			show("fifo");
			int o = open("pre", O_WRONLY | O_TRUNC);
			write(o, "x", 1);
			close(o);
			touch("pre");
			show("pre");
			unlink("g");
			touch("g");
			AP("g", "q/0001;1;a;b;c");
			AP("g", "q/00c3;1;a");
			AP("g", "q/0004;;;");
			AP("g", "q/");
			errno = 0;
			int x = setxattr("pre", ATTR, "0081;1;a;b", 10, 0, 0);
			printf("setxattr: %d %d\n", x, x != 0 ? errno : 0);
			show("pre");
			unlink("pre");
			touch("pre");
			if (fork() == 0) {
				execl(self, self, "child", NULL);
				printf("exec: %d\n", errno);
				_exit(1);
			}
			wait(NULL);
			unlink("new");
			unlink("newl");
			unlink("fifo");
			rmdir("newdir");
			exit(0);
		}
		wait(NULL);
	}
	if (fork() == 0) {
		printf("== one after another\n");
		const int seq[] = { 4, 1, 2, 1, 4 };
		for (int i = 0; i < 5; i++) {
			proc_set("seq", "", seq[i]);
			proc_show();
		}
		exit(0);
	}
	wait(NULL);
	proc_show();
}

/* ---- libsandbox ---- */

static void *lib;
typedef void *(*compiler)(const char *, void *, char **);

static void
compiled(const char *how, const char *what, void *params)
{
	compiler c = (compiler)dlsym(lib, how);
	void (*release)(void *) = (void (*)(void *))dlsym(lib, "sandbox_free_profile");
	char *error = NULL;
	void *p = c(what, params, &error);

	/* the first line of an error: Apple's adds a backtrace of its Scheme */
	printf("%s '%.60s': %s [%.*s]\n", how + 16, what, p != NULL ? "profile" : "none", error != NULL ? (int)strcspn(error, "\n") : 0, error != NULL ? error : "");
	if (p != NULL)
		release(p);
}

static void
compile(void)
{
	static const char *const strings[] = { "(version 1)(allow default)", "(version 1)\n(deny default)\n", "(allow default)", "(version 2)(allow default)",
	    "(version 1)(allow default", "(version 1)(allow default))", "", "(version 1)", "(version 1) ; )\n(allow default)",
	    "(version 1)(allow file-read-data (literal \"/a))", "(version 1)(allow file-read-data (literal \"/a)(\"))",
	    "(version 1)(allow file-read-data (regex #\"^/a\"))" };
	static const char *const names[] = { "no-internet", "no-network", "no-write", "no-write-except-temporary", "pure-computation", "nope", "bsd.sb", "./nope" };
	void *(*create)(void) = (void *(*)(void))dlsym(lib, "sandbox_create_params");
	int (*set)(void *, const char *, const char *) = (int (*)(void *, const char *, const char *))dlsym(lib, "sandbox_set_param");
	void (*drop)(void *) = (void (*)(void *))dlsym(lib, "sandbox_free_params");
	struct { const char **items; uint64_t count, capacity; } *p = create();

	for (int i = 0; i < 5; i++) {
		static const char *const keys[] = { "A", "B", "A", "C", "D" };

		errno = 0;
		printf("set %s: %d, %llu of %llu\n", keys[i], set(p, keys[i], "v"), p->count, p->capacity);
	}
	errno = 0;
	printf("set null: %d %d %d\n", set(p, NULL, "1"), set(p, "B", NULL), errno);
	for (int i = 0; i < (int)(sizeof(strings) / sizeof(strings[0])); i++)
		compiled("sandbox_compile_string", strings[i], i == 0 ? p : NULL);
	for (int i = 0; i < (int)(sizeof(names) / sizeof(names[0])); i++) {
		compiled("sandbox_compile_named", names[i], NULL);
		if (i > 4)
			compiled("sandbox_compile_file", names[i], NULL);
	}
	compiled("sandbox_compile_file", "/nonexistent.sb", NULL);
	compiled("sandbox_compile_file", "", NULL);
	FILE *f = fopen("p.sb", "w");
	fputs("(version 1)\n(allow default)\n", f);
	for (int i = 0; i < 2000; i++)
		fprintf(f, ";; a line to make the file longer than one buffer, %d\n", i);
	fclose(f);
	char path[1024];
	getcwd(path, sizeof(path));
	strcat(path, "/p.sb");
	char *error = NULL;
	void *profile = ((compiler)dlsym(lib, "sandbox_compile_file"))(path, p, &error);
	printf("file: %d %d\n", profile != NULL, error != NULL);
	drop(p);
}

/* ---- the state of a process with a profile ---- */

static void
state(const char *tag)
{
	char container[1024] = { 0 };
	struct { uint64_t pid, zero; char *buf; uint64_t size; } c = { getpid(), 0, container, sizeof(container) };
	int sandboxed, r;

	sandboxed = sandbox_check(getpid(), NULL, 0);
	errno = 0;
	r = __mac_syscall("Sandbox", 4, &c);
	/* (in a forked child that has not executed a program macOS answers ESRCH instead of ENOTSUP, sandboxed or not: the number is not printed) */
	printf("%s: sandboxed %d, container %d '%s'\n", tag, sandboxed, r, container);
}

static void
init(const char *profile, uint64_t flags)
{
	char *error = NULL;
	int r;

	errno = 0;
	r = sandbox_init(profile, flags, &error);
	printf("init '%.50s' %llu: %d %d [%.*s]\n", profile, flags, r, r != 0 ? errno : 0, error != NULL ? (int)strcspn(error, "\n") : 0, error != NULL ? error : "");
}

static void
apply_state(const char *self)
{
	static const struct { const char *a; uint64_t fa; const char *b; uint64_t fb; } t[] = {
		{ "(version 1)(allow default)", 0, "(version 1)(allow default)", 0 },
		{ "(version 1)(allow default)", 0, "(version 1)(deny default)", 0 },
		{ "(version 1)(allow default)", 0, "no-network", 1 },
		{ "(version 1)(deny default)(allow sysctl-read)", 0, "(version 1)(allow default)", 0 },
		{ "no-network", 1, "(version 1)(allow default)", 0 },
		{ "pure-computation", 1, "pure-computation", 1 },
		{ "nope", 1, "(version 1)(allow", 0 },
	};

	state("before");
	printf("builtin:");
	static const char *const n[] = { "no-internet", "no-network", "no-write", "no-write-except-temporary", "pure-computation", "bsd", "nope" };
	for (int i = 0; i < 7; i++) {
		const char *a[] = { n[i] };

		errno = 0;
		int r = __mac_syscall("Sandbox", 0x16, a);
		printf(" %d/%d", r, r != 0 ? errno : 0);
	}
	printf("\n");
	for (int i = 0; i < (int)(sizeof(t) / sizeof(t[0])); i++) {
		if (fork() == 0) {
			init(t[i].a, t[i].fa);
			state("after");
			init(t[i].b, t[i].fb);
			state("then");
			if (i == 0) {
				printf("parent: %d, no such process: %d\n", sandbox_check(getppid(), NULL, 0), sandbox_check(999999, NULL, 0));
				if (fork() == 0) {
					state("fork child");
					execl(self, self, "state", NULL);
					printf("exec: %d\n", errno);
					_exit(1);
				}
				wait(NULL);
			}
			exit(0);
		}
		wait(NULL);
	}
	state("after all");
}

int
main(int argc, char **argv)
{
	char self[1024], dir[] = "policy.XXXXXX";
	const char *section = argc > 1 ? argv[1] : "compile";

	setvbuf(stdout, NULL, _IONBF, 0);
	if (strcmp(section, "child") == 0) {
		printf("[child]\n");
		proc_show();
		unlink("child_new");
		touch("child_new");
		show("child_new");
		unlink("child_new");
		return 0;
	}
	if (strcmp(section, "state") == 0) {
		state("exec child");
		return 0;
	}
	if (realpath(argv[0], self) == NULL)
		strcpy(self, argv[0]);
	if ((access(".", W_OK) != 0 && chdir("/tmp") != 0) || mkdtemp(dir) == NULL || chdir(dir) != 0) {
		printf("no folder: %d\n", errno);
		return 1;
	}
	if (strcmp(section, "compile") == 0) {
		if ((lib = dlopen(argc > 2 ? argv[2] : "/usr/lib/libsandbox.1.dylib", RTLD_NOW | RTLD_LOCAL)) == NULL) {
			printf("%s\n", dlerror());
			return 1;
		}
		compile();
	} else if (strcmp(section, "quarantine") == 0)
		quarantine(self);
	else
		apply_state(self);
	static const char *const made[] = { "f", "pre", "d", "l", "g", "ro", "p.sb" };
	chdir(dir);
	for (int i = 0; i < 7; i++)
		if (unlink(made[i]) != 0)
			rmdir(made[i]);
	chdir("..");
	rmdir(dir);
	return 0;
}
