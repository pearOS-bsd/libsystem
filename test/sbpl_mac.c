/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * macOS only: the profile compiler of our libsandbox (src/closed/libsandbox/sbpl.c) against Apple's.  Each profile is compiled by
 * both; a child enters each byte code and the kernel of the Mac is asked the same questions of both: the answers must be equal.
 *   cc -o sbpl_mac test/sbpl_mac.c src/closed/libsandbox/sbpl.c -lsandbox && ./sbpl_mac
 */
#include <sys/stat.h>
#include <sys/wait.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/closed/libsandbox/sbpl.h"

struct prof { char *name; void *data; size_t len; };
extern struct prof *sandbox_compile_string(const char *, void *, char **);
extern int sandbox_apply(struct prof *);
extern int sandbox_check(pid_t, const char *, int, ...);

#define	D	"/private/tmp/sbpl"
#define	NOREPORT 0x40000000

static const char *const profiles[] = {
	"(version 1)(deny default)",
	"(version 1)(allow default)",
	"(version 1)(deny default)(allow file-read* (literal \"" D "/a\"))",
	"(version 1)(deny default)(allow file-read* (literal \"" D "/A\") (literal \"" D "/ab\") (subpath \"" D "/dir\"))",
	"(version 1)(deny default)(allow file-write* (subpath \"" D "/dir/\"))(allow file-read-metadata (prefix \"" D "/d\"))",
	"(version 1)(allow default)(deny file-read-data (subpath \"" D "\"))(allow file-read-data (literal \"" D "/ab\"))",
	"(version 1)(deny default)(allow file-read-data (literal \"" D "/a\"))(deny file-read* (literal \"" D "/a\"))",
	"(version 1)(deny default)(deny file-read-data (literal \"" D "/a\"))(allow file-read* (literal \"" D "/a\"))",
	"(version 1)(allow default)(deny file*)(allow file-read* (literal \"" D "/a\"))",
	"(version 1)(allow default)(deny file-read*)(allow file* (literal \"" D "/a\"))",
	"(version 1)(deny default)(allow file-read-data (require-all (subpath \"" D "\") (require-not (literal \"" D "/a\")) (vnode-type REGULAR-FILE)))",
	"(version 1)(deny default)(allow file-read-data (require-any (literal \"" D "/a\") (require-all (subpath \"" D "/dir\") (require-not (literal \"" D "/dir/x.txt\")))))",
	"(version 1)(deny default)(allow file-read-data (regex #\"^" D "/dir/[a-z0-9]+\\.(txt|dat)$\"))",
	"(version 1)(deny default)(allow file-read-data (regex #\"/x[.]t.t$\") (regex #\"^" D "/(dir/)*a+b?$\"))",
	"(version 1)(deny default)(allow file-read-data (regex #\"^" D "/.*/[^a-c]\\.txt\") (regex #\"^" D "/ab*$\"))",
	"(version 1)(deny default)(define d \"" D "\")(allow file-read-data (literal (string-append d \"/b\")))(if (equal? d \"x\") (allow file-read-data (literal (string-append d \"/a\"))))",
	"(version 1)(deny default)(allow mach-lookup (global-name \"com.example.one\") (global-name-prefix \"org.x.\"))(allow mach-register (local-name \"loc\"))",
	"(version 1)(deny default)(allow mach-lookup (global-name-regex #\"^com[.]apple[.]foo\") (global-name \"com.Example.Two\"))",
	"(version 1)(deny default)(allow ipc-posix-shm-read-data (ipc-posix-name \"apple.shm.x\") (ipc-posix-name-regex #\"^abc[.]\"))",
	"(version 1)(deny default)(allow process-exec (literal \"/bin/ls\"))(allow process-fork)",
	"(version 1)(deny default)(allow file* mach* process* (subpath \"" D "\"))",
};

static const char *const files[] = { D, D "/a", D "/ab", D "/abb", D "/b", D "/dir", D "/dir/x.txt", D "/dir/y.dat", D "/dir/z.bin",
    D "/dir/aab", D "/dir/d.txt", "/bin/ls", "/usr/lib", "/private/tmp" };
static const char *const fileops[] = { "file-read-data", "file-read-metadata", "file-write-data", "file-write-create",
    "file-write-unlink", "file-read-xattr", "process-exec*", "process-fork", "file-ioctl" };
static const struct { const char *op, *name; int type; } names[] = {
	{ "mach-lookup", "com.example.one", 2 }, { "mach-lookup", "com.Example.Two", 2 }, { "mach-lookup", "com.example.two", 2 },
	{ "mach-lookup", "org.x.y", 2 }, { "mach-lookup", "org.y", 2 }, { "mach-lookup", "com.apple.foo.bar", 2 },
	{ "mach-lookup", "com.apple.fo", 2 }, { "mach-register", "loc", 3 }, { "mach-register", "local", 3 },
	{ "ipc-posix-shm-read-data", "apple.shm.x", 17 }, { "ipc-posix-shm-read-data", "abc.d", 17 },
	{ "ipc-posix-shm-read-data", "abcd", 17 },
};

#define	NQ	(sizeof(files) / sizeof(files[0]) * sizeof(fileops) / sizeof(fileops[0]) + sizeof(names) / sizeof(names[0]))

/* the answers of the kernel about a child in this byte code; false: it cannot enter */
static int
ask(struct prof *p, int *answer)
{
	int n = 0;
	size_t i, j;
	pid_t pid;

	if ((pid = fork()) < 0)
		return 0;
	if (pid == 0) {
		if (sandbox_apply(p) != 0)
			_exit(1);
		for (;;)		/* "deny default" leaves no call to tell the parent with: it asks the kernel */
			;
	}
	while (sandbox_check(pid, NULL, 0) != 1) {
		if (waitpid(pid, NULL, WNOHANG) != 0)
			return 0;
		usleep(1000);
	}
	for (i = 0; i < sizeof(files) / sizeof(files[0]); i++)
		for (j = 0; j < sizeof(fileops) / sizeof(fileops[0]); j++)
			answer[n++] = sandbox_check(pid, fileops[j], 1 | NOREPORT, files[i]);
	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		answer[n++] = sandbox_check(pid, names[i].op, names[i].type | NOREPORT, names[i].name);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	return 1;
}

int
main(void)
{
	static const char *const files_made[] = { D "/a", D "/ab", D "/abb", D "/b", D "/dir/x.txt", D "/dir/y.dat", D "/dir/z.bin",
	    D "/dir/aab", D "/dir/d.txt" };
	int apple[NQ], ours[NQ], wrong = 0, checked = 0;
	size_t n, i, q;
	FILE *f;

	setvbuf(stdout, NULL, _IOLBF, 0);
	mkdir(D, 0700);
	mkdir(D "/dir", 0700);
	for (i = 0; i < sizeof(files_made) / sizeof(files_made[0]); i++)
		if ((f = fopen(files_made[i], "a")) != NULL)
			fclose(f);
	for (n = 0; n < sizeof(profiles) / sizeof(profiles[0]); n++) {
		char *error = NULL;
		struct prof *a = sandbox_compile_string(profiles[n], NULL, &error), b = { NULL, NULL, 0 };

		if (a == NULL) {
			printf("FAIL profile %zu: Apple's compiler refuses it: %s\n", n, error);
			wrong++;
			continue;
		}
		if (((unsigned char *)a->data)[4] != 200) {
			printf("sbpl_mac: SKIP, this macOS compiles profiles with %u operations, not 200\n", ((unsigned char *)a->data)[4]);
			return 0;
		}
		if (sbpl_compile(profiles[n], NULL, 0, &b.data, &b.len, &error) != 0) {
			printf("FAIL profile %zu does not compile: %s\n", n, error);
			wrong++;
			continue;
		}
		alarm(20);	/* a profile that hangs ends the run */
		if (!ask(a, apple) || !ask(&b, ours)) {
			printf("FAIL profile %zu: not applied\n", n);
			wrong++;
			continue;
		}
		for (q = 0; q < NQ; q++, checked++)
			if (apple[q] != ours[q]) {
				wrong++;
				if (q < NQ - sizeof(names) / sizeof(names[0]))
					printf("FAIL profile %zu %s %s: Apple %d, ours %d\n", n, fileops[q % (sizeof(fileops) / sizeof(fileops[0]))],
					    files[q / (sizeof(fileops) / sizeof(fileops[0]))], apple[q], ours[q]);
				else {
					i = q - (NQ - sizeof(names) / sizeof(names[0]));
					printf("FAIL profile %zu %s %s: Apple %d, ours %d\n", n, names[i].op, names[i].name, apple[q], ours[q]);
				}
			}
		free(b.data);
	}
	printf("sbpl_mac: %d answers compared, %d differ\n", checked, wrong);
	return wrong != 0 || checked == 0;
}
