/* SPDX-License-Identifier: BSD-2-Clause: copyfile(3) and the xattr_flags calls, on files made in the current directory; prints what it finds so that two libcopyfile can be compared */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dlfcn.h>
#include <copyfile.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/time.h>

/* xattr_flags.h is private; the calls are in Apple's export list */
extern char *xattr_name_with_flags(const char *name, int flags);
extern char *xattr_name_without_flags(const char *name, int *flags);
extern int xattr_flags_from_name(const char *name);
extern int xattr_preserve_for_intent(const char *name, int intent);
extern int xattr_intent_with_flags(const char *name, int flags);

static void make(const char *path, const char *data, mode_t mode)
{
	int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, mode);
	write(fd, data, strlen(data)); close(fd); chmod(path, mode);
	struct timeval tv[2] = { { 1000000000, 0 }, { 1100000000, 0 } }; utimes(path, tv);
}
static void show(const char *what, const char *path)
{
	struct stat sb;
	if (lstat(path, &sb)) { printf("%s: %s: no (errno %d)\n", what, path, errno); return; }
	printf("%s: %s mode %o size %lld mtime %ld", what, path, sb.st_mode & 07777 | (S_ISDIR(sb.st_mode) ? 040000 : 0), (long long)sb.st_size, (long)sb.st_mtime);
	char names[1024]; ssize_t n = listxattr(path, names, sizeof names, XATTR_NOFOLLOW);
	for (ssize_t i = 0; i < n; i += strlen(names + i) + 1) {
		char v[256]; ssize_t vl = getxattr(path, names + i, v, sizeof v - 1, 0, XATTR_NOFOLLOW);
		if (vl < 0) vl = 0; v[vl] = 0;
		if (!strncmp(names + i, "com.apple.provenance", 20)) continue;
		printf(" [%s=%s]", names + i, v);
	}
	printf("\n");
}
static int cb_count;
static int cb(int what, int stage, copyfile_state_t s, const char *src, const char *dst, void *ctx)
{
	cb_count++;
	if (stage == COPYFILE_START || stage == COPYFILE_FINISH || stage == COPYFILE_ERR) printf("  callback what %d stage %d%s\n", what, stage, src ? "" : " (no src)");
	return COPYFILE_CONTINUE;
}

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "who")) { Dl_info d; if (dladdr((void *)copyfile, &d)) printf("copyfile from %s\n", d.dli_fname); return 0; }
	make("src", "hello copyfile\n", 0640);
	setxattr("src", "pear.one", "value-one", 9, 0, 0);
	setxattr("src", "pear.two", "2", 1, 0, 0);
	show("source", "src");

	printf("ALL: %d\n", copyfile("src", "dst_all", NULL, COPYFILE_ALL)); show("dst_all", "dst_all");
	printf("DATA: %d\n", copyfile("src", "dst_data", NULL, COPYFILE_DATA)); show("dst_data", "dst_data");
	printf("STAT: %d\n", copyfile("src", "dst_data", NULL, COPYFILE_STAT)); show("dst_data+stat", "dst_data");
	printf("XATTR: %d\n", copyfile("src", "dst_data", NULL, COPYFILE_XATTR)); show("dst_data+xattr", "dst_data");
	printf("METADATA to new: %d\n", copyfile("src", "dst_meta", NULL, COPYFILE_METADATA)); show("dst_meta", "dst_meta");
	printf("EXCL on existing: %d errno %d\n", copyfile("src", "dst_all", NULL, COPYFILE_ALL | COPYFILE_EXCL), errno);
	printf("missing source: %d errno %d\n", copyfile("nonexistent", "dst_x", NULL, COPYFILE_ALL), errno);
	printf("CHECK: %d\n", copyfile("src", NULL, NULL, COPYFILE_CHECK));
	printf("CHECK stat only file: %d\n", copyfile("dst_data", NULL, NULL, COPYFILE_CHECK));
	printf("UNLINK: %d\n", copyfile("src", "dst_all", NULL, COPYFILE_ALL | COPYFILE_UNLINK)); show("dst_all after unlink", "dst_all");

	int a = open("src", O_RDONLY), b = open("dst_fd", O_CREAT | O_WRONLY, 0600);
	printf("fcopyfile: %d\n", fcopyfile(a, b, NULL, COPYFILE_ALL)); close(a); close(b); show("dst_fd", "dst_fd");

	copyfile_state_t st = copyfile_state_alloc();
	copyfile_state_set(st, COPYFILE_STATE_STATUS_CB, (void *)cb);
	printf("state copy: %d\n", copyfile("src", "dst_state", st, COPYFILE_ALL));
	off_t copied = -1; copyfile_state_get(st, COPYFILE_STATE_COPIED, &copied);
	char *srcn = NULL, *dstn = NULL; copyfile_state_get(st, COPYFILE_STATE_SRC_FILENAME, &srcn); copyfile_state_get(st, COPYFILE_STATE_DST_FILENAME, &dstn);
	printf("  copied %lld src %s dst %s callbacks>0 %d\n", (long long)copied, srcn ? srcn : "(null)", dstn ? dstn : "(null)", cb_count > 0);
	copyfile_state_free(st);

	mkdir("tree", 0750); mkdir("tree/sub", 0700); make("tree/a", "AAAA", 0644); make("tree/sub/b", "BBBBBBBB", 0600); symlink("a", "tree/link");
	setxattr("tree/sub", "pear.dir", "d", 1, 0, 0);
	printf("recursive: %d\n", copyfile("tree", "tree2", NULL, COPYFILE_ALL | COPYFILE_RECURSIVE));
	show("tree2", "tree2"); show("tree2/a", "tree2/a"); show("tree2/sub", "tree2/sub"); show("tree2/sub/b", "tree2/sub/b"); show("tree2/link", "tree2/link");
	char lk[64] = ""; readlink("tree2/link", lk, sizeof lk - 1); printf("link -> %s\n", lk);
	printf("NOFOLLOW_SRC: %d\n", copyfile("tree/link", "link2", NULL, COPYFILE_ALL | COPYFILE_NOFOLLOW_SRC)); show("link2", "link2");
	printf("dir to file: %d errno %d\n", copyfile("tree", "dst_data", NULL, COPYFILE_DATA), errno);

	int fl = 0;
	char *n1 = xattr_name_with_flags("com.apple.metadata", 0x1), *n2 = xattr_name_without_flags("com.apple.metadata#S", &fl);
	printf("xattr_name_with_flags: %s\nxattr_name_without_flags: %s flags %d\n", n1 ? n1 : "(null)", n2 ? n2 : "(null)", fl);
	printf("xattr_flags_from_name(x#P): %d, (x#S): %d, (x): %d\n", xattr_flags_from_name("x#P"), xattr_flags_from_name("x#S"), xattr_flags_from_name("x"));
	for (int intent = 0; intent < 4; intent++) printf("preserve_for_intent(x#PN, %d): %d  intent_with_flags(x#PN,%d): %d\n", intent, xattr_preserve_for_intent("x#PN", intent), intent, xattr_intent_with_flags("x", intent));
	return 0;
}
