/* Behaviour diff of libcopyfile and libremovefile: the same scenarios run against the library that
 * ships with macOS ("system": /usr/lib/system/...) and against ours (built from upstream/, "pear").
 * Everything goes through dlopen/dlsym of one library at a time, so the answer cannot come from the
 * other.  The "LIB" lines (image path, not diffed) prove which file was really loaded.
 * Output is deterministic; the caller diffs the two transcripts.  BSD-2-Clause, pearOS. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/xattr.h>
#include <copyfile.h>
#include <removefile.h>

static void *cf, *rf;
static char root[1024];

/* every entry point of both libraries (public headers + the usual private ones) */
static const char *cf_syms[] = { "copyfile", "fcopyfile", "copyfile_state_alloc", "copyfile_state_free",
	"copyfile_state_get", "copyfile_state_set", "copyfile_free", "xattr_name_with_flags",
	"xattr_flags_from_name", "xattr_preserve_for_intent", "xattr_intent_with_flags",
	"xattr_name_without_flags", "xattr_flags_from_name", NULL };
static const char *rf_syms[] = { "removefile", "removefileat", "removefile_state_alloc",
	"removefile_state_free", "removefile_state_get", "removefile_state_set", "removefile_cancel",
	"checkint", "checkint_t", NULL };

#define F(lib, name) ((typeof(&name))dlsym(lib, #name))

static void lib_line(const char *what, void *h, const char *sym) {
	Dl_info di; void *p = dlsym(h, sym);
	if (p && dladdr(p, &di)) printf("LIB %s %s\n", what, di.dli_fname);
	else printf("LIB %s (none)\n", what);
}

static unsigned long hashfile(const char *p) {
	FILE *f = fopen(p, "rb"); unsigned long h = 5381; int c;
	if (!f) return 0;
	while ((c = fgetc(f)) != EOF) h = h * 33 + (unsigned)c;
	fclose(f); return h;
}

static void w(const char *rel, const char *data, mode_t mode) {
	char p[2048]; snprintf(p, sizeof p, "%s/%s", root, rel);
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (fd >= 0) { write(fd, data, strlen(data)); close(fd); }
	chmod(p, mode);
	struct timeval tv[2] = {{1700000000, 0}, {1700000000, 0}};
	utimes(p, tv);
}
static void md(const char *rel) { char p[2048]; snprintf(p, sizeof p, "%s/%s", root, rel); mkdir(p, 0755); }
static void ln(const char *tgt, const char *rel) { char p[2048]; snprintf(p, sizeof p, "%s/%s", root, rel); symlink(tgt, p); }
static char *P(const char *rel) { static char b[8][2048]; static int i; i = (i + 1) & 7; snprintf(b[i], 2048, "%s/%s", root, rel); return b[i]; }

static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }
/* sorted listing of a tree: type, mode, size, content hash, symlink target, xattr names */
static void tree(const char *rel, int depth) {
	char dir[2048]; snprintf(dir, sizeof dir, "%s/%s", root, rel);
	DIR *d = opendir(dir); if (!d) { printf("  %s: (absent)\n", rel); return; }
	char *names[512]; int n = 0; struct dirent *e;
	while ((e = readdir(d)) && n < 512) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) names[n++] = strdup(e->d_name);
	closedir(d); qsort(names, n, sizeof *names, cmp);
	for (int i = 0; i < n; i++) {
		char full[2048], r[2048]; struct stat st;
		snprintf(full, sizeof full, "%s/%s", dir, names[i]); snprintf(r, sizeof r, "%s/%s", rel, names[i]);
		if (lstat(full, &st)) continue;
		printf("  %*s%s ", depth * 2, "", names[i]);
		if (S_ISLNK(st.st_mode)) { char t[1024] = ""; ssize_t k = readlink(full, t, sizeof t - 1); if (k > 0) t[k] = 0; printf("L -> %s\n", t); }
		else if (S_ISDIR(st.st_mode)) { printf("D %04o\n", st.st_mode & 07777); tree(r, depth + 1); }
		else {
			printf("F %04o size=%lld hash=%lx mtime=%s", st.st_mode & 07777, (long long)st.st_size, hashfile(full), st.st_mtime == 1700000000 ? "kept" : "new");
			char xl[1024]; ssize_t xn = listxattr(full, xl, sizeof xl, XATTR_NOFOLLOW);
			if (xn > 0) { printf(" xattr="); for (char *x = xl; x < xl + xn; x += strlen(x) + 1) { char v[256]; ssize_t vn = getxattr(full, x, v, sizeof v, 0, XATTR_NOFOLLOW); printf("%s(%zd)%s", x, vn, x + strlen(x) + 1 < xl + xn ? "," : ""); } }
			printf("\n");
		}
		free(names[i]);
	}
}

/* ---------- copyfile ---------- */
static int cb_n;
static int cbfn(int what, int stage, copyfile_state_t s, const char *src, const char *dst, void *ctx) {
	if (cb_n++ < 40) printf("  cb what=%d stage=%d src=%s dst=%s\n", what, stage,
		src ? (strncmp(src, root, strlen(root)) ? src : src + strlen(root)) : "-",
		dst ? (strncmp(dst, root, strlen(root)) ? dst : dst + strlen(root)) : "-");
	return COPYFILE_CONTINUE;
}

static void cf_scenarios(void) {
	typeof(&copyfile) cp = F(cf, copyfile);
	typeof(&fcopyfile) fcp = F(cf, fcopyfile);
	typeof(&copyfile_state_alloc) sa = F(cf, copyfile_state_alloc);
	typeof(&copyfile_state_free) sf = F(cf, copyfile_state_free);
	typeof(&copyfile_state_get) sg = F(cf, copyfile_state_get);
	typeof(&copyfile_state_set) ss = F(cf, copyfile_state_set);
	int r;
	md("cf"); md("cf/src"); md("cf/src/sub"); md("cf/src/sub/deep"); md("cf/dst");
	w("cf/src/a.txt", "hello copyfile\n", 0644);
	w("cf/src/exec.sh", "#!/bin/sh\necho hi\n", 0755);
	w("cf/src/ro.txt", "read only\n", 0444);
	w("cf/src/sub/b.bin", "0123456789abcdef0123456789abcdef", 0600);
	w("cf/src/sub/deep/c.txt", "deep\n", 0640);
	ln("a.txt", "cf/src/link");
	ln("/nonexistent/target", "cf/src/dangling");
	setxattr(P("cf/src/a.txt"), "user.test", "value1", 6, 0, 0);
	setxattr(P("cf/src/a.txt"), "com.pear.second", "xx", 2, 0, 0);

	printf("== copyfile DATA\n");
	r = cp(P("cf/src/a.txt"), P("cf/dst/a_data.txt"), NULL, COPYFILE_DATA);
	printf("  r=%d errno=%d\n", r, r ? errno : 0); tree("cf/dst", 0);
	printf("== copyfile ALL (stat+xattr+data)\n");
	r = cp(P("cf/src/a.txt"), P("cf/dst/a_all.txt"), NULL, COPYFILE_ALL);
	printf("  r=%d errno=%d\n", r, r ? errno : 0); tree("cf/dst", 0);
	printf("== copyfile EXCL on existing\n");
	r = cp(P("cf/src/a.txt"), P("cf/dst/a_all.txt"), NULL, COPYFILE_ALL | COPYFILE_EXCL);
	printf("  r=%d errno=%d\n", r, r ? errno : 0);
	printf("== copyfile missing source\n");
	r = cp(P("cf/src/nope"), P("cf/dst/nope"), NULL, COPYFILE_ALL);
	printf("  r=%d errno=%d\n", r, r ? errno : 0);
	printf("== copyfile STAT only, XATTR only\n");
	w("cf/dst/target_stat", "keep me\n", 0600);
	r = cp(P("cf/src/exec.sh"), P("cf/dst/target_stat"), NULL, COPYFILE_STAT);
	printf("  stat r=%d errno=%d\n", r, r ? errno : 0);
	w("cf/dst/target_xattr", "keep me\n", 0600);
	r = cp(P("cf/src/a.txt"), P("cf/dst/target_xattr"), NULL, COPYFILE_XATTR);
	printf("  xattr r=%d errno=%d\n", r, r ? errno : 0); tree("cf/dst", 0);
	printf("== copyfile read-only source mode kept\n");
	r = cp(P("cf/src/ro.txt"), P("cf/dst/ro.txt"), NULL, COPYFILE_ALL);
	printf("  r=%d errno=%d\n", r, r ? errno : 0);
	printf("== copyfile symlink NOFOLLOW_SRC vs follow\n");
	r = cp(P("cf/src/link"), P("cf/dst/link_nofollow"), NULL, COPYFILE_ALL | COPYFILE_NOFOLLOW_SRC);
	printf("  nofollow r=%d errno=%d\n", r, r ? errno : 0);
	r = cp(P("cf/src/link"), P("cf/dst/link_follow"), NULL, COPYFILE_ALL);
	printf("  follow r=%d errno=%d\n", r, r ? errno : 0);
	r = cp(P("cf/src/dangling"), P("cf/dst/dangling_nofollow"), NULL, COPYFILE_ALL | COPYFILE_NOFOLLOW_SRC);
	printf("  dangling r=%d errno=%d\n", r, r ? errno : 0);
	r = cp(P("cf/src/dangling"), P("cf/dst/dangling_follow"), NULL, COPYFILE_ALL);
	printf("  dangling follow r=%d errno=%d\n", r, r ? errno : 0); tree("cf/dst", 0);

	printf("== copyfile RECURSIVE with callback\n");
	cb_n = 0; { copyfile_state_t s = sa(); ss(s, COPYFILE_STATE_STATUS_CB, cbfn); ss(s, COPYFILE_STATE_STATUS_CTX, NULL);
	r = cp(P("cf/src"), P("cf/rec"), s, COPYFILE_ALL | COPYFILE_RECURSIVE | COPYFILE_NOFOLLOW);
	printf("  r=%d errno=%d\n", r, r ? errno : 0); sf(s); }
	tree("cf/rec", 0);

	printf("== state get/set and COPIED counter\n");
	{ copyfile_state_t s = sa(); off_t copied = -1; char *sn = NULL; int ok;
	  ss(s, COPYFILE_STATE_SRC_FILENAME, P("cf/src/sub/b.bin"));
	  ok = sg(s, COPYFILE_STATE_SRC_FILENAME, &sn);
	  printf("  get src r=%d name=%s\n", ok, sn ? sn + strlen(root) : "-");
	  r = cp(P("cf/src/sub/b.bin"), P("cf/dst/b_state.bin"), s, COPYFILE_DATA);
	  ok = sg(s, COPYFILE_STATE_COPIED, &copied);
	  printf("  r=%d copy r=%d copied=%lld\n", r, ok, (long long)copied); sf(s); }

	printf("== fcopyfile\n");
	{ int a = open(P("cf/src/a.txt"), O_RDONLY), b = open(P("cf/dst/f_a.txt"), O_WRONLY | O_CREAT | O_TRUNC, 0600);
	  r = fcp(a, b, NULL, COPYFILE_DATA | COPYFILE_XATTR); printf("  r=%d errno=%d\n", r, r ? errno : 0); close(a); close(b); }
	tree("cf/dst", 0);

	printf("== PACK (AppleDouble) and UNPACK round trip\n");
	r = cp(P("cf/src/a.txt"), P("cf/dst/packed._a.txt"), NULL, COPYFILE_PACK | COPYFILE_XATTR | COPYFILE_STAT);
	printf("  pack r=%d errno=%d\n", r, r ? errno : 0);
	{ struct stat st; if (!stat(P("cf/dst/packed._a.txt"), &st)) printf("  appledouble size=%lld hash=%lx\n", (long long)st.st_size, hashfile(P("cf/dst/packed._a.txt"))); }
	w("cf/dst/unpacked.txt", "target\n", 0644);
	r = cp(P("cf/dst/packed._a.txt"), P("cf/dst/unpacked.txt"), NULL, COPYFILE_UNPACK | COPYFILE_XATTR | COPYFILE_STAT);
	printf("  unpack r=%d errno=%d\n", r, r ? errno : 0); tree("cf/dst", 0);

	printf("== CHECK flag and directory without RECURSIVE\n");
	r = cp(P("cf/src/a.txt"), NULL, NULL, COPYFILE_CHECK);
	printf("  check r=0x%x\n", r);
	r = cp(P("cf/src/sub"), P("cf/dst/subdir_flat"), NULL, COPYFILE_ALL);
	printf("  dir r=%d errno=%d\n", r, r ? errno : 0); tree("cf/dst/subdir_flat", 0);
	printf("== copyfile onto itself, into missing dir\n");
	r = cp(P("cf/src/a.txt"), P("cf/src/a.txt"), NULL, COPYFILE_ALL);
	printf("  self r=%d errno=%d\n", r, r ? errno : 0);
	r = cp(P("cf/src/a.txt"), P("cf/nodir/x"), NULL, COPYFILE_ALL);
	printf("  nodir r=%d errno=%d\n", r, r ? errno : 0);
	printf("== xattr_flags helpers\n");
	{ /* xattr_flags.h is in no SDK: own prototypes (xattr_flags_t is uint64_t, intents are unsigned) */
	  char *(*nw)(const char *, unsigned long long) = dlsym(cf, "xattr_name_with_flags");
	  char *(*nwo)(const char *) = dlsym(cf, "xattr_name_without_flags");
	  unsigned long long (*ff)(const char *) = dlsym(cf, "xattr_flags_from_name");
	  int (*pi)(const char *, unsigned) = dlsym(cf, "xattr_preserve_for_intent");
	  int (*iw)(unsigned, unsigned long long) = dlsym(cf, "xattr_intent_with_flags");
	  const char *n[] = { "com.apple.foo", "foo", "com.apple.quarantine", "com.apple.metadata:kMDItemWhereFroms", "com.apple.foo#PS", "x#N", "a#b#C", "" };
	  for (int i = 0; i < 8; i++) {
		if (nw) for (int f = 0; f < 16; f++) { char *o = nw(n[i], f); printf("  with(%s,%d) = %s\n", n[i], f, o ? o : "(null)"); char *o2 = o && nwo ? nwo(o) : 0; printf("    without = %s from_name = %llu\n", o2 ? o2 : "(null)", o && ff ? ff(o) : 0ULL); free(o); free(o2); }
		if (pi) for (unsigned in = 0; in < 6; in++) printf("  preserve(%s,%u) = %d\n", n[i], in, pi(n[i], in));
	  }
	  if (iw) for (unsigned in = 0; in < 6; in++) for (int f = 0; f < 16; f++) printf("  intent(%u,%d) = %d\n", in, f, iw(in, f));
	}
}

/* ---------- removefile ---------- */
static int rcb_n;
static int rcb_confirm(removefile_state_t s, const char *path, void *ctx) {
	if (rcb_n++ < 60) printf("  confirm %s\n", path + strlen(root)); return REMOVEFILE_PROCEED; }
static int rcb_skip(removefile_state_t s, const char *path, void *ctx) {
	printf("  confirm-skip %s\n", path + strlen(root)); return strstr(path, "keep") ? REMOVEFILE_SKIP : REMOVEFILE_PROCEED; }
static int rcb_err(removefile_state_t s, const char *path, void *ctx) {
	int e = 0; (void)e; printf("  error-cb %s\n", path + strlen(root)); return REMOVEFILE_SKIP; }

static void mktree(const char *base) {
	char b[256]; md(base);
	#define MK(rel, data, mode) do { snprintf(b, sizeof b, "%s/%s", base, rel); w(b, data, mode); } while (0)
	#define MD(rel) do { snprintf(b, sizeof b, "%s/%s", base, rel); md(b); } while (0)
	MD("d1"); MD("d1/d2"); MD("empty");
	MK("f1", "one\n", 0644); MK("d1/f2", "two\n", 0600); MK("d1/d2/f3", "three three three\n", 0400); MK("d1/keep", "keep\n", 0644);
	snprintf(b, sizeof b, "%s/sl", base); ln("../outside", b);
}

static void rf_scenarios(void) {
	typeof(&removefile) rm = F(rf, removefile);
	typeof(&removefileat) rmat = F(rf, removefileat);
	typeof(&removefile_state_alloc) sa = F(rf, removefile_state_alloc);
	typeof(&removefile_state_free) sf = F(rf, removefile_state_free);
	typeof(&removefile_state_get) sg = F(rf, removefile_state_get);
	typeof(&removefile_state_set) ss = F(rf, removefile_state_set);
	int r;
	md("rf"); md("rf/outside"); w("rf/outside/precious", "do not delete\n", 0644);

	printf("== single file, missing file, dir without RECURSIVE\n");
	mktree("rf/t1");
	r = rm(P("rf/t1/f1"), NULL, 0); printf("  file r=%d errno=%d\n", r, r ? errno : 0);
	r = rm(P("rf/t1/f1"), NULL, 0); printf("  again r=%d errno=%d\n", r, r ? errno : 0);
	r = rm(P("rf/t1/d1"), NULL, 0); printf("  dir r=%d errno=%d\n", r, r ? errno : 0);
	r = rm(P("rf/t1/empty"), NULL, 0); printf("  empty dir r=%d errno=%d\n", r, r ? errno : 0);
	tree("rf/t1", 0);
	printf("== RECURSIVE, symlink to outside must not be followed\n");
	r = rm(P("rf/t1"), NULL, REMOVEFILE_RECURSIVE); printf("  r=%d errno=%d\n", r, r ? errno : 0);
	tree("rf", 0);
	printf("== RECURSIVE | KEEP_PARENT\n");
	mktree("rf/t2");
	r = rm(P("rf/t2"), NULL, REMOVEFILE_RECURSIVE | REMOVEFILE_KEEP_PARENT); printf("  r=%d errno=%d\n", r, r ? errno : 0);
	tree("rf/t2", 0); rm(P("rf/t2"), NULL, REMOVEFILE_RECURSIVE);
	printf("== confirm callback order\n");
	mktree("rf/t3"); rcb_n = 0;
	{ removefile_state_t s = sa(); ss(s, REMOVEFILE_STATE_CONFIRM_CALLBACK, (const void *)rcb_confirm); ss(s, REMOVEFILE_STATE_CONFIRM_CONTEXT, NULL);
	  r = rm(P("rf/t3"), s, REMOVEFILE_RECURSIVE); printf("  r=%d errno=%d\n", r, r ? errno : 0); sf(s); }
	tree("rf", 0);
	printf("== confirm callback SKIP of 'keep'\n");
	mktree("rf/t4");
	{ removefile_state_t s = sa(); ss(s, REMOVEFILE_STATE_CONFIRM_CALLBACK, (const void *)rcb_skip); ss(s, REMOVEFILE_STATE_CONFIRM_CONTEXT, NULL);
	  r = rm(P("rf/t4"), s, REMOVEFILE_RECURSIVE); printf("  r=%d errno=%d\n", r, r ? errno : 0); sf(s); }
	tree("rf/t4", 0); rm(P("rf/t4"), NULL, REMOVEFILE_RECURSIVE);
	printf("== error callback and STATE_ERRNO\n");
	mktree("rf/t5"); chmod(P("rf/t5/d1"), 0555);
	{ removefile_state_t s = sa(); int e = -1, gr; ss(s, REMOVEFILE_STATE_ERROR_CALLBACK, (const void *)rcb_err); ss(s, REMOVEFILE_STATE_ERROR_CONTEXT, NULL);
	  r = rm(P("rf/t5"), s, REMOVEFILE_RECURSIVE); gr = sg(s, REMOVEFILE_STATE_ERRNO, &e);
	  printf("  r=%d errno=%d get=%d state_errno=%d\n", r, r ? errno : 0, gr, e); sf(s); }
	chmod(P("rf/t5/d1"), 0755); tree("rf/t5", 0); rm(P("rf/t5"), NULL, REMOVEFILE_RECURSIVE);
	printf("== secure overwrite flags (content cannot be checked after unlink; result only)\n");
	{ int fl[] = { REMOVEFILE_SECURE_1_PASS, REMOVEFILE_SECURE_7_PASS, REMOVEFILE_SECURE_35_PASS, REMOVEFILE_SECURE_3_PASS, REMOVEFILE_SECURE_1_PASS | REMOVEFILE_SECURE_3_PASS, REMOVEFILE_SECURE_1_PASS | REMOVEFILE_RECURSIVE };
	  for (unsigned i = 0; i < sizeof fl / sizeof *fl; i++) { char n[64]; snprintf(n, sizeof n, "rf/sec%u", i); w(n, "secret data secret data\n", 0644);
	    r = rm(P(n), NULL, fl[i]); printf("  flags=0x%x r=%d errno=%d\n", fl[i], r, r ? errno : 0); struct stat st; printf("  exists=%d\n", !lstat(P(n), &st)); } }
	printf("== removefileat\n");
	{ mktree("rf/t6"); int dfd = open(P("rf"), O_RDONLY); r = rmat(dfd, "t6", NULL, REMOVEFILE_RECURSIVE); printf("  r=%d errno=%d\n", r, r ? errno : 0);
	  r = rmat(dfd, "t6", NULL, 0); printf("  again r=%d errno=%d\n", r, r ? errno : 0); close(dfd); }
	printf("== cancel before start, state get/set of known keys\n");
	{ removefile_state_t s = sa(); mktree("rf/t7"); int a = 0; r = F(rf, removefile_cancel)(s); printf("  cancel r=%d\n", r);
	  r = rm(P("rf/t7"), s, REMOVEFILE_RECURSIVE); printf("  rm after cancel r=%d errno=%d\n", r, r ? errno : 0);
	  r = sg(s, REMOVEFILE_STATE_ERRNO, &a); printf("  get errno r=%d v=%d\n", r, a); r = sg(s, 9999, &a); printf("  get bad key r=%d errno=%d\n", r, r ? errno : 0); sf(s); }
	tree("rf", 0);
}

static void rmrf(const char *p) { char c[2100]; snprintf(c, sizeof c, "chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s'", p, p); system(c); }

int main(int argc, char **argv) {
	int pear = argc > 1 && !strcmp(argv[1], "pear");
	char cfp[1024], rfp[1024];
	if (pear) {
		char cwd[800]; getcwd(cwd, sizeof cwd);
		snprintf(cfp, sizeof cfp, "%s/libcopyfile_pear.dylib", cwd);
		snprintf(rfp, sizeof rfp, "%s/libremovefile_pear.dylib", cwd);
	} else {
		strcpy(cfp, "/usr/lib/system/libcopyfile.dylib");
		strcpy(rfp, "/usr/lib/system/libremovefile.dylib");
	}
	/* ours resolve libquarantine / libxpc (flat lookup, see the Makefile) from these */
	dlopen("/usr/lib/system/libquarantine.dylib", RTLD_NOW | RTLD_GLOBAL); dlopen("/usr/lib/system/libxpc.dylib", RTLD_NOW | RTLD_GLOBAL);
	cf = dlopen(cfp, RTLD_NOW | RTLD_LOCAL); if (!cf) fprintf(stderr, "dlopen %s: %s\n", cfp, dlerror());
	rf = dlopen(rfp, RTLD_NOW | RTLD_LOCAL); if (!rf) fprintf(stderr, "dlopen %s: %s\n", rfp, dlerror());
	if (!cf || !rf) return 2;
	/* the image behind copyfile()/removefile() is what dladdr reports; the system ones live in the dyld cache */
	lib_line("copyfile", cf, "copyfile"); lib_line("removefile", rf, "removefile");
	printf("== exports present\n");
	for (const char **s = cf_syms; *s; s++) printf("  libcopyfile %s %s\n", *s, dlsym(cf, *s) ? "yes" : "no");
	for (const char **s = rf_syms; *s; s++) printf("  libremovefile %s %s\n", *s, dlsym(rf, *s) ? "yes" : "no");
	char tmpl[] = "/tmp/pear-compat-XXXXXX"; if (!mkdtemp(tmpl)) return 3;
	if (!realpath(tmpl, root)) return 3; setvbuf(stdout, NULL, _IOLBF, 0); umask(022);
	cf_scenarios(); rf_scenarios();
	rmrf(root);
	return 0;
}
