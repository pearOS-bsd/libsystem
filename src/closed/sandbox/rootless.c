/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The rootless_* (System Integrity Protection) calls of libsystem_sandbox, written from the behaviour and
 * disassembly of macOS 26.7.2 (x86_64).
 */
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <libgen.h>
#include <pwd.h>
#include <regex.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <dlfcn.h>

#include "sandbox.h"

int csops(int, unsigned int, void *, size_t);
int csr_check(uint32_t);
int fsctl(const char *, unsigned long, void *, unsigned int);
bool _dyld_shared_cache_contains_path(const char *);

#define U(p)		((uint64_t)(uintptr_t)(p))
#define SF_NOUNLINK_	0x00100000
#define SF_RESTRICTED_	0x00080000
#define UF_DATAVAULT_	0x00000080

static void
rlog(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void
rlog(int level, const char *fmt, ...)
{
	char *s = NULL;
	va_list ap;

	va_start(ap, fmt);
	if (vasprintf(&s, fmt, ap) < 0)
		abort();
	va_end(ap);
	_simple_asl_log(level, "com.apple.libsystem.rootless", s);
	free(s);
}

int
rootless_restricted_environment(void)
{
	unsigned int flags = 0;
	int failed = csops(0, 0 /* CS_OPS_STATUS */, &flags, sizeof(flags)) != 0;

	return (failed ? -1 : 0) | ((flags >> 3) & 1);
}

int
rootless_allows_task_for_pid(void)
{
	return 1;
}

int
rootless_suspend(void)
{
	return 0;
}

/* A sealed, read-only system volume: two words of the volume's capabilities, then bit 5 of the first word of its
 * extended attributes is clear.  By path, or by fd when path is NULL. */
static bool
authenticated_root(const char *path, int fd)
{
	struct attrlist vol = { .bitmapcount = ATTR_BIT_MAP_COUNT, .volattr = 0x80024000 };
	struct attrlist ext = { .bitmapcount = ATTR_BIT_MAP_COUNT, .forkattr = 0x200 };
	uint64_t caps[5] = { 0 }, more[2] = { 0 };

	int r = path != NULL ? getattrlist(path, &vol, caps, 0x28, 0) : fgetattrlist(fd, &vol, caps, 0x28, 0);
	if (r != 0) {
		rlog(7, "getattrlist failed for %s: #%d: %s", path != NULL ? path : "(fd)", errno, strerror(errno));
		return false;
	}
	if ((caps[0] & 0x400000000000ULL) == 0 || (caps[1] & 0x2000000) == 0)
		return false;
	r = path != NULL ? getattrlist(path, &ext, more, 0xc, FSOPT_ATTR_CMN_EXTENDED) :
	    fgetattrlist(fd, &ext, more, 0xc, FSOPT_ATTR_CMN_EXTENDED);
	if (r != 0) {
		rlog(7, "getattrlist failed: #%d: %s", errno, strerror(errno));
		return true;
	}
	return (more[0] & 0x2000000000ULL) == 0;
}

/* 0: trusted (protected), 1: not, -1: the check failed */
static int
check_trusted(const char *path, int fd, const char *storage_class)
{
	uint64_t result = 0, q[20] = { 0 };

	if (csr_check(2 /* CSR_ALLOW_UNRESTRICTED_FS */) == 0)
		return 0;
	if (authenticated_root(path, fd))
		return 0;
	q[0] = U(&result);
	q[1] = 1;
	q[2] = U("file-write-data");
	q[3] = path != NULL ? 1 : 0xf0;
	q[4] = path != NULL ? U(path) : (uint64_t)fd;
	q[5] = 0x20000005;
	q[7] = U(storage_class);
	int r = __sandbox_ms("Sandbox", 2, q);
	return (r != 0 ? -1 : 0) | (result != 1);
}

int
rootless_check_trusted(const char *path)
{
	return check_trusted(path, -1, NULL);
}

int
rootless_check_trusted_fd(int fd)
{
	return check_trusted(NULL, fd, NULL);
}

int
rootless_check_trusted_class(const char *path, const char *storage_class)
{
	return check_trusted(path, -1, storage_class);
}

static int
check_protected_flag(const char *path, const char *storage_class, uint32_t flag)
{
	struct stat sb;
	uint32_t flags = 0;
	int r = stat(path, &sb);

	if (r != 0)
		return r;
	flags = sb.st_flags;
	if (flag == SF_RESTRICTED_ && authenticated_root(path, -1))
		flags = SF_RESTRICTED_;
	if ((flags & flag) == 0)
		return 1;
	if (storage_class == NULL)
		return 0;
	char value[0x80] = { 0 };
	ssize_t n = getxattr(path, "com.apple.rootless", value, sizeof(value), 0, 0);
	return n > 0 && (size_t)n == strlen(storage_class) && memcmp(storage_class, value, n) == 0 ? 0 : 1;
}

int
rootless_check_datavault_flag(const char *path, const char *storage_class)
{
	return check_protected_flag(path, storage_class, UF_DATAVAULT_);
}

int
rootless_check_restricted_flag(const char *path, const char *storage_class)
{
	return check_protected_flag(path, storage_class, SF_RESTRICTED_);
}

/* the resolved path of path, or of its closest existing parent */
static char *
resolve(const char *path)
{
	struct attrlist al = { .bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FULLPATH };
	struct { uint32_t length; attrreference_t ref; char bytes[0x400]; } out;

	memset(&out, 0, sizeof(out));
	while (getattrlist(path, &al, &out, sizeof(out), 0) == -1) {
		if (errno == EAGAIN)
			continue;
		if (errno != ENOENT)
			return NULL;
		char parent[0x400] = { 0 };
		char *p = dirname_r(path, parent);
		return p != NULL ? resolve(p) : NULL;
	}
	return strdup((const char *)&out.ref + out.ref.attr_dataoffset);
}

static bool
path_is_in_user_home_directory(const char *path)
{
	struct passwd pw, *found = NULL;
	long n = sysconf(_SC_GETPW_R_SIZE_MAX);
	char *buffer, *real = NULL, *home = NULL;
	bool inside = false;

	if (n < 0 || (buffer = malloc(n)) == NULL) {
		rlog(6, "out of memory");
		return false;
	}
	if (getpwuid_r(geteuid(), &pw, buffer, n, &found) != 0) {
		rlog(6, "getpwuid_r failed");
	} else if (found != NULL && found->pw_dir != NULL) {
		if ((real = resolve(path)) == NULL) {
			rlog(6, "failed to realpath argument \"%s\": #%d", path, errno);
		} else if ((home = resolve(found->pw_dir)) == NULL) {
			rlog(6, "failed to realpath homedir \"%s\": #%d", found->pw_dir, errno);
		} else if (strncasecmp(home, "/Users", 6) == 0) {
			size_t h = strlen(home);
			if (h <= strlen(real) && strncasecmp(real, home, h) == 0 && (real[h] == '/' || real[h] == 0)) {
				rlog(3, "error: path \"%s\" is in the user's home directory", real);
				inside = true;
			}
		}
	}
	free(buffer);
	free(real);
	free(home);
	return inside;
}

/* a new directory that carries flag from the start */
static int
mkdir_protected(const char *path, mode_t mode, const char *storage_class, uint32_t flag)
{
	static bool (*diagnostics)(const char *);
	char parent[0x400] = { 0 }, name[0x100] = { 0 };
	struct stat up, sb, again;
	int dir = -1, fd = -1, saved, made = -1;
	const char *why;

	if (diagnostics == NULL)
		diagnostics = (bool (*)(const char *))dlsym(RTLD_DEFAULT, "os_variant_has_internal_diagnostics");
	if (diagnostics != NULL && diagnostics("com.apple.sandbox") && path_is_in_user_home_directory(path)) {
		errno = EINVAL;
		return -1;
	}
	if (dirname_r(path, parent) == NULL || (dir = open(parent, O_DIRECTORY | O_NOFOLLOW_ANY)) < 0)
		return -1;
	if (fstat(dir, &up) < 0 || basename_r(path, name) == NULL)
		goto fail;
	made = mkdirat(dir, name, mode);
	if (made != 0 && !(flag == SF_NOUNLINK_ && errno == EEXIST))
		goto fail;
	if ((fd = openat(dir, name, O_DIRECTORY | O_NOFOLLOW_ANY | O_NOFOLLOW)) < 0 || fstat(fd, &sb) < 0)
		goto fail;
	if (sb.st_dev != up.st_dev) {
		why = "%s: failed: %s not on same filesystem as parent";
		goto report;
	}
	uint64_t a[] = { (uint64_t)fd, U(storage_class != NULL ? storage_class : "") };
	if (__sandbox_ms("Sandbox", 0x105, a) != 0 || fchflags(fd, flag) != 0)
		goto fail;
	close(fd);
	if ((fd = openat(dir, name, O_DIRECTORY | O_NOFOLLOW_ANY | O_NOFOLLOW)) < 0 || fstat(fd, &again) < 0)
		goto fail;
	if (again.st_dev != sb.st_dev || again.st_ino != sb.st_ino) {
		why = "%s: failed: %s moved before protection";
		goto report;
	}
	if ((flag & ~again.st_flags) != 0) {
		why = "%s: failed: %s not protected";
		goto report;
	}
	close(dir);
	close(fd);
	return 0;
report:
	rlog(3, why, "rootless_mkdir_protected", path);
	errno = 0x59;
fail:
	saved = errno;
	if (made == 0)
		unlinkat(dir, name, 0x800 | AT_REMOVEDIR);
	if (fd >= 0)
		close(fd);
	close(dir);
	errno = saved;
	return -1;
}

int
rootless_mkdir_nounlink(const char *path, mode_t mode, const char *storage_class)
{
	return mkdir_protected(path, mode, storage_class, SF_NOUNLINK_);
}

int
rootless_mkdir_restricted(const char *path, mode_t mode, const char *storage_class)
{
	return mkdir_protected(path, mode, storage_class, SF_RESTRICTED_);
}

int
rootless_mkdir_datavault(const char *path, mode_t mode, const char *storage_class)
{
	return mkdir_protected(path, mode, storage_class, UF_DATAVAULT_);
}

/* sets or clears flags of every file under path; a directory is done at its visit skip_visit does not name */
static int
walk_flags(const char *what, const char *path, uint32_t set, uint32_t clear, int skip_visit)
{
	char *const paths[] = { (char *)path, NULL };
	FTS *fts = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR | FTS_XDEV, NULL);
	FTSENT *e;
	int r = -1;

	if (fts == NULL) {
		rlog(3, "%s: fts_open(%s): %s", what, path, strerror(errno));
		return -1;
	}
	while (errno = 0, (e = fts_read(fts)) != NULL) {
		if (e->fts_info == FTS_DNR || e->fts_info == FTS_ERR || e->fts_info == FTS_NS) {
			rlog(3, "%s: bad fts entity %d:%d at %s", what, e->fts_info, e->fts_errno, e->fts_path);
			goto done;
		}
		if (e->fts_info == skip_visit)
			continue;
		uint32_t flags = e->fts_statp->st_flags, new = (flags | set) & ~clear;
		if ((set != 0 ? (int32_t)flags >= 0 : new != flags) && lchflags(e->fts_accpath, new) != 0) {
			rlog(3, "%s: lchflags(%s): %s", what, e->fts_path, strerror(errno));
			goto done;
		}
	}
	if (errno == 0)
		r = 0;
	else
		rlog(3, "%s: fts_read: %s", what, strerror(errno));
done:
	fts_close(fts);
	return r;
}

int
rootless_convert_to_datavault(const char *path, const char *storage_class)
{
	if (path_is_in_user_home_directory(path)) {
		errno = EINVAL;
		return -1;
	}
	int fd = open(path, O_NOFOLLOW), r = -1;
	if (fd == -1) {
		rlog(3, "%s: open(%s): %s", __func__, path, strerror(errno));
		return -1;
	}
	uint64_t a[] = { (uint64_t)fd, U(storage_class) };
	if (__sandbox_ms("Sandbox", 0x105, a) != 0)
		rlog(3, "%s: rootless_set_storage_class(%s): %s", __func__, path, strerror(errno));
	else
		r = walk_flags(__func__, path, UF_DATAVAULT_, 0, FTS_DP);
	close(fd);
	return r;
}

static int
remove_in_favor_of_storage_class(const char *path, uint32_t flag)
{
	static const char what[] = "rootless_remove_in_favor_of_static_storage_class";
	int fd = open(path, O_NOFOLLOW), r = -1;

	if (fd == -1) {
		rlog(3, "%s: open(%s): %s", what, path, strerror(errno));
		return -1;
	}
	if (__sandbox_ms("Sandbox", 0x107, (uint64_t[]){ (uint64_t)fd }) != 0)
		rlog(3, "%s: rootless_check_clear_storage_class(%s): %s", what, path, strerror(errno));
	else if (walk_flags(what, path, 0, flag, FTS_D) == 0) {
		if (__sandbox_ms("Sandbox", 0x106, (uint64_t[]){ (uint64_t)fd }) == 0)
			r = 0;
		else
			rlog(3, "%s: rootless_clear_storage_class(%s): %s", what, path, strerror(errno));
	}
	close(fd);
	return r;
}

int
rootless_remove_datavault_in_favor_of_static_storage_class(const char *path)
{
	return remove_in_favor_of_storage_class(path, UF_DATAVAULT_);
}

int
rootless_remove_restricted_in_favor_of_static_storage_class(const char *path)
{
	return remove_in_favor_of_storage_class(path, SF_RESTRICTED_);
}

/* ---- the manifest (/System/Library/Sandbox/rootless.conf) ---- */

struct rootless_entry {
	char *path;
	size_t path_length;
	bool children;		/* "/path/" followed by a star: what is in it, not itself */
	bool restricted;	/* false: an exception (label "*") */
	char *label;
	size_t label_length;
	struct rootless_entry *next;
};

void
rootless_manifest_free(struct rootless_entry *e)
{
	while (e != NULL) {
		struct rootless_entry *next = e->next;
		free(e->path);
		free(e->label);
		free(e);
		e = next;
	}
}

struct rootless_entry *
rootless_manifest_parse(const char *file)
{
	struct rootless_entry *list = NULL;
	regex_t re;
	regmatch_t m[4];
	size_t n;
	char *line;
	FILE *f;

	if (regcomp(&re, "^(\\S*)\\s+(/.*?)(/\\*)?$|^#", REG_EXTENDED | REG_NEWLINE | 0x100 /* REG_ENHANCED */) != 0)
		abort();
	if ((f = fopen(file, "r")) == NULL) {
		rlog(3, "rootless_apply: fopen(%s): %s", file, strerror(errno));
		regfree(&re);
		return NULL;
	}
	while ((line = fgetln(f, &n)) != NULL) {
		int r = regnexec(&re, line, n, 4, m, 0);
		if (r != 0) {
			rlog(3, "rootless_apply: manifest error (%d): %.*s", r, (int)n, line);
			rootless_manifest_free(list);
			list = NULL;
			break;
		}
		if (m[2].rm_so == -1)
			continue;	/* a comment */
		struct rootless_entry *e = malloc(sizeof(*e));
		if (e == NULL)
			abort();
		e->label_length = (size_t)(m[1].rm_eo - m[1].rm_so);
		e->path_length = (size_t)(m[2].rm_eo - m[2].rm_so);
		if (asprintf(&e->label, "%.*s", (int)e->label_length, line + m[1].rm_so) == -1 ||
		    asprintf(&e->path, "%.*s", (int)e->path_length, line + m[2].rm_so) == -1)
			abort();
		e->children = m[3].rm_so != -1;
		e->restricted = !(e->label[0] == '*' && e->label[1] == 0);
		e->next = list;
		list = e;
	}
	if (ferror(f))
		abort();
	fclose(f);
	regfree(&re);
	return list;
}

/* whether the manifest restricts path (/etc, /tmp and /var are in /private) */
bool
rootless_preflight(const char *path, const struct rootless_entry *e)
{
	char *p = NULL;
	bool r = false;

	if (strncmp(path, "/etc/", 5) == 0 || strncmp(path, "/tmp/", 5) == 0 || strncmp(path, "/var/", 5) == 0) {
		if (asprintf(&p, "/private%s", path) < 0)
			abort();
		path = p;
	}
	for (; e != NULL; e = e->next) {
		if (e->children)
			continue;
		if (strncmp(e->path, path, e->path_length) == 0 &&
		    (path[e->path_length] == '/' || path[e->path_length] == 0)) {
			r = e->restricted;
			break;
		}
	}
	free(p);
	return r;
}

/* fsctl of the firmlink flag */
struct firmlink { uint32_t get, on; char target[0x400]; };
#define FSIOC_FIRMLINK	0xc4084a3cUL

static bool
is_firmlink(const char *path, char *target, size_t size)
{
	struct firmlink f = { .get = 1 };

	if (fsctl(path, FSIOC_FIRMLINK, &f, 0) != 0 || f.on == 0)
		return false;
	if (target != NULL && getxattr(path, "com.apple.fs.firmlink", target, size, 0, 0) == -1) {
		rlog(3, "rootless_apply: getxattr(%s, \"com.apple.fs.firmlink\"): %s", path, strerror(errno));
		return false;
	}
	return true;
}

#define APPLY_CHDIR		1	/* let fts change directory */
#define APPLY_DRY_MANIFEST	2	/* do not ask whether the manifest is protected */
#define APPLY_IGNORE_ERRORS	4	/* a missing file or a read-only volume is no error */

/*
 * Sets the restricted and no-unlink flags (and com.apple.rootless) of every file under root as the manifest says;
 * relative: the path that root stands for in the manifest.
 */
int
rootless_apply_internal(const char *root, const char *relative, const char *manifest, uint64_t flags)
{
	struct rootless_entry *list = NULL, *m;
	char *path = NULL;
	bool strict = false;	/* the manifest is protected: report what it leaves unrestricted */
	int r = -1;

	if (!(flags & (APPLY_IGNORE_ERRORS | APPLY_DRY_MANIFEST))) {
		if (rootless_check_trusted(manifest) != 0) {
			rlog(3, "rootless_apply: unprotected manifest %s", manifest);
			goto done;
		}
		strict = true;
	} else if (!(flags & APPLY_DRY_MANIFEST)) {
		abort();
	}
	if ((list = rootless_manifest_parse(manifest)) == NULL)
		goto done;
	if (relative == NULL || strcmp(relative, "/") == 0)
		relative = "";
	size_t base = strlen(relative), room = 0;
	do
		room += 0x400;
	while (room <= base);
	if ((path = malloc(room)) == NULL)
		abort();
	memcpy(path, relative, base + 1);
	size_t skip = strlen(root);
	if (skip != 0 && root[skip - 1] == '/')
		skip--;

	char *const paths[] = { (char *)root, NULL };
	FTS *fts = fts_open(paths, FTS_PHYSICAL | FTS_XDEV | (flags & APPLY_CHDIR ? 0 : FTS_NOCHDIR), NULL);
	if (fts == NULL) {
		rlog(3, "rootless_apply: fts_open(%s): %s", root, strerror(errno));
		goto done;
	}
	FTSENT *e;
	while (errno = 0, (e = fts_read(fts)) != NULL) {
		if (e->fts_info == FTS_DNR || e->fts_info == FTS_ERR || e->fts_info == FTS_NS) {
			rlog(4, "rootless_apply: bad fts entity %d:%d (%s) at %s", e->fts_info, e->fts_errno,
			    strerror(e->fts_errno), e->fts_path);
			continue;
		}
		while (strlcpy(path + base, e->fts_path + skip, room - base) >= room - base) {
			room += 0x400;
			if ((path = reallocf(path, room)) == NULL)
				abort();
		}
		if (path[0] == 0)
			strlcpy(path, "/", room);
		size_t length = (size_t)e->fts_pathlen - skip + base;
		uint32_t want = 0;
		const char *label = NULL;
		size_t label_length = 0;

		for (m = list; m != NULL; m = m->next) {
			/* the parent of a protected item cannot be unlinked */
			if (strncmp(m->path, path, length) == 0 &&
			    (strcmp(path, "/") == 0 || m->path[length] == '/' || m->path[length] == 0))
				want = SF_NOUNLINK_;
			if (strncmp(m->path, path, m->path_length) == 0 && (path[m->path_length] == '/' ||
			    (path[m->path_length] == 0 && !m->children))) {
				if (m->restricted) {
					want = SF_RESTRICTED_;
					if ((m->children && path + m->path_length == strrchr(path, '/')) ||
					    (!m->children && path[m->path_length] != '/')) {
						label = m->label;
						label_length = m->label_length;
					}
				}
				break;
			}
		}
		if (e->fts_info == FTS_D) {
			if (!strict && want == 0 && (e->fts_statp->st_flags & 0x180000) == 0)
				fts_set(fts, e, FTS_SKIP);
			continue;
		}
		if (strict && !(e->fts_statp->st_flags & SF_RESTRICTED_))
			rlog(4, "rootless_apply: unrestricted file at %s", e->fts_path);
		char target[0x400] = { 0 };
		bool firm = is_firmlink(e->fts_path, target, sizeof(target));
		uint32_t have = e->fts_statp->st_flags;
		if (!strict && (have & 0x180000) != want)
			rlog(7, "updating %s from 0x%x -> 0x%x\n", e->fts_path, have & 0x180000, want);
		if ((have & 0x180000) != want && lchflags(e->fts_accpath, (have & ~0x180000u) | want) != 0) {
			if ((flags & APPLY_IGNORE_ERRORS) && (errno == ENOENT || errno == EROFS))
				continue;
			rlog(3, "rootless_apply: lchflags(%s): %s", e->fts_path, strerror(errno));
			goto close;
		}
		if (firm) {
			struct firmlink f = { .get = 1 };
			if (fsctl(e->fts_path, FSIOC_FIRMLINK, &f, 0) != 0 || f.on == 0) {
				f = (struct firmlink){ .on = 2 };
				strlcpy(f.target, target, sizeof(f.target));
				if (fsctl(e->fts_path, FSIOC_FIRMLINK, &f, 0) != 0) {
					rlog(3, "rootless_apply: could not apply firmlink to %s: %s", e->fts_path,
					    strerror(errno));
					goto close;
				}
			}
		}
		if (label == NULL) {
			if (!(have & UF_DATAVAULT_) &&
			    removexattr(e->fts_accpath, "com.apple.rootless", XATTR_NOFOLLOW) != 0 && errno != ENOATTR &&
			    !((flags & APPLY_IGNORE_ERRORS) && (errno == ENOENT || errno == EROFS)))
				rlog(3, "rootless_apply: removexattr(%s): %s", e->fts_path, strerror(errno));
		} else if (setxattr(e->fts_accpath, "com.apple.rootless", label, label_length, 0, XATTR_NOFOLLOW) != 0 &&
		    !((flags & APPLY_IGNORE_ERRORS) && (errno == ENOENT || errno == EROFS))) {
			rlog(3, "rootless_apply: setxattr(%s): %s", e->fts_path, strerror(errno));
			goto close;
		}
	}
	if (errno == 0)
		r = 0;
	else
		rlog(3, "rootless_apply: fts_read: %s", strerror(errno));
close:
	fts_close(fts);
done:
	free(path);
	rootless_manifest_free(list);
	return r;
}

int
rootless_apply(const char *path, const char *manifest)
{
	return rootless_apply_internal(path, NULL, manifest, 0);
}

int
rootless_apply_relative(const char *path, const char *relative, const char *manifest, uint64_t flags)
{
	return rootless_apply_internal(path, relative, manifest, flags);
}

/* ---- volumes and storage classes ---- */

int
rootless_protected_volume(const char *path)
{
	uint64_t out = 0;
	uint64_t a[] = { U(path), U(&out) };
	int r = __sandbox_ms("Sandbox", 0x103, a);

	return (r != 0 ? -1 : 0) | (out != 0);
}

int
rootless_protected_volume_fd(int fd)
{
	uint64_t out = 0;
	uint64_t a[] = { (uint64_t)(int64_t)fd, U(&out) };
	int r = __sandbox_ms("Sandbox", 0x104, a);

	return (r != 0 ? -1 : 0) | (out != 0);
}

struct storage_class {
	struct storage_class *next;
	int index;
	char name[];
};
static struct storage_class *classes;

void
rootless_register_trusted_storage_class(const char *name, int index)
{
	for (struct storage_class *c = classes; c != NULL; c = c->next)
		if (c->index == index && strcmp(name, c->name) == 0)
			return;
	size_t n = strlen(name) + 1;
	struct storage_class *c = calloc(1, sizeof(*c) + n);
	if (c == NULL)
		abort();
	c->index = index;
	memcpy(c->name, name, n);
	c->next = classes;
	classes = c;
}

/* a mask of the classes the file behind fd is trusted for; bit 31 says it is an answer of this function */
uint32_t
rootless_trusted_by_self_token(int fd, int index)
{
	uint32_t bit = 1u << (index & 0x1f);

	if (classes == NULL)
		return (check_trusted(NULL, fd, NULL) != 0 ? 0 : bit) | 0x80000000;
	for (struct storage_class *c = classes; c != NULL; c = c->next)
		if (c->index == index && check_trusted(NULL, fd, c->name) == 0)
			return bit | 0x80000000;
	return 0x80000000;
}

bool
rootless_verify_trusted_by_self_token(uint32_t token, int index)
{
	if (!(token & 0x80000000))
		abort();	/* "invalid token passed to rootless_verify_trusted_by_self_token()" */
	return (token >> (index & 0x1f)) & 1;
}

/* ---- GPU bundles ---- */

int
gpu_bundle_is_path_trusted(const char *path)
{
	int r = rootless_check_trusted_class(path, "KernelExtensionManagement");

	if (r == 1)
		r = !_dyld_shared_cache_contains_path(path);
	return r;
}

/* 0 found (the path in buffer), 1 not found, -1 error */
int
gpu_bundle_find_trusted(const char *name, char *buffer, size_t size)
{
	static const char *const places[] = { "/Library/GPUBundles", "/System/Library/Extensions" };
	char path[0x400] = { 0 };

	if (buffer == NULL || name == NULL || size == 0) {
		errno = EINVAL;
		return -1;
	}
	*buffer = 0;
	for (int i = 0; i < 2; i++) {
		struct stat sb;
		if (snprintf(path, sizeof(path), "%s/%s.bundle", places[i], name) < 1) {
			errno = EFAULT;
			return -1;
		}
		if (stat(path, &sb) != 0) {
			if (errno != ENOENT)
				return -1;
			continue;
		}
		if (!S_ISDIR(sb.st_mode))
			continue;
		int r = gpu_bundle_is_path_trusted(path);
		if (r == -1)
			return -1;
		if (r == 0) {
			if (strlcpy(buffer, path, size) < size)
				return 0;
			*buffer = 0;
			errno = ENOMEM;
			return -1;
		}
	}
	return 1;
}
