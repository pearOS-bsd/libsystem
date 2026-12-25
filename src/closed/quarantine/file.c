/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libquarantine: quarantine information of files (__qtn_file_*) and of processes (__qtn_proc_*), written from what the library of macOS 26.7.2 does
 * (decompiled).  The store is the "Quarantine" policy of the kernel, reached with __mac_syscall; the text form is
 *	file:    q/FLAGS;TIMESTAMP;AGENT;METADATA		(the extended attribute com.apple.quarantine)
 *	process: q/FLAGS;IDENTIFIER;PATH-EXCLUSION-PATTERN
 * with bytes that are not printable, and /,:;{}[]$"\ , written as \xNN.
 */
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "qtn.h"

const char _qtn_xattr_name[] = "com.apple.quarantine";
const char _qtn_label_name[16] = "q";

struct qtn_file {
	char cache[0x180];		/* the text form; empty after a change */
	char agent[0x100];		/* 0x180 */
	uint64_t timestamp;		/* 0x280 */
	unsigned char metadata[0x40];	/* 0x288 */
	uint64_t metadata_size;		/* 0x2c8 */
	uint32_t flags;			/* 0x2d0 */
};
_Static_assert(sizeof(struct qtn_file) == 0x2d8, "size");

struct qtn_proc {
	char identifier[0x100];
	unsigned char metadata[0x40];	/* 0x100 */
	uint64_t metadata_size;		/* 0x140 */
	unsigned char tracking[0x40];	/* 0x148 */
	uint64_t tracking_size;		/* 0x188 */
	char *pattern;			/* 0x190 */
	uint32_t flags;			/* 0x198 */
};
_Static_assert(sizeof(struct qtn_proc) == 0x1a0, "size");

/* The number of bytes the whole of src needs, whether or not it fits in dst. */
static int
encode(const char *src, size_t n, char *dst, long max)
{
	char *end = dst + max;
	int total = 0;

	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)src[i];
		int len = 1;

		if (!isgraph((signed char)c) || memchr("/,:;{}[]$\"\\", c, 12) != NULL) {
			size_t room = (size_t)(end - dst);

			len = snprintf(dst, room, "\\x%02x", c);
			dst = (long)room <= len ? end : dst + len;
		} else if (dst < end) {
			*dst++ = (char)c;
		}
		total += len;
	}
	if (dst < end)
		*dst = 0;
	else if (max != 0)
		dst[-1] = 0;
	return total;
}

/* The decoded length; INT_MAX when dst is too small for all of src. */
static int
decode(const char *src, size_t n, char *dst, size_t max)
{
	const char *p = src, *end = src + n;
	char *limit = dst + max;
	int count = 0;

	if (max != 0 && n != 0) {
		do {
			if (*p == '\\') {
				unsigned int v;

				if (end - p > 3 && sscanf(p, "\\x%02x", &v) == 1) {
					*dst = (char)v;
					p += 4;
				} else {
					*dst = '?';
					p++;
				}
			} else {
				if (*p == 0)
					abort();
				*dst = *p++;
			}
			count++;
			dst++;
		} while (p < end && dst < limit);
	}
	return p == end ? count : INT_MAX;
}

void
_qtn_file_init(struct qtn_file *q)
{
	memset(q, 0, sizeof(*q));
	q->flags = 1;
}

static int
parse_file(struct qtn_file *q, const char *text, size_t n)
{
	unsigned int flags = 0, when = 0;
	int used = 0, len, error = ERANGE;
	char *copy, *p, *semi;

	if (n <= INT_MAX) {
		if ((copy = strndup(text, n)) == NULL) {
			error = ENOMEM;
		} else {
			size_t total = strlen(copy);

			error = EINVAL;
			if (sscanf(copy, "q/%4x;%8x;%n", &flags, &when, &used) == 2) {
				q->flags = flags != 0 ? flags : 1;
				q->timestamp = when;
				p = copy + used;
				if ((semi = strchr(p, ';')) != NULL) {
					error = ERANGE;
					len = decode(p, semi - p, q->agent, sizeof(q->agent));
					if (len < (int)sizeof(q->agent)) {
						q->agent[len] = 0;
						len = decode(semi + 1, copy + total - (semi + 1), (char *)q->metadata, sizeof(q->metadata));
						if (len <= (int)sizeof(q->metadata)) {
							q->metadata_size = len;
							free(copy);
							return 0;
						}
					}
				}
			}
			_qtn_file_init(q);
			free(copy);
			return error;
		}
	}
	_qtn_file_init(q);
	return error;
}

static int
unparse_file(const struct qtn_file *q, char *out, size_t size)
{
	char *end = out + size, *p, *agent, *meta;
	int head, a, m;

	head = snprintf(out, size, "q/%04x;%08x;", q->flags, (uint32_t)q->timestamp);
	agent = (long)size <= head ? end : out + head;
	a = encode(q->agent, strlen(q->agent), agent, end - agent);
	p = end - agent <= a ? end : agent + a;
	if (p < end)
		*p = ';';
	meta = end - p < 2 ? end : p + 1;
	m = encode((const char *)q->metadata, q->metadata_size, meta, end - meta);
	p = end - meta <= m ? end : meta + m;
	if (p < end)
		*p = 0;
	else if (size != 0)
		p[-1] = 0;
	return m + head + a + 1;
}

struct qtn_file *
_qtn_file_alloc(void)
{
	return calloc(1, sizeof(struct qtn_file));
}

void
_qtn_file_free(struct qtn_file *q)
{
	free(q);
}

struct qtn_file *
_qtn_file_clone(const struct qtn_file *q)
{
	struct qtn_file *copy = malloc(sizeof(*copy));

	if (copy != NULL)
		memcpy(copy, q, sizeof(*copy));
	return copy;
}

/* what the four "init with" calls return after the kernel's answer */
static int
got(struct qtn_file *q, int r)
{
	if (r != 0) {
		int error = errno;

		if (error != 0) {
			q->cache[0] = 0;
			if (error == ENOATTR || error == QTN_ENODATA)
				return -1;
			return error == ENOPOLICY ? -2 : error;
		}
	}
	/* parse_file clears the whole structure when it fails, so the text is not kept */
	int result = parse_file(q, q->cache, strlen(q->cache));

	/* Apple's empties the buffer after every answer of the kernel: a kernel that writes nothing (no policy) then gives EINVAL, never the
	 * text of an earlier file */
	q->cache[0] = 0;
	return result;
}

int
_qtn_file_init_with_fd(struct qtn_file *q, int fd)
{
	uint64_t len = sizeof(q->cache);
	struct { uint64_t fd; uint64_t *len; char *data; } a = { (uint64_t)fd, &len, q->cache };

	return got(q, __sandbox_ms("Quarantine", 0x52, &a));
}

int
_qtn_file_init_with_path(struct qtn_file *q, const char *path)
{
	uint64_t len = sizeof(q->cache);
	struct { const char *path; uint64_t *len; char *data; } a = { path, &len, q->cache };

	return got(q, __sandbox_ms("Quarantine", 0x50, &a));
}

int
_qtn_file_init_with_mount_point(struct qtn_file *q, const char *path)
{
	uint64_t len = sizeof(q->cache);
	struct { const char *path; uint64_t *len; char *data; } a = { path, &len, q->cache };

	return got(q, __sandbox_ms("Quarantine", 0x58, &a));
}

int
_qtn_file_init_with_data(struct qtn_file *q, const void *data, size_t n)
{
	return parse_file(q, data, n);
}

/*
 * For a disk image: a volume that is neither local nor the root quarantines what it holds; else the files of the volume are looked at, and one
 * that is quarantined (or a file with more than one link) marks the whole image.
 */
int
_qtn_file_init_with_disk_image_backing_store(struct qtn_file *q, const char *path)
{
	struct statfs sfs;
	char *paths[2] = { (char *)path, NULL };
	FTS *fts;
	FTSENT *e;
	int result = -1;

	if (statfs(path, &sfs) == -1)
		return errno;
	if ((sfs.f_flags & (MNT_LOCAL | MNT_ROOTFS)) == 0)
		goto quarantined;
	if ((fts = fts_open(paths, FTS_PHYSICAL, NULL)) == NULL)
		return errno;
	while ((e = fts_read(fts)) != NULL) {
		if (e->fts_info == FTS_DNR || e->fts_info == FTS_ERR || e->fts_info == FTS_NS) {
			result = e->fts_errno;
			break;
		}
		if (e->fts_info == FTS_DEFAULT || e->fts_info == FTS_F) {
			if (e->fts_statp->st_nlink >= 2)
				goto close_and_quarantine;
		} else if (e->fts_info != FTS_D && e->fts_info != FTS_SL) {
			continue;
		}
		int fd = open(e->fts_accpath, O_SYMLINK | O_NOFOLLOW_ANY);
		if (fd == -1) {
			result = errno;
			break;
		}
		int r = _qtn_file_init_with_fd(q, fd);
		close(fd);
		if (r != -1) {
			if (r == 0)
				goto close_and_quarantine;
			result = r;
			break;
		}
	}
	fts_close(fts);
	return result;
close_and_quarantine:
	fts_close(fts);
quarantined:
	memset(q, 0, sizeof(*q));
	q->flags = 0x81;
	return 0;
}

/* the text to hand to the kernel: the cached one, made anew after a change; "q/" for no information */
static int
file_text(struct qtn_file *q, const char **text, size_t *len)
{
	if (q == NULL) {
		*text = "q/";
		*len = 3;
		return 0;
	}
	if (q->cache[0] == 0 && unparse_file(q, q->cache, sizeof(q->cache)) >= (int)sizeof(q->cache))
		return ERANGE;
	*text = q->cache;
	*len = strlen(q->cache) + 1;
	return 0;
}

static int
applied(int r)
{
	int error;

	if (r == 0)
		return 0;
	error = errno;
	if (error == ENOATTR || error == QTN_ENODATA)
		return -1;
	return error == ENOPOLICY ? -2 : error;
}

int
_qtn_file_apply_to_fd(struct qtn_file *q, int fd)
{
	const char *text;
	size_t len;

	if (file_text(q, &text, &len) != 0)
		return ERANGE;
	struct { uint64_t fd; uint64_t len; const char *data; } a = { (uint64_t)fd, len, text };
	return applied(__sandbox_ms("Quarantine", 0x53, &a));
}

static int
apply_path(struct qtn_file *q, const char *path, int call)
{
	const char *text;
	size_t len;

	if (file_text(q, &text, &len) != 0)
		return ERANGE;
	struct { const char *path; uint64_t len; const char *data; } a = { path, len, text };
	return applied(__sandbox_ms("Quarantine", call, &a));
}

int
_qtn_file_apply_to_path(struct qtn_file *q, const char *path)
{
	return apply_path(q, path, 0x51);
}

int
_qtn_file_apply_to_mount_point(struct qtn_file *q, const char *path)
{
	return apply_path(q, path, 0x59);
}

int
_qtn_file_to_data(const struct qtn_file *q, char *out, size_t *size)
{
	int n = unparse_file(q, out, *size);
	int error = (size_t)n < *size ? 0 : ERANGE;

	*size = (size_t)n + 1;
	return error;
}

uint32_t _qtn_file_get_flags(const struct qtn_file *q) { return q->flags; }
const char *_qtn_file_get_identifier(const struct qtn_file *q) { return q->agent; }
uint64_t _qtn_file_get_timestamp(const struct qtn_file *q) { return q->timestamp; }
const void *_qtn_file_get_metadata(const struct qtn_file *q) { return q->metadata; }
size_t _qtn_file_get_metadata_size(const struct qtn_file *q) { return q->metadata_size; }

int
_qtn_file_set_flags(struct qtn_file *q, uint32_t flags)
{
	q->cache[0] = 0;
	q->flags = flags;
	return 0;
}

int
_qtn_file_set_identifier(struct qtn_file *q, const char *agent)
{
	q->cache[0] = 0;
	if (strlcpy(q->agent, agent, sizeof(q->agent)) >= sizeof(q->agent)) {
		q->agent[0] = 0;
		return ERANGE;
	}
	return 0;
}

void
_qtn_file_set_timestamp(struct qtn_file *q, uint64_t when)
{
	q->cache[0] = 0;
	q->timestamp = when;
}

int
_qtn_file_set_metadata(struct qtn_file *q, const void *data, size_t n)
{
	q->cache[0] = 0;
	q->metadata_size = 0;
	if (n > sizeof(q->metadata))
		return ERANGE;
	q->metadata_size = n;
	memcpy(q->metadata, data, n);
	return 0;
}

const char *
_qtn_error(int error)
{
	switch (error) {
	case -1: return "Item not quarantined";
	case -2: return "Quarantine is unavailable";
	case -3: return "Failed to load a compatible version of libMatch";
	}
	return strerror(error);
}

/* processes */

void
_qtn_proc_init(struct qtn_proc *p)
{
	free(p->pattern);
	memset(p, 0, sizeof(*p));
	p->flags = 1;
}

struct qtn_proc *
_qtn_proc_alloc(void)
{
	return calloc(1, sizeof(struct qtn_proc));
}

void
_qtn_proc_free(struct qtn_proc *p)
{
	free(p->pattern);
	free(p);
}

struct qtn_proc *
_qtn_proc_clone(const struct qtn_proc *p)
{
	struct qtn_proc *copy = malloc(sizeof(*copy));

	if (copy == NULL)
		return NULL;
	memcpy(copy, p, sizeof(*copy));
	/* Apple's calls strdup() even without a pattern and crashes; no pattern is kept as none */
	if (p->pattern != NULL && (copy->pattern = strdup(p->pattern)) == NULL) {
		free(copy);
		return NULL;
	}
	return copy;
}

int
_qtn_proc_init_with_data(struct qtn_proc *p, const char *data, size_t n)
{
	unsigned int flags = 0;
	const char *semi, *rest;
	int len, error = ERANGE;

	if (n <= INT_MAX) {
		error = EINVAL;
		if (n >= 7 && sscanf(data, "q/%04x;", &flags) == 1 && flags < 0x2000) {
			p->flags = flags != 0 ? flags : 1;
			if ((semi = memchr(data + 7, ';', n - 7)) != NULL) {
				error = ERANGE;
				len = decode(data + 7, semi - (data + 7), p->identifier, sizeof(p->identifier));
				if (len < (int)sizeof(p->identifier)) {
					p->identifier[len] = 0;
					rest = semi + 1;
					free(p->pattern);
					p->pattern = NULL;
					if (data + n <= rest)
						return 0;
					long left = data + n - rest;
					if ((p->pattern = malloc(left + 1)) == NULL) {
						error = ENOMEM;
					} else if ((len = decode(rest, left, p->pattern, left + 1)) <= left) {
						p->pattern[len] = 0;
						return 0;
					}
				}
			}
		}
	}
	_qtn_proc_init(p);
	return error;
}

int
_qtn_proc_to_data(const struct qtn_proc *p, char *out, size_t *size)
{
	char *end = out + *size, *s, *after;
	int head, id, n;

	head = snprintf(out, *size, "q/%04x;", p->flags);
	s = (long)*size <= head ? end : out + head;
	id = encode(p->identifier, strlen(p->identifier), s, end - s);
	after = end - s <= id ? end : s + id;
	if (after < end)
		*after = ';';
	n = head + id + 1;
	s = end - after < 2 ? end : after + 1;
	after = s;
	if (p->pattern != NULL) {
		int pattern = encode(p->pattern, strlen(p->pattern), s, end - s);

		n += pattern;
		after = end - s <= pattern ? end : s + pattern;
	}
	if (after < end)
		*after = 0;
	else if (*size != 0)
		after[-1] = 0;
	int error = n < (int)*size ? 0 : ERANGE;
	*size = (size_t)n + 1;
	return error;
}

int
qtn_proc_init_with_pid(struct qtn_proc *p, pid_t pid)
{
	char identifier[0x101] = { 0 };
	unsigned char metadata[0x41] = { 0 }, tracking[0x40] = { 0 };
	struct {
		uint64_t identifier_size; char *identifier;
		uint64_t metadata_size; void *metadata;
		uint64_t tracking_size; void *tracking;
		uint64_t flags; uint64_t pid;
	} a = { 0, identifier, 0, metadata, 0, tracking, 0, (uint32_t)pid };
	/* the sizes are answers only: all handed over as zero */
	int r = __sandbox_ms("Quarantine", pid == 0 ? 0x54 : 0x55, &a), len;

	if (r != 0) {
		int error = errno;

		if (error == QTN_ENODATA || error == ENOATTR)
			return -1;
		if (error == ENOPOLICY)
			return -2;
		if (error != 0)
			return error;
	}
	len = decode(identifier, a.identifier_size, p->identifier, sizeof(p->identifier));
	if (len >= (int)sizeof(p->identifier))
		return ERANGE;
	p->identifier[len] = 0;
	len = decode((const char *)metadata, a.metadata_size, (char *)p->metadata, sizeof(p->metadata));
	if (len > (int)sizeof(p->metadata))
		return ERANGE;
	p->metadata_size = len;
	p->tracking_size = a.tracking_size;
	memcpy(p->tracking, tracking, a.tracking_size <= sizeof(p->tracking) ? a.tracking_size : sizeof(p->tracking));
	p->flags = (uint32_t)a.flags;
	return 0;
}

int
_qtn_proc_init_with_self(struct qtn_proc *p)
{
	return qtn_proc_init_with_pid(p, 0);
}

/* The path exclusion pattern goes to the kernel as a compiled libMatch program, as Apple's does it. */
int
_qtn_proc_apply_to_pid(struct qtn_proc *p, pid_t pid)
{
	void *lib = NULL, *matcher = NULL, *packed = NULL;
	size_t packed_size = 0;
	int result = 0;

	if (p->pattern != NULL) {
		int (*init)(void **, void *, void *, void *) = NULL;
		int (*compile)(void *, const char *, size_t, int) = NULL;
		int (*pack)(void *, void **, size_t *) = NULL;

		lib = dlopen("libMatch.1.dylib", RTLD_LAZY | RTLD_LOCAL | RTLD_FIRST);
		if (lib != NULL) {
			init = dlsym(lib, "matchInit");
			compile = dlsym(lib, "matchCompile");
			pack = dlsym(lib, "matchPack");
		}
		if (init == NULL || compile == NULL || pack == NULL) {
			_simple_asl_log(3, "daemon", dlerror());
			result = -3;
			goto out;
		}
		if (init(&matcher, NULL, NULL, NULL) != 0 || compile(matcher, p->pattern, strlen(p->pattern), 1) != 0 ||
		    pack(matcher, &packed, &packed_size) != 0)
			goto out;
	}
	struct {
		uint64_t pid; const char *identifier;
		uint64_t metadata_size; const void *metadata;
		const void *tracking; uint64_t tracking_size;
		const void *pattern; uint64_t pattern_size;
		uint64_t flags;
	} a = { (uint64_t)pid, p->identifier, p->metadata_size, p->metadata, p->tracking, p->tracking_size, packed, packed_size, p->flags };
	if (__sandbox_ms("Quarantine", 0x57, &a) != 0) {
		result = errno;
		if (result == ENOATTR || result == QTN_ENODATA)
			result = -1;
		else if (result == ENOPOLICY)
			result = -2;
	}
out:
	if (lib != NULL)
		dlclose(lib);
	return result;
}

int
_qtn_proc_apply_to_self(struct qtn_proc *p)
{
	return _qtn_proc_apply_to_pid(p, 0);
}

const char *_qtn_proc_get_identifier(const struct qtn_proc *p) { return p->identifier; }
const void *_qtn_proc_get_metadata(const struct qtn_proc *p) { return p->metadata; }
size_t _qtn_proc_get_metadata_size(const struct qtn_proc *p) { return p->metadata_size; }
const void *_qtn_proc_get_tracking_data(const struct qtn_proc *p) { return p->tracking; }
size_t _qtn_proc_get_tracking_size(const struct qtn_proc *p) { return p->tracking_size; }
const char *_qtn_proc_get_path_exclusion_pattern(const struct qtn_proc *p) { return p->pattern; }
uint32_t _qtn_proc_get_flags(const struct qtn_proc *p) { return p->flags; }

int
_qtn_proc_set_flags(struct qtn_proc *p, uint32_t flags)
{
	if (flags >= 0x2000)
		return EINVAL;
	p->flags = flags;
	return 0;
}

int
_qtn_proc_set_identifier(struct qtn_proc *p, const char *identifier)
{
	if (strlcpy(p->identifier, identifier, sizeof(p->identifier)) >= sizeof(p->identifier)) {
		p->identifier[0] = 0;
		return ERANGE;
	}
	return 0;
}

int
_qtn_proc_set_metadata(struct qtn_proc *p, const void *data, size_t n)
{
	p->metadata_size = 0;
	if (n > sizeof(p->metadata))
		return ERANGE;
	p->metadata_size = n;
	memcpy(p->metadata, data, n);
	return 0;
}

int
_qtn_proc_set_tracking_data(struct qtn_proc *p, const void *data, size_t n)
{
	p->tracking_size = 0;
	if (n > sizeof(p->tracking))
		return ERANGE;
	p->tracking_size = n;
	memcpy(p->tracking, data, n);
	return 0;
}

int
_qtn_proc_set_path_exclusion_pattern(struct qtn_proc *p, const char *pattern)
{
	free(p->pattern);
	p->pattern = strdup(pattern);
	return p->pattern != NULL ? 0 : ENOMEM;
}
