/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The client of com.apple.bsd.dirhelper and the directory suffix, written from the behaviour and the message
 * layouts of libsystem_coreservices of macOS 26.7.2 (x86_64, decompiled).  MIG routines: 0xb86d make the
 * user's directories, 0xb86e exit when idle, 0xb870 make one directory of a volume's relative path (the
 * parent as a fileport), 0xb872 the directory of a suffix.
 */
#include <crt_externs.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <mach/mach.h>

#include "dirhelper.h"

extern kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);
extern bool _xpc_runtime_is_app_sandboxed(void);
extern bool dyld_process_is_restricted(void);
extern int fileport_makeport(int, mach_port_t *);
extern int csops(pid_t, unsigned int, void *, size_t);
extern int sandbox_container_path_for_pid(pid_t, char *, size_t);
extern void *xpc_bundle_create_main(void);
extern const char *xpc_bundle_get_property(void *, int);
extern void xpc_release(void *);
extern void *container_create_or_lookup_for_current_user(uint64_t, const char *, bool, bool, bool *, uint64_t *);
extern const char *container_get_identifier(void *);
extern void container_free_object(void *);

static mach_port_t helper;
static char *suffix_set;	/* from _set_user_dir_suffix, with the slash */
static char *suffix_container;	/* the suffix of a sandboxed app */

#define CS_OPS_IDENTITY 11

/* the name of the directory that holds a container path ".../<name>/Data" */
static bool
container_name(const char *path, char *name)
{
	const char *last = strrchr(path, '/'), *p;

	if (last == NULL)
		return false;
	for (p = last; p > path && p[-1] != '/'; p--)
		;
	if (p == path || p == last || last - p >= 1023)
		return false;
	memcpy(name, p, (size_t)(last - p));
	name[last - p] = '\0';
	return true;
}

/* the signing identifier, or the program's name */
static bool
identity_name(char *name)
{
	uint32_t head[2] = { 0, 0 };	/* blob header: magic, length (big endian) */

	if (csops(getpid(), CS_OPS_IDENTITY, head, sizeof(head)) == -1 && errno == ERANGE) {
		uint32_t len = __builtin_bswap32(head[1]);
		char *blob = len > 8 && len <= 0x100000 ? malloc(len) : NULL;
		if (blob != NULL && csops(getpid(), CS_OPS_IDENTITY, blob, len) == 0 && blob[len - 1] == '\0' && len - 8 < 1024) {
			memcpy(name, blob + 8, len - 8);
			free(blob);
			return true;
		}
		free(blob);
	}
	const char *prog = *_NSGetProgname();
	if (prog == NULL || *prog == '\0' || strlen(prog) >= 1024)
		return false;
	strlcpy(name, prog, 1024);
	return true;
}

/* Run once by _get_user_dir_suffix, sandboxed or not (Apple's does the same: it leaves the errno of the calls) */
static void
suffix_container_init(void)
{
	char path[1024], *name = calloc(1024, 1);
	bool have = false;

	if (name == NULL)
		return;
	if (sandbox_container_path_for_pid(getpid(), path, sizeof(path)) == 0) {
		uint64_t cls = 2, error = 1;	/* app data container; 4 for an app extension */
		void *bundle = xpc_bundle_create_main();
		if (bundle != NULL) {
			const char *at = xpc_bundle_get_property(bundle, 2);	/* the bundle's path */
			const char *dot = at != NULL ? strrchr(at, '.') : NULL;
			if (dot != NULL && strcmp(dot, ".appex") == 0)
				cls = 4;
			xpc_release(bundle);
		}
		void *object = container_create_or_lookup_for_current_user(cls, NULL, false, false, NULL, &error);
		if (object != NULL) {
			strlcpy(name, container_get_identifier(object), 1024);
			container_free_object(object);
			have = true;
		} else
			have = container_name(path, name);
	}
	if (!have && !identity_name(name)) {
		free(name);
		return;
	}
	suffix_container = name;
}

static mach_port_t
helper_port(void)
{
	mach_port_t p = helper;

	if (p == MACH_PORT_NULL && bootstrap_look_up(bootstrap_port, "com.apple.bsd.dirhelper", &p) == KERN_SUCCESS)
		helper = p;
	return p;
}

void
dirhelper_fork_child(void)
{
	helper = MACH_PORT_NULL;
}

union message {
	mach_msg_header_t h;
	uint32_t w[280];
};

/* One MIG call: h.msgh_size and the body are set by the caller.  0, or a mach / MIG error. */
static int
call(union message *m, int id, mach_msg_bits_t extra)
{
	mach_port_t port = helper_port(), reply = mig_get_reply_port();
	mach_msg_size_t size = m->h.msgh_size;
	kern_return_t kr;

	if (port == MACH_PORT_NULL)
		return ENOSYS;
	m->h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE) | extra;
	m->h.msgh_remote_port = port;
	m->h.msgh_local_port = reply;
	m->h.msgh_voucher_port = MACH_PORT_NULL;
	m->h.msgh_id = id;
	kr = mach_msg(&m->h, MACH_SEND_MSG | MACH_RCV_MSG, size, sizeof(*m), reply, MACH_MSG_TIMEOUT_NONE,
	    MACH_PORT_NULL);
	if (kr != KERN_SUCCESS) {
		mig_dealloc_reply_port(reply);
		if (kr == MACH_SEND_INVALID_DEST)
			helper = MACH_PORT_NULL;
		return kr;
	}
	if (m->h.msgh_id != id + 100 || m->h.msgh_size < 36 || (m->h.msgh_bits & MACH_MSGH_BITS_COMPLEX)) {
		mach_msg_destroy(&m->h);
		return -301;	/* MIG_REPLY_MISMATCH */
	}
	return (int)m->w[8];	/* RetCode */
}

static void
ndr(union message *m)
{
	m->w[6] = 0;		/* NDR record: little endian, ASCII, IEEE */
	m->w[7] = 1;
}

int
dirhelper_create_user_local(void)
{
	union message m;

	m.h.msgh_size = sizeof(mach_msg_header_t);
	return call(&m, 0xb86d, 0);
}

int
dirhelper_idle_exit_message(void)
{
	union message m;

	m.h.msgh_size = sizeof(mach_msg_header_t);
	return call(&m, 0xb86e, 0);
}

int
dirhelper_server(int which, const char *suffix, char *path, size_t pathlen)
{
	union message m;
	uint32_t len = (uint32_t)strlen(suffix), pad;
	int r;

	while (len && suffix[len - 1] == '/')	/* dirhelper(8) adds the slash itself */
		len--;
	if (++len > 1024)
		return EINVAL;
	ndr(&m);
	m.w[8] = which;
	m.w[9] = _xpc_runtime_is_app_sandboxed();
	m.w[10] = 0;
	m.w[11] = len;
	pad = (len + 3) & ~3u;
	m.w[12 + pad / 4 - 1] = 0;
	memcpy(&m.w[12], suffix, len - 1);
	((char *)&m.w[12])[len - 1] = 0;
	m.w[12 + pad / 4] = (uint32_t)(pathlen > 1024 ? 1024 : pathlen);
	m.h.msgh_size = 48 + pad + 4;
	r = call(&m, 0xb872, 0);
	if (r == ENOSYS)
		return ENOSYS;
	if (r != 0)
		return (r & 0xff000000) == 0x10000000 && (r & 0xffff) < 200 ? r & 0xffff : EPERM;
	/* reply: NDR, RetCode, string offset, length, characters, int */
	if (m.h.msgh_size < 44 || m.w[10] > 1024 || m.w[10] > pathlen || m.h.msgh_size < 44 + m.w[10])
		return EINVAL;
	pad = (m.w[10] + 3) & ~3u;
	if (m.h.msgh_size >= 48 + pad && m.w[11 + pad / 4] != 0)
		return m.w[11 + pad / 4];
	memcpy(path, &m.w[11], m.w[10]);
	path[m.w[10] - 1] = 0;
	return 0;
}

/* dirhelper makes the whole chain of the volume (open as volume_fd) for the sender and which. */
int
dirhelper_create_relative(int volume_fd, int which)
{
	union message m;
	mach_port_t file;
	int r;

	if (fileport_makeport(volume_fd, &file) != 0)
		return errno;
	/* header, descriptor count, port descriptor, NDR, which; reply: NDR, RetCode, errno */
	m.w[6] = 1;
	m.w[7] = file;
	m.w[8] = 0;
	m.w[9] = MACH_MSG_TYPE_COPY_SEND << 16;
	m.w[10] = 0;
	m.w[11] = 1;
	m.w[12] = which;
	m.h.msgh_size = 0x34;
	r = call(&m, 0xb870, MACH_MSGH_BITS_COMPLEX);
	mach_port_deallocate(mach_task_self(), file);
	if (r != 0)
		return ENOENT;
	return m.h.msgh_size >= 40 ? (int)m.w[9] : ENOENT;
}

static bool
suffix_is_valid(const char *s)
{
	size_t n = strlen(s);
	const char *slash = strchr(s, '/');

	if (slash != NULL && slash < s + n - 1)
		return false;	/* slash not allowed */
	return n != 3 || strcmp(s, "../") != 0;
}

const char *
dirhelper_suffix(void)
{
	const char *s = suffix_set;

	if (s == NULL && !_xpc_runtime_is_app_sandboxed() && !dyld_process_is_restricted())
		s = getenv("DIRHELPER_USER_DIR_SUFFIX");
	return s != NULL && *s != '\0' && suffix_is_valid(s) ? s : NULL;
}

char *
_get_user_dir_suffix(void)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;
	const char *s;

	pthread_once(&once, suffix_container_init);
	/* a sandboxed app has the name of its container; else the variable as it is (without the slash it keeps itself) */
	if (_xpc_runtime_is_app_sandboxed())
		s = suffix_container;
	else
		s = dyld_process_is_restricted() ? suffix_set : getenv("DIRHELPER_USER_DIR_SUFFIX");
	return s != NULL ? strdup(s) : NULL;
}

bool
_set_user_dir_suffix(const char *s)
{
	static char *saved_tmpdir;

	if (s == NULL || *s == '\0') {
		unsetenv("DIRHELPER_USER_DIR_SUFFIX");
		if (suffix_set != NULL) {
			free(suffix_set);
			suffix_set = NULL;
			if (saved_tmpdir != NULL && *saved_tmpdir != '\0')
				setenv("TMPDIR", saved_tmpdir, 1);
		}
		return true;
	}
	if (!suffix_is_valid(s)) {
		errno = EINVAL;
		return false;
	}
	if (saved_tmpdir == NULL && getenv("TMPDIR") != NULL)
		saved_tmpdir = strdup(getenv("TMPDIR"));
	char *with;
	if (asprintf(&with, s[strlen(s) - 1] == '/' ? "%s" : "%s/", s) < 0)
		return false;
	free(suffix_set);
	suffix_set = with;
	setenv("DIRHELPER_USER_DIR_SUFFIX", s, 1);
	return true;
}

int
_idle_exit(void)
{
	return dirhelper_idle_exit_message();
}

/* Apple's two test routines talk to a dirhelper built for testing; ours is not one. */
int
_dirhelper_test(int a, int b, int c, const char *d, void *e, void *f)
{
	(void)a; (void)b; (void)c; (void)d; (void)e; (void)f;
	return EINVAL;
}

int
_dirhelper_remove_test(int a, int b, const char *c)
{
	(void)a; (void)b; (void)c;
	return EINVAL;
}
