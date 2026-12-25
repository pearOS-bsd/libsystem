/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_sandbox: written from the behaviour and disassembly of the library of macOS 26.7.2 (x86_64).  Nearly
 * every call is one __sandbox_ms("Sandbox", N, &args) request to the kernel's policy: the numbers and the argument
 * blocks are those of Apple's library.  The rootless_* calls are in rootless.c.
 */
#include <errno.h>
#include <dlfcn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "sandbox.h"

#define U(p)	((uint64_t)(uintptr_t)(p))
#define MS(n, a)	__sandbox_ms("Sandbox", (n), (void *)(a))
/* the process and its generation in an audit token */
#define TPID(t)	((uint64_t)(t).val[5])
#define TVER(t)	((uint64_t)(t).val[7])

char __sandbox_internal_error[0x13 + 1];

void
__sandbox_warn(const char *fmt, ...)
{
	char *s = NULL;
	va_list ap;

	va_start(ap, fmt);
	if (vasprintf(&s, fmt, ap) < 0)
		s = NULL;
	va_end(ap);
	if (s != NULL) {
		_simple_asl_log(2, "com.apple.libsystem.sandbox", s);
		dprintf(2, "%s\n", s);
		free(s);
	}
}
#define warn	__sandbox_warn

/* ---- constants ---- */

const char *const APP_SANDBOX_READ = "com.apple.app-sandbox.read";
const char *const APP_SANDBOX_READ_WRITE = "com.apple.app-sandbox.read-write";
const char *const APP_SANDBOX_MACH = "com.apple.app-sandbox.mach";
const char *const APP_SANDBOX_IOKIT_CLIENT = "com.apple.app-sandbox.iokit-client";
const char *const IOS_SANDBOX_CONTAINER = "com.apple.sandbox.container";
const char *const IOS_SANDBOX_APPLICATION_GROUP = "com.apple.sandbox.application-group";

const char kSBXProfileNoInternet[] = "no-internet";
const char kSBXProfileNoNetwork[] = "no-network";
const char kSBXProfileNoWrite[] = "no-write";
const char kSBXProfileNoWriteExceptTemporary[] = "no-write-except-temporary";
const char kSBXProfilePureComputation[] = "pure-computation";

const uint32_t SANDBOX_CHECK_NO_REPORT = 0x40000000;
const uint32_t SANDBOX_CHECK_CANONICAL = 0x20000000;
const uint32_t SANDBOX_CHECK_NOFOLLOW = 0x10000000;
const uint32_t SANDBOX_CHECK_NO_APPROVAL = 0;
const uint32_t SANDBOX_CHECK_ALLOW_APPROVAL = 0x08000000;
const uint32_t SANDBOX_CHECK_POSIX_READABLE = 0x04000000;
const uint32_t SANDBOX_CHECK_POSIX_WRITEABLE = 0x02000000;
const uint32_t SANDBOX_EXTENSION_DEFAULT = 0;
const uint32_t SANDBOX_EXTENSION_PREFIXMATCH = 4;
const uint32_t SANDBOX_EXTENSION_CANONICAL = 2;
const uint32_t SANDBOX_EXTENSION_NO_REPORT = 0x10;
const uint32_t SANDBOX_EXTENSION_NO_STORAGE_CLASS = 0x40;
const uint32_t SANDBOX_EXTENSION_NOFOLLOW = 0x20;
const uint32_t SANDBOX_EXTENSION_NOFOLLOW_ANY = 2;
const uint32_t SANDBOX_EXTENSION_USER_INTENT = 0x4000;
const uint32_t SANDBOX_EXTENSION_MACL_LEARNING = 0x8000;
const uint32_t SANDBOX_PROFILE_TYPE_PLATFORM = 1;
const uint32_t SANDBOX_PROFILE_TYPE_BASTION = 2;
const uint32_t SANDBOX_PROFILE_TYPE_PROCESS = 3;
const uint32_t SANDBOX_PROFILE_TYPE_AUTOBOX = 4;
const uint32_t SANDBOX_PROFILE_TYPE_GLOBAL_OVERRIDE = 5;
const uint64_t SANDBOX_STORAGE_CLASS_GROUP_ANY = 0;
const uint64_t SANDBOX_STORAGE_CLASS_PROPERTY_READ_RESTRICTED = 1;
const uint64_t SANDBOX_STORAGE_CLASS_PROPERTY_WRITE_RESTRICTED = 2;
const uint64_t SANDBOX_STORAGE_CLASS_PROPERTY_REPLACEMENT_RESTRICTED = 4;
const uint64_t SANDBOX_STORAGE_CLASS_PROPERTY_ACCEPTS_USER_APPROVAL = 0x8000000000000000ULL;
const char *const kSandboxAppBundleAnySigningId = NULL;
const char *const kSandboxAppContainerAnySigningId = NULL;
/* a value no team identifier has: its own address */
const void *const kSandboxAppBundlePlatformTeamId = &kSandboxAppBundlePlatformTeamId;
const void *const kSandboxAppContainerPlatformTeamId = &kSandboxAppContainerPlatformTeamId;

/* ---- checks (call 2) ---- */

#define CHECK_WORDS	20
enum { Q_RESULT, Q_PID, Q_OP, Q_FILTER, Q_VALUE, Q_FLAGS, Q_ARG };

/* the SANDBOX_CHECK_* bits of a type, as the flags word of the request */
static uint64_t
report_flags(uint32_t type)
{
	return (type & 0x40000000 ? 1 : 0) | (type & 0x20000000 ? 2 : 0) | (type & 0x10000000 ? 8 : 0) |
	    (type & 0x08000000 ? 0x10 : 0) | (type & 0x04000000 ? 0x20 : 0) | (type & 0x02000000 ? 0x40 : 0);
}

static int
check_common(uint64_t *q, uint32_t type, va_list ap)
{
	static const uint16_t filter[] = { 0, 1, 6, 7, 0x19, 0x1b, 0x1c, 0x21, 0x22, 0x23, 0xf0, 0xf1, 0x32,
	    0x13, 0x41, 0x2d, 0x4b, 5, 0x34, 0x45 };
	uint64_t result = 0, pair[2] = { 0, 0 };
	uint32_t t = type & 0x81ffffff;

	q[Q_RESULT] = U(&result);
	q[Q_FLAGS] |= report_flags(type);
	if (t >= sizeof(filter) / sizeof(filter[0])) {
		errno = EINVAL;
		return -1;
	}
	q[Q_FILTER] = filter[t];
	q[Q_VALUE] = 0;
	if (t == 9) {
		pair[0] = va_arg(ap, uint64_t);
		pair[1] = va_arg(ap, uint64_t);
		q[Q_VALUE] = U(pair);
	} else if (t == 11) {
		const uint64_t *a = va_arg(ap, const uint64_t *);
		const uint64_t *b = va_arg(ap, const uint64_t *);
		pair[0] = *b;
		pair[1] = *a;
		q[Q_VALUE] = U(pair);
	} else if (t != 0) {
		q[Q_VALUE] = va_arg(ap, uint64_t);
	}
	if (MS(2, q) != 0)
		return -1;
	return result != 0;
}

static const char *
operation_fixup(const char *op)
{
	if (op != NULL && strcmp(op, "iokit-open") == 0) {
		warn("sandbox operation \"%s\" is obsolete; replace with \"%s\"", "iokit-open",
		    "iokit-open-user-client");
		return "iokit-open-user-client";
	}
	return op;
}

int
sandbox_check(pid_t pid, const char *operation, int type, ...)
{
	uint64_t q[CHECK_WORDS] = { 0 };
	va_list ap;

	q[Q_PID] = (int64_t)pid;
	q[Q_OP] = U(operation_fixup(operation));
	va_start(ap, type);
	int r = check_common(q, type, ap);
	va_end(ap);
	return r;
}

int
sandbox_check_by_audit_token(audit_token_t token, const char *operation, int type, ...)
{
	uint64_t q[CHECK_WORDS] = { 0 };
	va_list ap;

	q[Q_PID] = TPID(token);
	q[Q_OP] = U(operation_fixup(operation));
	q[Q_FLAGS] = 0x40000000;	/* the generation below is valid */
	q[Q_ARG] = TVER(token);
	va_start(ap, type);
	int r = check_common(q, type, ap);
	va_end(ap);
	return r;
}

int
sandbox_check_by_uniqueid(pid_t pid, uint64_t uniqueid, const char *operation, int type, ...)
{
	uint64_t q[CHECK_WORDS] = { 0 };
	va_list ap;

	q[Q_PID] = (int64_t)pid;
	q[Q_OP] = U(operation_fixup(operation));
	q[Q_FLAGS] = 0x80000000;
	q[Q_ARG] = uniqueid;
	va_start(ap, type);
	int r = check_common(q, type, ap);
	va_end(ap);
	return r;
}

int
sandbox_check_by_reference(uint64_t reference, const char *operation, int type, ...)
{
	uint64_t q[CHECK_WORDS] = { 0 };
	va_list ap;

	q[Q_OP] = U(operation_fixup(operation));
	q[Q_FLAGS] = 0xc0000000;
	q[Q_ARG] = reference;
	va_start(ap, type);
	int r = check_common(q, type, ap);
	va_end(ap);
	return r;
}

int
sandbox_check_with_attribution(pid_t pid, uint64_t attribution, void *extra, int *result, const char *operation,
    int type, ...)
{
	uint64_t q[CHECK_WORDS] = { 0 };
	uint64_t attr_result = 0;
	void *extra_copy = extra;
	va_list ap;

	q[Q_PID] = (int64_t)pid;
	q[Q_OP] = U(operation_fixup(operation));
	q[Q_FLAGS] = 0x100;
	q[0x88 / 8] = attribution;
	q[0x90 / 8] = U(&extra_copy);
	q[0x98 / 8] = U(&attr_result);
	va_start(ap, type);
	int r = check_common(q, type, ap);
	va_end(ap);
	if (result != NULL)
		*result = (int)attr_result;
	return r;
}

static int
check_prepared(uint64_t *q, uint32_t type, ...)
{
	va_list ap;

	va_start(ap, type);
	int r = check_common(q, type, ap);
	va_end(ap);
	return r;
}

int
sandbox_check_self_signal_target(audit_token_t self, int signum, int type)
{
	uint64_t q[CHECK_WORDS] = { 0 };

	q[Q_PID] = (int64_t)getpid();
	q[Q_OP] = U("signal");
	q[Q_FLAGS] = 0x1000000;
	q[0x70 / 8] = TPID(self);
	q[0x78 / 8] = TVER(self);
	return check_prepared(q, (type & 0x81ffffed) | 0x12, (uint64_t)signum);
}

int
sandbox_check_process_signal_target(audit_token_t token, audit_token_t target, int signum, int type)
{
	uint64_t q[CHECK_WORDS] = { 0 };

	q[Q_PID] = TPID(token);
	q[Q_OP] = U("signal");
	q[Q_FLAGS] = 0x41000000;
	q[Q_ARG] = TVER(token);
	q[0x70 / 8] = TPID(target);
	q[0x78 / 8] = TVER(target);
	return check_prepared(q, (type & 0x81ffffed) | 0x12, (uint64_t)signum);
}

struct sandbox_checkattr { char *value; uint32_t flags; char pad[0x34]; };

struct sandbox_checkattr *
sandbox_checkattr_alloc(void)
{
	struct sandbox_checkattr *a = calloc(1, sizeof(*a));

	if (a == NULL)
		warn("%s: failed to allocate", "sandbox_checkattr_alloc");
	return a;
}

/* Apple's frees what the first field points to, not the attribute itself */
void
sandbox_checkattr_free(struct sandbox_checkattr *a)
{
	if (a != NULL) {
		free(a->value);
		a->value = NULL;
	}
}

void
sandbox_checkattr_disable_reporting(struct sandbox_checkattr *a)
{
	a->flags |= 1;
}

int
sandbox_check_network(audit_token_t token, struct sandbox_checkattr *attr, const char *operation, int proto,
    const struct sockaddr *sa)
{
	const uint8_t *s = (const uint8_t *)sa;

	if (operation != NULL && sa != NULL) {
		if (s[1] != 2 /* AF_INET */ && s[1] != 30 /* AF_INET6 */) {
			errno = ENOTSUP;
			return -1;
		}
		if (strncmp(operation, "network-", 8) == 0) {
			struct { uint64_t proto; const void *addr; uint64_t len; } v = { (uint32_t)proto, sa, s[0] };
			uint64_t q[CHECK_WORDS] = { 0 }, result = 0;

			q[Q_RESULT] = U(&result);
			q[Q_PID] = TPID(token);
			q[Q_OP] = U(operation);
			q[Q_FILTER] = 0xf2;
			q[Q_VALUE] = U(&v);
			q[Q_FLAGS] = (attr != NULL ? attr->flags : 0) | 0x40000000u;
			q[Q_ARG] = TVER(token);
			if (MS(2, q) == -1)
				return -1;
			return result != 0;
		}
	}
	errno = EINVAL;
	return -1;
}

int
sandbox_query_approval_policy_for_path(const char *operation, const char *path, char **profile)
{
	char name[0x80] = { 0 };
	uint64_t result = 0, size = sizeof(name), q[CHECK_WORDS] = { 0 };

	q[Q_RESULT] = U(&result);
	q[Q_PID] = (int64_t)getpid();
	q[Q_OP] = U(operation_fixup(operation));
	q[Q_FILTER] = 1;
	q[Q_VALUE] = U(path);
	q[Q_FLAGS] = 0x10000001;
	q[0x40 / 8] = U(name);
	q[0x48 / 8] = U(&size);
	if (MS(2, q) != 0)
		return -1;
	if (profile != NULL)
		*profile = size != 0 && strstr(name, "-telemetry-") == NULL ? strdup(name) : NULL;
	return result != 0;
}

int
sandbox_query_user_intent_for_process_with_audit_token(audit_token_t token, const char *operation,
    uint32_t type, const char *path, bool *user_approved)
{
	uint64_t result = 0, approved = 0, q[CHECK_WORDS] = { 0 };

	q[Q_RESULT] = U(&result);
	q[Q_PID] = TPID(token);
	q[Q_OP] = U(operation_fixup(operation));
	q[Q_FILTER] = 1;
	q[Q_VALUE] = U(path);
	q[Q_FLAGS] = 0x48000000;
	if (type & 0x78000000)
		q[Q_FLAGS] += ((type >> 0x17) & 0x10) | ((type >> 0x19) & 8) | ((type >> 0x1c) & 2) |
		    ((type >> 0x1e) & 1);
	q[Q_ARG] = TVER(token);
	q[0x50 / 8] = U(&approved);
	if (type & 0x81fffffe) {
		errno = EINVAL;
		return -1;
	}
	if (MS(2, q) != 0)
		return -1;
	if (user_approved != NULL)
		*user_approved = approved != 0;
	return result != 0;
}

int
sandbox_check_finder_automation_for_path(audit_token_t token, const char *path, uint32_t flags)
{
	uint64_t denied = 0;

	if (flags != 0) {
		warn("%s: unsupported flags: %u", "sandbox_check_finder_automation_for_path", flags);
		abort();
	}
	uint64_t a[] = { U(&denied), 0, TPID(token), TVER(token), U(path) };
	if (MS(0x53, a) < 0) {
		int e = errno;
		warn("%s: failed for %s: %s (%d)", "sandbox_check_finder_automation_for_path", path, strerror(e), e);
		return 0;
	}
	return denied == 0;
}

int
sandbox_check_bulk(audit_token_t token, const char *operation, uint32_t type, uint32_t count,
    const void *items, void *results)
{
	if (type & 0x81ffffff)
		return EINVAL;
	if (type & 0x30000000)
		return ENOTSUP;
	uint64_t flags = 0;
	if (type & 0x48000000) {
		flags = 1;
		if (type & 0x08000000)
			flags = 0x11 - (type < 0x40000000);
	}
	uint64_t a[] = { TPID(token), TVER(token), U(operation_fixup(operation)), flags, count, U(items), U(results) };
	return MS(0x15, a) != 0 ? -1 : 0;
}

/* ---- message filters ---- */

struct sandbox_message_filter_result { void *data; size_t size; };

struct sandbox_message_filter_result
sandbox_message_filter_query(pid_t pid, const char *operation, int type, ...)
{
	struct sandbox_message_filter_result r = { NULL, 0 };
	const char *op = operation_fixup(operation);
	size_t size = 0x400;
	void *buf = malloc(size);
	va_list ap;

	for (int tries = 3; buf != NULL; ) {
		uint64_t q[CHECK_WORDS] = { 0 };

		q[Q_PID] = (int64_t)pid;
		q[Q_OP] = U(op);
		q[Q_FLAGS] = 0x4000000;
		q[0x58 / 8] = U(buf);
		q[0x60 / 8] = U(&size);
		va_start(ap, type);
		int c = check_common(q, type, ap);
		va_end(ap);
		if (c == 0) {
			r.data = buf;
			r.size = size;
			return r;
		}
		if (c > 0) {
			errno = EPERM;
			break;
		}
		if (errno != ERANGE)
			break;
		buf = reallocf(buf, size);
		if (buf == NULL || --tries == 0)
			break;
	}
	int e = errno;
	free(buf);
	errno = e;
	return r;
}

static int
message_filter_check(uint64_t filter, uint64_t value, int flags, const void *arg, uint64_t arg_value,
    audit_token_t *token, bool by_string, const char *name)
{
	uint64_t result = 0;
	bool report = (flags & 0x40000000) != 0;

	if (report)
		flags &= ~0x40000000;
	uint64_t a[] = { U(&result), filter, TPID(*token), TVER(*token), value, by_string ? U(arg) : 0,
	    by_string ? 0 : arg_value, report };
	if (flags != 0) {
		warn("unsupported flags passed to %s: 0x%0x", name, flags);
		errno = ENOTSUP;
		return -1;
	}
	if (MS(0x34, a) != 0)
		return -1;
	return result != 0;
}

int
sandbox_check_message_filter_string(audit_token_t token, uint64_t filter, const char *operation, int flags,
    const char *value)
{
	if (value == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (filter == 0)
		return 0;
	return message_filter_check(filter, U(operation), flags, value, 0, &token, true,
	    "sandbox_check_message_filter_string");
}

int
sandbox_check_message_filter_integer(audit_token_t token, uint64_t filter, const char *operation, int flags,
    uint32_t value)
{
	if (filter == 0)
		return 0;
	return message_filter_check(filter, U(operation), flags, NULL, value, &token, false,
	    "sandbox_check_message_filter_integer");
}

uint64_t
sandbox_message_filter_retain(uint64_t filter)
{
	if (filter != 0 && MS(0x3d, &filter) != 0) {
		int e = errno;
		warn("%s failed on message filter #%llu: %d (%s)", "sandbox_message_filter_retain",
		    (unsigned long long)filter, e, strerror(e));
		abort();
	}
	return filter;
}

void
sandbox_message_filter_release(uint64_t filter)
{
	if (filter != 0 && MS(0x35, &filter) != 0) {
		int e = errno;
		warn("%s failed on message filter #%llu: %d (%s)", "sandbox_message_filter_release",
		    (unsigned long long)filter, e, strerror(e));
	}
}

/* ---- extensions (calls 5-8) ---- */

#define EXTENSION_MAX	0x3ff0
enum { EXT_FILE, EXT_MACH, EXT_IOKIT, EXT_GENERIC };

static char *
extension_issue(const char *extension_class, uint64_t type, const char *value, uint32_t flags, int64_t pid,
    uint32_t pidversion)
{
	char *token = malloc(EXTENSION_MAX);

	if (token == NULL)
		return NULL;
	if (flags & 1) {
		strlcpy(token, "invalid", EXTENSION_MAX);
		return token;
	}
	uint64_t a[] = { U(extension_class), type, U(value), flags, U(token), (uint64_t)pid, pidversion };
	if (MS(5, a) == 0)
		return token;
	int e = errno;
	free(token);
	errno = e;
	return NULL;
}

/* to nobody (the low bits of the caller), to a pid (0x10000) or to an audit token (0x30000) */
#define ISSUE(name, kind)									\
char *name(const char *c, const char *v, uint32_t flags)					\
{ return extension_issue(c, kind, v, flags & 0xfffcffff, 0, 0); }				\
char *name##_to_process(const char *c, const char *v, uint32_t flags, audit_token_t t)		\
{ return extension_issue(c, kind, v, flags | 0x30000, TPID(t), TVER(t)); }			\
char *name##_to_process_by_pid(const char *c, const char *v, uint32_t flags, pid_t pid)	\
{ return extension_issue(c, kind, v, (flags & 0xfffcffff) + 0x10000, pid, 0); }

ISSUE(sandbox_extension_issue_file, EXT_FILE)
ISSUE(sandbox_extension_issue_mach, EXT_MACH)
ISSUE(sandbox_extension_issue_iokit_registry_entry_class, EXT_IOKIT)

char *
sandbox_extension_issue_generic(const char *c, uint32_t flags)
{
	return extension_issue(c, EXT_GENERIC, NULL, flags & 0xfffcffff, 0, 0);
}

char *
sandbox_extension_issue_generic_to_process(const char *c, uint32_t flags, audit_token_t t)
{
	return extension_issue(c, EXT_GENERIC, NULL, flags | 0x30000, TPID(t), TVER(t));
}

char *
sandbox_extension_issue_generic_to_process_by_pid(const char *c, uint32_t flags, pid_t pid)
{
	return extension_issue(c, EXT_GENERIC, NULL, (flags & 0xfffcffff) + 0x10000, pid, 0);
}

char *
sandbox_extension_issue_file_to_self(const char *c, const char *path, uint32_t flags)
{
	return extension_issue(c, EXT_FILE, path, (flags & 0xfffcffff) | 0x10000, getpid(), 0);
}

/* a token for related_path if the client may do operation on it, or has been approved for path */
char *
sandbox_extension_issue_related_file_to_process(const char *extension_class, const char *path,
    const char *related_path, const char *operation, uint32_t type, audit_token_t token)
{
	uint64_t result = 0, approval = 0, q[CHECK_WORDS] = { 0 };
	const char *op = operation_fixup(operation);
	uint32_t flags;

	q[Q_RESULT] = U(&result);
	q[Q_PID] = TPID(token);
	q[Q_OP] = U(op);
	q[Q_FILTER] = 1;
	q[Q_VALUE] = U(path);
	q[Q_FLAGS] = (((type >> 0x17) & 0x10) | ((type >> 0x19) & 8)) + ((type >> 0x1e) & 1) + 0x42000002;
	q[Q_ARG] = TVER(token);
	q[0x68 / 8] = U(&approval);
	if (type & 0x81fffffe) {
		errno = EINVAL;
		return NULL;
	}
	if (MS(2, q) != 0)
		return NULL;
	if (result == 0) {
		flags = 0x30002;
		if (approval == 0) {
			int r = sandbox_check_by_audit_token(token, op, type | 0x20000001, related_path);
			if (r < 0)
				return NULL;
			flags = r == 0 ? 0x32002 : 0;
		}
		if (flags != 0)
			return extension_issue(extension_class, EXT_FILE, related_path, flags, TPID(token),
			    TVER(token));
	}
	errno = EPERM;
	return NULL;
}

int64_t
sandbox_extension_consume(const char *token)
{
	int64_t handle = 0;

	if (strcmp(token, "invalid") == 0)
		return 0;
	uint64_t a[] = { U(token), strlen(token) + 1, U(&handle) };
	return MS(6, a) != 0 ? -1 : handle;
}

int
sandbox_extension_release(int64_t handle)
{
	uint64_t a[] = { (uint64_t)handle, 0, 0 };
	return MS(7, a);
}

int
sandbox_extension_release_file(const char *path)
{
	uint64_t a[] = { 0, 0, U(path) };
	return MS(7, a);
}

int
sandbox_extension_release_and_detect_last_reference(int64_t handle, bool *last)
{
	uint64_t a[] = { (uint64_t)handle, 0, 0, U(last) };
	return MS(0x50, a);
}

void
sandbox_extension_reap(void)
{
}

int
sandbox_extension_update_file(const char *path, uint32_t flags)
{
	uint64_t a[] = { U(path), flags };
	return MS(8, a);
}

int
sandbox_extension_update_file_by_fileid(uint64_t a0, uint64_t a1, uint32_t flags)
{
	uint64_t a[] = { a0, a1, flags };
	return MS(0x4f, a);
}

/* the older names */
int
sandbox_consume_extension(const char *path, const char *token)
{
	(void)path;
	return sandbox_extension_consume(token) == -1 ? -1 : 0;
}

int
sandbox_consume_fs_extension(const char *token, int64_t *handle)
{
	int64_t h = sandbox_extension_consume(token);

	if (handle != NULL && h != -1)
		*handle = 0;
	return h == -1 ? -1 : 0;
}

int
sandbox_consume_mach_extension(const char *token, int64_t *handle)
{
	return sandbox_consume_fs_extension(token, handle);
}

int
sandbox_release_fs_extension(int64_t handle)
{
	return sandbox_extension_release(handle);
}

int
sandbox_issue_fs_extension(const char *path, uint64_t flags, char **token)
{
	*token = sandbox_extension_issue_file(flags & 8 ? APP_SANDBOX_READ_WRITE : APP_SANDBOX_READ, path, 0);
	return *token == NULL ? -1 : 0;
}

int
sandbox_issue_mach_extension(const char *name, char **token)
{
	*token = sandbox_extension_issue_mach(APP_SANDBOX_MACH, name, 0);
	return *token == NULL ? -1 : 0;
}

/* ---- entering a sandbox ---- */

void
_sandbox_enter_notify_libxpc(void)
{
	void (*f)(void) = (void (*)(void))dlsym(RTLD_DEFAULT, "_xpc_runtime_process_has_entered_sandbox");

	if (f == NULL)
		abort();
	f();
}

#define SANDBOX_NAMED		1
#define SANDBOX_STRING		0
#define SANDBOX_NAMED_BUILTIN	2
#define SANDBOX_FILE		3
#define SANDBOX_NAMED_EXTERNAL	4

/* profiles are compiled by libsandbox.1.dylib; a builtin name goes to the kernel */
int
sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[],
    char **errorbuf)
{
	char *local = NULL, **error = errorbuf != NULL ? errorbuf : &local;
	void *lib, *params = NULL, (*free_params)(void *) = NULL;
	int r = -1;

	*error = NULL;
	if ((lib = dlopen("/usr/lib/libsandbox.1.dylib", RTLD_NOW | RTLD_LOCAL | RTLD_FIRST)) == NULL) {
		asprintf(error, "%s", dlerror());
		goto out;
	}
	if (parameters != NULL) {
		void *(*create)(void) = (void *(*)(void))dlsym(lib, "sandbox_create_params");
		int (*set)(void *, const char *, const char *) =
		    create != NULL ? (int (*)(void *, const char *, const char *))dlsym(lib, "sandbox_set_param") : NULL;
		free_params = set != NULL ? (void (*)(void *))dlsym(lib, "sandbox_free_params") : NULL;
		if (free_params == NULL) {
			asprintf(error, "%s", dlerror());
			goto close;
		}
		if ((params = create()) == NULL) {
			asprintf(error, "%s", strerror(errno));
			goto close;
		}
		for (; parameters[0] != NULL; parameters += 2) {
			if (set(params, parameters[0], parameters[1]) != 0) {
				asprintf(error, "%s", strerror(errno));
				goto release;
			}
		}
	}
	const char *compiler = NULL;
	switch (flags) {
	case SANDBOX_STRING:
		compiler = "sandbox_compile_string";
		break;
	case SANDBOX_NAMED:
		compiler = "sandbox_compile_named";
		break;
	case SANDBOX_FILE:
		compiler = "sandbox_compile_file";
		break;
	case SANDBOX_NAMED_BUILTIN:
	case SANDBOX_NAMED_EXTERNAL: {
		uint64_t a[] = { U(profile), 0, 0 };
		if ((r = MS(1, a)) == 0)
			_sandbox_enter_notify_libxpc();
		else
			asprintf(error, "%s", strerror(errno));
		goto release;
	}
	default:
		asprintf(error, "bad flags");
		goto release;
	}
	void *(*compile)(const char *, void *, char **) = (void *(*)(const char *, void *, char **))dlsym(lib, compiler);
	if (compile == NULL) {
		asprintf(error, "%s", dlerror());
		goto release;
	}
	void *compiled = compile(profile, params, error);
	if (compiled == NULL)
		goto release;
	int (*apply)(void *) = (int (*)(void *))dlsym(lib, "sandbox_apply");
	if (apply == NULL)
		asprintf(error, "%s", dlerror());
	else if (apply(compiled) != 0)
		asprintf(error, "%s", strerror(errno));
	else
		r = 0;
	void (*free_profile)(void *) = (void (*)(void *))dlsym(lib, "sandbox_free_profile");
	if (free_profile != NULL)
		free_profile(compiled);
release:
	if (params != NULL)
		free_params(params);
close:
	dlclose(lib);
out:
	if (*error != NULL)
		warn("sandbox initialization failed: %s", *error);
	if (errorbuf == NULL) {
		if (local != __sandbox_internal_error)
			free(local);
	} else if (r != 0 && *error == NULL) {
		strlcpy(__sandbox_internal_error, "compilation failed", 0x13);
		*error = __sandbox_internal_error;
	}
	return r;
}

int
sandbox_init(const char *profile, uint64_t flags, char **errorbuf)
{
	return sandbox_init_with_parameters(profile, flags, NULL, errorbuf);
}

void
sandbox_free_error(char *errorbuf)
{
	if (errorbuf != __sandbox_internal_error)
		free(errorbuf);
}

int
sandbox_init_from_pid(pid_t pid)
{
	uint64_t a[] = { (uint64_t)(int64_t)pid };
	int r = MS(0x1e, a);

	if (r == 0)
		_sandbox_enter_notify_libxpc();
	return r;
}

int
sandbox_apply_bytecode(const void *bytecode, size_t size, const char *container)
{
	if (bytecode == NULL) {
		errno = EINVAL;
		return -1;
	}
	uint64_t a[] = { U(bytecode), size, U(container), container != NULL ? strlen(container) + 1 : 0 };
	return MS(0, a);
}

int
sandbox_note(const char *note)
{
	return MS(3, &note);
}

int
sandbox_suspend(pid_t pid)
{
	uint64_t a[] = { (uint64_t)(int64_t)pid };
	return MS(10, a);
}

int
sandbox_unsuspend(void)
{
	return __sandbox_ms("Sandbox", 0xb, NULL);
}

int
sandbox_passthrough_access(int fd, uint64_t arg)
{
	uint64_t a[] = { (uint64_t)(int64_t)fd, arg };
	return MS(0xc, a);
}

bool
sandbox_builtin_query(const char *name)
{
	return MS(0x16, &name) == 0;
}

bool
sandbox_enable_state_flag(const char *name, audit_token_t token)
{
	uint64_t a[] = { TPID(token), TVER(token), U(name) };
	return MS(0x41, a) == 0;
}

bool
sandbox_enable_local_state_flag(const char *name)
{
	(void)name;
	errno = ENOTSUP;
	return false;
}

int
sandbox_enable_root_translation(const char *data_volume)
{
	if (strcmp(data_volume, "/System/Volumes/Data") == 0)
		return __sandbox_ms("Sandbox", 0x52, NULL);
	warn("%s: unsupported data volume path: %s", "sandbox_enable_root_translation", data_volume);
	errno = EINVAL;
	return -1;
}

int
sandbox_check_storage_class(int pid, uint64_t arg, const char *storage_class)
{
	uint8_t allowed = 0;
	uint64_t a[] = { (uint64_t)(int64_t)pid, arg, U(storage_class), U(&allowed) };
	int r = MS(0x57, a);

	return (r != 0 ? -1 : 0) | (allowed ^ 1);
}

bool
sandbox_requests_integrity_protection_for_preference_domain(const char *domain)
{
	return strcasecmp(domain, "com.apple.universalaccess") == 0 ||
	    strcasecmp(domain, "com.apple.networkserviceproxy") == 0 ||
	    strcasecmp(domain, "com.apple.inputsources") == 0;
}

/* ---- references ---- */

uint64_t
sandbox_reference_retain_by_audit_token(audit_token_t token)
{
	uint64_t reference = ~0ULL;
	uint64_t a[] = { TPID(token), TVER(token), U(&reference) };

	return MS(0x1c, a) != 0 ? ~0ULL : reference;
}

int
sandbox_reference_release(uint64_t reference)
{
	return MS(0x1d, &reference);
}

/* ---- containers (call 4) and their registration ---- */

/* A kernel with no policy answers success and writes nothing: that is "no container", as Apple's kernel says of
 * an unsandboxed process (ENOTSUP), not a container with an empty path. */
static int
container_path(uint64_t *a, char *buffer, size_t size)
{
	if (buffer != NULL && size != 0)
		buffer[0] = 0;
	int r = MS(4, a);

	if (r == 0 && buffer != NULL && size != 0 && buffer[0] == 0) {
		errno = ENOTSUP;
		return -1;
	}
	return r;
}

int
sandbox_container_path_for_pid(pid_t pid, char *buffer, size_t size)
{
	uint64_t a[] = { (uint64_t)(int64_t)(pid != 0 ? pid : getpid()), 0, U(buffer), size, 0 };
	return container_path(a, buffer, size);
}

int
sandbox_container_path_for_audit_token(audit_token_t token, char *buffer, size_t size)
{
	uint64_t a[] = { TPID(token), TVER(token), U(buffer), size, 1 };
	return container_path(a, buffer, size);
}

bool
_sandbox_in_a_container(void)
{
	char path[0x400] = { 0 };

	return sandbox_container_path_for_pid(getpid(), path, sizeof(path)) == 0;
}

int
sandbox_get_container_expected(bool *first, bool *second)
{
	uint64_t a0 = 0, a1 = 0;
	uint64_t a[] = { U(&a0), U(&a1) };

	if (MS(0x43, a) != 0)
		return -1;
	if (first != NULL)
		*first = a0 != 0;
	if (second != NULL)
		*second = a1 != 0;
	return 0;
}

int
sandbox_set_container_path_for_audit_token(audit_token_t token, const char *path)
{
	uint64_t a[] = { TPID(token), TVER(token), U(path) };
	return MS(0x42, a);
}

static int
set_container_path(const char *id, const char *path, uint64_t group, uint64_t persona)
{
	uint64_t a[] = { U(id), U(path), group, persona };
	return MS(0xd, a);
}

int
sandbox_set_container_path_for_signing_id(const char *id, const char *path)
{
	return set_container_path(id, path, 0, 0xffffffff);
}

int
sandbox_set_container_path_for_signing_id_with_persona(const char *id, const char *path, uint32_t persona)
{
	return set_container_path(id, path, 0, persona);
}

int
sandbox_set_container_path_for_application_group(const char *group, const char *path)
{
	return set_container_path(group, path, 1, 0xffffffff);
}

int
sandbox_set_container_path_for_application_group_with_persona(const char *group, const char *path,
    uint32_t persona)
{
	return set_container_path(group, path, 1, persona);
}

struct sandbox_spawnattrs {
	uint32_t flags, size, profile_length, container_length;
	char profile[0x40];
	char container[0x400];
};

int
sandbox_spawnattrs_init(struct sandbox_spawnattrs *a)
{
	a->flags = 0;
	a->size = sizeof(*a);
	a->profile_length = a->container_length = 0;
	a->profile[0] = a->container[0] = 0;
	return 0;
}

static int
spawnattr_set(char *to, size_t room, uint32_t *length, const char *value)
{
	size_t n = strlen(value);

	if (n >= room) {
		errno = EINVAL;
		return -1;
	}
	memcpy(to, value, n + 1);
	*length = (uint32_t)n;
	return 0;
}

int
sandbox_spawnattrs_setprofilename(struct sandbox_spawnattrs *a, const char *name)
{
	return spawnattr_set(a->profile, sizeof(a->profile), &a->profile_length, name);
}

int
sandbox_spawnattrs_getprofilename(struct sandbox_spawnattrs *a, char **name)
{
	*name = a->profile;
	return 0;
}

int
sandbox_spawnattrs_setcontainer(struct sandbox_spawnattrs *a, const char *path)
{
	return spawnattr_set(a->container, sizeof(a->container), &a->container_length, path);
}

int
sandbox_spawnattrs_getcontainer(struct sandbox_spawnattrs *a, char **path)
{
	*path = a->container;
	return 0;
}

static int
proc_get(uint64_t what, audit_token_t *token, char *buffer, size_t *size)
{
	uint64_t n = *size;
	uint64_t a[] = { what, TPID(*token), TVER(*token), U(buffer), U(&n) };

	if (buffer != NULL && n != 0)
		buffer[0] = 0;
	int r = MS(0x33, a);

	/* (no policy, nothing written: no profile) */
	if (r == 0 && buffer != NULL && n != 0 && buffer[0] == 0) {
		errno = ENOTSUP;
		r = -1;
	}
	*size = n;
	return r != 0 ? -1 : 0;
}

int
sandbox_proc_getprofilename(audit_token_t token, char *buffer, size_t *size)
{
	return proc_get(0, &token, buffer, size);
}

int
sandbox_proc_getcontainer(audit_token_t token, char *buffer, size_t *size)
{
	return proc_get(1, &token, buffer, size);
}

static int
errno_of(int call, const void *a)
{
	return MS(call, a) == 0 ? 0 : errno;
}

int
_sandbox_register_app_bundle_0(int fd)
{
	uint64_t a[] = { (uint64_t)(int64_t)fd };
	return errno_of(0x3e, a);
}

static int
register_exception(const char *name, int fd, uint64_t type, uint64_t kind, const char *team,
    const char *signing_id)
{
	uint64_t a[] = { (uint64_t)(int64_t)fd, kind, type, U(team), U(signing_id) };

	if (MS(0x47, a) == 0)
		return 0;
	int e = errno;
	warn("%s failed for team-id=%s, signing-id=%s: #%d (%s)", name, kind < 2 ? team : "(platform)", signing_id,
	    e, strerror(e));
	return e;
}

#define EXCEPTION(name, type, package, platform)						\
int name(int fd, const void *team, const char *signing_id)					\
{												\
	bool p = team == (const void *)&platform;						\
	return register_exception(#name, fd, type, (p ? 2 : 0) + package, p ? NULL : team, signing_id); \
}
EXCEPTION(sandbox_register_app_bundle_exception, 1, 0, kSandboxAppBundlePlatformTeamId)
EXCEPTION(sandbox_register_app_bundle_package_exception, 1, 1, kSandboxAppBundlePlatformTeamId)
EXCEPTION(sandbox_register_app_container_exception, 2, 0, kSandboxAppContainerPlatformTeamId)
EXCEPTION(sandbox_register_app_container_package_exception, 2, 1, kSandboxAppContainerPlatformTeamId)

int
_sandbox_register_app_bundle_1(int fd, const void *team)
{
	int r = _sandbox_register_app_bundle_0(fd);

	if (r != 0 || team == NULL)
		return r;
	if ((r = sandbox_register_app_bundle_exception(fd, team, NULL)) != 0)
		return r;
	return sandbox_register_app_bundle_package_exception(fd, team, NULL);
}

int
sandbox_register_app_bundle(int fd, const void *team)
{
	return _sandbox_register_app_bundle_1(fd, team);
}

#define FD_CALL(name, call)							\
int name(int fd)								\
{ uint64_t a[] = { (uint64_t)(int64_t)fd }; return errno_of(call, a); }
FD_CALL(sandbox_unregister_app_bundle, 0x3f)
FD_CALL(sandbox_register_app_container, 0x4b)
FD_CALL(sandbox_unregister_app_container, 0x4c)
FD_CALL(sandbox_register_sync_root, 0x45)
FD_CALL(sandbox_register_disk_image_backing_store, 0x55)
FD_CALL(sandbox_unregister_disk_image_backing_store, 0x56)

int
sandbox_check_protected_app_container(int fd, bool *first, bool *second)
{
	uint64_t state = 0;
	uint64_t a[] = { (uint64_t)(int64_t)fd, U(&state) };

	if (MS(0x4d, a) != 0)
		return errno;
	*first = state & 1;
	*second = (state >> 1) & 1;
	return 0;
}

int
sandbox_register_bastion_profile(const char *name, const void *profile)
{
	uint64_t a[] = { U(name), U(profile), 0, 0 };
	return MS(0x44, a);
}

int
sandbox_unregister_bastion_profile(void)
{
	uint64_t a[] = { 0, 0, 0, 0 };
	return MS(0x44, a);
}

int
sandbox_integrity_check_app_bundle(int fd, int flags)
{
	if (flags != 0)
		return EINVAL;
	void *lib = dlopen("/usr/lib/libsandbox.1.dylib", RTLD_NOW | RTLD_LOCAL | RTLD_FIRST);
	if (lib == NULL) {
		warn("%s", dlerror());
		return 1;
	}
	int r = 1;
	int (*scan)(int, int) = (int (*)(int, int))dlsym(lib, "bundle_integrity_scan_fd");
	if (scan == NULL)
		warn("%s", dlerror());
	else
		r = scan(fd, 0);
	dlclose(lib);
	return r;
}

/* mktemp with the kernel's sentinel in the name */
char *
_amkrtemp(const char *prefix)
{
	static char *_Atomic sentinel;
	char *s = sentinel, *path = NULL;

	if (s == NULL) {
		size_t n = 0;
		if (sysctlbyname("security.mac.sandbox.sentinel", NULL, &n, NULL, 0) != 0)
			return NULL;
		if ((s = malloc(n)) == NULL)
			return NULL;
		if (sysctlbyname("security.mac.sandbox.sentinel", s, &n, NULL, 0) != 0) {
			free(s);
			return NULL;
		}
		char *first = NULL;
		if (!__c11_atomic_compare_exchange_strong(&sentinel, &first, s, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
			free(s);
			s = first;
		}
	}
	if (asprintf(&path, "%s%s-XXXXXX", prefix, s) == -1)
		return NULL;
	if (mktemp(path) == NULL) {
		free(path);
		return NULL;
	}
	return path;
}
