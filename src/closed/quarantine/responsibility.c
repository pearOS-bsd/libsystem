/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The responsibility_* and qtn_spawnattrs_* calls of libquarantine (macOS 26.7.2, decompiled): who is responsible for a process, asked of and told
 * to the "Quarantine" policy of the kernel, and the attributes of posix_spawn that carry "disclaim" and tracking data to it.
 */
#include <errno.h>
#include <pthread.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <unistd.h>
#include <uuid/uuid.h>

#include "qtn.h"

/* audit_token_t of <mach/message.h>: val[5] is the pid, val[7] its version */
struct token { unsigned int val[8]; };

int posix_spawnattr_getmacpolicyinfo_np(const posix_spawnattr_t *, const char *, void **, size_t *);
int posix_spawnattr_setmacpolicyinfo_np(posix_spawnattr_t *, const char *, void *, size_t);
int openbyid_np(fsid_t *, fsobj_id_t *, int);

static int
get(pid_t pid, uint32_t *rpid, uint64_t *unique)
{
	uint32_t p = 0;
	uint64_t u = 0;
	struct { uint64_t pid; uint32_t *rpid; uint64_t *unique; uint64_t zero[3]; } a = { (uint64_t)pid, &p, &u, { 0 } };
	int r = __sandbox_ms("Quarantine", 0xb4, &a);

	if (rpid != NULL)
		*rpid = p;
	if (unique != NULL)
		*unique = u;
	return r;
}

pid_t
responsibility_get_pid_responsible_for_pid(pid_t pid)
{
	uint32_t r = 0;

	return get(pid, &r, NULL) != 0 ? -1 : (pid_t)r;
}

uint64_t
responsibility_get_uniqueid_responsible_for_pid(pid_t pid)
{
	uint64_t r = 0;

	return get(pid, NULL, &r) != 0 ? UINT64_MAX : r;
}

int
responsibility_get_responsible_for_pid(pid_t pid, pid_t *rpid, uint64_t *unique, size_t *path_len, char *path)
{
	uint32_t p = 0;
	uint64_t u = 0, len = (uint64_t)(uintptr_t)path_len;	/* as Apple's: the word handed over starts as the pointer */
	struct { uint64_t pid; uint32_t *rpid; uint64_t *unique; uint64_t *len; char *path; } a = { (uint64_t)pid, &p, &u, &len, path };
	int r;

	if (path_len != NULL && *path_len == 0) {
		errno = ERANGE;
		return -1;
	}
	if ((r = __sandbox_ms("Quarantine", 0xb4, &a)) == 0) {
		if (rpid != NULL)
			*rpid = (pid_t)p;
		if (unique != NULL)
			*unique = u;
		if (path_len != NULL)
			*path_len = len;
	}
	return r;
}

int
responsibility_get_responsible_audit_token_for_audit_token(struct token token, void *what, uint64_t *out, uint64_t arg)
{
	uint64_t result = (uint64_t)(uintptr_t)out;
	struct { uint64_t pid, pidversion; void *what; uint64_t *result; uint64_t arg; } a = { token.val[5], token.val[7], what, &result, arg };
	int r = __sandbox_ms("Quarantine", 0xb6, &a);

	if (r == 0 && out != NULL)
		*out = result;
	return r;
}

static int
set(pid_t pid, pid_t responsible)
{
	struct { int64_t pid, responsible; } a = { pid, responsible };

	return __sandbox_ms("Quarantine", 0xb5, &a);
}

int responsibility_init(pid_t pid) { return set(0, pid); }
int responsibility_set_pid_responsible_for_pid(pid_t pid, pid_t responsible) { return set(pid, responsible); }

int
responsibility_set_audittoken_responsible_for_self(struct token token)
{
	uint64_t a[2] = { token.val[5], token.val[7] };

	return __sandbox_ms("Quarantine", 0xb7, a);
}

int
responsibility_set_audittoken_responsible_for_caller(struct token token)
{
	uint64_t a[2] = { token.val[5], token.val[7] };

	return __sandbox_ms("Quarantine", 0xb8, a);
}

int responsibility_set_caller_responsible_for_self(void) { return __sandbox_ms("Quarantine", 0xb9, NULL); }

int
responsibility_set_hosted_path(const char *path)
{
	return __sandbox_ms("Quarantine", 0xba, &path);
}

int
responsibility_set_hosted_team_id(const char *team)
{
	return __sandbox_ms("Quarantine", 0xbb, &team);
}

/* the responsibility identity: one block, the strings after the fixed part */
struct identity {
	uuid_t user;			/* 0x00 */
	char *binary_path;		/* 0x10 */
	char *hosted_path;		/* 0x18 */
	char *hosted_team;		/* 0x20 */
	char *signing_id;		/* 0x28 */
	char *team_id;			/* 0x30 */
	void *entitlements;		/* 0x38 */
	void *persistent;		/* 0x40 */
	uint64_t binary_offset;		/* 0x48 */
	uint64_t entitlements_size;	/* 0x50 */
	uint64_t csflags;		/* 0x58 */
	uint64_t object_id;		/* 0x60 */
	uint64_t is_platform;		/* 0x68 */
	uint32_t fsid;			/* 0x70 */
	uint32_t platform;		/* 0x74 */
	uint32_t sdk;			/* 0x78 */
	uint8_t has_file_id;		/* 0x7c */
};
_Static_assert(sizeof(struct identity) == 0x80, "size");

struct identity *
responsibility_get_attribution_for_audittoken(int flags, struct token token)
{
	char path[0x400] = { 0 }, hosted[0x400] = { 0 }, team[0x40] = { 0 }, signing[0x80] = { 0 }, hosted_team[0x40] = { 0 };
	unsigned char persistent[0x20] = { 0 };
	uuid_t user = { 0 };
	uint64_t offset = 0, is_platform = 0, csflags = 0, object_id = 0, ent_size = 0x4000;
	uint64_t path_size = sizeof(path), team_size = sizeof(team), signing_size = sizeof(signing), hosted_size = sizeof(hosted), hosted_team_size = sizeof(hosted_team);
	uint32_t platform = 0, sdk = 0, fsid = 0;
	uint8_t has_file_id = 0;
	struct identity *id = NULL;
	char *ent;

	if (flags != 0) {
		errno = EINVAL;
		return NULL;
	}
	if ((ent = calloc(1, ent_size)) == NULL)
		goto nomem;
	for (size_t room = 0x4000;;) {
		const void *a[25] = {
			(void *)(uintptr_t)token.val[5], (void *)(uintptr_t)token.val[7], NULL,
			&path_size, path, &offset, &team_size, team, &signing_size, signing, user, &is_platform, &ent_size, ent,
			&hosted_size, hosted, persistent, &platform, &sdk, &csflags, &fsid, &object_id, &hosted_team_size, hosted_team, &has_file_id,
		};
		char *bigger;

		if (__sandbox_ms("Quarantine", 0xb6, a) == 0)
			break;
		if (errno != ERANGE || ent_size <= room)
			goto out;
		room = ent_size;
		if ((bigger = reallocf(ent, ent_size)) == NULL)
			goto nomem;
		ent = bigger;
	}
	size_t signing_at = team_size + 0x20, path_at = signing_at + signing_size;
	size_t ent_at = (path_at + path_size + 3) & ~(size_t)3, hosted_at = ent_at + ent_size, hosted_team_at = hosted_at + hosted_size;

	if ((id = calloc(1, hosted_team_at + hosted_team_size + 0x100)) == NULL)
		goto out;
	char *data = (char *)id + 0x80;
	uuid_copy(id->user, user);
	id->persistent = data;
	memcpy(data, persistent, sizeof(persistent));
	id->platform = platform;
	id->sdk = sdk;
	id->csflags = csflags;
	id->fsid = fsid;
	id->object_id = object_id;
	id->has_file_id = has_file_id;
	if (team_size != 0)
		id->team_id = memcpy(data + 0x20, team, team_size);
	if (signing_size != 0)
		id->signing_id = memcpy(data + signing_at, signing, signing_size);
	if (path_size != 0)
		id->binary_path = memcpy(data + path_at, path, path_size);
	if (ent_size != 0)
		id->entitlements = memcpy(data + ent_at, ent, ent_size);
	if (hosted_size != 0)
		id->hosted_path = memcpy(data + hosted_at, hosted, hosted_size);
	if (hosted_team_size != 0)
		id->hosted_team = memcpy(data + hosted_team_at, hosted_team, hosted_team_size);
	id->entitlements_size = ent_size;
	id->binary_offset = offset;
	id->is_platform = is_platform;
	goto out;
nomem:
	errno = ENOMEM;
out:
	free(ent);
	return id;
}

void responsibility_identity_release(struct identity *id) { free(id); }
const unsigned char *responsibility_identity_get_user_uuid(const struct identity *id) { return id->user; }
const char *responsibility_identity_get_binary_path(const struct identity *id) { return id->binary_path; }
uint64_t responsibility_identity_get_binary_offset(const struct identity *id) { return id->binary_offset; }
const char *responsibility_identity_get_binary_team_id(const struct identity *id) { return id->team_id; }
const char *responsibility_identity_get_binary_signing_id(const struct identity *id) { return id->signing_id; }

const void *
responsibility_identity_get_binary_entitlement_data(const struct identity *id, uint64_t *size)
{
	if (size != NULL)
		*size = id->entitlements_size;
	return id->entitlements;
}

bool responsibility_identity_get_binary_is_platform(const struct identity *id) { return id->is_platform & 1; }
const char *responsibility_identity_get_hosted_path(const struct identity *id) { return id->hosted_path; }
const char *responsibility_identity_get_hosted_team_id(const struct identity *id) { return id->hosted_team; }
const void *responsibility_identity_get_persistent_identifier(const struct identity *id, int which) { return which == 0 ? id->persistent : NULL; }
uint32_t responsibility_identity_get_platform(const struct identity *id) { return id->platform; }
uint32_t responsibility_identity_get_sdk(const struct identity *id) { return id->sdk; }
uint64_t responsibility_identity_get_csflags(const struct identity *id) { return id->csflags; }

int
responsibility_identity_open_binary_fd(const struct identity *id, int flags)
{
	if (!id->has_file_id) {
		errno = ENOTSUP;
		return -1;
	}
	fsid_t fsid = { { (int32_t)id->fsid, 0 } };
	uint64_t object = id->object_id;
	return openbyid_np(&fsid, (fsobj_id_t *)&object, flags);
}

/* posix_spawn attributes of the policy */
struct spawn_policy {
	uint32_t version;	/* 1 */
	uint32_t size;		/* 0x18 */
	uint32_t flags;		/* bit 0: the child is responsible for itself */
	uint32_t tracking_size;
	const void *tracking;
};

static pthread_key_t key;
static pthread_once_t once = PTHREAD_ONCE_INIT;

static void
make_key(void)
{
	pthread_key_create(&key, free);
}

static int
policy_of(posix_spawnattr_t *attr, struct spawn_policy **out)
{
	void *data = NULL;
	size_t size = 0;
	int error;

	pthread_once(&once, make_key);
	error = posix_spawnattr_getmacpolicyinfo_np(attr, "Quarantine", &data, &size);
	if (error == ESRCH) {
		struct spawn_policy *p = pthread_getspecific(key);

		if (p == NULL) {
			if ((p = calloc(1, sizeof(*p))) == NULL)
				return ENOMEM;
			pthread_setspecific(key, p);
		}
		memset(p, 0, sizeof(*p));
		p->version = 1;
		p->size = sizeof(*p);
		data = p;
	} else if (error != 0) {
		return error;
	}
	*out = data;
	return 0;
}

/* the attribute set on attr, which must have the right size */
static int
policy_set_on(const posix_spawnattr_t *attr, struct spawn_policy **out)
{
	void *data = NULL;
	size_t size = 0;
	int error = posix_spawnattr_getmacpolicyinfo_np(attr, "Quarantine", &data, &size);

	if (error == 0 && size != sizeof(**out))
		error = EINVAL;
	*out = data;
	return error;
}

int
responsibility_spawnattrs_setdisclaim(posix_spawnattr_t *attr, int disclaim)
{
	struct spawn_policy *p;
	int error = policy_of(attr, &p);

	if (error != 0)
		return error;
	p->flags = (p->flags & ~1u) | (uint8_t)disclaim;
	return posix_spawnattr_setmacpolicyinfo_np(attr, "Quarantine", p, sizeof(*p));
}

int
responsibility_spawnattrs_getdisclaim(const posix_spawnattr_t *attr, uint8_t *disclaim)
{
	struct spawn_policy *p;
	int error = policy_set_on(attr, &p);

	if (error == 0 && disclaim != NULL)
		*disclaim = p->flags & 1;
	return error;
}

int
qtn_spawnattrs_set_tracking_data(posix_spawnattr_t *attr, const void *data, uint32_t size)
{
	struct spawn_policy *p;
	int error = policy_of(attr, &p);

	if (error != 0)
		return error;
	p->tracking = data;
	p->tracking_size = size;
	return posix_spawnattr_setmacpolicyinfo_np(attr, "Quarantine", p, sizeof(*p));
}

int
qtn_spawnattrs_get_tracking_data(const posix_spawnattr_t *attr, const void **data, uint32_t *size)
{
	struct spawn_policy *p;
	int error = policy_set_on(attr, &p);

	if (error != 0)
		return error;
	if (data != NULL)
		*data = p->tracking;
	if (size != NULL)
		*size = p->tracking_size;
	return 0;
}
