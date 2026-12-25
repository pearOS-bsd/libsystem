/* SPDX-License-Identifier: BSD-2-Clause */
/* The identity of a process (audit token, code signature, entitlements) and container_client_t, the caller a daemon acts for. */
#include <mach/mach.h>
#include "cm.h"

#define CS_OPS_STATUS		0
#define CS_OPS_CDHASH		5
#define CS_OPS_IDENTITY		11
#define CS_OPS_TEAMID		14

kern_return_t mach_port_deallocate(ipc_space_t, mach_port_name_t);
int sandbox_check_by_audit_token(cm_audit_token, const char *, int);

/* pid is val[5], the effective user val[1], the effective group val[2] */
EXPORT bool
container_audit_token_for_pid(pid_t pid, cm_audit_token *token)
{
	mach_port_name_t task;
	mach_msg_type_number_t count = 8;

	if (token == NULL) return false;
	if (task_name_for_pid(mach_task_self(), pid, &task) != KERN_SUCCESS) return false;
	kern_return_t kr = task_info(task, 15, (task_info_t)token, &count);	/* TASK_AUDIT_TOKEN */

	mach_port_deallocate(mach_task_self(), task);
	return kr == KERN_SUCCESS;
}

EXPORT pid_t container_audit_token_get_pid(cm_audit_token t) { return (pid_t)t.val[5]; }
EXPORT uid_t container_audit_token_get_euid(cm_audit_token t) { return t.val[1]; }
EXPORT gid_t container_audit_token_get_egid(cm_audit_token t) { return t.val[2]; }

/* a blob of 8 bytes (type, big endian length) and the string */
static char *
cs_string(int op, pid_t pid, cm_audit_token *token)
{
	unsigned char fixed[0x408] = { 0 }, *b = fixed;
	size_t size = sizeof(fixed);
	uint32_t length;
	char *r = NULL;
	int rc = csops_audittoken(pid, op, b, size, token);

	memcpy(&length, b + 4, 4);
	length = __builtin_bswap32(length);
	if (rc < 0 && errno == ERANGE && length > sizeof(fixed) && (b = calloc(1, length)) != NULL) {
		size = length;
		rc = csops_audittoken(pid, op, b, size, token);
	}
	if (b && rc == 0 && length > 8 && length <= size) r = strndup((char *)b + 8, length - 8);
	if (b != fixed) free(b);
	return r;
}

static void *
cdhash(pid_t pid, size_t *length, cm_audit_token *token)
{
	void *h = calloc(1, 20);

	if (h && csops_audittoken(pid, CS_OPS_CDHASH, h, 20, token) == 0) {
		if (length) *length = 20;
		return h;
	}
	free(h);
	return NULL;
}

/* bit 0 signed, bit 1 signature valid, bit 2 platform binary; the sign bit if the process cannot be asked */
static uint64_t
status(pid_t pid, cm_audit_token *token)
{
	uint32_t flags = 0;
	uint64_t r;

	if (csops_audittoken(pid, CS_OPS_STATUS, &flags, sizeof(flags), token) < 0) return 0x8000000000000000ull;
	r = (flags >> 29 & 1) + (flags & 1) * 2;
	if ((flags & 0x0c000001) == 0x04000001) r |= 4;
	return r;
}

EXPORT char *container_codesign_copy_cs_identity(pid_t pid) { return cs_string(CS_OPS_IDENTITY, pid, NULL); }
EXPORT char *container_codesign_copy_cs_team_identifier(pid_t pid) { return cs_string(CS_OPS_TEAMID, pid, NULL); }
EXPORT void *container_codesign_copy_cdhash(pid_t pid, size_t *length) { return cdhash(pid, length, NULL); }
EXPORT uint64_t container_codesign_get_status(pid_t pid) { return status(pid, NULL); }

EXPORT bool
container_codesign_get_self_audit_token(cm_audit_token *token)
{
	mach_msg_type_number_t count = 8;

	return token && task_info(mach_task_self(), 15, (task_info_t)token, &count) == KERN_SUCCESS;
}

static char *current_identifier;

static void
current_identifier_init(void)
{
	cm_audit_token t;

	current_identifier = cs_string(CS_OPS_IDENTITY, getpid(), container_codesign_get_self_audit_token(&t) ? &t : NULL);
}

EXPORT const char *
container_codesign_get_current_identifier(void)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;

	pthread_once(&once, current_identifier_init);
	return current_identifier;
}

/* ------------------------------------------------------------------ audit tokens */

EXPORT void *container_audit_token_copy_codesign_hash(size_t *length, cm_audit_token t) { return cdhash((pid_t)t.val[5], length, &t); }
EXPORT char *container_audit_token_copy_codesign_identifier(cm_audit_token t) { return cs_string(CS_OPS_IDENTITY, (pid_t)t.val[5], &t); }
EXPORT char *container_audit_token_copy_codesign_team_identifier(cm_audit_token t) { return cs_string(CS_OPS_TEAMID, (pid_t)t.val[5], &t); }
EXPORT uint64_t container_audit_token_get_codesign_status(cm_audit_token t) { return status((pid_t)t.val[5], &t); }

static int
executable_name(const char *path, char **name)
{
	const char *slash = strrchr(path, '/');

	if (name) *name = strndup(slash ? slash + 1 : path, 0x400);
	return 0;
}

EXPORT int
container_audit_token_copy_executable_name_with_pid(pid_t pid, char **name)
{
	char path[0x401] = { 0 };

	if (proc_pidpath(pid, path, 0x400) < 1) return errno;
	return executable_name(path, name);
}

EXPORT int
container_audit_token_copy_executable_name(char **name, cm_audit_token t)
{
	char path[0x401] = { 0 };

	if (proc_pidpath_audittoken(&t, path, 0x400) < 1) return errno;
	return executable_name(path, name);
}

EXPORT bool container_audit_token_is_valid(cm_audit_token t) { return container_audit_token_copy_executable_name(NULL, t) != ESRCH; }

EXPORT uint32_t
container_audit_token_get_platform(cm_audit_token t)
{
	uint32_t platform = 0;

	if (proc_pidinfo((int)t.val[5], 30, 0, &platform, 4) != 4) platform = dyld_get_active_platform();
	return platform;
}

/* with a name: that entitlement, whatever its type; without: the whole dictionary */
EXPORT xpc_object_t
container_audit_token_copy_entitlement(const char *name, cm_audit_token t)
{
	xpc_object_t v = xpc_copy_entitlement_for_token(name, &t);

	if (v && name == NULL && xpc_get_type(v) != &_xpc_type_dictionary) {
		xpc_release(v);
		v = NULL;
	}
	return v;
}

/* ------------------------------------------------------------------ clients */

struct cm_client {
	uint64_t private_flags;		/* bit 0: a test client, its entitlements are the ones it was given */
	char *identifier, *team;
	uint32_t platform;
	char *persona;
	uid_t euid;
	gid_t egid;
	cm_audit_token token;
	pid_t pid;
	bool is_signed, valid, platform_binary;
	xpc_object_t entitlements;
};

static struct cm_client *
client_failed(uint64_t why, uint64_t *error)
{
	if (error) *error = why;
	return NULL;
}

EXPORT struct cm_client *
container_client_initializer(uint64_t private_flags, const char *identifier, const char *team, uint32_t platform, const char *persona,
    uid_t euid, gid_t egid, cm_audit_token token, pid_t pid, bool is_signed, bool valid, bool platform_binary, xpc_object_t entitlements,
    uint64_t *error)
{
	struct cm_client *c;

	if (identifier == NULL || platform == 0) return client_failed(CM_E_INVALID_CLIENT, error);
	if ((c = calloc(1, sizeof(*c))) == NULL) return client_failed(CM_E_NO_MEMORY, error);
	c->private_flags = private_flags;
	c->identifier = strdup(identifier);
	c->team = cm_strdup(team);
	c->platform = platform;
	c->persona = cm_strdup(persona);
	c->euid = euid;
	c->egid = egid;
	c->token = token;
	c->pid = pid;
	c->is_signed = is_signed;
	c->valid = valid;
	c->platform_binary = platform_binary;
	if (entitlements && private_flags & 1) c->entitlements = xpc_retain(entitlements);
	return c;
}

EXPORT void
container_free_client(struct cm_client *c)
{
	if (c == NULL) return;
	free(c->identifier);
	free(c->team);
	free(c->persona);
	if (c->entitlements) xpc_release(c->entitlements);
	free(c);
}

EXPORT struct cm_client *
container_copy_client(struct cm_client *c, uint64_t *error)
{
	if (c == NULL) return NULL;
	return container_client_initializer(c->private_flags, c->identifier, c->team, c->platform, c->persona, c->euid, c->egid, c->token, c->pid,
	    c->is_signed, c->valid, c->platform_binary, c->entitlements, error);
}

EXPORT struct cm_client *
container_client_create_from_audit_token(const char *persona, uint64_t *error, cm_audit_token t)
{
	uint32_t platform = container_audit_token_get_platform(t);
	uint64_t st;
	char *identifier, *team, *name = NULL;
	struct cm_client *c;

	if (platform == 0) return client_failed(CM_E_INVALID_CLIENT, error);
	identifier = container_audit_token_copy_codesign_identifier(t);
	if (identifier == NULL) {
		/* only macOS and Mac Catalyst programs may be unsigned: the executable's name stands in */
		if (platform != 6 && platform != 1) return client_failed(98, error);
		if (container_audit_token_copy_executable_name(&name, t) != 0) name = strdup("unknown");
		identifier = name;
	}
	st = status((pid_t)t.val[5], &t);
	if (st & 0x8000000000000000ull) {
		free(identifier);
		return client_failed(128, error);
	}
	team = container_audit_token_copy_codesign_team_identifier(t);
	c = container_client_initializer(0, identifier, team, platform, persona, t.val[1], t.val[2], t, (pid_t)t.val[5], st & 1, st & 2, st & 4,
	    NULL, error);
	if (c && error) *error = CM_OK;
	free(identifier);
	free(team);
	return c;
}

EXPORT const char *container_client_get_codesign_identifier(struct cm_client *c) { return c ? c->identifier : NULL; }
EXPORT const char *container_client_get_codesign_team_identifier(struct cm_client *c) { return c ? c->team : NULL; }
EXPORT const char *container_client_get_persona_unique_string(struct cm_client *c) { return c ? c->persona : NULL; }
EXPORT uint32_t container_client_get_platform(struct cm_client *c) { return c ? c->platform : 0; }
EXPORT uid_t container_client_get_euid(struct cm_client *c) { return c ? c->euid : (uid_t)-1; }
EXPORT gid_t container_client_get_egid(struct cm_client *c) { return c ? c->egid : (gid_t)-1; }
EXPORT pid_t container_client_get_pid(struct cm_client *c) { return c ? c->pid : -1; }
EXPORT bool container_client_is_signed(struct cm_client *c) { return c && c->is_signed; }
EXPORT bool container_client_is_signature_valid(struct cm_client *c) { return c && c->valid; }
EXPORT bool container_client_is_platform_binary(struct cm_client *c) { return c && c->platform_binary; }
EXPORT bool container_client_is_test_client(struct cm_client *c) { return c && c->private_flags & 1; }

EXPORT cm_audit_token
container_client_get_audit_token(struct cm_client *c)
{
	static const cm_audit_token none;

	return c ? c->token : none;
}

EXPORT bool
container_client_is_alive(struct cm_client *c)
{
	return container_audit_token_copy_executable_name(NULL, container_client_get_audit_token(c)) != ESRCH;
}

EXPORT bool
container_client_is_sandboxed(struct cm_client *c)
{
	return c == NULL || sandbox_check_by_audit_token(c->token, NULL, 0) != 0;
}

EXPORT xpc_object_t
container_client_copy_entitlement(const char *name, struct cm_client *c)
{
	if (c == NULL) return NULL;
	if (c->private_flags & 1 && c->entitlements) {
		xpc_object_t v = name ? xpc_dictionary_get_value(c->entitlements, name) : c->entitlements;

		return v ? xpc_retain(v) : NULL;
	}
	return container_audit_token_copy_entitlement(name, c->token);
}

/* the form of ProxyForClient */
EXPORT xpc_object_t
container_client_copy_encoded_xpc_object(void *client, uint64_t *error)
{
	struct cm_client *c = client;
	xpc_object_t d, t;

	if (c == NULL || c->identifier == NULL) {
		if (error) *error = CM_E_INVALID_CLIENT;
		return NULL;
	}
	d = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(d, "PrivateFlags", c->private_flags);
	xpc_dictionary_set_string(d, "CodesignIdentifier", c->identifier);
	if (c->team) xpc_dictionary_set_string(d, "CodesignTeamIdentifier", c->team);
	xpc_dictionary_set_uint64(d, "Platform", c->platform);
	if (c->persona) xpc_dictionary_set_string(d, "PersonaUniqueString", c->persona);
	xpc_dictionary_set_uint64(d, "EUID", c->euid);
	xpc_dictionary_set_uint64(d, "EGID", c->egid);
	t = xpc_data_create(&c->token, sizeof(c->token));
	xpc_dictionary_set_value(d, "AuditToken", t);
	xpc_release(t);
	xpc_dictionary_set_int64(d, "PID", c->pid);
	if (c->entitlements) xpc_dictionary_set_value(d, "Entitlements", c->entitlements);
	return d;
}

EXPORT struct cm_client *
container_client_copy_decoded_from_xpc_object(xpc_object_t d, uint64_t *error)
{
	const void *bytes;
	size_t length = 0;
	cm_audit_token token = { { 0 } };

	if (d == NULL || xpc_get_type(d) != &_xpc_type_dictionary) return client_failed(CM_E_INVALID_CLIENT, error);
	if ((bytes = xpc_dictionary_get_data(d, "AuditToken", &length)) != NULL && length == sizeof(token)) memcpy(&token, bytes, length);
	return container_client_initializer(xpc_dictionary_get_uint64(d, "PrivateFlags"), xpc_dictionary_get_string(d, "CodesignIdentifier"),
	    xpc_dictionary_get_string(d, "CodesignTeamIdentifier"), (uint32_t)xpc_dictionary_get_uint64(d, "Platform"),
	    xpc_dictionary_get_string(d, "PersonaUniqueString"), (uid_t)xpc_dictionary_get_uint64(d, "EUID"),
	    (gid_t)xpc_dictionary_get_uint64(d, "EGID"), token, (pid_t)xpc_dictionary_get_int64(d, "PID"), false, false, false,
	    xpc_dictionary_get_value(d, "Entitlements"), error);
}

EXPORT void
container_xpc_encode_client_onto_message(xpc_object_t message, struct cm_client *c)
{
	xpc_object_t o = container_client_copy_encoded_xpc_object(c, NULL);

	if (o) {
		xpc_dictionary_set_value(message, "ProxyForClient", o);
		xpc_release(o);
	}
}

/* the client every message sent on this thread is for, while the block runs */
static pthread_key_t context;
static bool context_ok;

static void
context_init(void)
{
	context_ok = pthread_key_create(&context, NULL) == 0;
}

void *
cm_current_client(void)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;

	pthread_once(&once, context_init);
	return context_ok ? pthread_getspecific(context) : NULL;
}

EXPORT uint64_t
container_xpc_set_client_context_during_block(struct cm_client *c, void (^block)(void))
{
	void *before = cm_current_client();

	if (!context_ok) return 147;
	pthread_setspecific(context, c);
	block();
	pthread_setspecific(context, before);
	return CM_OK;
}

EXPORT uint64_t
container_perform_with_client_context(struct cm_client *c, void (^block)(void))
{
	return container_xpc_set_client_context_during_block(c, block);
}

/* ------------------------------------------------------------------ the identifiers an entitlement dictionary gives for a class */

static void
append_strings(xpc_object_t array, xpc_object_t value)
{
	xpc_object_t a = cm_string_array(value);

	for (size_t i = 0; a && i < xpc_array_get_count(a); i++) xpc_array_append_value(array, xpc_array_get_value(a, i));
	if (a) xpc_release(a);
}

EXPORT xpc_object_t
container_entitlements_copy_container_identifiers(const char *identifier, uint64_t cls, void *unused, xpc_object_t (^entitlement)(const char *))
{
	static const char *const keys[14][2] = {
		[7] = { "com.apple.security.application-groups", "com.apple.private.security.restricted-application-groups" },
		[10] = { "com.apple.private.security.daemon-container" },
		[12] = { "com.apple.security.system-container" },
		[13] = { "com.apple.security.system-groups", "com.apple.security.system-group-containers" }
	};
	xpc_object_t a, v, s;

	if (entitlement == NULL || unused != NULL) return NULL;
	a = xpc_array_create(NULL, 0);
	if (cls == 1 || cls == 2 || cls == 4 || cls == 14) {
		if (identifier) {
			s = xpc_string_create(identifier);
			xpc_array_append_value(a, s);
			xpc_release(s);
		}
		return a;
	}
	for (int i = 0; cls < 14 && i < 2; i++) {
		if (keys[cls][i] == NULL || (v = entitlement(keys[cls][i])) == NULL) continue;
		append_strings(a, v);
		xpc_release(v);
		/* the second system group key is only the fallback of the first */
		if (cls == 13) break;
	}
	return a;
}
