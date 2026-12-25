/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The calls programs use: look up or create a container (a query with "create" flags), the app and system group paths, and the single commands
 * (delete, replace, info, disk usage, code signing info, personas, caches ...).
 */
#include "cm.h"

/* ------------------------------------------------------------------ lookups */

EXPORT cm_object *container_copy_object(cm_object *o) { return o ? container_object_copy(o) : NULL; }

/* flags of a lookup query: bit 0 create if missing, bits 32 and 35: the results carry path and sandbox token */
#define LOOKUP_FLAGS(create)	(0x900000000ull | ((create) ? 1 : 0))

static cm_object *
lookup(uint64_t cls, const char *identifier, const char *group, uint32_t platform, bool create, bool transient, bool *existed, uint64_t *error)
{
	cm_query *q = NULL;
	cm_object *o, *r = NULL;
	uint64_t why = CM_E_UNDEFINED_CLASS;
	xpc_object_t s;

	if (CM_CLASS_OK(cls)) {
		q = container_query_create();
		container_query_set_class(q, cls);
		container_query_set_transient(q, transient);
		if (identifier) {
			s = xpc_string_create(identifier);
			container_query_set_identifiers(q, s);
			xpc_release(s);
		}
		if (cls == 13 || cls == 7) {
			const char *g = group ? group : container_codesign_get_current_identifier();

			if (g) {
				s = xpc_string_create(g);
				container_query_set_group_identifiers(q, s);
				xpc_release(s);
			}
		}
		container_query_operation_set_platform(q, platform);
		container_query_operation_set_flags(q, LOOKUP_FLAGS(create));
		_container_query_operation_set_private_flags(q, 3);
		if ((o = _container_query_get_result_at_index(q, 0, true)) != NULL) {
			bool is_new = container_object_is_new(o);

			container_object_sandbox_extension_activate(o, true);
			if (existed) *existed = !is_new;
			r = container_copy_object(o);
			why = CM_OK;
		} else why = q->error ? q->error->type : CM_E_NOT_FOUND;
	}
	container_query_free(q);
	if (error && why != CM_OK) *error = why;
	return r;
}

/* all containers of a class: a malloc'd array of *count objects */
static cm_object **
lookup_multiple(uint64_t cls, xpc_object_t identifiers, xpc_object_t groups, bool transient, bool create, bool others, uint32_t platform,
    uint64_t *count, uint64_t *error)
{
	cm_query *q = NULL;
	cm_object **v = NULL;
	uint64_t why = CM_E_UNDEFINED_CLASS;
	int64_t n;

	if (!CM_CLASS_OK(cls)) goto out;
	why = CM_E_PARAMETERS;
	if (count == NULL) goto out;
	q = container_query_create();
	container_query_set_class(q, cls);
	container_query_set_transient(q, transient);
	if (identifiers) container_query_set_identifiers(q, identifiers);
	if (groups && (cls == 13 || cls == 7)) container_query_set_group_identifiers(q, groups);
	container_query_operation_set_platform(q, platform);
	container_query_operation_set_flags(q, LOOKUP_FLAGS(create));
	if (others) container_query_set_include_other_owners(q, true);
	_container_query_operation_set_private_flags(q, 3);
	if ((n = container_query_count_results(q)) >= 0) {
		why = CM_E_NO_MEMORY;
		if ((v = calloc(n ? (size_t)n : 1, sizeof(*v))) != NULL) {
			__block size_t i = 0;
			cm_object **out = v;

			container_query_iterate_results_sync(q, ^bool(cm_object *o) {
				out[i++] = container_copy_object(o);
				return true;
			});
			*count = i;
			why = CM_OK;
		}
	} else why = q->error ? q->error->type : CM_E_INVALID_REPLY;
out:
	container_query_free(q);
	if (error && why != CM_OK) *error = why;
	return v;
}

static const char *
identifier_of(uint64_t cls, const char *identifier)
{
	return cls == 7 || cls == 13 ? NULL : identifier;
}

static const char *
group_of(uint64_t cls, const char *identifier)
{
	return cls == 7 || cls == 13 ? identifier : NULL;
}

EXPORT cm_object *
container_create_or_lookup_for_platform(uint64_t cls, const char *identifier, uint32_t platform, bool create, bool transient, bool *existed,
    uint64_t *error)
{
	return lookup(cls, identifier_of(cls, identifier), group_of(cls, identifier), platform, create, transient, existed, error);
}

EXPORT cm_object *
container_create_or_lookup_for_current_user(uint64_t cls, const char *identifier, bool create, bool transient, bool *existed, uint64_t *error)
{
	return container_create_or_lookup_for_platform(cls, identifier, 0, create, transient, existed, error);
}

EXPORT cm_object *
container_create_or_lookup(uid_t uid, uint64_t cls, const char *identifier, bool create, bool transient, bool *existed, uint64_t *error)
{
	(void)uid;
	return container_create_or_lookup_for_current_user(cls, identifier, create, transient, existed, error);
}

static char *
path_of(cm_object *o, uint64_t *why)
{
	const char *p;
	char *r = NULL;

	if (o == NULL) return NULL;
	if ((p = container_object_get_path(o)) == NULL) *why = CM_E_INVALID_REPLY;
	else r = strndup(p, 0x400);
	container_object_free(o);
	return r;
}

EXPORT char *
container_create_or_lookup_path_for_platform(uint64_t cls, const char *identifier, uint32_t platform, bool create, bool transient, bool *existed,
    uint64_t *error)
{
	uint64_t why = CM_OK;
	char *r = path_of(lookup(cls, identifier_of(cls, identifier), group_of(cls, identifier), platform, create, transient, existed, &why), &why);

	if (error && why != CM_OK) *error = why;
	return r;
}

EXPORT char *
container_create_or_lookup_path_for_current_user(uint64_t cls, const char *identifier, bool create, bool transient, bool *existed, uint64_t *error)
{
	return container_create_or_lookup_path_for_platform(cls, identifier, 0, create, transient, existed, error);
}

EXPORT char *
container_create_or_lookup_path(uid_t uid, uint64_t cls, const char *identifier, bool create, bool transient, bool *existed, uint64_t *error)
{
	(void)uid;
	return container_create_or_lookup_path_for_current_user(cls, identifier, create, transient, existed, error);
}

EXPORT char *
container_system_path_for_identifier(const char *identifier, uint64_t *error)
{
	uint64_t why = CM_OK;
	char *r = path_of(lookup(12, identifier, NULL, dyld_get_active_platform(), true, false, NULL, &why), &why);

	if (error && why != CM_OK) *error = why;
	return r;
}

EXPORT char *
container_system_group_path_for_identifier(const char *identifier, const char *group, uint64_t *error)
{
	uint64_t why = CM_OK;
	char *r = path_of(lookup(13, identifier, group, dyld_get_active_platform(), true, false, NULL, &why), &why);

	if (error && why != CM_OK) *error = why;
	return r;
}

/* a dictionary identifier -> path, the sandbox extensions consumed */
static xpc_object_t
path_dictionary(uint64_t cls, xpc_object_t identifiers, xpc_object_t groups, bool create, uint32_t platform, uint64_t *error)
{
	uint64_t count = 0, why = CM_OK, i;
	cm_object **v = lookup_multiple(cls, identifiers, groups, false, create, false, platform, &count, &why);
	xpc_object_t d = NULL;

	if (v != NULL) {
		d = xpc_dictionary_create(NULL, NULL, 0);
		for (i = 0; i < count; i++) {
			const char *id = container_object_get_identifier(v[i]), *path = container_object_get_path(v[i]), *token = cm_object_token(v[i]);

			if (id && path) xpc_dictionary_set_string(d, id, path);
			if (token) container_sandbox_extension_consume(token, path, NULL, true);
		}
		container_free_array_of_containers(v, count);
	}
	if (error && why != CM_OK) *error = why;
	return d;
}

EXPORT xpc_object_t
container_create_or_lookup_app_group_paths_for_platform(const char *identifier, uint32_t platform, uint64_t *error)
{
	xpc_object_t s = identifier ? xpc_string_create(identifier) : NULL, d = path_dictionary(7, s, NULL, true, platform, error);

	if (s) xpc_release(s);
	return d;
}

EXPORT xpc_object_t
container_create_or_lookup_app_group_paths_for_current_user(const char *identifier, uint64_t *error)
{
	return container_create_or_lookup_app_group_paths_for_platform(identifier, 0, error);
}

EXPORT xpc_object_t
container_create_or_lookup_app_group_paths(uid_t uid, const char *identifier, uint64_t *error)
{
	(void)uid;
	return container_create_or_lookup_app_group_paths_for_current_user(identifier, error);
}

EXPORT xpc_object_t
container_create_or_lookup_group_container_paths_for_current_user(const char *identifier, void *unused, uint64_t *error)
{
	(void)unused;
	return container_create_or_lookup_app_group_paths_for_current_user(identifier, error);
}

EXPORT xpc_object_t
container_create_or_lookup_app_group_paths_from_entitlements_4ls(xpc_object_t entitlements, bool create, uint32_t platform, uint64_t *error)
{
	xpc_object_t groups = entitlements ? xpc_dictionary_get_array(entitlements, "com.apple.security.application-groups") : NULL;

	if (groups == NULL) {
		if (error) *error = 143;
		return NULL;
	}
	return path_dictionary(7, NULL, groups, create, platform, error);
}

EXPORT xpc_object_t
container_create_or_lookup_app_group_paths_from_entitlements(xpc_object_t entitlements, uint32_t platform, uint64_t *error)
{
	return container_create_or_lookup_app_group_paths_from_entitlements_4ls(entitlements, true, platform, error);
}

EXPORT xpc_object_t
container_create_or_lookup_system_group_paths(const char *identifier, uint64_t *error)
{
	xpc_object_t s = identifier ? xpc_string_create(identifier) : NULL, d = path_dictionary(13, s, NULL, true, dyld_get_active_platform(), error);

	if (s) xpc_release(s);
	return d;
}

EXPORT xpc_object_t
container_group_container_identifiers_for_current_user(const char *identifier, uint64_t *error)
{
	xpc_object_t s = identifier ? xpc_string_create(identifier) : NULL, a = NULL;
	uint64_t count = 0, why = CM_OK, i;
	cm_object **v = lookup_multiple(7, s, NULL, false, true, false, dyld_get_active_platform(), &count, &why);

	if (v != NULL) {
		a = xpc_array_create(NULL, 0);
		for (i = 0; i < count; i++) {
			xpc_object_t id = xpc_string_create(container_object_get_identifier(v[i]));

			xpc_array_append_value(a, id);
			xpc_release(id);
		}
		container_free_array_of_containers(v, count);
	}
	if (s) xpc_release(s);
	if (error && why != CM_OK) *error = why;
	return a;
}

EXPORT cm_object **
container_get_all_with_class_for_current_user(uint64_t cls, bool transient, uint64_t *count, uint64_t *error)
{
	return lookup_multiple(cls, NULL, NULL, transient, false, true, dyld_get_active_platform(), count, error);
}

EXPORT cm_object **
container_get_all_with_class(uid_t uid, uint64_t cls, bool transient, uint64_t *count, uint64_t *error)
{
	(void)uid;
	return container_get_all_with_class_for_current_user(cls, transient, count, error);
}

/* the data container of a bundle: Command 36 */
static cm_object *
bundle_lookup(const char *bundle, uint64_t flags, bool *existed, uint64_t *error)
{
	xpc_object_t b = NULL, m, reply;
	const char *root, *executable;
	cm_object *o = NULL;
	uint64_t why = CM_E_PARAMETERS;
	char *token;
	cm_error *e = NULL;

	if (bundle == NULL) goto out;
	why = 95 - !(flags & 4);
	if ((b = xpc_bundle_create(bundle, 2 - !(flags & 4))) == NULL) goto out;
	if ((root = xpc_bundle_get_property(b, 2)) == NULL || (executable = xpc_bundle_get_property(b, 3)) == NULL) goto out;
	why = 90;
	if ((token = container_sandbox_issue_custom_extension(APP_SANDBOX_READ, NULL, root)) == NULL) goto out;
	m = cm_message(36);
	xpc_dictionary_set_string(m, "BundlePath", root);
	xpc_dictionary_set_string(m, "ExecutablePath", executable);
	xpc_dictionary_set_uint64(m, "Flags", flags);
	xpc_dictionary_set_string(m, "SandboxToken", token);
	reply = cm_send(3, 0, m, 0, NULL, &e);
	why = e ? e->type : CM_OK;
	if (reply) {
		if ((o = container_xpc_decode_container_object(reply, &why)) != NULL) {
			if (existed) *existed = !container_object_is_new(o);
			container_object_sandbox_extension_activate(o, true);
			why = CM_OK;
		}
		xpc_release(reply);
	}
	container_error_free(e);
	xpc_release(m);
	free(token);
out:
	if (b) xpc_release(b);
	if (error && why != CM_OK) *error = why;
	return o;
}

EXPORT cm_object *
container_bundle_copy_data_container(const char *bundle, uint64_t flags, bool *existed, uint64_t *error)
{
	return bundle_lookup(bundle, flags, existed, error);
}

EXPORT char *
container_bundle_copy_data_container_path(const char *bundle, uint64_t flags, bool *existed, uint64_t *error)
{
	uint64_t why = CM_OK;
	char *r = path_of(bundle_lookup(bundle, flags, existed, &why), &why);

	if (error && why != CM_OK) *error = why;
	return r;
}

/* the app group of one identifier: Command 38, answers kept per persona */
EXPORT char *
container_create_or_lookup_app_group_path_by_app_group_identifier(const char *identifier, uint64_t *error)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static xpc_object_t cache;
	xpc_object_t m, reply;
	const char *p;
	char *r = NULL;
	uint64_t why = CM_E_PARAMETERS;
	cm_object *o;
	cm_error *e = NULL;

	if (identifier == NULL) goto out;
	pthread_mutex_lock(&lock);
	if (cache && (p = xpc_dictionary_get_string(cache, identifier)) != NULL) r = strndup(p, 0x400);
	pthread_mutex_unlock(&lock);
	if (r) return r;
	if (identifier[0] == 0) {
		struct passwd *pw = getpwuid(geteuid());

		/* what a program built with an older SDK gets for an empty string: the folder of all group containers */
		why = CM_E_NO_MEMORY;
		if (pw == NULL || asprintf(&r, "%s/Library/Group Containers", pw->pw_dir) < 0) { r = NULL; goto out; }
		return r;
	}
	m = cm_message(38);
	xpc_dictionary_set_string(m, "Identifier", identifier);
	xpc_dictionary_set_uint64(m, "Platform", dyld_get_active_platform());
	xpc_dictionary_set_uint64(m, "PersonaKernelID", (uint32_t)-1);
	reply = cm_send(2, 0, m, 0, NULL, &e);
	why = e ? e->type : CM_OK;
	if (reply) {
		if ((o = container_xpc_decode_container_object(reply, &why)) != NULL && (p = container_object_get_path(o)) != NULL) {
			why = CM_OK;
			container_object_sandbox_extension_activate(o, true);
			r = strndup(p, 0x400);
			if (r && xpc_dictionary_get_bool(reply, "ReplyCacheable")) {
				pthread_mutex_lock(&lock);
				if (cache == NULL) cache = xpc_dictionary_create(NULL, NULL, 0);
				if (xpc_dictionary_get_count(cache) < 10) xpc_dictionary_set_string(cache, identifier, r);
				else { xpc_release(cache); cache = NULL; }
				pthread_mutex_unlock(&lock);
			}
		}
		/* the object keeps its sandbox extension: it is not freed with a revoke */
		if (o) { o->activated = false; container_object_free(o); }
		xpc_release(reply);
	}
	container_error_free(e);
	xpc_release(m);
out:
	if (error && why != CM_OK) *error = why;
	return r;
}

/* ------------------------------------------------------------------ single commands */

/* sends and releases m; the error type */
static uint64_t
command(int disposition, xpc_object_t m, uid_t uid, xpc_object_t *reply)
{
	uint64_t type = cm_call(disposition, m, uid, reply);

	xpc_release(m);
	return type;
}

static void
set_container(xpc_object_t m, const char *key, cm_object *o)
{
	xpc_object_t c = xpc_dictionary_create(NULL, NULL, 0);

	container_xpc_encode_container_object(c, o, NULL);
	xpc_dictionary_set_value(m, key, c);
	xpc_release(c);
}

EXPORT int
container_disposition(cm_object *o, uid_t *uid)
{
	uint64_t cls = container_object_get_class(o);

	if (uid) *uid = CM_CLASS_PER_UID(cls) ? container_object_get_uid(o) : 0;
	return cm_disposition_of(cls);
}

EXPORT int
container_disposition_for_array(cm_object **v, uint64_t count, uid_t *uid)
{
	int d = 0, first = 0;
	uid_t u = 0, one = 0;

	for (uint64_t i = 0; i < count; i++) {
		d = container_disposition(v[i], &one);
		if (d == 2) {
			if (u != 0 && u != one) { d = 0; break; }
			u = one;
		}
		if (first != 0 && first != d) { d = 3; break; }
		first = d;
	}
	if (uid) *uid = u;
	return d;
}

/* a command about one container: {Command, Container, ...}; extra may add keys */
static uint64_t
object_command(uint64_t number, cm_object *o, void (^extra)(xpc_object_t), xpc_object_t *reply)
{
	xpc_object_t m;
	uid_t uid = 0;
	int d;

	if (reply) *reply = NULL;
	if (!cm_valid_object(o)) return CM_E_INVALID_CONTAINER_OBJECT;
	m = cm_message(number);
	set_container(m, "Container", o);
	if (extra) extra(m);
	d = container_disposition(o, &uid);
	return command(d, m, uid, reply);
}

EXPORT uint64_t
container_set_info_value(cm_object *o, const char *key, xpc_object_t value)
{
	if (key == NULL) return CM_E_PARAMETERS;
	return object_command(5, o, ^(xpc_object_t m) {
		xpc_dictionary_set_string(m, "Key", key);
		if (value) xpc_dictionary_set_value(m, "Value", value);
	}, NULL);
}

EXPORT xpc_object_t
container_copy_info_value_for_key(cm_object *o, const char *key, uint64_t *error)
{
	xpc_object_t reply = NULL, v = NULL;
	uint64_t why = CM_E_PARAMETERS;

	if (key || !cm_valid_object(o)) why = object_command(6, o, ^(xpc_object_t m) { xpc_dictionary_set_string(m, "Key", key); }, &reply);
	if (reply) {
		if ((v = xpc_dictionary_get_value(reply, "ReplyInfoValue")) != NULL) xpc_retain(v);
		else why = CM_E_INVALID_REPLY;
		xpc_release(reply);
	}
	if (error && why != CM_OK) *error = why;
	return v;
}

EXPORT uint64_t container_recreate_structure(cm_object *o) { return object_command(8, o, NULL, NULL); }
EXPORT uint64_t container_process_restored_container(cm_object *o) { return object_command(22, o, NULL, NULL); }

/* commands that answer the container as it is now */
static uint64_t
object_update(uint64_t number, cm_object *o, void (^extra)(xpc_object_t))
{
	xpc_object_t reply = NULL;
	uint64_t why = object_command(number, o, extra, &reply);
	cm_object *n;

	if (reply) {
		if ((n = container_xpc_decode_container_object(reply, &why)) != NULL) {
			container_update_with_container(o, n);
			container_object_free(n);
		}
		xpc_release(reply);
	}
	return why;
}

EXPORT uint64_t container_regenerate_uuid(cm_object *o) { return object_update(9, o, NULL); }

EXPORT uint64_t
container_disk_usage(cm_object *o, uint64_t *error)
{
	xpc_object_t reply = NULL;
	uint64_t why = object_command(23, o, NULL, &reply), bytes = 0;

	if (reply) {
		bytes = xpc_dictionary_get_uint64(reply, "ReplyDiskUsage");
		xpc_release(reply);
	}
	if (error && why != CM_OK) *error = why;
	return bytes;
}

EXPORT bool
container_acquire_sandbox_extension(cm_object *o, bool permanent, uint64_t *error)
{
	xpc_object_t reply = NULL;
	uint64_t why = CM_E_INVALID_CONTAINER_OBJECT;
	const char *token;

	if (!cm_valid_object(o)) goto out;
	if (cm_object_token(o)) {
		container_object_sandbox_extension_activate(o, permanent);
		return true;
	}
	why = object_command(35, o, NULL, &reply);
	if (reply) {
		if ((token = xpc_dictionary_get_string(reply, "ReplySandboxToken")) != NULL) {
			container_object_set_sandbox_token(o, token);
			container_object_sandbox_extension_activate(o, permanent);
		} else why = CM_E_INVALID_REPLY;
		xpc_release(reply);
	}
out:
	if (error && why != CM_OK) *error = why;
	return why == CM_OK;
}

/* the daemon's copy of the container: path, info and token */
EXPORT bool
container_object_update_metadata(cm_object *o, uint64_t flags, char **token, uint64_t *error)
{
	cm_query *q;
	cm_object *n;
	bool ok = false;

	(void)flags;
	if (!cm_valid_object(o) || (q = container_query_create_from_container(o)) == NULL) {
		if (error) *error = CM_E_INVALID_CONTAINER_OBJECT;
		return false;
	}
	container_query_operation_set_flags(q, LOOKUP_FLAGS(false));
	_container_query_operation_set_private_flags(q, 3);
	if ((n = _container_query_get_result_at_index(q, 0, true)) != NULL) {
		if (token) *token = cm_strdup(cm_object_token(n));
		container_update_with_container(o, n);
		ok = true;
	} else if (error) *error = q->error ? q->error->type : CM_E_NOT_FOUND;
	container_query_free(q);
	return ok;
}

EXPORT bool
container_update_with_container(cm_object *o, cm_object *from)
{
	if (!cm_valid_object(o) || !cm_valid_object(from) || uuid_compare(container_object_get_uuid(o), container_object_get_uuid(from)) != 0)
		return false;
	bool transient = container_object_is_transient(from);

	cm_object_separate(o);
	o->transient = transient;
	container_object_set_info(o, container_object_get_info(from));
	if (container_object_get_path(from)) container_object_set_path(o, container_object_get_path(from));
	container_object_set_unique_path_component(o, container_object_get_unique_path_component(from));
	return true;
}

EXPORT char *
container_copy_path(cm_object *o, uint64_t *error)
{
	const char *p;
	char *r = NULL, *token = NULL;
	uint64_t why = CM_E_INVALID_CONTAINER_OBJECT;

	if (!cm_valid_object(o)) goto out;
	why = CM_OK;
	if ((p = container_object_get_path(o)) != NULL) {
		struct stat st;

		container_object_sandbox_extension_activate(o, true);
		if (stat(p, &st) == 0) {
			r = strdup(p);
			goto out;
		}
	}
	if (container_object_update_metadata(o, 0, &token, &why)) {
		if (token) {
			container_object_set_sandbox_token(o, token);
			container_object_sandbox_extension_activate(o, true);
		}
		r = cm_strdup(container_object_get_path(o));
	}
	free(token);
out:
	if (error && why != CM_OK) *error = why;
	return r;
}

EXPORT xpc_object_t
container_copy_info(cm_object *o, uint64_t *error)
{
	xpc_object_t info = NULL;
	uint64_t why = CM_E_INVALID_CONTAINER_OBJECT;

	if (!cm_valid_object(o)) goto out;
	why = CM_OK;
	if ((info = container_object_get_info(o)) == NULL && container_object_update_metadata(o, 0, NULL, &why)) info = container_object_get_info(o);
	if (info) xpc_retain(info);
out:
	if (error && why != CM_OK) *error = why;
	return info;
}

EXPORT xpc_object_t
container_get_info(cm_object *o)
{
	if (o == NULL) return NULL;
	if (container_object_get_info(o) == NULL) container_object_update_metadata(o, 0, NULL, NULL);
	return container_object_get_info(o);
}

EXPORT xpc_object_t
container_get_info_value_for_key(cm_object *o, const char *key)
{
	xpc_object_t info = key ? container_get_info(o) : NULL;

	return info && xpc_get_type(info) == &_xpc_type_dictionary ? xpc_dictionary_get_value(info, key) : NULL;
}

/* the older accessors of an object */
EXPORT uint64_t container_get_class(cm_object *o) { return o ? container_object_get_class(o) : 0; }
EXPORT uid_t container_get_uid(cm_object *o) { return o ? container_object_get_uid(o) : (uid_t)-1; }
EXPORT const char *container_get_identifier(cm_object *o) { return o ? container_object_get_identifier(o) : NULL; }
EXPORT const char *container_get_unique_path_component(cm_object *o) { return container_object_get_unique_path_component(o); }
EXPORT const char *container_get_persona_unique_string(cm_object *o) { return o ? container_object_get_persona_unique_string(o) : NULL; }
EXPORT const char *container_get_path(cm_object *o) { return o ? container_object_get_path(o) : NULL; }
EXPORT const char *container_get_user_managed_assets_relative_path(cm_object *o) { return o ? container_object_get_user_managed_assets_relative_path(o) : NULL; }
EXPORT const char *container_get_creator_codesign_identifier(cm_object *o) { return o ? container_object_get_creator_codesign_identifier(o) : NULL; }
EXPORT bool container_is_transient(cm_object *o) { return o && container_object_is_transient(o); }
EXPORT bool container_is_new(cm_object *o) { return o && container_object_is_new(o); }
EXPORT char *container_copy_sandbox_token(cm_object *o) { return o ? cm_strdup(cm_object_token(o)) : NULL; }

EXPORT char *
container_copy_unlocalized_description(cm_object *o)
{
	char *s = NULL, uuid[37];

	if (o == NULL) return NULL;
	uuid_unparse(container_object_get_uuid(o), uuid);
	asprintf(&s, "<%p> %s; class = %llu, uid = %u, uuid = %s, path = %s, %s", (void *)o, container_object_get_identifier(o),
	    (unsigned long long)container_object_get_class(o), container_object_get_uid(o), uuid,
	    container_object_get_path(o) ? container_object_get_path(o) : "(null)", container_object_is_new(o) ? "new" : "existing");
	return s;
}

EXPORT bool
container_is_equal(cm_object *a, cm_object *b)
{
	const char *pa, *pb;

	if (a == NULL || b == NULL) return a == b;
	pa = container_object_get_path(a);
	pb = container_object_get_path(b);
	return uuid_compare(container_object_get_uuid(a), container_object_get_uuid(b)) == 0
	    && container_object_get_class(a) == container_object_get_class(b)
	    && strcmp(container_object_get_identifier(a), container_object_get_identifier(b)) == 0
	    && (pa == pb || (pa && pb && strcmp(pa, pb) == 0));
}

/* two arrays of objects into one new array of copies, without duplicates */
EXPORT cm_object **
container_create_merged_array(cm_object **a, uint64_t na, cm_object **b, uint64_t nb, uint64_t *count)
{
	cm_object **v = calloc(na + nb + 1, sizeof(*v));
	uint64_t n = 0, i, j;

	if (v == NULL) return NULL;
	for (i = 0; i < na + nb; i++) {
		cm_object *o = i < na ? a[i] : b[i - na];

		for (j = 0; j < n; j++)
			if (container_is_equal(o, v[j])) break;
		if (j == n && o != NULL) v[n++] = container_object_copy(o);
	}
	if (count) *count = n;
	return v;
}

EXPORT uint64_t
container_replace(cm_object *old, cm_object *new, void (^failed)(uint64_t))
{
	xpc_object_t m, reply = NULL;
	uint64_t why = CM_E_INVALID_CONTAINER_OBJECT;
	cm_object *n;

	if (cm_valid_object(new) && (old == NULL || cm_valid_object(old))) {
		uid_t uid = 0;
		int d = container_disposition(new, &uid);

		m = cm_message(2);
		if (old) set_container(m, "OldContainer", old);
		set_container(m, "NewContainer", new);
		why = command(d, m, uid, &reply);
		if (reply) {
			if ((n = container_xpc_decode_container_object(reply, &why)) != NULL) {
				container_update_with_container(new, n);
				cm_object_separate(new);
				new->is_new = false;
				container_object_free(n);
				if (old) { cm_object_separate(old); old->cls = 0; }
			}
			xpc_release(reply);
		}
	}
	if (why != CM_OK && failed) failed(why);
	return why;
}

/* ------------------------------------------------------------------ delete */

static void
reclaim_later(void)
{
	dispatch_async(dispatch_get_global_queue(0, 0), ^{ command(2, cm_message(4), 0, NULL); });
}

/* Command 3; answers the containers the daemon could not delete */
EXPORT cm_object **
container_operation_delete_array(cm_object **v, uint64_t count, uint64_t flags, uint64_t *failed_count, cm_error **error)
{
	xpc_object_t m, a, reply;
	cm_object **failed = NULL;
	uint64_t n = 0, why = 1, i;
	cm_error *e = NULL;
	uid_t uid = 0;
	int d;

	if (v == NULL) goto out;	/* nothing to delete */
	for (i = 0; i < count; i++)
		if (v[i] == NULL || !CM_CLASS_OK(container_object_get_class(v[i]))) {
			e = container_error_create_with_message(3, CM_E_INVALID_CONTAINER_OBJECT, NULL, 0, NULL);
			goto out;
		}
	m = cm_message(3);
	xpc_dictionary_set_uint64(m, "Flags", flags);
	a = xpc_array_create(NULL, 0);
	container_xpc_encode_container_array(a, v, count);
	xpc_dictionary_set_value(m, "ContainersArray", a);
	d = container_disposition_for_array(v, count, &uid);
	reply = cm_send(d, 0, m, uid, NULL, &e);
	if (reply) {
		failed = container_xpc_decode_create_container_object_array(xpc_dictionary_get_value(reply, "ReplyContainersArray"), &n, &why);
		if (failed == NULL) e = container_error_create_with_message(2, why, NULL, 0, NULL);
		xpc_release(reply);
	}
	xpc_release(a);
	xpc_release(m);
out:
	if (failed_count) *failed_count = n;
	if (error) *error = e;
	else container_error_free(e);
	return failed;
}

EXPORT cm_object **
container_operation_delete(cm_object *o, uint64_t flags, uint64_t *failed_count, cm_error **error)
{
	return container_operation_delete_array(&o, 1, flags, failed_count, error);
}

EXPORT uint64_t
container_delete_array_of_containers(cm_object **v, uint64_t count, void (^failed)(uint64_t))
{
	cm_error *e = NULL;
	uint64_t n = 0, why = CM_OK;
	cm_object **rest = container_operation_delete_array(v, count, 0, &n, &e);

	if (e) why = e->type;
	else if (n) why = 17;
	if (why == CM_OK) reclaim_later();
	else if (failed) failed(why);
	container_free_array_of_containers(rest, n);
	container_error_free(e);
	return why;
}

EXPORT uint64_t
container_delete(cm_object *o, void (^failed)(uint64_t))
{
	if (!cm_valid_object(o)) {
		if (failed) failed(CM_E_INVALID_CONTAINER_OBJECT);
		return CM_E_INVALID_CONTAINER_OBJECT;
	}
	return container_delete_array_of_containers(&o, 1, failed);
}

EXPORT bool container_operation_delete_reclaim_disk_space(void) { return command(2, cm_message(4), 0, NULL) == CM_OK; }
EXPORT bool container_operation_complete_background_tasks(void) { return command(2, cm_message(46), 0, NULL) == CM_OK; }

EXPORT uint64_t
container_delete_with_class_and_identifier_for_current_user(uint64_t cls, const char *identifier, bool transient, uint64_t *error)
{
	uint64_t why = CM_E_NIL_IDENTIFIER;
	xpc_object_t m;

	if (identifier != NULL) {
		why = CM_E_UNDEFINED_CLASS;
		if (CM_CLASS_OK(cls)) {
			m = cm_message(10);
			xpc_dictionary_set_string(m, "Identifier", identifier);
			xpc_dictionary_set_uint64(m, "ContainerClass", cls);
			xpc_dictionary_set_bool(m, "Transient", transient);
			why = command(cm_disposition_of(cls), m, 0, NULL);
			if (why == CM_OK) reclaim_later();
		}
	}
	if (error && why != CM_OK) *error = why;
	return why;
}

EXPORT uint64_t
container_delete_with_uid_class_and_identifier(uid_t uid, uint64_t cls, const char *identifier, bool transient, uint64_t *error)
{
	(void)uid;
	return container_delete_with_class_and_identifier_for_current_user(cls, identifier, transient, error);
}

EXPORT uint64_t
container_delete_all_data_container_content_for_current_user(const char *identifier)
{
	xpc_object_t m;

	if (identifier == NULL) return CM_E_NIL_IDENTIFIER;
	m = cm_message(11);
	xpc_dictionary_set_string(m, "Identifier", identifier);
	return command(2, m, 0, NULL);
}

EXPORT uint64_t
container_delete_all_data_container_content(uid_t uid, const char *identifier)
{
	(void)uid;
	return container_delete_all_data_container_content_for_current_user(identifier);
}

EXPORT uint64_t
container_delete_all_container_content(cm_object *o)
{
	xpc_object_t m;
	uid_t uid = 0;
	int d;

	if (!cm_valid_object(o)) return CM_E_INVALID_CONTAINER_OBJECT;
	m = cm_message(12);
	if (container_object_get_persona_unique_string(o))
		xpc_dictionary_set_string(m, "PersonaUniqueString", container_object_get_persona_unique_string(o));
	xpc_dictionary_set_string(m, "Identifier", container_object_get_identifier(o));
	xpc_dictionary_set_uint64(m, "ContainerClass", container_object_get_class(o));
	d = container_disposition(o, &uid);
	return command(d, m, uid, NULL);
}

/* ------------------------------------------------------------------ code signing info, data protection, migration */

EXPORT uint64_t
container_set_code_signing_info_for_identifier(const char *identifier, xpc_object_t info, xpc_object_t options)
{
	xpc_object_t m;

	if (identifier == NULL) return CM_E_NIL_IDENTIFIER;
	m = cm_message(18);
	xpc_dictionary_set_string(m, "Identifier", identifier);
	if (info) xpc_dictionary_set_value(m, "CodeSigningInfo", info);
	if (options) xpc_dictionary_set_value(m, "OptionsDictionary", options);
	return command(2, m, 0, NULL);
}

EXPORT xpc_object_t
container_copy_code_signing_info_for_identifier(const char *identifier, uint64_t *error)
{
	xpc_object_t m, reply = NULL, v = NULL;
	uint64_t why = CM_E_NIL_IDENTIFIER;

	if (identifier != NULL) {
		m = cm_message(19);
		xpc_dictionary_set_string(m, "Identifier", identifier);
		why = command(2, m, 0, &reply);
		if (reply) {
			if ((v = xpc_dictionary_get_value(reply, "ReplyInfoDictionary")) != NULL) xpc_retain(v);
			else why = CM_E_INVALID_REPLY;
			xpc_release(reply);
		}
	}
	if (error && why != CM_OK) *error = why;
	return v;
}

static bool
simple(int disposition, xpc_object_t m, uint64_t *error)
{
	uint64_t why = command(disposition, m, 0, NULL);

	if (error && why != CM_OK) *error = why;
	return why == CM_OK;
}

EXPORT bool container_invalidate_code_signing_cache(uint64_t *error) { return simple(2, cm_message(20), error); }
EXPORT bool container_perform_data_migration(uint64_t *error) { return simple(1, cm_message(24), error); }
EXPORT bool container_perform_data_migration_for_current_user(uint64_t *error) { return simple(2, cm_message(30), error); }

/* fire and forget; failed is called only if nothing could be sent */
EXPORT void
container_set_data_protection_for_current_user(uint64_t cls, const char *identifier, int dp_class, bool third_party, bool retry_if_locked,
    void (^failed)(uint64_t))
{
	xpc_object_t m;

	if (identifier == NULL) {
		if (failed) failed(CM_E_NIL_IDENTIFIER);
		return;
	}
	m = cm_message(21);
	xpc_dictionary_set_string(m, "Identifier", identifier);
	xpc_dictionary_set_uint64(m, "ContainerClass", cls);
	xpc_dictionary_set_int64(m, "DataProtectionClass", dp_class);
	xpc_dictionary_set_bool(m, "IsThirdParty", third_party);
	xpc_dictionary_set_bool(m, "RetryIfLocked", retry_if_locked);
	cm_error *e = NULL;
	xpc_object_t r = cm_send(cm_disposition_of(cls), 3, m, 0, NULL, &e);
	if (r) xpc_release(r);
	container_error_free(e);
	xpc_release(m);
}

/* ------------------------------------------------------------------ system content, user managed assets, personas, caches */

static char *
reply_path(xpc_object_t reply, uint64_t *why)
{
	const char *p = xpc_dictionary_get_string(reply, "ReplyPath");

	if (p) return strdup(p);
	*why = CM_E_INVALID_REPLY;
	return NULL;
}

EXPORT char *
container_stage_shared_system_content(const char *identifier, const char *source, const char *destination, uint64_t *error)
{
	xpc_object_t m = cm_message(26), reply = NULL;
	uint64_t why;
	char *r = NULL;

	if (identifier) xpc_dictionary_set_string(m, "Identifier", identifier);
	if (source) xpc_dictionary_set_string(m, "SourcePath", source);
	if (destination) xpc_dictionary_set_string(m, "DestPath", destination);
	why = command(1, m, 0, &reply);
	if (reply) {
		r = reply_path(reply, &why);
		xpc_release(reply);
	}
	if (error && why != CM_OK) *error = why;
	return r;
}

/* Command 28 */
static char *
assets_path(const char *identifier, bool relative, bool create, bool *existed, uint64_t *error)
{
	xpc_object_t m, reply = NULL;
	uint64_t why = CM_E_NIL_IDENTIFIER;
	char *r = NULL;

	if (identifier != NULL) {
		m = cm_message(28);
		xpc_dictionary_set_string(m, "Identifier", identifier);
		xpc_dictionary_set_bool(m, "IsRelative", relative);
		xpc_dictionary_set_bool(m, "CreateIfNecessary", create);
		why = command(2, m, 0, &reply);
		if (reply) {
			if ((r = reply_path(reply, &why)) != NULL && existed) *existed = xpc_dictionary_get_bool(reply, "ReplyExisted");
			xpc_release(reply);
		}
	}
	if (error && why != CM_OK) *error = why;
	return r;
}

EXPORT char *container_user_managed_assets_path(const char *id, uint64_t *error) { return assets_path(id, false, false, NULL, error); }
EXPORT char *container_user_managed_assets_relative_path(const char *id, uint64_t *error) { return assets_path(id, true, false, NULL, error); }

EXPORT char *
container_create_or_lookup_user_managed_assets_path(const char *id, bool create, bool *existed, uint64_t *error)
{
	return assets_path(id, false, create, existed, error);
}

EXPORT char *
container_create_or_lookup_user_managed_assets_relative_path(const char *id, bool create, bool *existed, uint64_t *error)
{
	return assets_path(id, true, create, existed, error);
}

EXPORT bool
container_delete_user_managed_assets(const char *identifier, const char *source, uint64_t *error)
{
	xpc_object_t m = cm_message(29);
	bool ok;

	if (identifier) xpc_dictionary_set_string(m, "Identifier", identifier);
	if (source) xpc_dictionary_set_string(m, "SourcePath", source);
	if ((ok = simple(2, m, error))) reclaim_later();
	return ok;
}

/* the folders a container of a class has */
EXPORT xpc_object_t
container_subdirectories_for_class(uint64_t cls, uint64_t *error)
{
	static const char *const data[] = { "Documents", "Library", "Library/Caches", "Library/Preferences", "tmp", NULL };
	static const char *const more[] = { "SystemData", "Library/Application Support", "Library/Saved Application State",
	    "Library/Application Scripts", "Library/Images", "Library/Logs", NULL };
	static const char *const group[] = { "Library", "Library/Caches", "Library/Application Support", "Library/Preferences", NULL };
	const char *const *lists[2] = { NULL, NULL };
	xpc_object_t a, s;
	uint64_t why = CM_OK;

	if (!CM_CLASS_OK(cls)) why = CM_E_UNDEFINED_CLASS;
	else if (0x1e54 >> cls & 1) {
		lists[0] = data;
		if (cls < 12 && 0xed4 >> cls & 1) lists[1] = more;
	} else if (!(0x412a >> cls & 1)) lists[0] = group;
	if (why != CM_OK) {
		if (error) *error = why;
		return NULL;
	}
	a = xpc_array_create(NULL, 0);
	for (int i = 0; i < 2; i++)
		for (const char *const *p = lists[i]; p && *p; p++) {
			s = xpc_string_create(*p);
			xpc_array_append_value(a, s);
			xpc_release(s);
		}
	return a;
}

EXPORT xpc_object_t
container_copy_persona_unique_strings(uint64_t *error)
{
	xpc_object_t reply = NULL, v = NULL;
	uint64_t why = command(2, cm_message(32), 0, &reply);

	if (reply) {
		v = xpc_dictionary_get_value(reply, "ReplyPersonaUniqueStringsArray");
		if (v && xpc_get_type(v) == &_xpc_type_array) xpc_retain(v);
		else { v = NULL; why = CM_E_INVALID_REPLY; }
		xpc_release(reply);
	}
	if (error && why != CM_OK) *error = why;
	return v;
}

EXPORT uint64_t
container_flush_container_cache(uint64_t cls, bool transient)
{
	xpc_object_t m = cm_message(33);

	xpc_dictionary_set_uint64(m, "ContainerClass", cls);
	xpc_dictionary_set_bool(m, "Transient", transient);
	return command(cm_disposition_of(cls), m, 0, NULL);
}

EXPORT uint64_t container_flush_persona_cache(void) { return command(2, cm_message(34), 0, NULL); }

/* the container a path is in; *relative receives the rest of the path */
EXPORT cm_object *
container_copy_from_path(const char *path, char **relative, uint64_t *error)
{
	xpc_object_t m, reply = NULL;
	cm_object *o = NULL;
	uint64_t why = CM_E_PARAMETERS;
	const char *p;

	if (path != NULL) {
		m = cm_message(44);
		xpc_dictionary_set_string(m, "Path", path);
		why = command(3, m, 0, &reply);
		if (reply) {
			if ((o = container_xpc_decode_container_object(reply, &why)) != NULL && relative
			    && (p = xpc_dictionary_get_string(reply, "ReplyRelativePath")) != NULL) *relative = strndup(p, 0x400);
			xpc_release(reply);
		}
	}
	if (error && o == NULL) *error = why;
	return o;
}

EXPORT uint64_t
container_repair_user_data(const char *path, uint64_t *error)
{
	struct passwd *pw = getpwuid(geteuid());
	xpc_object_t m = cm_message(37);
	uint64_t why = 99;
	char *token;

	if (path) xpc_dictionary_set_string(m, "Path", path);
	if (pw == NULL) xpc_release(m);
	else if ((token = container_sandbox_issue_custom_extension(APP_SANDBOX_READ, NULL, pw->pw_dir)) == NULL) {
		why = 90;
		xpc_release(m);
	} else {
		xpc_dictionary_set_string(m, "SandboxToken", token);
		why = command(1, m, 0, NULL);
		free(token);
	}
	if (error && why != CM_OK) *error = why;
	return why;
}

/* test hooks of the daemon */
EXPORT uint64_t
container_set_test_lock(uint64_t lock, bool enable)
{
	xpc_object_t m = cm_message(31);

	xpc_dictionary_set_uint64(m, "TestLock", lock);
	xpc_dictionary_set_bool(m, "Enable", enable);
	return command(2, m, 0, NULL);
}

EXPORT uint64_t
container_test_set_locks_and_restart(uint64_t lock, uint64_t retry_crashes)
{
	xpc_object_t m = cm_message(25);

	xpc_dictionary_set_uint64(m, "TestLock", lock);
	xpc_dictionary_set_uint64(m, "NumRetryCrashes", retry_crashes);
	return command(2, m, 0, NULL);
}

EXPORT uint64_t container_retry_test(void) { return command(2, cm_message(25), 0, NULL); }

/* ------------------------------------------------------------------ authorization: Command 50 answers 100 (no), 200 (path only) or 300 (yes) */

static uint64_t
authorize(cm_query *q, bool self, uint64_t flags, cm_error **error, const cm_audit_token *token)
{
	xpc_object_t m, reply, t;
	uint64_t r = 0;
	cm_error *e = NULL;

	if (q == NULL) return 0;
	if (q->explicit_ & 0x10 && q->persona == NULL) return 0;
	m = cm_message(50);
	xpc_dictionary_set_bool(m, "OnBehalfOfSelf", self);
	if (!self && token) {
		t = xpc_data_create(token, sizeof(*token));
		xpc_dictionary_set_value(m, "AuditToken", t);
		xpc_release(t);
	}
	cm_query_message(q, m);
	xpc_dictionary_set_uint64(m, "Flags", flags);
	reply = cm_send(cm_disposition_of(q->cls), 0, m, CM_CLASS_PER_UID(q->cls) && q->explicit_ & 8 ? q->uid : 0, &q->servicing_pid, &e);
	if (reply) {
		r = xpc_dictionary_get_uint64(reply, "ReplyAuthorized");
		xpc_release(reply);
	}
	xpc_release(m);
	if (error) *error = e;
	else container_error_free(e);
	return r;
}

EXPORT uint64_t
container_authorize(cm_query *q, uint64_t flags, cm_error **error, cm_audit_token token)
{
	return authorize(q, false, flags, error, &token);
}

static uint64_t
authorize_one(uint64_t cls, const char *identifier, bool self, uint64_t flags, cm_error **error, const cm_audit_token *token)
{
	cm_query *q = container_query_create();
	xpc_object_t s = identifier ? xpc_string_create(identifier) : NULL;
	uint64_t r;

	container_query_set_class(q, cls);
	if (cls == 13 || cls == 7) container_query_set_group_identifiers(q, s);
	else container_query_set_identifiers(q, s);
	r = authorize(q, self, flags, error, token);
	if (s) xpc_release(s);
	container_query_free(q);
	return r;
}

EXPORT uint64_t
container_authorize_container(uint64_t cls, const char *identifier, uint64_t flags, cm_error **error, cm_audit_token token)
{
	return authorize_one(cls, identifier, false, flags, error, &token);
}

EXPORT uint64_t
container_authorize_container_for_self(uint64_t cls, const char *identifier, uint64_t flags, cm_error **error)
{
	return authorize_one(cls, identifier, true, flags, error, NULL);
}

EXPORT const char *
container_authorize_get_result_description(uint64_t result)
{
	return result == 300 ? "YES" : result == 200 ? "NO_PATH_ONLY" : result == 100 ? "NO" : "ERROR";
}
