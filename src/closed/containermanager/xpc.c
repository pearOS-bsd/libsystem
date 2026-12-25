/* SPDX-License-Identifier: BSD-2-Clause */
/* Errors, and the transport to containermanagerd (com.apple.containermanagerd of the user, com.apple.containermanagerd.system of root). */
#include "cm.h"

bool cm_client_fault_logging;

static const char *const error_names[] = {
	"FAILURE_TO_GET_ERROR_REPLY", "success", "CREATE_BASE_DIRECTORY", "CREATE_CONTAINER_CLASS_DIRECTORY", "REMOVE_STAGING_DIRECTORY",
	"REMOVE_TEMP_CONTAINER", "CREATE_SUB_DIRECTORY", "CREATE_STAGING_DIRECTORY", "MOVE_STAGING_TO_LIVE", "REMOVE_INDIVIDUAL_STAGING_DIRECTORY",
	"INVALID_URL", "INVALID_CONTAINER_OBJECT", "READ_METADATA", "CREATE_TEMP_DIRECTORY", "REPLACE_MOVE_TO_TEMP", "CONTAINER_REPLACE", "SETUP_PROXY",
	"DESTROY_CONTAINER", "NIL_IDENTIFIER", "XPC_SETUP", "UNDEFINED_CONTAINER_CLASS", "CONTAINER_NOT_FOUND", "SAME_CONTAINER_REPLACE",
	"MISMATCHED_CLASS_REPLACE", "VALUE_NOT_FOUND_FOR_KEY", "RESTORE_PATH_EXISTS", "RESTORE_CONTAINER", "EXISTING_CONTAINER_REPLACE",
	"STAGE_FOR_DELETE", "INVALID_METADATA", "REMOVE_LEGACY_DIRECTORY", "BAD_INITIALIZER_VALUES", "CREATE_REPLACE_DIRECTORY", "REPLACE_URL",
	"WRITE_METADATA_DICTIONARY", "REPLACE_RECOVER", "REPLACE_REMOVE", "CONTAINERS_WITH_CLASS_INIT", "INVALID_PARAMETERS",
	"INVALID_METADATA_URL_MISMATCH", "EXCEPTION", "MOVE_TO_DEATH_ROW", "CREATE_DEATH_ROW_DIRECTORY", "CACHE_FAILED_TO_REBUILD",
	"CACHE_INCONSISTENCY", "CACHE_ADD", "CACHE_REMOVE", "CACHE_INVALID_DATA", "REGENERATE_UUID_MOVE", "INVALID_COMMAND", "XPC_UNKNOWN_REPLY",
	"XPC_INVALID_REPLY", "XPC_INTERRUPTED_REPLY", "INVALID_REPLY", "BAD_REPLY_CONTENTS", "NOT_ENTITLED_FOR_OPERATION", "MISMATCHED_USER_REPLACE",
	"SANDBOX_CONSUME_TOKEN_ERROR", "READ_ENTITLEMENT_FILE", "WRITE_ENTITLEMENT_FILE", "INVALID_ENTITLEMENT_INFO", "DATA_PROTECTION_FAIL_LOCKED",
	"BUNDLE_OWNER_MIGRATION_FAIL", "ACL_FAILURE", "STAGE_SHARED_CONTENT_FAILURE", "SET_SANDBOX_MAPPING", "SQLITE", "IDENTIFIER_NOT_FOUND_IN_DB",
	"SQLITE_UNEXPECTED_NUM_CHANGES", "PENDING_UPDATE_NO_LONGER_VALID", "UNKNOWN_SUBDIRECTORIES_FOR_CLASS", "PATH_NOT_FOUND", "UNSUPPORTED",
	"FAILED_MEMORY_ALLOCATION", "ACTION_NOT_PERMITTED_BY_CLIENT_UID", "USER_IDENTITY_DATA_INVALID", "INVALID_PERSONA", "COMMAND_QUEUE_EXHAUSTED",
	"BASE_PATH_MISMATCH_FOR_PERSONA", "SANDBOX_RELEASE_HANDLE_ERROR", "INVALID_CLIENT_OBJECT", "INVALID_FILE_ACTION",
	"FAILED_TO_BACKUP_FILE_DURING_SCHEMA_UPDATE", "BUNDLE_ID_UNSAFE_FOR_FILESYSTEM", "FAILED_TO_CREATE_GLOBAL_DIRECTORY",
	"WRITE_DATA_PROTECTION_OPERATION", "WRITE_REPLACE_OPERATION", "WRITE_MIGRATION_STATUS", "SANDBOX_EXTENSION_NOT_FOUND", "CLIENT_NOT_SANDBOXED",
	"FAILED_TO_ISSUE_SANDBOX_EXTENSION", "DURING_STARTUP", "GET_METADATA", "FAILED_TO_READ_CODESIGN_INFO", "INVALID_BUNDLE_PATH",
	"INVALID_EXECUTABLE_PATH", "NOT_CONTAINERIZED", "INVALID_CODE_SIGNATURE", "NOT_CODESIGNED", "UNABLE_TO_GET_USER_DETAILS",
	"USER_HAS_NO_HOME_DIRECTORY", "XPC_TERMINATION_IMMINENT", "USER_HOME_DIRECTORY_MISSING", "USER_HOME_DIRECTORY_INACCESSIBLE",
	"CONTAINER_SCHEMA_UPDATE_FAILED", "FAILED_TO_CHECK_CONTAINER_DATA_SUBDIR", "FAILED_TO_RECREATE_CONTAINER_DATA_SUBDIR",
	"STATE_RESET_RETRY_REQUEST", "CORRUPT_METADATA", "CONTAINER_SCHEMA_CREATE_FAILED", "INVALID_QUERY_OBJECT",
	"CANNOT_SET_QUERY_PARAMETERS_AFTER_EXECUTE", "END_OF_RESULT_SET", "QUERY_NOT_EXECUTED", "AMBIGUOUS_RESULT", "AMBIGUOUS_PERSONA",
	"CONTAINER_IDENTITY_DATA_INVALID", "UNKNOWN", "UNKNOWN", "UNKNOWN", "WRONG_AGENT", "CANNOT_OPERATE_ACROSS_MULTIPLE_USERS",
	"FAILED_TO_DELETE_OPERATION_PLIST", "FAILED_TO_PARSE_DELETE_MANIFEST", "ZERO_DELETE_MANIFEST", "FAILED_TO_WRITE_DELETE_MANIFEST", "UNKNOWN",
	"GENERAL_FILESYSTEM_ERROR", "INVALID_AUDIT_TOKEN", "WRONG_CONTAINER_PLATFORM", "EXISTING_CONTAINER_CREATE", "SANDBOX_TOKEN_UNAVAILABLE",
	"LIBRARY_DIRECTORY_CREATE_FAILED", "DATA_SMALLER_THAN_HEADER", "UNRECOGNIZED_MAGIC", "UNRECOGNIZED_VERSION", "INVALID_UID", "INVALID_UUID",
	"INVALID_IDENTIFIER", "INVALID_UNIQUE_PATH_COMPONENT", "INVALID_FLAGS", "MISSING_ELEMENTS", "SPURIOUS_NUL", "NOT_ENTITLED_FOR_APP_GROUPS",
	"FAILED_TO_CHECK_APP_GROUP_PROTECTION", "FAILED_TO_REGISTER_PROTECTED_APP_GROUP", "READ_DELETE_MANIFEST_DIRECTORY", "THREAD_STORAGE_EXHAUSTED",
	"STARTUP_INVALID_COMMAND_LINE_OPTION", "INVALID_CONFIG_FILE", "RECURSIVE_CONFIG_FILE", "PERSONA_DID_NOT_PROPAGATE", "DATA_PROTECTION_FAIL",
	"FAILED_TO_FETCH_PENDING_UPDATES", "PATH_IS_INCOMPLETE_CONTAINER", "USER_NOT_FOUND", "NOTIFY_REGISTER_FAILED", "NOTIFY_GET_STATE_FAILED",
	"ATTEMPT_TO_MUTATE_AFTER_EXEC", "INVALID_SANDBOX_EXTENSION_TYPE", "PART_SUBDIR_CREATION_FAILED", "NOT_SECURED_BY_PLATFORM_POLICY",
	"PERSONA_VOLUME_NOT_MOUNTED", "INVALID_DATA_SUBDIR", "PERSONA_BUNDLE_LOOKUP_FAILED", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN",
	"QUARANTINE_SUB_DIRECTORY_FAILED"
};

EXPORT void
container_error_reinitialize(cm_error *e, uint64_t category, uint64_t type, const char *path, int err, const char *message)
{
	free(e->path);
	free(e->message);
	e->type = type;
	e->category = category;
	e->path = path ? strndup(path, 0x400) : NULL;
	e->posix_errno = err;
	e->message = cm_strdup(message);
}

EXPORT cm_error *
container_error_create_with_message(uint64_t category, uint64_t type, const char *path, int err, const char *message)
{
	cm_error *e = calloc(1, sizeof(*e));

	if (e) container_error_reinitialize(e, category, type, path, err, message);
	return e;
}

EXPORT cm_error *
container_error_create(uint64_t category, uint64_t type, const char *path, int err)
{
	return container_error_create_with_message(category, type, path, err, NULL);
}

EXPORT void
container_error_free(cm_error *e)
{
	if (e == NULL) return;
	free(e->path);
	free(e->message);
	free(e);
}

EXPORT cm_error *
container_error_copy(cm_error *e)
{
	return e ? container_error_create_with_message(e->category, e->type, e->path, e->posix_errno, e->message) : NULL;
}

EXPORT bool container_error_is_fatal(cm_error *e) { (void)e; return false; }
EXPORT uint64_t container_error_get_type(cm_error *e) { return e ? e->type : CM_OK; }
EXPORT uint64_t container_error_get_category(cm_error *e) { return e->category; }
EXPORT const char *container_error_get_path(cm_error *e) { return e->path; }
EXPORT const char *container_error_get_message(cm_error *e) { return e->message; }
EXPORT int container_error_get_posix_errno(cm_error *e) { return e->posix_errno; }

EXPORT bool
container_error_is_file_system_error(cm_error *e)
{
	uint64_t t = container_error_get_type(e);

	return (t >= 2 && t <= 9) || (t >= 12 && t <= 17 && t != 16) || t == 127 || t == CM_E_UNSUPPORTED - 1 || (e != NULL && e->posix_errno > 0);
}

EXPORT char *
container_error_copy_unlocalized_description(cm_error *e)
{
	char *s = NULL;
	const char *name, *msg;

	if (e == NULL) return NULL;
	name = e->type < sizeof(error_names) / sizeof(error_names[0]) ? error_names[e->type] : "UNKNOWN";
	msg = e->message ? e->message : "";
	if (e->posix_errno <= 0)
		asprintf(&s, "%llu\u2192(%llu) %s; %s", (unsigned long long)e->category, (unsigned long long)e->type, name, msg);
	else
		asprintf(&s, "%llu\u2192(%llu) %s at path [%s] with errno (%d) %s; %s", (unsigned long long)e->category,
		    (unsigned long long)e->type, name, e->path, e->posix_errno, strerror(e->posix_errno), msg);
	return s;
}

EXPORT const char *
container_get_error_description(uint64_t type)
{
	return type < sizeof(error_names) / sizeof(error_names[0]) ? error_names[type] : "UNKNOWN";
}

EXPORT bool
container_xpc_encode_error_as_object(xpc_object_t d, uint64_t type, uint64_t category, const char *path, int err, const char *message)
{
	xpc_dictionary_set_uint64(d, "ErrorType", type);
	xpc_dictionary_set_uint64(d, "ErrorCategory", category);
	if (path) xpc_dictionary_set_string(d, "ErrorPath", path);
	xpc_dictionary_set_uint64(d, "ErrorPOSIXErrno", (uint64_t)(long)err);
	if (message) xpc_dictionary_set_string(d, "ErrorMessage", message);
	return true;
}

EXPORT bool
container_xpc_encode_error(xpc_object_t d, cm_error *e)
{
	return container_xpc_encode_error_as_object(d, e->type, e->category, e->path, e->posix_errno, e->message);
}

EXPORT cm_error *
container_xpc_decode_error(xpc_object_t d, bool log)
{
	uint64_t type;

	(void)log;
	if (d == NULL || xpc_get_type(d) != &_xpc_type_dictionary || (type = xpc_dictionary_get_uint64(d, "ErrorType")) == 0) return NULL;
	return container_error_create_with_message(xpc_dictionary_get_uint64(d, "ErrorCategory"), type, xpc_dictionary_get_string(d, "ErrorPath"),
	    (int)xpc_dictionary_get_uint64(d, "ErrorPOSIXErrno"), xpc_dictionary_get_string(d, "ErrorMessage"));
}

/* logging: the library logs with os_log; only failures the caller would lose are written */
EXPORT void
container_log_error(const char *function, bool fault, uint64_t type)
{
	if (type != CM_OK && fault) syslog(LOG_ERR, "%s: %s", function, container_get_error_description(type));
}

EXPORT void
container_log_ext_error(const char *function, bool fault, cm_error *e)
{
	container_log_error(function, fault, container_error_get_type(e));
}

EXPORT void container_log_error_with_faults(const char *f, uint64_t type) { container_log_error(f, true, type); }
EXPORT void container_log_ext_error_with_faults(const char *f, cm_error *e) { container_log_ext_error(f, true, e); }
EXPORT bool container_log_client_fault_logging_is_enabled(void) { return cm_client_fault_logging; }
EXPORT void container_log_set_client_fault_logging(bool b) { cm_client_fault_logging = b; }

/* ------------------------------------------------------------------ connections */

struct cm_connection {
	xpc_object_t c;
	uint64_t disposition;
};

static struct cm_connection *shared[2];
static pthread_mutex_t shared_lock = PTHREAD_MUTEX_INITIALIZER;
static bool use_shared;

EXPORT bool container_xpc_connection_is_shared(void) { return use_shared; }

EXPORT struct cm_connection *
container_xpc_create_connection(uint64_t disposition, uint64_t purpose, uid_t uid, uint64_t *error)
{
	const char *name = disposition == 1 ? "com.apple.containermanagerd.system" : "com.apple.containermanagerd";
	xpc_object_t c = xpc_connection_create_mach_service(name, NULL, disposition == 1 ? 2 : 0);
	struct cm_connection *h;

	(void)purpose;
	if (c == NULL || (h = calloc(1, sizeof(*h))) == NULL) {
		if (error) *error = c ? CM_E_NO_MEMORY : CM_E_XPC_SETUP;
		if (c) xpc_release(c);
		return NULL;
	}
	h->c = c;
	h->disposition = disposition;
	if (uid && disposition != 1) xpc_connection_set_target_uid(c, uid);
	xpc_connection_set_event_handler(c, ^(xpc_object_t event) { (void)event; });
	xpc_connection_resume(c);
	if (error) *error = CM_OK;
	return h;
}

EXPORT struct cm_connection *
container_xpc_shared_copy_connection(uint64_t disposition, uint64_t purpose, uint64_t *error)
{
	struct cm_connection *h;
	int i = disposition == 1;

	pthread_mutex_lock(&shared_lock);
	if (shared[i] == NULL) shared[i] = container_xpc_create_connection(disposition, purpose, 0, error);
	else if (error) *error = CM_OK;
	h = shared[i];
	pthread_mutex_unlock(&shared_lock);
	return h;
}

EXPORT xpc_object_t container_xpc_get_raw_connection(struct cm_connection *h) { return h ? h->c : NULL; }

static bool
is_shared(struct cm_connection *h)
{
	return h == shared[0] || h == shared[1];
}

EXPORT void
container_xpc_invalidate_connection(struct cm_connection *h)
{
	if (h == NULL) return;
	pthread_mutex_lock(&shared_lock);
	if (h == shared[0]) shared[0] = NULL;
	if (h == shared[1]) shared[1] = NULL;
	pthread_mutex_unlock(&shared_lock);
	xpc_connection_cancel(h->c);
	xpc_release(h->c);
	free(h);
}

EXPORT void
container_xpc_release(struct cm_connection *h)
{
	if (h != NULL && !is_shared(h)) container_xpc_invalidate_connection(h);
}

EXPORT void
container_xpc_set_use_shared_connection(bool on)
{
	use_shared = on;
	if (!on) {
		container_xpc_invalidate_connection(shared[0]);
		container_xpc_invalidate_connection(shared[1]);
	}
}

/* ------------------------------------------------------------------ sending */

typedef void (^cm_reply_block)(xpc_object_t reply, int pid, cm_error *error);
typedef void (^cm_sender_block)(int, uint64_t, xpc_object_t, uid_t, uint64_t, cm_reply_block);
typedef void (^cm_message_block)(xpc_object_t);
typedef void (^cm_preprocess_block)(xpc_object_t *);

static cm_sender_block sender;
static cm_message_block postprocessor;
static cm_preprocess_block preprocessor;

static void
fail(cm_reply_block reply, uint64_t category, uint64_t type)
{
	cm_error *e = container_error_create_with_message(category, type, NULL, 0, NULL);

	reply(NULL, 0, e);
	container_error_free(e);
}

static void
default_send(int disposition, uint64_t purpose, xpc_object_t msg, uid_t uid, uint64_t flags, cm_reply_block reply)
{
	struct cm_connection *h;
	uint64_t error = CM_OK;
	bool other = false;

	if (disposition == 2 || disposition == 3) {
		uid_t me = getuid();

		other = uid != 0 && uid != me;
		if (other && me != 0) { fail(reply, 3, CM_E_BY_CLIENT_UID); return; }
	} else if (disposition == 0) { fail(reply, 3, CM_E_BY_CLIENT_UID); return; }
	else if (disposition != 1) { fail(reply, 3, CM_E_PARAMETERS); return; }
	h = !other && use_shared ? container_xpc_shared_copy_connection(disposition == 1, purpose, &error)
	    : container_xpc_create_connection(disposition == 1, purpose, uid, &error);
	if (h == NULL) { fail(reply, 2, error); return; }
	if (flags & 1) {
		reply = Block_copy(reply);
		xpc_connection_send_message_with_reply(h->c, msg, dispatch_get_global_queue(0, 0), ^(xpc_object_t r) {
			reply(r, xpc_connection_get_pid(h->c), NULL);
			container_xpc_release(h);
			Block_release(reply);
		});
		return;
	}
	xpc_object_t r = xpc_connection_send_message_with_reply_sync(h->c, msg);
	reply(r, xpc_connection_get_pid(h->c), NULL);
	container_xpc_release(h);
	if (r) xpc_release(r);
}

EXPORT void
container_xpc_send_message(int disposition, uint64_t purpose, xpc_object_t msg, uid_t uid, uint64_t flags, cm_reply_block done)
{
	__block int tries = 0;
	__block bool again;
	void *client;

	if (xpc_dictionary_get_value(msg, "ProxyForClient") == NULL && (client = cm_current_client()) != NULL) {
		xpc_object_t o = container_client_copy_encoded_xpc_object(client, NULL);
		if (o) { xpc_dictionary_set_value(msg, "ProxyForClient", o); xpc_release(o); }
	}
	if (postprocessor) postprocessor(msg);
	do {
		again = false;
		(sender ? sender : ^(int d, uint64_t p, xpc_object_t m, uid_t u, uint64_t f, cm_reply_block b) { default_send(d, p, m, u, f, b); })
		    (disposition, purpose, msg, uid, flags, ^(xpc_object_t r, int pid, cm_error *error) {
			xpc_object_t reply = r, x;
			cm_error *e = NULL;
			uint64_t type = 0;

			if (error) { done(NULL, 0, error); return; }
			if (preprocessor) { xpc_retain(reply); preprocessor(&reply); }
			if (reply == (xpc_object_t)&_xpc_error_connection_invalid) type = CM_E_INVALID_REPLY_XPC;
			else if (reply == (xpc_object_t)&_xpc_error_connection_interrupted) type = CM_E_INTERRUPTED;
			else if (reply == (xpc_object_t)&_xpc_error_termination_imminent) type = 101;
			else if (reply == NULL || xpc_get_type(reply) != &_xpc_type_dictionary) type = CM_E_UNKNOWN_REPLY;
			else if ((x = xpc_dictionary_get_dictionary(reply, "ReplyErrorExtended")) != NULL) e = container_xpc_decode_error(x, true);
			if ((type == CM_E_INTERRUPTED || type == CM_E_INVALID_REPLY_XPC || (e && e->type == CM_E_STATE_RESET))
			    && (flags & 3) == 2 && tries++ < 6) again = true;
			else {
				if (type) e = container_error_create_with_message(2, type, NULL, 0, NULL);
				done(e ? NULL : reply, e ? 0 : pid, e);
			}
			container_error_free(e);
			if (preprocessor) xpc_release(reply);
		});
	} while (again);
}

EXPORT xpc_object_t
container_xpc_send_sync_message(int disposition, uint64_t purpose, xpc_object_t msg, uint64_t flags, uid_t uid, int *pid, cm_error **error)
{
	__block xpc_object_t reply = NULL;
	__block cm_error *err = NULL;

	(void)flags;
	container_xpc_send_message(disposition, purpose, msg, uid, 0, ^(xpc_object_t r, int p, cm_error *e) {
		if (r) reply = xpc_retain(r);
		if (pid) *pid = p;
		if (e) err = container_error_copy(e);
	});
	if (error) *error = err;
	else container_error_free(err);
	return reply;
}

EXPORT xpc_object_t
container_xpc_send_sync_message_with_object(int disposition, uint64_t purpose, xpc_object_t msg, cm_error **error)
{
	return container_xpc_send_sync_message(disposition, purpose, msg, 1, 0, NULL, error);
}

xpc_object_t
cm_send(int disposition, uint64_t retry, xpc_object_t msg, uid_t uid, int *pid, cm_error **error)
{
	(void)retry;
	return container_xpc_send_sync_message(disposition, 0, msg, 1, uid, pid, error);
}

uint64_t
cm_call(int disposition, xpc_object_t msg, uid_t uid, xpc_object_t *reply)
{
	cm_error *e = NULL;
	uint64_t type;
	xpc_object_t r = cm_send(disposition, 0, msg, uid, NULL, &e);

	type = r ? CM_OK : e ? e->type : CM_E_INVALID_REPLY;
	container_error_free(e);
	if (reply) *reply = r;
	else if (r) xpc_release(r);
	return type;
}

xpc_object_t
cm_message(uint64_t command)
{
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);

	xpc_dictionary_set_uint64(m, "Command", command);
	return m;
}

/* which daemon serves a class: 1 the system one, 2 the user's (the table of the library) */
int
cm_disposition_of(uint64_t cls)
{
	static const unsigned char table[15] = { 0, 1, 2, 1, 2, 1, 2, 2, 1, 2, 2, 2, 1, 1, 2 };

	return cls < 15 ? table[cls] : 0;
}

EXPORT cm_sender_block container_xpc_get_outgoing_message_send_block(void) { return sender; }
EXPORT cm_message_block container_xpc_get_outgoing_message_postprocess_block(void) { return postprocessor; }
EXPORT cm_preprocess_block container_xpc_get_incoming_reply_preprocess_block(void) { return preprocessor; }

EXPORT void
container_xpc_set_outgoing_message_send_block(cm_sender_block b)
{
	if (sender) Block_release(sender);
	sender = b ? Block_copy(b) : NULL;
}

EXPORT void
container_xpc_set_outgoing_message_postprocess_block(cm_message_block b)
{
	if (postprocessor) Block_release(postprocessor);
	postprocessor = b ? Block_copy(b) : NULL;
}

EXPORT void
container_xpc_set_incoming_reply_preprocess_block(cm_preprocess_block b)
{
	if (preprocessor) Block_release(preprocessor);
	preprocessor = b ? Block_copy(b) : NULL;
}
