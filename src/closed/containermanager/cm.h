/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_containermanager, written from the behaviour of the library of macOS 26.7.2: the client of containermanagerd (XPC dictionaries with a
 * "Command" number), its container / query / references / error objects and the binary set of a query reply (CSet + SROM).
 */
#ifndef PEAR_CM_H
#define PEAR_CM_H

#include <Block.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <syslog.h>
#include <unistd.h>

#include "pear_closed.h"

/* xpc, the calls pear_closed.h does not declare */
typedef struct { unsigned int val[8]; } cm_audit_token;
typedef void *cm_dq;
extern const struct _xpc_type_s _xpc_type_array, _xpc_type_string, _xpc_type_error;
extern const void *_xpc_error_connection_invalid, *_xpc_error_connection_interrupted, *_xpc_error_termination_imminent;
xpc_object_t xpc_retain(xpc_object_t);
xpc_object_t xpc_string_create(const char *);
xpc_object_t xpc_uint64_create(uint64_t);
xpc_object_t xpc_int64_create(int64_t);
uint64_t xpc_uint64_get_value(xpc_object_t);
bool xpc_bool_get_value(xpc_object_t);
void xpc_array_append_value(xpc_object_t, xpc_object_t);
xpc_object_t xpc_array_get_dictionary(xpc_object_t, size_t);
xpc_object_t xpc_array_get_value(xpc_object_t, size_t);
const char *xpc_array_get_string(xpc_object_t, size_t);
void xpc_dictionary_set_int64(xpc_object_t, const char *, int64_t);
void xpc_dictionary_set_uuid(xpc_object_t, const char *, const unsigned char *);
const unsigned char *xpc_dictionary_get_uuid(xpc_object_t, const char *);
xpc_object_t xpc_dictionary_get_dictionary(xpc_object_t, const char *);
size_t xpc_dictionary_get_count(xpc_object_t);
bool xpc_dictionary_apply(xpc_object_t, bool (^)(const char *, xpc_object_t));
char *xpc_copy_description(xpc_object_t);
xpc_object_t xpc_create_from_plist(const void *, size_t);
xpc_object_t xpc_bundle_create(const char *, uint32_t);
int xpc_bundle_get_error(xpc_object_t);
const char *xpc_bundle_get_property(xpc_object_t, int);
xpc_object_t xpc_connection_create_mach_service(const char *, cm_dq, uint64_t);
void xpc_connection_set_event_handler(xpc_object_t, void (^)(xpc_object_t));
void xpc_connection_resume(xpc_object_t);
void xpc_connection_cancel(xpc_object_t);
void xpc_connection_set_target_uid(xpc_object_t, uid_t);
int xpc_connection_get_pid(xpc_object_t);
xpc_object_t xpc_connection_send_message_with_reply_sync(xpc_object_t, xpc_object_t);
void xpc_connection_send_message_with_reply(xpc_object_t, xpc_object_t, cm_dq, void (^)(xpc_object_t));
xpc_object_t xpc_copy_entitlement_for_token(const char *, cm_audit_token *);

/* uuid, sandbox, csops, notify, dispatch, persona */
typedef unsigned char uuid_t_[16];
void uuid_copy(unsigned char *, const unsigned char *);
int uuid_compare(const unsigned char *, const unsigned char *);
int uuid_is_null(const unsigned char *);
int uuid_parse(const char *, unsigned char *);
void uuid_unparse(const unsigned char *, char *);
char *sandbox_extension_issue_file(const char *, const char *, uint32_t);
int sandbox_extension_release(int64_t);
int sandbox_check(int, const char *, int, ...);
extern const char *const APP_SANDBOX_READ;
int csops_audittoken(int, unsigned int, void *, size_t, cm_audit_token *);
uint32_t dyld_get_active_platform(void);
int notify_post(const char *);
int notify_get_state(int, uint64_t *);
int notify_set_state(int, uint64_t);
int notify_check(int, int *);
int notify_cancel(int);
int notify_register_dispatch(const char *, int *, cm_dq, void (^)(int));
int notify_register_check(const char *, int *);
cm_dq dispatch_queue_create(const char *, void *);
cm_dq dispatch_get_global_queue(long, unsigned long);
void dispatch_retain(cm_dq);
void dispatch_release(cm_dq);
void dispatch_async(cm_dq, void (^)(void));
int proc_pidpath(int, void *, uint32_t);
int proc_pidpath_audittoken(cm_audit_token *, void *, uint32_t);
int proc_pidinfo(int, int, uint64_t, void *, int);

/* error types (ErrorType, container_error_get_type); 1 is success */
enum {
	CM_OK = 1, CM_E_INVALID_CONTAINER_OBJECT = 11, CM_E_NIL_IDENTIFIER = 18, CM_E_XPC_SETUP = 19, CM_E_UNDEFINED_CLASS = 20, CM_E_NOT_FOUND = 21,
	CM_E_PARAMETERS = 38, CM_E_UNKNOWN_REPLY = 50, CM_E_INVALID_REPLY_XPC = 51, CM_E_INTERRUPTED = 52, CM_E_INVALID_REPLY = 53, CM_E_BAD_REPLY = 54,
	CM_E_UNSUPPORTED = 72, CM_E_NO_MEMORY = 73, CM_E_BY_CLIENT_UID = 74, CM_E_INVALID_CLIENT = 80, CM_E_STATE_RESET = 107,
	CM_E_QUERY_AFTER_EXEC = 111, CM_E_AMBIGUOUS = 114, CM_E_INVALID_TOKEN = 128
};
#define CM_CLASS_OK(c)		((uint64_t)(c) - 1 < 0xe)
/* the classes whose containers belong to a user (the UID is sent and the notifications are per user) */
#define CM_CLASS_PER_UID(c)	((uint64_t)(c) < 15 && (0x4ed4u >> (c)) & 1)

struct cm_error {		/* the layout of the library's container_error_t */
	uint64_t type, category;
	char *path;
	int posix_errno;
	char *message;
	void *owner;
	uint64_t pad[2];
};
typedef struct cm_error cm_error;

struct cm_object {
	unsigned char uuid[16];
	uint64_t cls;
	char *identifier, *path, *persona, *token, *upc, *uma, *creator;
	xpc_object_t info;
	struct cm_query *query;	/* set while the object is a view of a query result */
	uint32_t index;
	int64_t handle;
	uint32_t uid;
	bool is_new, transient, activated, permanent;
};
typedef struct cm_object cm_object;

struct cm_notify;
struct cm_query {
	cm_error *error;
	uint64_t explicit_;	/* 1 identifiers, 2 class, 4 groups, 8 uid, 0x10 persona, 0x20 transient, 0x40 unowned, 0x80 uuid */
	xpc_object_t identifiers;
	uint64_t cls;
	xpc_object_t groups;
	uint32_t uid;
	char *persona;
	bool transient, unowned;
	unsigned char uuid[16];
	uint32_t platform;
	uint64_t flags, private_flags;
	void *client;
	xpc_object_t set, tokens, infos;
	uint64_t reply_flags;
	uint32_t next;
	cm_object *single;
	int servicing_pid;
	uint32_t persona_kernel_id;
	struct cm_notify *notify;
	uint64_t part;
	char *domain;
};
typedef struct cm_query cm_query;

#define EXPORT __attribute__((visibility("default")))

/* xpc.c */
extern bool cm_client_fault_logging;
cm_error *container_error_create_with_message(uint64_t category, uint64_t type, const char *path, int err, const char *message);
void container_error_free(cm_error *);
cm_error *container_error_copy(cm_error *);
cm_error *container_xpc_decode_error(xpc_object_t, bool);
/* 1 = user daemon, 2 too; see cm_disposition_of */
int cm_disposition_of(uint64_t cls);
xpc_object_t cm_send(int disposition, uint64_t retry, xpc_object_t msg, uid_t uid, int *pid, cm_error **error);
/* sends and returns the error type: 1 and *reply on success; *reply is released by the caller */
uint64_t cm_call(int disposition, xpc_object_t msg, uid_t uid, xpc_object_t *reply);
xpc_object_t cm_message(uint64_t command);

/* object.c */
cm_object *container_object_create(const unsigned char *, const char *, uint64_t, uint32_t, const char *, const char *, const char *, xpc_object_t,
    const char *, bool, bool, const char *, const char *, uint64_t *);
void container_object_free(cm_object *);
cm_object *container_object_copy(cm_object *);
void cm_object_separate(cm_object *);
const unsigned char *container_object_get_uuid(cm_object *);
const char *container_object_get_identifier(cm_object *);
uint64_t container_object_get_class(cm_object *);
uint32_t container_object_get_uid(cm_object *);
const char *container_object_get_path(cm_object *);
const char *container_object_get_unique_path_component(cm_object *);
const char *container_object_get_persona_unique_string(cm_object *);
const char *container_object_get_user_managed_assets_relative_path(cm_object *);
const char *container_object_get_creator_codesign_identifier(cm_object *);
xpc_object_t container_object_get_info(cm_object *);
const char *cm_object_token(cm_object *);
bool container_object_is_new(cm_object *);
bool container_object_is_transient(cm_object *);
bool container_object_sandbox_extension_activate(cm_object *, bool);
int cm_valid_object(cm_object *);
void container_xpc_encode_container_object(xpc_object_t, cm_object *, const char *token);
cm_object *container_xpc_decode_container_object(xpc_object_t, uint64_t *);
void container_xpc_encode_container_array(xpc_object_t, cm_object **, uint64_t);
cm_object **container_xpc_decode_create_container_object_array(xpc_object_t, uint64_t *count, uint64_t *error);
void container_free_array_of_containers(cm_object **, uint64_t);

void container_object_set_sandbox_token(cm_object *, const char *);
void container_object_set_info(cm_object *, xpc_object_t);
void container_object_set_path(cm_object *, const char *);
void container_object_set_unique_path_component(cm_object *, const char *);
bool container_update_with_container(cm_object *, cm_object *);
void abort_with_reason(uint32_t, uint64_t, const char *, uint64_t) __attribute__((noreturn));
#define CM_REASON_LIBSYSTEM 18

/* sandbox.c */
int64_t container_sandbox_extension_consume(const char *token, const char *path, const char *persona, bool permanent);
bool container_sandbox_extension_revoke(const char *persona, int64_t handle);
char *container_sandbox_issue_custom_extension(const char *ext_class, const cm_audit_token *, const char *path);

/* client.c */
void *cm_current_client(void);
xpc_object_t container_client_copy_encoded_xpc_object(void *, uint64_t *);
const char *container_codesign_get_current_identifier(void);

/* query.c */
struct cm_notify;
struct cm_notify *container_notify_create_with_initial_gen_count(uint64_t, uint64_t);
void container_notify_set_uid(struct cm_notify *, uint32_t);
bool container_notify_has_changed(struct cm_notify *, bool *);
void container_notify_free(struct cm_notify *);
cm_query *container_query_create_from_container(cm_object *);
cm_query *container_query_create(void);
void container_query_free(cm_query *);
void container_query_set_class(cm_query *, uint64_t);
void container_query_set_identifiers(cm_query *, xpc_object_t);
void container_query_set_group_identifiers(cm_query *, xpc_object_t);
void container_query_set_uid(cm_query *, uint32_t);
void container_query_set_persona_unique_string(cm_query *, const char *);
void container_query_set_transient(cm_query *, bool);
void container_query_set_include_other_owners(cm_query *, bool);
void container_query_operation_set_platform(cm_query *, uint32_t);
void container_query_operation_set_flags(cm_query *, uint64_t);
void _container_query_operation_set_private_flags(cm_query *, uint64_t);
int64_t container_query_count_results(cm_query *);
bool container_query_iterate_results_sync(cm_query *, bool (^)(cm_object *));
cm_object *_container_query_get_result_at_index(cm_query *, uint64_t, bool);
void cm_query_message(cm_query *, xpc_object_t);

/* a string or an array of strings: a retained array, or 0 */
static inline xpc_object_t
cm_string_array(xpc_object_t o)
{
	xpc_object_t a, s;

	if (o == NULL) return NULL;
	if (xpc_get_type(o) == (xpc_type_t)&_xpc_type_array) return xpc_retain(o);
	if (xpc_get_type(o) != (xpc_type_t)&_xpc_type_string) return NULL;
	a = xpc_array_create(NULL, 0);
	s = xpc_string_create(xpc_string_get_string_ptr(o));
	xpc_array_append_value(a, s);
	xpc_release(s);
	return a;
}

static inline char *cm_strdup(const char *s) { return s ? strdup(s) : NULL; }

#endif
