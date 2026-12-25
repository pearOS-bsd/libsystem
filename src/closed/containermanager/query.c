/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * container_query_t (Command 39), container_references_t (add/remove, Command 47 to read), container_info_* (Command 51) and container_notify_t
 * (the generation counters and events containermanagerd posts through notify(3)).
 */
#include "cm.h"

static void
misuse(const char *function, const char *what)
{
	syslog(LOG_ERR, "%s: SPI MISUSE: %s", function, what);
}

/* ------------------------------------------------------------------ queries */

EXPORT cm_query *
container_query_create(void)
{
	cm_query *q = calloc(1, sizeof(*q));

	if (q) q->uid = q->persona_kernel_id = (uint32_t)-1;
	return q;
}

static void
set_error(cm_query *q, cm_error *e)	/* takes e */
{
	container_error_free(q->error);
	q->error = e;
	if (e) e->owner = q;
}

static void
usage_error(cm_query *q, uint64_t type)
{
	set_error(q, container_error_create_with_message(3, type, NULL, 0, NULL));
}

/* 0 if q may not be changed */
static int
settable(cm_query *q, const char *function)
{
	if (q == NULL) { misuse(function, "query parameter is NULL"); return 0; }
	if (q->set != NULL) {
		misuse(function, "query has already been executed");
		usage_error(q, CM_E_QUERY_AFTER_EXEC);
		return 0;
	}
	return 1;
}

EXPORT void
container_query_set_class(cm_query *q, uint64_t cls)
{
	if (!settable(q, __func__)) return;
	if (!CM_CLASS_OK(cls)) { misuse(__func__, "invalid container class"); usage_error(q, CM_E_UNDEFINED_CLASS); return; }
	q->cls = cls;
	q->explicit_ |= 2;
}

static void
set_array(cm_query *q, xpc_object_t value, xpc_object_t *field, uint64_t bit, const char *function)
{
	xpc_object_t a;

	if (!settable(q, function)) return;
	if ((a = cm_string_array(value)) == NULL) {
		misuse(function, "identifiers is not an array or string");
		usage_error(q, CM_E_PARAMETERS);
		return;
	}
	if (*field) xpc_release(*field);
	*field = a;
	q->explicit_ |= bit;
}

EXPORT void container_query_set_identifiers(cm_query *q, xpc_object_t v) { set_array(q, v, q ? &q->identifiers : NULL, 1, __func__); }
EXPORT void container_query_set_group_identifiers(cm_query *q, xpc_object_t v) { set_array(q, v, q ? &q->groups : NULL, 4, __func__); }

EXPORT void
container_query_set_uid(cm_query *q, uint32_t uid)
{
	if (!settable(q, __func__)) return;
	q->uid = uid;
	q->explicit_ |= 8;
}

EXPORT void
container_query_set_persona_unique_string(cm_query *q, const char *s)
{
	if (!settable(q, __func__)) return;
	free(q->persona);
	q->persona = s ? strndup(s, 0x400) : NULL;
	q->explicit_ |= 0x10;
}

EXPORT void
container_query_set_transient(cm_query *q, bool transient)
{
	if (!settable(q, __func__)) return;
	q->transient = transient;
	q->explicit_ |= 0x20;
}

EXPORT void
container_query_set_include_other_owners(cm_query *q, bool include)
{
	if (!settable(q, __func__)) return;
	q->unowned = include;
	q->explicit_ |= 0x40;
}

EXPORT void container_query_operation_set_platform(cm_query *q, uint32_t p) { if (settable(q, __func__)) q->platform = p; }
EXPORT void container_query_operation_set_flags(cm_query *q, uint64_t f) { if (settable(q, __func__)) q->flags = f; }
EXPORT void _container_query_operation_set_private_flags(cm_query *q, uint64_t f) { if (settable(q, __func__)) q->private_flags |= f; }

void *container_copy_client(void *, uint64_t *);
void container_free_client(void *);

EXPORT void
container_query_operation_set_client(cm_query *q, void *client)
{
	if (!settable(q, __func__)) return;
	container_free_client(q->client);
	q->client = container_copy_client(client, NULL);
}

EXPORT void
container_query_operation_set_part(cm_query *q, uint64_t part)
{
	if (!settable(q, __func__)) return;
	if (part > 6) { set_error(q, container_error_create_with_message(3, CM_E_PARAMETERS, NULL, 0, NULL)); return; }
	q->part = part;
	q->private_flags |= 8;
}

EXPORT void
container_query_operation_set_part_domain(cm_query *q, const char *domain)
{
	if (domain == NULL || !settable(q, __func__)) return;
	free(q->domain);
	q->domain = strndup(domain, 0x400);
}

static void
free_results(cm_query *q)
{
	if (q->single) {
		q->single->query = NULL;
		container_object_free(q->single);
		q->single = NULL;
	}
	if (q->set) xpc_release(q->set);
	if (q->tokens) xpc_release(q->tokens);
	if (q->infos) xpc_release(q->infos);
	q->set = q->tokens = q->infos = NULL;
}

/* the keys of a query's dictionary; the authorize call sends them too */
void
cm_query_message(cm_query *q, xpc_object_t m)
{
	uint64_t ex = q->explicit_;

	xpc_dictionary_set_uint64(m, "Flags", q->flags);
	xpc_dictionary_set_uint64(m, "Platform", q->platform);
	xpc_dictionary_set_uint64(m, "Explicit", ex);
	if (ex & 1 && q->identifiers) xpc_dictionary_set_value(m, "IdentifiersArray", q->identifiers);
	xpc_dictionary_set_uint64(m, "ContainerClass", q->cls);
	if (ex & 4 && q->groups) xpc_dictionary_set_value(m, "GroupIdentifiers", q->groups);
	xpc_dictionary_set_uint64(m, "PersonaKernelID", q->persona_kernel_id);
	if (ex & 0x10 && q->persona) xpc_dictionary_set_string(m, "PersonaUniqueString", q->persona);
	if (CM_CLASS_PER_UID(q->cls) && ex & 8) xpc_dictionary_set_uint64(m, "UID", q->uid);
	if (ex & 0x20) xpc_dictionary_set_bool(m, "Transient", q->transient);
	if (ex & 0x40) xpc_dictionary_set_bool(m, "IncludeUnowned", q->unowned);
	if (ex & 0x80) xpc_dictionary_set_uuid(m, "UUID", q->uuid);
}

static int
query_uid(cm_query *q)
{
	return CM_CLASS_PER_UID(q->cls) && q->explicit_ & 8 ? (int)q->uid : 0;
}

static int
execute(cm_query *q)
{
	xpc_object_t m, reply, v;
	cm_error *e = NULL;

	m = cm_message(39);
	if (q->part == 1) q->flags |= (uint64_t)0x10 << 32;
	cm_query_message(q, m);
	xpc_dictionary_set_uint64(m, "PrivateFlags", q->private_flags);
	if (q->private_flags & 8) xpc_dictionary_set_uint64(m, "Part", q->part);
	if (q->domain) xpc_dictionary_set_string(m, "SystemDataDomain", q->domain);
	if (q->client) {
		xpc_object_t c = container_client_copy_encoded_xpc_object(q->client, NULL);
		if (c) { xpc_dictionary_set_value(m, "ProxyForClient", c); xpc_release(c); }
	}
	if (!(q->explicit_ & 2)) {
		misuse("container_query", "container_query_set_class() is required");
		set_error(q, container_error_create_with_message(3, CM_E_PARAMETERS, NULL, 0, NULL));
		xpc_release(m);
		return 0;
	}
	reply = cm_send(cm_disposition_of(q->cls), 0, m, (uid_t)query_uid(q), &q->servicing_pid, &e);
	xpc_release(m);
	if (reply == NULL) {
		set_error(q, e);
		return 0;
	}
	container_error_free(e);
	/* bit 18 of the flags: the caller wants to know when the answer changes */
	if (q->notify == NULL && q->flags & 0x40000) {
		q->notify = container_notify_create_with_initial_gen_count(q->cls, xpc_dictionary_get_uint64(reply, "ReplyGeneration"));
		if (q->notify && query_uid(q)) container_notify_set_uid(q->notify, q->uid);
	}
	if ((v = xpc_dictionary_get_value(reply, "ReplyContainerSet")) == NULL || xpc_get_type(v) != &_xpc_type_data
	    || xpc_data_get_length(v) < 24) {
		set_error(q, container_error_create_with_message(2, CM_E_INVALID_REPLY, NULL, 0, NULL));
		xpc_release(reply);
		return 0;
	}
	free_results(q);
	q->set = xpc_retain(v);
	if ((v = xpc_dictionary_get_value(reply, "ReplyContainerTokens")) != NULL) q->tokens = xpc_retain(v);
	if ((v = xpc_dictionary_get_value(reply, "ReplyContainerInfos")) != NULL) q->infos = xpc_retain(v);
	q->reply_flags = xpc_dictionary_get_uint64(reply, "ReplyFlags");
	xpc_release(reply);
	set_error(q, NULL);
	return 1;
}

/* executes if needed; 0 if the query has no usable result */
static int
ensure(cm_query *q)
{
	bool changed = false;

	if (q->set != NULL && !(q->notify && container_notify_has_changed(q->notify, &changed) && changed)) return 1;
	return execute(q);
}

static uint32_t
result_count(cm_query *q)
{
	return ((const uint32_t *)xpc_data_get_bytes_ptr(q->set))[2];
}

EXPORT int64_t
container_query_count_results(cm_query *q)
{
	if (q == NULL) { misuse(__func__, "query parameter is NULL"); return -1; }
	return ensure(q) ? (int64_t)result_count(q) : -1;
}

/* the object that shows entry `index`; it belongs to the query */
static cm_object *
view(cm_query *q, cm_object **o, uint32_t index)
{
	if (*o != NULL && (*o)->query == NULL) { container_object_free(*o); *o = NULL; }
	if (*o == NULL && (*o = calloc(1, sizeof(**o))) == NULL) return NULL;
	(*o)->query = q;
	(*o)->index = index;
	return *o;
}

static void
view_end(cm_object *o)
{
	if (o != NULL && o->query != NULL) { o->query = NULL; o->index = 0; container_object_free(o); }
	else if (o != NULL) container_object_free(o);
}

EXPORT cm_object *
_container_query_get_result_at_index(cm_query *q, uint64_t index, bool only_one)
{
	if (q == NULL) { misuse(__func__, "query parameter is NULL"); return NULL; }
	if (!ensure(q)) return NULL;
	if (only_one && result_count(q) > 1) {
		set_error(q, container_error_create_with_message(3, CM_E_AMBIGUOUS, NULL, 0, NULL));
		return NULL;
	}
	return index < result_count(q) ? view(q, &q->single, (uint32_t)index) : NULL;
}

EXPORT cm_object *container_query_get_single_result(cm_query *q) { return _container_query_get_result_at_index(q, 0, true); }

static bool
iterate(cm_query *q, bool (^filter)(uint32_t), bool (^block)(cm_object *))
{
	cm_object *o = NULL;
	uint32_t i, n;

	if (q == NULL) { misuse("container_query_iterate", "query parameter is NULL"); return false; }
	if (!ensure(q)) return false;
	n = result_count(q);
	for (i = 0; i < n; i++) {
		if (filter && !filter(i)) continue;
		if (view(q, &o, i) == NULL || !block(o)) break;
	}
	view_end(o);
	return true;
}

EXPORT bool container_query_iterate_results_sync(cm_query *q, bool (^block)(cm_object *)) { return iterate(q, NULL, block); }

const char *container_frozenset_get_identifier_of_container_at_index(const void *, uint32_t);

EXPORT bool
container_query_iterate_results_with_identifier_sync(cm_query *q, const char *identifier, bool (^block)(cm_object *))
{
	return iterate(q, ^bool(uint32_t i) {
		const char *s = container_frozenset_get_identifier_of_container_at_index(xpc_data_get_bytes_ptr(q->set), i);
		return identifier != NULL && s != NULL && strcmp(s, identifier) == 0;
	}, block);
}

static bool
in_array(xpc_object_t a, const char *s)
{
	for (size_t i = 0; s && i < xpc_array_get_count(a); i++) {
		const char *t = xpc_array_get_string(a, i);
		if (t && strcmp(s, t) == 0) return true;
	}
	return false;
}

/* the results of q that also match the parameters set on sub */
EXPORT bool
container_query_iterate_results_with_subquery_sync(cm_query *q, cm_query *sub, bool (^block)(cm_object *))
{
	if (sub == NULL) return false;
	return iterate(q, ^bool(uint32_t i) {
		const unsigned char *set = xpc_data_get_bytes_ptr(q->set), *e = set + 24 + (size_t)i * 24;
		uint32_t info, uid;
		uint64_t ex = sub->explicit_;
		cm_object o = { .query = q, .index = i };

		memcpy(&info, e + 16, 4);
		memcpy(&uid, e + 20, 4);
		if (ex & 2 && (info & 0x3f) != sub->cls) return false;
		if (ex & 8 && uid != sub->uid) return false;
		if (ex & 0x20 && !!(info & 0x40) != sub->transient) return false;
		if (ex & 0x10 && sub->persona) {
			const char *p = container_object_get_persona_unique_string(&o);
			if (p == NULL || strcmp(p, sub->persona) != 0) return false;
		}
		if (ex & 1 && !in_array(sub->identifiers, container_object_get_identifier(&o))) return false;
		if (ex & 4 && !in_array(sub->groups, container_object_get_identifier(&o))) return false;
		return true;
	}, block);
}

/* one result per call, the position kept in the query */
EXPORT bool
_container_query_get_next_result_sync(cm_query *q, cm_object **object)
{
	static const uint64_t end = 112;

	if (q == NULL || object == NULL || !ensure(q)) return false;
	if (q->next >= result_count(q)) {
		set_error(q, container_error_create_with_message(3, end, NULL, 0, NULL));
		return false;
	}
	*object = view(q, &q->single, q->next++);
	return *object != NULL;
}

EXPORT void _container_query_reset_iterator(cm_query *q) { if (q) q->next = 0; }
EXPORT cm_error *container_query_get_last_error(cm_query *q) { return q ? q->error : NULL; }
EXPORT int _container_query_get_servicing_pid(cm_query *q) { return q ? q->servicing_pid : 0; }

EXPORT cm_query *
container_query_copy(cm_query *q)
{
	cm_query *c;

	if (q == NULL || (c = malloc(sizeof(*c))) == NULL) return NULL;
	*c = *q;
	c->error = NULL;
	c->single = NULL;
	c->notify = NULL;
	if (c->identifiers) xpc_retain(c->identifiers);
	if (c->groups) xpc_retain(c->groups);
	c->persona = cm_strdup(q->persona);
	c->domain = cm_strdup(q->domain);
	c->client = container_copy_client(q->client, NULL);
	if (c->set) xpc_retain(c->set);
	if (c->tokens) xpc_retain(c->tokens);
	if (c->infos) xpc_retain(c->infos);
	return c;
}

EXPORT void
container_query_free(cm_query *q)
{
	if (q == NULL) return;
	free_results(q);
	set_error(q, NULL);
	if (q->identifiers) xpc_release(q->identifiers);
	if (q->groups) xpc_release(q->groups);
	if (q->notify) container_notify_free(q->notify);
	container_free_client(q->client);
	free(q->persona);
	free(q->domain);
	free(q);
}

EXPORT cm_query *
container_query_create_from_container(cm_object *o)
{
	cm_query *q;
	xpc_object_t s;

	if (o == NULL) { misuse(__func__, "container parameter is NULL"); return NULL; }
	if ((q = container_query_create()) == NULL) return NULL;
	container_query_set_class(q, container_object_get_class(o));
	s = xpc_string_create(container_object_get_identifier(o));
	container_query_set_identifiers(q, s);
	xpc_release(s);
	container_query_set_uid(q, container_object_get_uid(o));
	if (container_object_get_persona_unique_string(o))
		container_query_set_persona_unique_string(q, container_object_get_persona_unique_string(o));
	container_query_set_transient(q, container_object_is_transient(o));
	uuid_copy(q->uuid, container_object_get_uuid(o));
	q->explicit_ |= 0x80;
	return q;
}

/* ------------------------------------------------------------------ references: group containers and their owners */

struct cm_references {
	cm_error *error;
	uint64_t explicit_;	/* 1 class, 2 uid, 4 persona */
	uint64_t cls;
	uint32_t uid;
	char *persona;
	uint64_t flags, private_flags;
	void *client;
	int servicing_pid;
};

EXPORT struct cm_references *container_references_create(void) { return calloc(1, sizeof(struct cm_references)); }

EXPORT void
container_references_set_class(struct cm_references *r, uint64_t cls)
{
	if (r == NULL || !CM_CLASS_OK(cls)) return;
	r->cls = cls;
	r->explicit_ |= 1;
}

EXPORT void container_references_set_uid(struct cm_references *r, uint32_t uid) { if (r) { r->uid = uid; r->explicit_ |= 2; } }

EXPORT void
container_references_set_persona_unique_string(struct cm_references *r, const char *s)
{
	if (r == NULL) return;
	free(r->persona);
	r->persona = s ? strndup(s, 0x400) : NULL;
	r->explicit_ |= 4;
}

EXPORT void container_references_operation_set_flags(struct cm_references *r, uint64_t f) { if (r) r->flags = f; }
EXPORT cm_error *container_references_get_last_error(struct cm_references *r) { return r ? r->error : NULL; }
EXPORT int _container_references_get_servicing_pid(struct cm_references *r) { return r ? r->servicing_pid : 0; }

EXPORT void
container_references_free(struct cm_references *r)
{
	if (r == NULL) return;
	container_error_free(r->error);
	container_free_client(r->client);
	free(r->persona);
	free(r);
}

static void
references_error(struct cm_references *r, cm_error *e)
{
	container_error_free(r->error);
	r->error = e;
}

/* owners and groups, each a string or an array; returns the reply or 0 */
static xpc_object_t
references_call(struct cm_references *r, uint64_t command, xpc_object_t owners, xpc_object_t groups, bool owners_required)
{
	xpc_object_t m = cm_message(command), o = cm_string_array(owners), g = cm_string_array(groups), reply = NULL;
	cm_error *e = NULL;
	int uid = 0;

	xpc_dictionary_set_uint64(m, "Flags", r->flags);
	xpc_dictionary_set_uint64(m, "PrivateFlags", r->private_flags);
	xpc_dictionary_set_uint64(m, "Explicit", r->explicit_);
	if (!(r->explicit_ & 1) || (owners_required && owners && !o) || (groups && !g)) {
		references_error(r, container_error_create_with_message(3, CM_E_PARAMETERS, NULL, 0, NULL));
		goto out;
	}
	xpc_dictionary_set_uint64(m, "ContainerClass", r->cls);
	if (o) xpc_dictionary_set_value(m, "OwnerIdentifiersArray", o);
	if (g) xpc_dictionary_set_value(m, "GroupIdentifiers", g);
	if (CM_CLASS_PER_UID(r->cls) && r->explicit_ & 2) {
		xpc_dictionary_set_uint64(m, "UID", r->uid);
		uid = (int)r->uid;
	}
	if (r->explicit_ & 4 && r->persona) xpc_dictionary_set_string(m, "PersonaUniqueString", r->persona);
	reply = cm_send(cm_disposition_of(r->cls), 0, m, (uid_t)uid, &r->servicing_pid, &e);
	references_error(r, e);
out:
	xpc_release(m);
	if (o) xpc_release(o);
	if (g) xpc_release(g);
	return reply;
}

/* add (Command 48) and remove (49) answer the containers that changed */
static bool
add_remove(struct cm_references *r, uint64_t command, xpc_object_t owners, xpc_object_t groups, cm_object ***changed, uint64_t *count)
{
	xpc_object_t reply;
	cm_object **v = NULL;
	uint64_t why = 1;

	if (changed) *changed = NULL;
	if (count) *count = 0;
	if (r == NULL) { misuse("container_references", "references parameter is NULL"); return false; }
	if ((reply = references_call(r, command, owners, groups, true)) == NULL) return false;
	v = container_xpc_decode_create_container_object_array(xpc_dictionary_get_value(reply, "ReplyContainersArray"), count, &why);
	xpc_release(reply);
	if (v == NULL) {
		references_error(r, container_error_create_with_message(2, why, NULL, 0, NULL));
		return false;
	}
	if (changed) *changed = v;
	else container_free_array_of_containers(v, count ? *count : 0);
	return true;
}

EXPORT bool
container_references_add(struct cm_references *r, xpc_object_t owners, xpc_object_t groups, cm_object ***changed, uint64_t *count)
{
	return add_remove(r, 48, owners, groups, changed, count);
}

EXPORT bool
container_references_remove(struct cm_references *r, xpc_object_t owners, xpc_object_t groups, cm_object ***changed, uint64_t *count)
{
	return add_remove(r, 49, owners, groups, changed, count);
}

/* Command 47: ReplyFacts is an array of (owner index, group index) pairs of 64-bit numbers */
static bool
iterate_references(struct cm_references *r, xpc_object_t owners, xpc_object_t groups, bool (^block)(const char *, const char *))
{
	xpc_object_t reply, o, g;
	const uint64_t *facts;
	size_t length = 0;

	if (r == NULL) return false;
	if ((reply = references_call(r, 47, owners, groups, true)) == NULL) return false;
	o = xpc_dictionary_get_array(reply, "ReplyOwnerIdentifiers");
	g = xpc_dictionary_get_array(reply, "ReplyGroupIdentifiers");
	facts = xpc_dictionary_get_data(reply, "ReplyFacts", &length);
	if (o == NULL || g == NULL || facts == NULL) {
		references_error(r, container_error_create_with_message(2, CM_E_INVALID_REPLY, NULL, 0, NULL));
		xpc_release(reply);
		return false;
	}
	for (size_t i = 0; i < length / 16; i++)
		if (!block(xpc_array_get_string(o, facts[2 * i]), xpc_array_get_string(g, facts[2 * i + 1]))) break;
	xpc_release(reply);
	return true;
}

EXPORT bool
container_references_iterate_by_owner_sync(struct cm_references *r, xpc_object_t owners, bool (^block)(const char *, const char *))
{
	return iterate_references(r, owners, NULL, block);
}

EXPORT bool
container_references_iterate_by_group_sync(struct cm_references *r, xpc_object_t groups, bool (^block)(const char *, const char *))
{
	return iterate_references(r, NULL, groups, block);
}

/* ------------------------------------------------------------------ info (Command 51): put 0, delete 6 in PrivateFlags */

static cm_object *
info_call(cm_object *o, uint64_t private_flags, uint64_t flags, xpc_object_t value, void (^failed)(cm_error *))
{
	xpc_object_t m = cm_message(51), c = xpc_dictionary_create(NULL, NULL, 0), reply;
	cm_error *e = NULL;
	cm_object *r = NULL;
	uint64_t cls = container_object_get_class(o), why = 1;

	xpc_dictionary_set_uint64(m, "Flags", flags);
	xpc_dictionary_set_uint64(m, "PrivateFlags", private_flags);
	xpc_dictionary_set_value(m, "Value", value);
	container_xpc_encode_container_object(c, o, NULL);
	xpc_dictionary_set_value(m, "Container", c);
	xpc_dictionary_set_uint64(m, "PersonaKernelID", (uint32_t)-1);
	reply = cm_send(cm_disposition_of(cls), 0, m, CM_CLASS_PER_UID(cls) ? container_object_get_uid(o) : 0, NULL, &e);
	if (reply && (r = container_xpc_decode_container_object(reply, &why)) == NULL)
		e = container_error_create_with_message(2, why, NULL, 0, NULL);
	if (failed && e) failed(e);
	container_error_free(e);
	if (reply) xpc_release(reply);
	xpc_release(c);
	xpc_release(m);
	return r;
}

/* value: a dictionary (put, modify) or an array of keys (delete) */
static cm_object *
info(const char *function, cm_object *o, uint64_t private_flags, uint64_t flags, xpc_object_t value, void (^failed)(cm_error *))
{
	if (o == NULL) { misuse(function, "container parameter is required"); return NULL; }
	if (value == NULL || (xpc_get_type(value) != &_xpc_type_dictionary && !(private_flags == 6 && xpc_get_type(value) == &_xpc_type_array))) {
		misuse(function, "info_dict parameter is expected to be a dictionary");
		return NULL;
	}
	return info_call(o, private_flags, flags, value, failed);
}

EXPORT cm_object *
container_info_put(cm_object *o, uint64_t flags, xpc_object_t dict, void (^failed)(cm_error *))
{
	return info(__func__, o, 2, flags, dict, failed);
}

EXPORT cm_object *
container_info_modify(cm_object *o, uint64_t flags, xpc_object_t dict, void (^failed)(cm_error *))
{
	return info(__func__, o, 0, flags, dict, failed);
}

EXPORT cm_object *
container_info_delete(cm_object *o, uint64_t flags, xpc_object_t keys, void (^failed)(cm_error *))
{
	return info(__func__, o, 6, flags, keys, failed);
}

/* ------------------------------------------------------------------ notifications */

struct cm_notify {
	cm_error *error;
	void *activity;
	uint64_t cls;
	uint64_t flags;
	cm_dq queue;
	void (^handler[4])(uint64_t event, uint64_t cls);
	int token[4], generation_token;
	uint64_t generation, initial;
	uint32_t uid;
	bool used, started;
};

static const char *const class_names[15] = {
	NULL, "app", "appData", "plugin", "pluginData", "vpn", "vpnData", "appGroup", "framework", "xpcService", "daemon", "tempDir", "systemData",
	"systemGroup", "perUserApp"
};
EXPORT const char *CONTAINER_CLASS_NAMES[16] = {
	NULL, "app", "appData", "plugin", "pluginData", "vpn", "vpnData", "appGroup", "framework", "xpcService", "daemon", "tempDir", "systemData",
	"systemGroup", "perUserApp", NULL
};

EXPORT char *
_container_notify_copy_notify_name(uint64_t cls, uint64_t event, uint32_t uid)
{
	static const char *const events[4] = { "G.", "C.", "D.", "P." };
	char *s = NULL;

	if (!CM_CLASS_OK(cls) || event > 3) return NULL;
	if (CM_CLASS_PER_UID(cls)) asprintf(&s, "user.uid.%d.com.apple.containermanager.%s%s", uid, events[event], class_names[cls]);
	else asprintf(&s, "com.apple.containermanager.%s%s", events[event], class_names[cls]);
	return s;
}

static void
notify_error(struct cm_notify *n, uint64_t type)
{
	container_error_free(n->error);
	n->error = container_error_create_with_message(3, type, NULL, 0, NULL);
}

static int
notify_valid(const char *function, struct cm_notify *n)
{
	if (n == NULL) { misuse(function, "notify parameter is NULL"); return 0; }
	if (!CM_CLASS_OK(n->cls)) { misuse(function, "container class is not set"); return 0; }
	return 1;
}

EXPORT struct cm_notify *
container_notify_create_with_initial_gen_count(uint64_t cls, uint64_t generation)
{
	struct cm_notify *n = calloc(1, sizeof(*n));

	if (n == NULL) return NULL;
	n->queue = dispatch_queue_create("com.apple.containermanager.notify", NULL);
	n->token[0] = n->token[1] = n->token[2] = n->token[3] = n->generation_token = -1;
	n->generation = n->initial = generation;
	n->uid = geteuid();
	n->cls = cls;
	return n;
}

EXPORT struct cm_notify *container_notify_create(void) { return container_notify_create_with_initial_gen_count(0, UINT64_MAX); }

EXPORT struct cm_notify *
container_notify_create_with_class(uint64_t cls)
{
	if (!CM_CLASS_OK(cls)) abort_with_reason(CM_REASON_LIBSYSTEM, 0, "container_class parameter is an invalid value", 0);
	return container_notify_create_with_initial_gen_count(cls, UINT64_MAX);
}

static int
notify_settable(struct cm_notify *n, const char *function)
{
	if (n == NULL) { misuse(function, "notify parameter is NULL"); return 0; }
	if (n->used) {
		misuse(function, "attempt to change the object after it was used");
		notify_error(n, 158);
		return 0;
	}
	return 1;
}

EXPORT void
container_notify_set_class(struct cm_notify *n, uint64_t cls)
{
	if (!notify_settable(n, __func__)) return;
	if (!CM_CLASS_OK(cls)) { notify_error(n, CM_E_PARAMETERS); return; }
	n->cls = cls;
}

EXPORT void container_notify_set_flags(struct cm_notify *n, uint64_t f) { if (notify_settable(n, __func__)) n->flags = f; }
EXPORT void container_notify_set_uid(struct cm_notify *n, uint32_t uid) { if (notify_settable(n, __func__)) n->uid = uid; }

EXPORT void
container_notify_set_queue(struct cm_notify *n, cm_dq queue)
{
	if (!notify_settable(n, __func__) || queue == NULL) return;
	dispatch_retain(queue);
	dispatch_release(n->queue);
	n->queue = queue;
}

EXPORT void
container_notify_set_event_handler(struct cm_notify *n, uint64_t event, void (^handler)(uint64_t, uint64_t))
{
	if (n == NULL) { misuse(__func__, "notify parameter is NULL"); return; }
	if (event > 3) { notify_error(n, CM_E_PARAMETERS); return; }
	if (n->used) { notify_error(n, 158); return; }
	if (n->handler[event]) Block_release(n->handler[event]);
	n->handler[event] = handler ? Block_copy(handler) : NULL;
}

static void
notify_end(struct cm_notify *n)
{
	for (int i = 0; i < 4; i++)
		if (n->token[i] != -1) { notify_cancel(n->token[i]); n->token[i] = -1; }
	n->started = false;
}

EXPORT bool
container_notify_start(struct cm_notify *n)
{
	int i, want = 0, got = 0;

	if (!notify_valid(__func__, n)) { if (n) notify_error(n, CM_E_PARAMETERS); return false; }
	n->used = true;
	if (n->started) return true;
	for (i = 0; i < 4; i++) {
		void (^h)(uint64_t, uint64_t) = n->handler[i];
		uint64_t event = i, cls = n->cls;
		char *name;

		if (h == NULL) continue;
		want++;
		if ((name = _container_notify_copy_notify_name(cls, i, n->uid)) == NULL) continue;
		if (notify_register_dispatch(name, &n->token[i], n->queue, ^(int token) { (void)token; h(event, cls); }) == 0) got++;
		else n->token[i] = -1;
		free(name);
	}
	if (want == 0 || got != want) {
		notify_end(n);
		notify_error(n, 156);
		return false;
	}
	n->started = true;
	return true;
}

EXPORT void container_notify_stop(struct cm_notify *n) { if (n) notify_end(n); }

static bool
generation_register(struct cm_notify *n)
{
	char *name;

	if (n->generation_token != -1) return true;
	if ((name = _container_notify_copy_notify_name(n->cls, 0, n->uid)) != NULL
	    && notify_register_check(name, &n->generation_token) != 0) n->generation_token = -1;
	free(name);
	return n->generation_token != -1;
}

static bool
populate(struct cm_notify *n)
{
	uint64_t state = 0;

	if (notify_get_state(n->generation_token, &state) != 0) return false;
	n->generation = state;
	return true;
}

EXPORT bool
container_notify_get_generation(struct cm_notify *n, uint64_t *generation)
{
	uint64_t why = CM_E_PARAMETERS;
	int check = 0;

	if (!notify_valid(__func__, n) || generation == NULL) goto bad;
	n->used = true;
	why = 156;
	if (!generation_register(n)) goto bad;
	why = 157;
	if (n->generation == UINT64_MAX) {
		if (!populate(n)) goto bad;
	} else {
		if (notify_check(n->generation_token, &check) != 0 || (check && !populate(n))) goto bad;
	}
	if (n->generation == UINT64_MAX) goto bad;
	*generation = n->generation;
	return true;
bad:
	if (n) notify_error(n, why);
	return false;
}

EXPORT bool
container_notify_has_changed(struct cm_notify *n, bool *changed)
{
	uint64_t before, now = 0;

	if (!notify_valid(__func__, n)) { if (n) notify_error(n, CM_E_PARAMETERS); return false; }
	n->used = true;
	before = n->generation;
	if (!container_notify_get_generation(n, &now)) return false;
	if (changed) *changed = before != now;
	return true;
}

EXPORT bool
container_notify_post(struct cm_notify *n, uint64_t event)
{
	char *name;
	bool ok;

	if (!notify_valid(__func__, n)) { if (n) notify_error(n, CM_E_PARAMETERS); return false; }
	n->used = true;
	if ((name = _container_notify_copy_notify_name(n->cls, event, n->uid)) == NULL) return false;
	ok = notify_post(name) == 0;
	free(name);
	return ok;
}

EXPORT bool
container_notify_set_generation(struct cm_notify *n, uint64_t generation)
{
	if (!notify_valid(__func__, n)) { if (n) notify_error(n, CM_E_PARAMETERS); return false; }
	n->used = true;
	if (!generation_register(n) || notify_set_state(n->generation_token, generation) != 0) return false;
	if (!container_notify_post(n, 0)) return false;
	n->generation = generation;
	return true;
}

EXPORT bool
container_notify_increment_generation(struct cm_notify *n)
{
	uint64_t g;

	if (!container_notify_get_generation(n, &g)) return false;
	return container_notify_set_generation(n, g + 1);
}

EXPORT cm_error *container_notify_get_last_error(struct cm_notify *n) { return n ? n->error : NULL; }

EXPORT void
container_notify_free(struct cm_notify *n)
{
	if (n == NULL) return;
	notify_end(n);
	if (n->generation_token != -1) notify_cancel(n->generation_token);
	for (int i = 0; i < 4; i++)
		if (n->handler[i]) Block_release(n->handler[i]);
	dispatch_release(n->queue);
	container_error_free(n->error);
	free(n);
}
