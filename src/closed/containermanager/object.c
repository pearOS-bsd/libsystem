/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Container objects, their XPC form, the serialised reference "CmCo:1:...", base64, the string table "SROM" and the set of a query reply "CSet".
 *
 * CSet:  u32 'CSet'; u8 1; u8 owned; u16 0; u32 count; u32 generation; u64 size; count entries of { u8 uuid[16]; u32 info; u32 uid }; SROM with 6
 *        strings per entry: identifier, persona, unique path component, path, user managed assets path, creator.
 *        info: class 0x3f, transient 0x40, new 0x80, "string is null" bits 8..13 in the order of the strings.
 * SROM:  u32 'SROM'; u8 1; u8 owned; u8 has_hash; u8 width; u32 count; u16 seed; u16 0; u64 size; [perfect hash; bit vector string->index];
 *        bit vector of count offsets of `width` bits (64-bit words, most significant bit first); the strings.
 */
#include "cm.h"

/* ------------------------------------------------------------------ objects */

EXPORT cm_object *
container_object_create(const unsigned char *uuid, const char *identifier, uint64_t cls, uint32_t uid, const char *path, const char *upc,
    const char *persona, xpc_object_t info, const char *token, bool is_new, bool transient, const char *uma, const char *creator, uint64_t *error)
{
	cm_object *o;

	if (uuid == NULL || identifier == NULL || upc == NULL || uuid_is_null(uuid) || !CM_CLASS_OK(cls) || (o = calloc(1, sizeof(*o))) == NULL) {
		if (error) *error = CM_E_INVALID_CONTAINER_OBJECT;
		return NULL;
	}
	uuid_copy(o->uuid, uuid);
	o->identifier = strdup(identifier);
	o->path = cm_strdup(path);
	o->upc = strdup(upc);
	o->persona = cm_strdup(persona);
	o->cls = cls;
	o->uid = uid;
	o->info = info ? xpc_retain(info) : NULL;
	o->token = token ? strndup(token, 0x800) : NULL;
	o->is_new = is_new;
	o->transient = transient;
	o->uma = cm_strdup(uma);
	o->creator = cm_strdup(creator);
	o->index = (uint32_t)-1;
	return o;
}

EXPORT cm_object *
container_object_create_blank(void)
{
	return calloc(1, sizeof(cm_object));
}

static void
object_clear(cm_object *o)
{
	free(o->identifier);
	free(o->path);
	free(o->upc);
	free(o->persona);
	free(o->token);
	free(o->uma);
	free(o->creator);
	if (o->info) xpc_release(o->info);
}

EXPORT void
container_object_free(cm_object *o)
{
	if (o == NULL) return;
	if (o->query) {
		syslog(LOG_ERR, "container_object_free: SPI MISUSE: Attempt to free container_object_t that is owned by a container_query_t. Ignoring.");
		return;
	}
	if (o->activated) container_sandbox_extension_revoke(o->persona, o->handle);
	object_clear(o);
	free(o);
}

/* an entry of a query's set */
static const void *
query_set(cm_object *o)
{
	return o->query && o->query->set ? xpc_data_get_bytes_ptr(o->query->set) : NULL;
}

const void *container_frozenset_get_uuid_of_container_at_index(const void *, uint32_t);
const char *container_frozenset_get_identifier_of_container_at_index(const void *, uint32_t);
const char *container_frozenset_get_persona_unique_string_of_container_at_index(const void *, uint32_t);
const char *container_frozenset_get_unique_path_component_of_container_at_index(const void *, uint32_t);
const char *container_frozenset_get_path_of_container_at_index(const void *, uint32_t);
const char *container_frozenset_get_uma_relative_path_of_container_at_index(const void *, uint32_t);
const char *container_frozenset_get_creator_of_container_at_index(const void *, uint32_t);
uint64_t container_frozenset_get_container_class_of_container_at_index(const void *, uint32_t);
uint32_t container_frozenset_get_uid_of_container_at_index(const void *, uint32_t);
bool container_frozenset_get_is_new_of_container_at_index(const void *, uint32_t);
bool container_frozenset_get_is_transient_of_container_at_index(const void *, uint32_t);

#define GETTER(name, type, field, of)						\
EXPORT type									\
container_object_get_##name(cm_object *o)					\
{										\
	const void *s = query_set(o);						\
	return s ? container_frozenset_get_##of##_of_container_at_index(s, o->index) : o->field;	\
}
GETTER(identifier, const char *, identifier, identifier)
GETTER(path, const char *, path, path)
GETTER(unique_path_component, const char *, upc, unique_path_component)
GETTER(persona_unique_string, const char *, persona, persona_unique_string)
GETTER(user_managed_assets_relative_path, const char *, uma, uma_relative_path)
GETTER(creator_codesign_identifier, const char *, creator, creator)
GETTER(class, uint64_t, cls, container_class)
GETTER(uid, uint32_t, uid, uid)

EXPORT const unsigned char *
container_object_get_uuid(cm_object *o)
{
	const void *s = query_set(o);

	return s ? container_frozenset_get_uuid_of_container_at_index(s, o->index) : o->uuid;
}

EXPORT bool
container_object_is_new(cm_object *o)
{
	const void *s = query_set(o);

	return s ? container_frozenset_get_is_new_of_container_at_index(s, o->index) : o->is_new;
}

EXPORT bool
container_object_is_transient(cm_object *o)
{
	const void *s = query_set(o);

	return s ? container_frozenset_get_is_transient_of_container_at_index(s, o->index) : o->transient;
}

EXPORT xpc_object_t
container_object_get_info(cm_object *o)
{
	return o->query && o->query->infos ? xpc_array_get_dictionary(o->query->infos, o->index) : o->info;
}

const char *
cm_object_token(cm_object *o)
{
	return o->query && o->query->tokens ? xpc_array_get_string(o->query->tokens, o->index) : o->token;
}

EXPORT const char *container_object_get_sandbox_token(cm_object *o) { return cm_object_token(o); }
EXPORT cm_query *container_object_get_query(cm_object *o) { return o->query; }

EXPORT bool
container_object_sandbox_extension_activate(cm_object *o, bool permanent)
{
	const char *token = cm_object_token(o);

	if (token == NULL) return true;
	if (o->activated && !(permanent && !o->permanent)) return true;
	o->handle = container_sandbox_extension_consume(token, container_object_get_path(o), container_object_get_persona_unique_string(o), permanent);
	o->permanent = permanent;
	o->activated = true;
	return true;
}

/* copies the query's values into the object itself */
void
cm_object_separate(cm_object *o)
{
	cm_object n;

	if (o->query == NULL) return;
	n = *o;
	uuid_copy(n.uuid, container_object_get_uuid(o));
	n.identifier = cm_strdup(container_object_get_identifier(o));
	n.path = cm_strdup(container_object_get_path(o));
	n.upc = cm_strdup(container_object_get_unique_path_component(o));
	n.persona = cm_strdup(container_object_get_persona_unique_string(o));
	n.uma = cm_strdup(container_object_get_user_managed_assets_relative_path(o));
	n.creator = cm_strdup(container_object_get_creator_codesign_identifier(o));
	n.token = cm_object_token(o) ? strndup(cm_object_token(o), 0x800) : NULL;
	n.cls = container_object_get_class(o);
	n.uid = container_object_get_uid(o);
	n.info = container_object_get_info(o) ? xpc_retain(container_object_get_info(o)) : NULL;
	n.is_new = container_object_is_new(o);
	n.transient = container_object_is_transient(o);
	n.query = NULL;
	n.index = (uint32_t)-1;
	object_clear(o);
	*o = n;
}

EXPORT cm_object *
container_object_copy(cm_object *o)
{
	cm_object *c = container_object_create(container_object_get_uuid(o), container_object_get_identifier(o), container_object_get_class(o),
	    container_object_get_uid(o), container_object_get_path(o), container_object_get_unique_path_component(o),
	    container_object_get_persona_unique_string(o), container_object_get_info(o), cm_object_token(o), container_object_is_new(o),
	    container_object_is_transient(o), container_object_get_user_managed_assets_relative_path(o),
	    container_object_get_creator_codesign_identifier(o), NULL);

	if (c && o->activated) container_object_sandbox_extension_activate(c, o->permanent);
	return c;
}

#define SETTER(name, field)							\
EXPORT void									\
container_object_set_##name(cm_object *o, const char *v)			\
{										\
	cm_object_separate(o);							\
	free(o->field);								\
	o->field = cm_strdup(v);						\
}
SETTER(path, path)
SETTER(unique_path_component, upc)
SETTER(user_managed_assets_relative_path, uma)
SETTER(creator_codesign_identifier, creator)

EXPORT void
container_object_set_sandbox_token(cm_object *o, const char *v)
{
	cm_object_separate(o);
	free(o->token);
	o->token = v ? strndup(v, 0x800) : NULL;
}

EXPORT void
container_object_set_info(cm_object *o, xpc_object_t info)
{
	xpc_object_t old;

	cm_object_separate(o);
	old = o->info;
	o->info = info ? xpc_retain(info) : NULL;
	if (old) xpc_release(old);
}

EXPORT void container_object_set_class(cm_object *o, uint64_t c) { cm_object_separate(o); o->cls = c; }
EXPORT void container_object_set_transient(cm_object *o, bool b) { cm_object_separate(o); o->transient = b; }
EXPORT void container_object_set_is_new(cm_object *o, bool b) { cm_object_separate(o); o->is_new = b; }
EXPORT void container_object_set_uuid(cm_object *o, const unsigned char *u) { cm_object_separate(o); uuid_copy(o->uuid, u); }

EXPORT void
container_object_set_backing_store_from_query(cm_object *o, cm_query *q, uint32_t index)
{
	o->query = q;
	o->index = q ? index : 0;
}

int
cm_valid_object(cm_object *o)
{
	return o != NULL && !uuid_is_null(container_object_get_uuid(o)) && container_object_get_identifier(o) != NULL
	    && CM_CLASS_OK(container_object_get_class(o));
}

/* ------------------------------------------------------------------ XPC form */

EXPORT void
container_xpc_encode_container_metadata_as_object(xpc_object_t d, bool existed, const char *path, const char *token, xpc_object_t info,
    bool transient, const char *uma, const char *creator)
{
	if (info) xpc_dictionary_set_value(d, "ContainerMetadataInfo", info);
	if (path) xpc_dictionary_set_string(d, "ContainerMetadataPath", path);
	if (uma) xpc_dictionary_set_string(d, "ContainerMetadataUMARelativePath", uma);
	if (creator) xpc_dictionary_set_string(d, "ContainerMetadataCreator", creator);
	if (token) xpc_dictionary_set_string(d, "ContainerMetadataSandboxToken", token);
	xpc_dictionary_set_bool(d, "ContainerMetadataExisted", existed);
	xpc_dictionary_set_bool(d, "ContainerMetadataTransient", transient);
}

EXPORT void
container_xpc_encode_container_as_object(xpc_object_t d, const char *identifier, uint64_t cls, uint32_t uid, const unsigned char *uuid,
    const char *upc, const char *persona, xpc_object_t metadata)
{
	xpc_dictionary_set_string(d, "ContainerIdentifier", identifier);
	xpc_dictionary_set_uint64(d, "ContainerClass", cls);
	xpc_dictionary_set_uint64(d, "ContainerUID", uid);
	xpc_dictionary_set_uuid(d, "ContainerUUID", uuid);
	if (upc) xpc_dictionary_set_string(d, "ContainerUniquePathComponent", upc);
	if (persona) xpc_dictionary_set_string(d, "ContainerPersonaUniqueString", persona);
	if (metadata) xpc_dictionary_set_value(d, "ContainerMetadata", metadata);
}

EXPORT void
container_xpc_encode_container_object(xpc_object_t d, cm_object *o, const char *token)
{
	xpc_object_t md = xpc_dictionary_create(NULL, NULL, 0);

	container_xpc_encode_container_metadata_as_object(md, !container_object_is_new(o), container_object_get_path(o), token,
	    container_object_get_info(o), container_object_is_transient(o), container_object_get_user_managed_assets_relative_path(o),
	    container_object_get_creator_codesign_identifier(o));
	container_xpc_encode_container_as_object(d, container_object_get_identifier(o), container_object_get_class(o), container_object_get_uid(o),
	    container_object_get_uuid(o), container_object_get_unique_path_component(o), container_object_get_persona_unique_string(o), md);
	xpc_release(md);
}

EXPORT cm_object *
container_xpc_decode_container_object(xpc_object_t d, uint64_t *error)
{
	uint64_t why = CM_E_INVALID_REPLY, cls;
	const unsigned char *uuid;
	const char *id, *upc, *path = NULL, *uma = NULL, *creator = NULL, *token = NULL;
	xpc_object_t md, info = NULL;
	bool is_new = false, transient = false;
	cm_object *o;

	if (d != NULL && xpc_get_type(d) == &_xpc_type_dictionary) {
		why = CM_E_BAD_REPLY;
		uuid = xpc_dictionary_get_uuid(d, "ContainerUUID");
		upc = xpc_dictionary_get_string(d, "ContainerUniquePathComponent");
		id = xpc_dictionary_get_string(d, "ContainerIdentifier");
		cls = xpc_dictionary_get_uint64(d, "ContainerClass");
		if (uuid != NULL && !uuid_is_null(uuid) && upc != NULL && id != NULL && CM_CLASS_OK(cls)) {
			if ((md = xpc_dictionary_get_dictionary(d, "ContainerMetadata")) != NULL) {
				is_new = !xpc_dictionary_get_bool(md, "ContainerMetadataExisted");
				path = xpc_dictionary_get_string(md, "ContainerMetadataPath");
				info = xpc_dictionary_get_value(md, "ContainerMetadataInfo");
				transient = xpc_dictionary_get_bool(md, "ContainerMetadataTransient");
				uma = xpc_dictionary_get_string(md, "ContainerMetadataUMARelativePath");
				creator = xpc_dictionary_get_string(md, "ContainerMetadataCreator");
				token = xpc_dictionary_get_string(md, "ContainerMetadataSandboxToken");
			}
			o = container_object_create(uuid, id, cls, (uint32_t)xpc_dictionary_get_uint64(d, "ContainerUID"), path, upc,
			    xpc_dictionary_get_string(d, "ContainerPersonaUniqueString"), info, token, is_new, transient, uma, creator, &why);
			if (o) return o;
		}
	}
	syslog(LOG_ERR, "Could not decode message into container object");
	if (error) *error = why;
	return NULL;
}

EXPORT void
container_xpc_encode_container_array(xpc_object_t a, cm_object **objects, uint64_t count)
{
	for (uint64_t i = 0; i < count; i++) {
		xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);

		container_xpc_encode_container_object(d, objects[i], NULL);
		xpc_array_append_value(a, d);
		xpc_release(d);
	}
}

/* an array of dictionaries into a malloc'd array of objects */
EXPORT cm_object **
container_xpc_decode_create_container_object_array(xpc_object_t a, uint64_t *count, uint64_t *error)
{
	size_t n, i;
	cm_object **v;

	if (a == NULL || xpc_get_type(a) != &_xpc_type_array) {
		if (error) *error = CM_E_BAD_REPLY;
		return NULL;
	}
	n = xpc_array_get_count(a);
	if ((v = calloc(n ? n : 1, sizeof(*v))) == NULL) {
		if (error) *error = CM_E_NO_MEMORY;
		return NULL;
	}
	for (i = 0; i < n; i++)
		if ((v[i] = container_xpc_decode_container_object(xpc_array_get_value(a, i), error)) == NULL) {
			container_free_array_of_containers(v, i);
			return NULL;
		}
	if (count) *count = n;
	return v;
}

EXPORT void
container_free_array_of_containers(cm_object **v, uint64_t count)
{
	if (v == NULL) return;
	for (uint64_t i = 0; i < count; i++) container_object_free(v[i]);
	free(v);
}

EXPORT void container_free_object(cm_object *o) { container_object_free(o); }

/* ------------------------------------------------------------------ base64 */

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

EXPORT char *
container_base64_encode(const void *p, size_t n)
{
	const unsigned char *s = p;
	char *r, *w;
	size_t i;

	if (s == NULL || (w = r = malloc((n + 2) / 3 * 4 + 1)) == NULL) return NULL;
	for (i = 0; i < n; i += 3) {
		uint32_t v = (uint32_t)s[i] << 16 | (i + 1 < n ? s[i + 1] << 8 : 0) | (i + 2 < n ? s[i + 2] : 0);

		*w++ = b64[v >> 18];
		*w++ = b64[v >> 12 & 63];
		*w++ = i + 1 < n ? b64[v >> 6 & 63] : '=';
		*w++ = i + 2 < n ? b64[v & 63] : '=';
	}
	*w = 0;
	return r;
}

EXPORT char *
container_base64_encode_string(const char *s)
{
	return s ? container_base64_encode(s, strlen(s)) : NULL;
}

/* the decoded bytes, always NUL terminated; *length without the NUL */
EXPORT void *
container_base64_decode(const char *s, size_t *length)
{
	size_t n, i, out = 0;
	unsigned char *r;
	uint32_t v = 0;
	int bits = 0;

	if (s == NULL || (n = strlen(s)) == 0 || n % 4 != 0 || (r = malloc(n / 4 * 3 + 1)) == NULL) return NULL;
	for (i = 0; i < n && s[i] != '='; i++) {
		const char *c = strchr(b64, s[i]);

		if (c == NULL) goto bad;
		v = v << 6 | (uint32_t)(c - b64);
		if ((bits += 6) >= 8) r[out++] = (unsigned char)(v >> (bits -= 8));
	}
	for (; i < n; i++)
		if (s[i] != '=' || i + 2 < n) goto bad;
	r[out] = 0;
	if (length) *length = out;
	return r;
bad:
	free(r);
	return NULL;
}

EXPORT char *container_base64_decode_string(const char *s) { return container_base64_decode(s, NULL); }

/* ------------------------------------------------------------------ serialised references */

EXPORT char *
container_serialize_copy_serialized_reference(cm_object *o, size_t *length)
{
	const char *persona;
	char *id64, *upc64, *persona64 = NULL, *r = NULL, uuid[37];

	if (o == NULL) return NULL;
	persona = container_object_get_persona_unique_string(o);
	id64 = container_base64_encode_string(container_object_get_identifier(o));
	upc64 = container_base64_encode_string(container_object_get_unique_path_component(o));
	if (persona) persona64 = container_base64_encode(persona, strlen(persona));
	uuid_unparse(container_object_get_uuid(o), uuid);
	asprintf(&r, "CmCo:1:%llu:%u:%s:%s:%s:%s:%s", (unsigned long long)container_object_get_class(o), container_object_get_uid(o), uuid,
	    container_object_is_transient(o) ? "T" : "", id64, upc64, persona64 ? persona64 : "");
	if (length && r) *length = strlen(r) + 1;
	free(id64);
	free(upc64);
	free(persona64);
	return r;
}

static bool
number(const char *s, uint64_t *v)
{
	*v = 0;
	for (; *s; s++) {
		if (*s < '0' || *s > '9' || *v > (UINT64_MAX - 9) / 10) return false;
		*v = *v * 10 + (uint64_t)(*s - '0');
	}
	return true;
}

EXPORT cm_object *
container_serialize_copy_deserialized_reference(const char *s, size_t length, cm_error **error)
{
	uint64_t why = 133, version, cls = 0, uid = 0, n = 0;
	char *copy = NULL, *field[9] = { 0 }, *p, *id = NULL, *upc = NULL, *persona = NULL;
	unsigned char uuid[16];
	cm_object *o = NULL;
	bool transient = false;

	if (s == NULL) return NULL;
	if (strnlen(s, length) < 5) goto out;
	why = 134;
	if (strncmp("CmCo", s, 4) != 0) goto out;
	if ((copy = strndup(s, length)) == NULL) goto out;
	/* split at ':'; a NUL before the last byte is an error */
	field[n++] = copy;
	for (p = copy; p < copy + length - 1; p++) {
		if (*p == ':') {
			*p = 0;
			if (n < 9) field[n++] = p + 1;
		} else if (*p == 0) { why = 142; goto out; }
	}
	why = 135;
	if (n < 2 || !number(field[1], &version) || version != 1) goto out;
	why = 141;
	if (n < 8) goto out;
	why = 20;
	if (!number(field[2], &cls) || !CM_CLASS_OK(cls)) goto out;
	why = 136;
	if (!number(field[3], &uid) || uid > 0x7ffffffe) goto out;
	why = 137;
	if (strlen(field[4]) != 36 || uuid_parse(field[4], uuid) != 0) goto out;
	transient = strchr(field[5], 'T') != NULL;
	why = 138;
	if ((id = container_base64_decode_string(field[6])) == NULL) goto out;
	why = 139;
	if ((upc = container_base64_decode_string(field[7])) == NULL) goto out;
	why = 76;
	if (n > 8 && *field[8] && (persona = container_base64_decode_string(field[8])) == NULL) goto out;
	why = CM_OK;
	o = container_object_create(uuid, id, cls, (uint32_t)uid, NULL, upc, persona, NULL, NULL, false, transient, NULL, NULL, &why);
out:
	free(copy);
	free(id);
	free(upc);
	free(persona);
	if (o == NULL && error && why != CM_OK) *error = container_error_create_with_message(5, why, NULL, 0, NULL);
	return o;
}

/* ------------------------------------------------------------------ SROM */

struct srom {
	uint32_t magic;
	uint8_t version, owned, hashed, width;
	uint32_t count;
	uint16_t seed, pad;
	uint64_t size;
};

static unsigned
fls64(uint64_t v)
{
	return v ? 64 - (unsigned)__builtin_clzll(v) : 0;
}

/* `width` bits at bit position index*width of an array of 64-bit words, the first field in the most significant bits */
static uint64_t
bits_get(const uint64_t *v, uint64_t index, unsigned width)
{
	uint64_t bit = index * width, w = bit / 64, r;
	unsigned at = bit % 64;

	if (width == 0) return 0;
	r = v[w] << at;
	if (at + width > 64) r |= v[w + 1] >> (64 - at);
	return r >> (64 - width);
}

static void
bits_set(uint64_t *v, uint64_t index, unsigned width, uint64_t value)
{
	uint64_t bit = index * width, w = bit / 64;
	unsigned at = bit % 64, i;

	for (i = 0; i < width; i++) {
		uint64_t b = value >> (width - 1 - i) & 1, p = at + i;

		v[w + p / 64] |= b << (63 - p % 64);
	}
}

EXPORT size_t container_string_rom_count(const struct srom *r) { return r ? r->count : 0; }

/* the strings without a perfect hash (the form the daemon and this library write) */
EXPORT struct srom *
container_string_rom_create(const char *const *strings, uint32_t count, bool hashed)
{
	size_t total = 0, offset = 0, last = 0, vector;
	unsigned width;
	struct srom *r;
	uint32_t i;
	char *text;

	(void)hashed;
	if (count == UINT32_MAX || (strings == NULL && count != 0)) return NULL;
	for (i = 0; i < count; i++) {
		if (strings[i] == NULL) return NULL;
		last = total;
		total += strlen(strings[i]) + 1;
	}
	width = fls64(last);
	vector = ((size_t)width * count + 63) / 64 * 8;
	if ((r = calloc(1, sizeof(*r) + vector + total)) == NULL) return NULL;
	r->magic = 0x4d4f5253;
	r->version = 1;
	r->width = (uint8_t)width;
	r->count = count;
	r->size = sizeof(*r) + vector + total;
	text = (char *)(r + 1) + vector;
	for (i = 0; i < count; i++) {
		size_t n = strlen(strings[i]) + 1;

		bits_set((uint64_t *)(r + 1), i, width, offset);
		memcpy(text + offset, strings[i], n);
		offset += n;
	}
	return r;
}

EXPORT const char *
container_string_rom_string_at_index(const struct srom *r, uint64_t index)
{
	const char *data;
	size_t skip = 0;

	if (r == NULL || (int64_t)index < 0 || index >= r->count || r->width > 64) return NULL;
	data = (const char *)(r + 1);
	if (r->hashed) {
		/* the perfect hash sits first; its size is at +0x28, its key count at +8, "minimal" is bit 0 of +6 */
		const unsigned char *h = (const unsigned char *)data;
		uint64_t hsize, k;

		memcpy(&hsize, h + 0x28, 8);
		k = *(const uint32_t *)(h + 8);
		if (!(h[6] & 1)) {
			k += (k + 3) / 4;
			k = (k + 2) / 3 * 3;
		}
		skip = ((hsize + 7) & ~(size_t)7) + ((k * fls64((uint64_t)r->count - 1) + 63) / 8 & ~(size_t)7);
	}
	return data + skip + ((size_t)r->width * r->count + 63) / 64 * 8 + bits_get((const uint64_t *)(data + skip), index, r->width);
}

EXPORT int64_t
container_string_rom_index_of(const struct srom *r, const char *s)
{
	if (r == NULL || s == NULL) return -1;
	for (uint32_t i = 0; i < r->count; i++) {
		const char *t = container_string_rom_string_at_index(r, i);

		if (t && strcmp(s, t) == 0) return i;
	}
	return -1;
}

static void *
external_copy(const void *p, size_t n, bool no_copy)
{
	unsigned char *c;

	if (no_copy) return (void *)p;
	if (p == NULL || n < 8 || (c = malloc(n)) == NULL) return NULL;
	memcpy(c, p, n);
	c[5] = 0;
	return c;
}

EXPORT void *container_string_rom_create_from_external_bytes(const void *p, size_t n, bool no_copy) { return external_copy(p, n, no_copy); }

EXPORT size_t
container_string_rom_copyout_external_bytes(const struct srom *r, void *buffer, size_t size)
{
	if (r == NULL) return 0;
	if (buffer != NULL && r->size <= size) {
		memcpy(buffer, r, r->size);
		((unsigned char *)buffer)[5] = 1;
	}
	return r->size;
}

EXPORT void container_string_rom_destroy(struct srom *r) { if (r && !r->owned) free(r); }

/* ------------------------------------------------------------------ CSet */

struct cset_entry {
	unsigned char uuid[16];
	uint32_t info, uid;
};
struct cset {
	uint32_t magic;
	uint8_t version, owned;
	uint16_t pad;
	uint32_t count, generation;
	uint64_t size;
	struct cset_entry e[];
};

#define STRINGS_PER 6

/* the set of `count` objects (duplicates by UUID once); allocate, if given, provides the memory */
EXPORT struct cset *
container_frozenset_create(uint32_t generation, cm_object **objects, uint32_t count, bool with_path, bool with_uma, bool with_creator,
    void *(^allocate)(size_t))
{
	const char **strings;
	struct cset_entry *entries;
	struct cset *set = NULL;
	struct srom *rom;
	uint32_t i, j, n = 0;
	size_t size;

	if (objects == NULL) return NULL;
	strings = calloc(count ? count : 1, STRINGS_PER * sizeof(*strings));
	entries = calloc(count ? count : 1, sizeof(*entries));
	if (strings == NULL || entries == NULL) goto out;
	for (i = 0; i < count; i++) {
		cm_object *o = objects[i];
		const char *s[STRINGS_PER];
		struct cset_entry *e = &entries[n];

		if (o == NULL) continue;
		for (j = 0; j < n; j++)
			if (uuid_compare(entries[j].uuid, container_object_get_uuid(o)) == 0) break;
		if (j < n) continue;
		uuid_copy(e->uuid, container_object_get_uuid(o));
		s[0] = container_object_get_identifier(o);
		s[1] = container_object_get_persona_unique_string(o);
		s[2] = container_object_get_unique_path_component(o);
		s[3] = with_path ? container_object_get_path(o) : NULL;
		s[4] = with_uma ? container_object_get_user_managed_assets_relative_path(o) : NULL;
		s[5] = with_creator ? container_object_get_creator_codesign_identifier(o) : NULL;
		e->info = (uint32_t)(container_object_get_class(o) & 0x3f) | (uint32_t)container_object_is_transient(o) << 6
		    | (uint32_t)container_object_is_new(o) << 7;
		e->uid = container_object_get_uid(o);
		for (j = 0; j < STRINGS_PER; j++) {
			if (s[j] == NULL) e->info |= 0x100u << j;
			strings[n * STRINGS_PER + j] = s[j] ? s[j] : "";
		}
		n++;
	}
	if ((rom = container_string_rom_create(strings, n * STRINGS_PER, false)) == NULL) goto out;
	size = sizeof(*set) + n * sizeof(*entries) + rom->size;
	if ((set = allocate ? allocate(size) : malloc(size)) != NULL) {
		memset(set, 0, sizeof(*set));
		set->magic = 0x74655343;
		set->version = 1;
		set->owned = allocate != NULL;
		set->count = n;
		set->generation = generation;
		set->size = size;
		memcpy(set->e, entries, n * sizeof(*entries));
		memcpy(set->e + n, rom, rom->size);
		((struct srom *)(set->e + n))->owned = 1;
	}
	free(rom);
out:
	free(strings);
	free(entries);
	return set;
}

EXPORT void container_frozenset_destroy(struct cset *s) { if (s && !s->owned) free(s); }
EXPORT void *container_frozenset_create_from_external_bytes(const void *p, size_t n, bool no_copy) { return external_copy(p, n, no_copy); }

EXPORT size_t
container_frozenset_copyout_external_bytes(const struct cset *s, void *buffer, size_t size)
{
	if (s == NULL) return 0;
	if (buffer != NULL && s->size <= size) {
		memcpy(buffer, s, s->size);
		((unsigned char *)buffer)[5] = 1;
	}
	return s->size;
}

EXPORT uint32_t container_frozenset_get_count(const struct cset *s) { return s ? s->count : 0; }
EXPORT uint32_t container_frozenset_get_generation(const struct cset *s) { return s ? s->generation : 0; }

static const struct cset_entry *
entry(const void *p, uint32_t i)
{
	const struct cset *s = p;

	return s && i < s->count ? &s->e[i] : NULL;
}

EXPORT const char *
container_frozenset_get_stored_string(const struct cset *s, uint32_t i, uint32_t field)
{
	const struct cset_entry *e = entry(s, i);

	if (e == NULL || field >= STRINGS_PER || e->info & 0x100u << field) return NULL;
	return container_string_rom_string_at_index((const struct srom *)(s->e + s->count), (uint64_t)i * STRINGS_PER + field);
}

#define FIELD(name, n)												\
EXPORT const char *												\
container_frozenset_get_##name##_of_container_at_index(const void *s, uint32_t i)				\
{														\
	return container_frozenset_get_stored_string(s, i, n);							\
}
FIELD(identifier, 0)
FIELD(persona_unique_string, 1)
FIELD(unique_path_component, 2)
FIELD(path, 3)
FIELD(uma_relative_path, 4)
FIELD(creator, 5)

EXPORT const void *
container_frozenset_get_uuid_of_container_at_index(const void *s, uint32_t i)
{
	const struct cset_entry *e = entry(s, i);

	return e ? e->uuid : NULL;
}

EXPORT uint64_t
container_frozenset_get_container_class_of_container_at_index(const void *s, uint32_t i)
{
	const struct cset_entry *e = entry(s, i);

	return e ? e->info & 0x3f : 0;
}

EXPORT uint32_t
container_frozenset_get_uid_of_container_at_index(const void *s, uint32_t i)
{
	const struct cset_entry *e = entry(s, i);

	return e ? e->uid : 0;
}

EXPORT bool
container_frozenset_get_is_new_of_container_at_index(const void *s, uint32_t i)
{
	const struct cset_entry *e = entry(s, i);

	return e && e->info & 0x80;
}

EXPORT bool
container_frozenset_get_is_transient_of_container_at_index(const void *s, uint32_t i)
{
	const struct cset_entry *e = entry(s, i);

	return e && e->info & 0x40;
}
