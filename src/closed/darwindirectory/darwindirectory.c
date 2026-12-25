/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_darwindirectory: the reader of the Darwin Directory record stores, written from the library of macOS 26.7.2.
 *
 * A record store is one xpc serialisation (xpc_make_serialization) of a dictionary:
 *   ddrsKeyBootUUID                     uuid; all zero, or the boot session it belongs to
 *   ddrsKey{User,Group}RecordList       array of record dictionaries
 *   ddrsKey{User,Group}{ID,Name,UUID}Map  dictionary: decimal id, name or UUID text -> int64 index into the list
 * A record has ID (uint64), name, UUID, isMutable; a user also primaryGroupID, fullName, homeDirectory, shell; a group
 * memberNames (array of strings).  The file is mapped and walked in place with xpc_traverse_serialized_data.
 */
#include <Block.h>
#include <fcntl.h>
#include <os/lock.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include "pear_closed.h"

#define LOCAL_STORE	"/private/var/db/DarwinDirectory/local/recordStore.data"
#define SYSTEM_STORE	"/System/Library/DarwinDirectory/system/recordStore.data"
#define UPDATE_NOTIFICATION	"com.apple.darwindirectory.local"
#define EXPORT		__attribute__((visibility("default")))

extern void xpc_traverse_serialized_data(const void *, size_t, void *);
extern int64_t xpc_int64_get_value(xpc_object_t);
extern uint64_t xpc_uint64_get_value(xpc_object_t);
extern bool xpc_bool_get_value(xpc_object_t);
extern const uint8_t *xpc_uuid_get_bytes(xpc_object_t);
extern xpc_object_t xpc_array_get_value(xpc_object_t, size_t);
extern const struct _xpc_type_s _xpc_type_array, _xpc_type_string, _xpc_type_uint64, _xpc_type_int64, _xpc_type_uuid,
    _xpc_type_bool;
extern int notify_register_check(const char *, int *);
extern int notify_check(int, int *);
extern int sysctlbyname(const char *, void *, size_t *, void *, size_t);

/* events of xpc_traverse_serialized_data and the answers to them */
enum { XT_ARRAY_ELEMENT = 4, XT_DICTIONARY_KEY = 5, XT_SIMPLE = 6, XT_OBJECT = 7 };
enum { XT_GO_ON = 0, XT_SKIP = 1, XT_MAKE_OBJECT = 2, XT_STOP = 3 };
struct xt_element { const void *index_or_key; xpc_type_t type; };
struct xt_simple { xpc_type_t type; uint64_t length; uint64_t value; };

/* the types of records, the filter and the record handed to the caller's block */
enum { DD_USER = 0, DD_GROUP = 1 };
enum { DD_BY_ID = 0, DD_BY_NAME = 1, DD_BY_UUID = 2 };

struct dd_filter {
	int type;
	union { uint32_t id; const char *name; uuid_t uuid; } value __attribute__((aligned(8)));
};

struct dd_record {
	uint8_t type;
	uint32_t id;
	const char *name;
	uuid_t uuid;
	bool is_mutable;
	uint16_t generation;
	union {
		struct { uint32_t primary_gid; const char *full_name, *home, *shell; } user;
		struct { const char **member_names; } group;		/* NULL terminated */
	};
};

typedef void (^dd_block_t)(const struct dd_record *, bool *stop);

static struct store {
	const void *data;
	size_t size;
	int token;
	uint16_t generation;
	os_unfair_lock lock;
} store = { NULL, 0, -1, 0, OS_UNFAIR_LOCK_INIT };

static void
require(bool ok)
{
	if (!ok) abort();	/* Apple's library stops the process here too */
}

static void
unload(void)
{
	require(munmap((void *)store.data, store.size) == 0);
	store.data = NULL;
	store.size = 0;
}

static bool
load(const char *path)
{
	int fd = open(path, O_RDONLY);
	if (fd == -1) return false;
	struct stat st;
	void *map = MAP_FAILED;
	if (fstat(fd, &st) == 0) map = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (map == MAP_FAILED) return false;
	store.data = map;
	store.size = st.st_size;

	__block struct { uuid_t uuid; } boot;
	__block bool found = false;
	xpc_traverse_serialized_data(store.data, store.size, ^int (int event, void *arg) {
		if (event == XT_DICTIONARY_KEY)
			return strncmp(((struct xt_element *)arg)->index_or_key, "ddrsKeyBootUUID", 15) ? XT_SKIP : XT_GO_ON;
		if (event != XT_SIMPLE) return XT_GO_ON;
		struct xt_simple *v = arg;
		require(v->type == &_xpc_type_uuid && v->length == sizeof(uuid_t));
		uuid_copy(boot.uuid, (const uint8_t *)(uintptr_t)v->value);
		found = true;
		return XT_STOP;
	});
	require(found);
	if (!uuid_is_null(boot.uuid)) {
		char text[37] = "";
		size_t size = sizeof(text);
		uuid_t session;
		if (sysctlbyname("kern.bootsessionuuid", text, &size, NULL, 0) != 0 || uuid_parse(text, session) != 0 ||
		    uuid_compare(boot.uuid, session) != 0) {
			unload();
			return false;
		}
	}
	return true;
}

/* the local store when there is one, otherwise the system's; reloaded when the notification says so */
static void
update(void)
{
	if (store.token == -1) notify_register_check(UPDATE_NOTIFICATION, &store.token);
	int changed = 0;
	if (!(store.token != -1 && notify_check(store.token, &changed) == 0 && changed == 1) && store.data != NULL) return;

	bool had = store.data != NULL;
	if (had) unload();
	if (load(LOCAL_STORE)) {
		store.generation++;
		return;
	}
	require(!had);
	require(load(SYSTEM_STORE));
}

/* index of the record that the filter names, -1 when the map does not have it */
static int64_t
find_index(const char *map, const char *key)
{
	__block bool in_map = false;
	__block int64_t index = -1;
	size_t map_length = strlen(map);
	xpc_traverse_serialized_data(store.data, store.size, ^int (int event, void *arg) {
		if (event == XT_DICTIONARY_KEY) {
			const char *k = ((struct xt_element *)arg)->index_or_key;
			if (in_map) return strcmp(k, key) ? XT_SKIP : XT_GO_ON;
			if (strncmp(k, map, map_length)) return XT_SKIP;
			in_map = true;
			return XT_GO_ON;
		}
		if (event != XT_SIMPLE) return XT_GO_ON;
		struct xt_simple *v = arg;
		if (v->type == &_xpc_type_int64) index = (int64_t)v->value;
		return XT_STOP;
	});
	require(in_map);
	return index;
}

static xpc_object_t
field(xpc_object_t record, const char *key, const struct _xpc_type_s *type)
{
	xpc_object_t value = xpc_dictionary_get_value(record, key);
	require(value != NULL && xpc_get_type(value) == type);
	return value;
}

#define STRING(record, key)	xpc_string_get_string_ptr(field(record, key, &_xpc_type_string))

static bool
give_record(xpc_object_t object, int type, dd_block_t block)
{
	require(object != NULL && xpc_get_type(object) == &_xpc_type_dictionary);
	struct dd_record r;
	const char *few[32];
	memset(&r, 0, sizeof(r));
	r.type = type;
	r.id = (uint32_t)xpc_uint64_get_value(field(object, "ID", &_xpc_type_uint64));
	r.name = STRING(object, "name");
	uuid_copy(r.uuid, xpc_uuid_get_bytes(field(object, "UUID", &_xpc_type_uuid)));
	r.is_mutable = xpc_bool_get_value(field(object, "isMutable", &_xpc_type_bool));
	if (type == DD_USER) {
		r.user.primary_gid = (uint32_t)xpc_uint64_get_value(field(object, "primaryGroupID", &_xpc_type_uint64));
		r.user.full_name = STRING(object, "fullName");
		r.user.home = STRING(object, "homeDirectory");
		r.user.shell = STRING(object, "shell");
	} else {
		xpc_object_t names = field(object, "memberNames", &_xpc_type_array);
		size_t count = xpc_array_get_count(names);
		r.group.member_names = few;
		if (count >= 32) require((r.group.member_names = calloc(count + 1, sizeof(char *))) != NULL);
		for (size_t i = 0; i < count; i++) {
			xpc_object_t name = xpc_array_get_value(names, i);
			require(xpc_get_type(name) == &_xpc_type_string);
			r.group.member_names[i] = xpc_string_get_string_ptr(name);
		}
		r.group.member_names[count] = NULL;
	}
	r.generation = store.generation;
	bool stop = false;
	block(&r, &stop);
	if (type == DD_GROUP && r.group.member_names != few) free(r.group.member_names);
	return stop;
}

static void
apply(int type, const struct dd_filter *filter, dd_block_t block)
{
	os_unfair_lock_lock(&store.lock);
	update();
	require(type == DD_USER || type == DD_GROUP);
	bool group = type == DD_GROUP;
	const char *list = group ? "ddrsKeyGroupRecordList" : "ddrsKeyUserRecordList";
	int64_t wanted = -1;
	if (filter != NULL) {
		char text[37];
		const char *key = text, *map = NULL;
		switch (filter->type) {
		case DD_BY_ID:
			map = group ? "ddrsKeyGroupIDMap" : "ddrsKeyUserIDMap";
			snprintf(text, 11, "%u", filter->value.id);
			break;
		case DD_BY_NAME:
			map = group ? "ddrsKeyGroupNameMap" : "ddrsKeyUserNameMap";
			key = filter->value.name;
			break;
		case DD_BY_UUID:
			map = group ? "ddrsKeyGroupUUIDMap" : "ddrsKeyUserUUIDMap";
			uuid_unparse(filter->value.uuid, text);
			break;
		default:
			require(false);
		}
		wanted = find_index(map, key);
		if (wanted == -1) goto out;
	}
	size_t list_length = strlen(list);
	xpc_traverse_serialized_data(store.data, store.size, ^int (int event, void *arg) {
		switch (event) {
		case XT_DICTIONARY_KEY:
			return strncmp(((struct xt_element *)arg)->index_or_key, list, list_length) ? XT_SKIP : XT_GO_ON;
		case XT_ARRAY_ELEMENT:
			if (filter == NULL) return XT_MAKE_OBJECT;
			return (uint64_t)(uintptr_t)((struct xt_element *)arg)->index_or_key == (uint64_t)wanted ?
			    XT_MAKE_OBJECT : XT_SKIP;
		case XT_OBJECT:
			return give_record(arg, type, block) ? XT_STOP : XT_GO_ON;
		default:
			return XT_GO_ON;
		}
	});
out:
	os_unfair_lock_unlock(&store.lock);
}

EXPORT bool
DarwinDirectoryRecordStoreApply(int type, dd_block_t block)
{
	apply(type, NULL, block);
	return true;
}

EXPORT bool
DarwinDirectoryRecordStoreApplyWithFilter(int type, const struct dd_filter *filter, dd_block_t block)
{
	apply(type, filter, block);
	return true;
}

EXPORT uint16_t
DarwinDirectoryGetGeneration(void)
{
	os_unfair_lock_lock(&store.lock);
	update();
	uint16_t generation = store.generation;
	os_unfair_lock_unlock(&store.lock);
	return generation;
}
