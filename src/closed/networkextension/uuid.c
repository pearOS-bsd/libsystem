/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Which executables (their Mach-O UUIDs) belong to which signing identifier: nehelper keeps the answers in
 * /Library/Preferences/com.apple.networkextension.uuidcache.plist, which is read here; what is not in it is asked
 * from nehelper.  Also the signing identifier of a process, and what tells one boot from another.
 */
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <errno.h>
#include <fcntl.h>
#include <notify.h>
#include <os/lock.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include "ne.h"

#define CACHE_PATH	"/Library/Preferences/com.apple.networkextension.uuidcache.plist"
#define CACHE_CHANGED	"com.apple.networkextension.uuidcache"
#define CS_OPS_CDHASH	5
#define CS_OPS_IDENTITY	11

extern int sandbox_check(pid_t, const char *, int, ...);
extern int csops(pid_t, unsigned int, void *, size_t);
extern int csops_audittoken(pid_t, unsigned int, void *, size_t, void *);

/* whether the last lookup read the file, and whether it was answered from it */
bool g_ne_read_uuid_cache, g_ne_uuid_cache_hit;

static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
static xpc_object_t cache;

char *
ne_session_copy_os_version_string(void)
{
	size_t size = 0;

	if (sysctlbyname("kern.osversion", NULL, &size, NULL, 0) != 0 || size == 0)
		return NULL;
	char *s = calloc(1, size);
	if (s != NULL && sysctlbyname("kern.osversion", s, &size, NULL, 0) != 0) {
		free(s);
		return NULL;
	}
	return s;
}

bool
ne_session_get_boot_session_uuid(uuid_t out)
{
	char s[37] = { 0 };
	size_t size = sizeof(s);

	return out != NULL && sysctlbyname("kern.bootsessionuuid", s, &size, NULL, 0) == 0 && uuid_parse(s, out) == 0;
}

/* a cache written by another system version or in another boot says nothing */
static bool
current(xpc_object_t d)
{
	static dispatch_once_t once;
	static char *version;
	static uuid_t boot;

	dispatch_once(&once, ^{
		version = ne_session_copy_os_version_string();
		if (!ne_session_get_boot_session_uuid(boot))
			uuid_clear(boot);
	});
	const char *v = xpc_dictionary_get_string(d, "os-version");
	if (v != NULL && version != NULL && strcmp(v, version) != 0)
		return false;
	size_t n = 0;
	const void *b = xpc_dictionary_get_data(d, "boot-uuid", &n);
	return n != 16 || uuid_is_null(boot) || uuid_compare(b, boot) == 0;
}

static void
read_cache(void)
{
	struct stat st;
	int fd = open(CACHE_PATH, O_RDONLY);

	if (fd < 0)
		return;
	if (fstat(fd, &st) == 0 && st.st_size > 0 && st.st_size <= 0x20000) {
		void *p = malloc(st.st_size);
		if (p != NULL && pread(fd, p, st.st_size, 0) == st.st_size) {
			xpc_object_t d = xpc_create_from_plist(p, st.st_size);
			if (d != NULL && xpc_get_type(d) == XPC_TYPE_DICTIONARY && current(d)) {
				if (cache != NULL)
					xpc_release(cache);
				cache = d;
			} else if (d != NULL)
				xpc_release(d);
		}
		free(p);
	}
	close(fd);
}

/* the cache, retained; read again after its notification */
xpc_object_t
ne_copy_uuid_cache_locked(void)
{
	static struct ne_notify changed = NE_NOTIFY;
	static uint64_t generation;

	g_ne_read_uuid_cache = false;
	if (sandbox_check(getpid(), "file-read-data", 1, CACHE_PATH) != 0 ||
	    sandbox_check(getpid(), "file-read-metadata", 1, CACHE_PATH) != 0)
		return NULL;
	uint64_t now = ne_notify_state(&changed, CACHE_CHANGED);
	if (now != generation) {
		generation = now;
		if (cache != NULL) {
			xpc_release(cache);
			cache = NULL;
		}
	}
	if (cache == NULL) {
		g_ne_read_uuid_cache = true;
		read_cache();
	}
	if (cache != NULL)
		xpc_retain(cache);
	return cache;
}

xpc_object_t
ne_copy_uuid_cache(void)
{
	os_unfair_lock_lock(&lock);
	xpc_object_t d = ne_copy_uuid_cache_locked();
	os_unfair_lock_unlock(&lock);
	return d;
}

void
ne_force_reset_uuid_cache(void)
{
	os_unfair_lock_lock(&lock);
	if (cache != NULL) {
		xpc_release(cache);
		cache = NULL;
	}
	os_unfair_lock_unlock(&lock);
}

/* a UUID object from the data of the property list, or NULL */
static xpc_object_t
uuid_of(xpc_object_t v)
{
	if (v == NULL || xpc_get_type(v) != XPC_TYPE_DATA || xpc_data_get_length(v) != sizeof(uuid_t))
		return NULL;
	return xpc_uuid_create(xpc_data_get_bytes_ptr(v));
}

static xpc_object_t
subdictionary(xpc_object_t d, const char *key)
{
	xpc_object_t s = xpc_dictionary_get_dictionary(d, key);
	return s != NULL && xpc_get_type(s) == XPC_TYPE_DICTIONARY ? s : NULL;
}

/* the UUIDs made up for a program that has none of its own */
static xpc_object_t
synthesized(const char *identifier, xpc_object_t d)
{
	xpc_object_t map = subdictionary(d, "synthesized-uuid-mappings");
	xpc_object_t u = map != NULL ? uuid_of(xpc_dictionary_get_value(map, identifier)) : NULL;

	if (u == NULL)
		return NULL;
	xpc_object_t a = xpc_array_create(NULL, 0);
	xpc_array_append_value(a, u);
	xpc_release(u);
	g_ne_uuid_cache_hit = true;
	return a;
}

xpc_object_t
ne_copy_cached_uuids_for_bundle_identifier(const char *identifier, bool synthesize)
{
	xpc_object_t result = NULL;

	os_unfair_lock_lock(&lock);
	g_ne_read_uuid_cache = false;
	g_ne_uuid_cache_hit = false;
	xpc_object_t d = ne_copy_uuid_cache_locked();
	if (d != NULL) {
		xpc_object_t map = subdictionary(d, "uuid-mappings");
		xpc_object_t list = map != NULL ? xpc_dictionary_get_value(map, identifier) : NULL;
		bool array = list != NULL && xpc_get_type(list) == XPC_TYPE_ARRAY;
		if (synthesize && (list == NULL || (array && xpc_array_get_count(list) == 0)))
			result = synthesized(identifier, d);
		else if (array && xpc_array_get_count(list) != 0) {
			xpc_object_t found = xpc_array_create(NULL, 0);
			xpc_array_apply(list, ^bool(size_t i, xpc_object_t v) {
				xpc_object_t u = uuid_of(v);
				if (u != NULL) {
					xpc_array_append_value(found, u);
					xpc_release(u);
				}
				return true;
			});
			result = found;
			g_ne_uuid_cache_hit = true;
		}
		xpc_release(d);
	}
	os_unfair_lock_unlock(&lock);
	return result;
}

static bool
is_uuid(xpc_object_t v, const unsigned char *uuid)
{
	return v != NULL && xpc_get_type(v) == XPC_TYPE_DATA && xpc_data_get_length(v) == sizeof(uuid_t) &&
	    memcmp(xpc_data_get_bytes_ptr(v), uuid, sizeof(uuid_t)) == 0;
}

/* the shortest identifier that lists the UUID, as a string object */
xpc_object_t
ne_copy_cached_bundle_identifier_for_uuid(const uuid_t uuid)
{
	__block const char *best = NULL;
	xpc_object_t result = NULL;

	os_unfair_lock_lock(&lock);
	g_ne_read_uuid_cache = false;
	g_ne_uuid_cache_hit = false;
	xpc_object_t d = ne_copy_uuid_cache_locked();
	if (d != NULL) {
		xpc_object_t map = subdictionary(d, "uuid-mappings");
		if (map != NULL)
			xpc_dictionary_apply(map, ^bool(const char *identifier, xpc_object_t list) {
				if (xpc_get_type(list) != XPC_TYPE_ARRAY)
					return true;
				for (size_t i = 0; i < xpc_array_get_count(list); i++)
					if (is_uuid(xpc_array_get_value(list, i), uuid)) {
						if (best == NULL || strlen(best) > strlen(identifier))
							best = identifier;
						break;
					}
				return true;
			});
		if (best == NULL && (map = subdictionary(d, "synthesized-uuid-mappings")) != NULL)
			xpc_dictionary_apply(map, ^bool(const char *identifier, xpc_object_t v) {
				if (!is_uuid(v, uuid))
					return true;
				best = identifier;
				return false;
			});
		if (best != NULL) {
			result = xpc_string_create(best);
		}
		xpc_release(d);
	}
	os_unfair_lock_unlock(&lock);
	return result;
}

xpc_object_t
NEHelperCacheCopySigningIdentifierMapping(const uuid_t uuid)
{
	return uuid == NULL ? NULL : ne_copy_cached_bundle_identifier_for_uuid(uuid);
}

/* from the cache, or else from nehelper */
xpc_object_t
NEHelperCacheCopyAppUUIDMappingForUIDExtended(uid_t user, const char *identifier, const char *path, bool synthesize)
{
	xpc_object_t result = NULL;

	if (identifier == NULL)
		return NULL;
	if (path == NULL) {
		result = ne_copy_cached_uuids_for_bundle_identifier(identifier, synthesize);
		if (result != NULL) {
			if (xpc_array_get_count(result) != 0)
				return result;
			xpc_release(result);	/* known to have none */
			return NULL;
		}
	}
	xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(r, "delegate-class-id", 1);
	xpc_dictionary_set_uint64(r, "cache-command", 3);
	xpc_dictionary_set_string(r, "cache-signing-identifier", identifier);
	if (path != NULL)
		xpc_dictionary_set_string(r, "cache-executable-path", path);
	if (synthesize)
		xpc_dictionary_set_bool(r, "cache-allow-synthesis", true);
	if (user != 0)
		xpc_dictionary_set_int64(r, "cache-user-uid", (int)user);
	xpc_object_t reply = NEHelperCopyResponse(r);
	if (reply != NULL) {
		if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
			xpc_object_t data = xpc_dictionary_get_value(reply, "result-data");
			if (data != NULL && xpc_get_type(data) == XPC_TYPE_DICTIONARY) {
				xpc_object_t list = xpc_dictionary_get_value(data, "cache-app-uuid");
				if (list != NULL && xpc_get_type(list) == XPC_TYPE_ARRAY)
					result = xpc_copy(list);
			}
		}
		xpc_release(reply);
	}
	xpc_release(r);
	return result;
}

xpc_object_t
NEHelperCacheCopyAppUUIDMappingExtended(const char *identifier, const char *path, bool synthesize)
{
	return NEHelperCacheCopyAppUUIDMappingForUIDExtended(0, identifier, path, synthesize);
}

xpc_object_t
NEHelperCacheCopyAppUUIDMapping(const char *identifier, const char *path)
{
	return NEHelperCacheCopyAppUUIDMappingForUIDExtended(0, identifier, path, false);
}

/* ---- the signature of a process ---- */

/* the identity blob: eight bytes of header, the length in its second word, then the string */
xpc_object_t
ne_copy_signing_identifier_for_pid_with_audit_token(pid_t pid, void *token)
{
	size_t size = 0x400;
	uint8_t *blob = calloc(1, size);
	xpc_object_t result = NULL;

	while (blob != NULL) {
		int r = token == NULL ? csops(pid, CS_OPS_IDENTITY, blob, size - 1) :
		    csops_audittoken(pid, CS_OPS_IDENTITY, blob, size - 1, token);
		uint32_t length;
		memcpy(&length, blob + 4, 4);
		length = __builtin_bswap32(length);
		if (r == 0) {
			if (length >= 8 && length < size)
				result = xpc_string_create((char *)blob + 8);
			break;
		}
		if (errno != ERANGE || length <= 6 || length > 0x100000 || length + 1 <= size)
			break;
		size = length + 1;
		free(blob);
		blob = calloc(1, size);
	}
	free(blob);
	return result;
}

xpc_object_t
ne_copy_signing_identifier_for_pid(pid_t pid)
{
	return ne_copy_signing_identifier_for_pid_with_audit_token(pid, NULL);
}

xpc_object_t
ne_copy_signature_info_for_pid(pid_t pid)
{
	uint8_t hash[20];
	xpc_object_t identifier = ne_copy_signing_identifier_for_pid_with_audit_token(pid, NULL), unique = NULL, d;

	if (csops(pid, CS_OPS_CDHASH, hash, sizeof(hash)) == 0)
		unique = xpc_data_create(hash, sizeof(hash));
	if (identifier == NULL && unique == NULL)
		return NULL;
	d = xpc_dictionary_create(NULL, NULL, 0);
	if (unique != NULL) {
		xpc_dictionary_set_value(d, "SourceAppUniqueIdentifier", unique);
		xpc_release(unique);
	}
	if (identifier != NULL) {
		xpc_dictionary_set_value(d, "SourceAppSigningIdentifier", identifier);
		xpc_release(identifier);
	}
	return d;
}
