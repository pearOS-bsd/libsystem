/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_featureflags: written from the behaviour of the library of macOS 26.7.2 (x86_64, decompiled).
 * A flag is looked up in the shared table of com.apple.featureflags.shm when the system made one (a sorted
 * list of 64-bit hashes of "domain/feature": the enabled flags); without it the plists are read:
 * {/System/Library/FeatureFlags, .../Unified, /Library/Preferences/FeatureFlags}, then the environment.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <os/lock.h>

typedef void *xpc_object_t;
typedef const struct _xpc_type_s *xpc_type_t;
extern const struct _xpc_type_s _xpc_type_dictionary, _xpc_type_bool, _xpc_type_string;
extern const struct _xpc_bool_s _xpc_bool_true, _xpc_bool_false;
xpc_type_t xpc_get_type(xpc_object_t);
void xpc_release(xpc_object_t);
xpc_object_t xpc_create_from_plist(const void *, size_t);
xpc_object_t xpc_dictionary_create_empty(void);
xpc_object_t xpc_dictionary_get_value(xpc_object_t, const char *);
xpc_object_t xpc_dictionary_get_dictionary(xpc_object_t, const char *);
bool xpc_dictionary_get_bool(xpc_object_t, const char *);
void xpc_dictionary_set_bool(xpc_object_t, const char *, bool);
void xpc_dictionary_set_value(xpc_object_t, const char *, xpc_object_t);
bool xpc_dictionary_apply(xpc_object_t, bool (^)(const char *, xpc_object_t));
bool xpc_bool_get_value(xpc_object_t);
const char *xpc_string_get_string_ptr(xpc_object_t);
bool os_parse_boot_arg_int(const char *, int64_t *);
int shm_open(const char *, int, ...);

#define SEARCH_PATHS { "/System/Library/FeatureFlags", "/System/Library/FeatureFlags/Unified", \
	"/Library/Preferences/FeatureFlags", NULL }
#define OVERRIDES "/System/AppleInternal/Library/FeatureFlags"

/* ---- the shared table ---- */

struct feature_table {
	uint64_t magic;		/* "FEATFLAG" */
	uint64_t unused;
	uint64_t count;
	uint64_t seed;
	uint64_t hashes[];	/* sorted */
};

static const struct feature_table *
feature_table(void)
{
	static const struct feature_table *table;
	static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
	static bool done;

	os_unfair_lock_lock(&lock);
	if (!done) {
		int fd = shm_open("com.apple.featureflags.shm", O_RDONLY);
		struct stat st;
		if (fd >= 0 && fstat(fd, &st) >= 0) {
			void *p = mmap(NULL, st.st_size, PROT_READ, MAP_SHARED, fd, 0);
			if (p != MAP_FAILED) {
				const struct feature_table *t = p;
				if ((uint64_t)st.st_size < 32 || t->magic != 0x47414c4654414546ULL ||
				    (uint64_t)st.st_size < t->count * 8 + 32)
					munmap(p, st.st_size);
				else
					table = t;
			}
		}
		if (fd >= 0)
			close(fd);
		done = true;
	}
	os_unfair_lock_unlock(&lock);
	return table;
}

#define M 0xc6a4a7935bd1e995ULL

struct murmur {
	uint64_t h, word;
	unsigned n;
};

static void
murmur_add(struct murmur *s, const char *p, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		s->word |= (uint64_t)(unsigned char)p[i] << (8 * s->n);
		if (++s->n == 8) {
			uint64_t k = s->word * M;
			k ^= k >> 47;
			s->h = (s->h ^ k * M) * M;
			s->word = 0;
			s->n = 0;
		}
	}
}

/* MurmurHash64A of "domain/feature", looked up in the table. */
static bool
table_lookup(const struct feature_table *t, const char *domain, const char *feature)
{
	size_t dl = strlen(domain), fl = strlen(feature);
	struct murmur s = { .h = (dl + 1 + fl) * M ^ t->seed };

	murmur_add(&s, domain, dl);
	murmur_add(&s, "/", 1);
	murmur_add(&s, feature, fl);
	uint64_t h = s.n != 0 ? (s.h ^ s.word) * M : s.h;
	h = (h ^ h >> 47) * M;
	h ^= h >> 47;

	size_t lo = 0, hi = t->count;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (t->hashes[mid] == h)
			return true;
		if (t->hashes[mid] < h)
			lo = mid + 1;
		else
			hi = mid;
	}
	return false;
}

/* ---- the plists ---- */

static xpc_object_t
load_plist(const char *dir, const char *name)
{
	char path[1024];
	xpc_object_t result = NULL;
	int err = 0;

	if (strlcpy(path, dir, sizeof(path)) >= sizeof(path) || strlcat(path, name, sizeof(path)) >= sizeof(path))
		return NULL;
	int fd = open(path, O_RDONLY | O_CLOEXEC | 0x100 /* O_NOFOLLOW */);
	if (fd < 0)
		return NULL;
	off_t size = lseek(fd, 0, SEEK_END), done = 0;
	char *buf = size < 0 ? NULL : malloc(size);
	if (size < 0)
		err = errno;
	while (buf != NULL && done < size) {
		ssize_t n = pread(fd, buf + done, size - done, done);
		if (n > 0) {
			done += n;
		} else if (n == 0 || errno != EINTR) {
			err = n == 0 ? EIO : errno;
			break;
		}
	}
	if (buf != NULL && done == size)
		result = xpc_create_from_plist(buf, size);
	free(buf);
	close(fd);
	if (err != 0)
		errno = err;
	return result;
}

static bool
is_type(xpc_object_t o, const struct _xpc_type_s *type)
{
	return o != NULL && xpc_get_type(o) == type;
}

static bool
safe_mode(void)
{
	int64_t v = 0;
	return os_parse_boot_arg_int("featureflags_safe_mode", &v) && v == 1;
}

/* False when the entry asks for a disclosure the system does not have. */
static bool
disclosed(xpc_object_t entry, xpc_object_t disclosures)
{
	xpc_object_t req = xpc_dictionary_get_value(entry, "DisclosureRequired");
	return !is_type(req, &_xpc_type_string) || xpc_dictionary_get_bool(disclosures, xpc_string_get_string_ptr(req));
}

/* Global, Profiles and Settings: only "Enabled" overrides. */
static bool
extract(xpc_object_t domain, const char *feature, bool value, xpc_object_t disclosures)
{
	if (!is_type(domain, &_xpc_type_dictionary))
		return value;
	xpc_object_t entry = xpc_dictionary_get_value(domain, feature);
	if (!is_type(entry, &_xpc_type_dictionary) || !disclosed(entry, disclosures))
		return value;
	xpc_object_t enabled = xpc_dictionary_get_value(entry, "Enabled");
	return is_type(enabled, &_xpc_type_bool) ? xpc_bool_get_value(enabled) : value;
}

static bool
extract_file(const char *dir, const char *file, const char *domain, const char *feature, bool value,
    xpc_object_t disclosures)
{
	xpc_object_t plist = load_plist(dir, file);
	if (is_type(plist, &_xpc_type_dictionary))
		value = extract(xpc_dictionary_get_value(plist, domain), feature, value, disclosures);
	if (plist != NULL)
		xpc_release(plist);
	return value;
}

static void
disclosures_from(const char *dir, const char *file, xpc_object_t disclosures, bool may_revoke)
{
	xpc_object_t plist = load_plist(dir, file);
	if (is_type(plist, &_xpc_type_dictionary))
		xpc_dictionary_apply(plist, ^bool(const char *key, xpc_object_t v) {
			if (!is_type(v, &_xpc_type_dictionary))
				return true;
			if (may_revoke) {
				if (xpc_dictionary_get_value(v, "Disclosed") != NULL)
					xpc_dictionary_set_bool(disclosures, key, xpc_dictionary_get_bool(v, "Disclosed"));
			} else if (xpc_dictionary_get_bool(v, "Disclosed")) {
				xpc_dictionary_set_bool(disclosures, key, true);
			}
			return true;
		});
	if (plist != NULL)
		xpc_release(plist);
}

/* "domain/feature:domain/feature..." from FEATUREFLAGS_ENABLED or FEATUREFLAGS_DISABLED */
static void
env_overrides(xpc_object_t into, const char *var, bool value)
{
	const char *env = getenv(var);
	if (env == NULL)
		return;
	char *copy = strdup(env), *cursor = copy, *item;
	while ((item = strsep(&cursor, ":")) != NULL) {
		char *path = strdup(item), *rest = path;
		char *domain = strsep(&rest, "/"), *feature = strsep(&rest, "/");
		if (domain != NULL && feature != NULL && strsep(&rest, "/") == NULL) {
			xpc_object_t d = xpc_dictionary_get_dictionary(into, domain);
			bool new = d == NULL;
			if (new) {
				d = xpc_dictionary_create_empty();
				xpc_dictionary_set_value(into, domain, d);
			}
			if (xpc_dictionary_get_value(d, feature) != NULL) {
				static const char msg[] = "The same domain/feature flag name is mentioned more than once "
				    "in override env variables. Please don't do that.\n";
				write(2, msg, sizeof(msg) - 1);
				abort();
			}
			xpc_object_t e = xpc_dictionary_create_empty();
			xpc_dictionary_set_value(e, "Enabled",
			    (xpc_object_t)(value ? &_xpc_bool_true : &_xpc_bool_false));
			xpc_dictionary_set_value(d, feature, e);
			xpc_release(e);
			if (new)
				xpc_release(d);
		}
		free(path);
	}
	free(copy);
}

static bool
read_plists(const char *domain, const char *feature)
{
	static const char *const paths[] = SEARCH_PATHS;
	char file[1024];
	bool value = false;

	if (strlcpy(file, "/Domain/", sizeof(file)) >= sizeof(file) ||
	    strlcat(file, domain, sizeof(file)) >= sizeof(file) || strlcat(file, ".plist", sizeof(file)) >= sizeof(file))
		return false;

	xpc_object_t disclosures = xpc_dictionary_create_empty();
	for (int i = 0; paths[i] != NULL; i++) {
		disclosures_from(paths[i], "/GlobalDisclosures.plist", disclosures, false);
		disclosures_from(OVERRIDES, "/GlobalDisclosureOverrides.plist", disclosures, true);
		if (!safe_mode()) {
			disclosures_from(paths[i], "/ProfilesDisclosures.plist", disclosures, false);
			disclosures_from(paths[i], "/SettingsDisclosures.plist", disclosures, false);
		}
	}

	for (int i = 0; paths[i] != NULL; i++) {
		xpc_object_t plist = load_plist(paths[i], file);
		if (is_type(plist, &_xpc_type_dictionary)) {
			xpc_object_t e = xpc_dictionary_get_value(plist, feature);
			if (is_type(e, &_xpc_type_dictionary) && disclosed(e, disclosures)) {
				xpc_object_t enabled = xpc_dictionary_get_value(e, "Enabled");
				xpc_object_t phase = xpc_dictionary_get_value(e, "DevelopmentPhase");
				/* an entry with both keys is ignored, as Apple's */
				if (enabled == NULL || phase == NULL) {
					if (is_type(enabled, &_xpc_type_bool))
						value = xpc_bool_get_value(enabled);
					else if (is_type(phase, &_xpc_type_string))
						value = strcmp(xpc_string_get_string_ptr(phase), "FeatureComplete") == 0;
				}
			}
		}
		if (plist != NULL)
			xpc_release(plist);
		value = extract_file(paths[i], "/Global.plist", domain, feature, value, disclosures);
		if (!safe_mode()) {
			value = extract_file(paths[i], "/Profiles.plist", domain, feature, value, disclosures);
			value = extract_file(paths[i], "/Settings.plist", domain, feature, value, disclosures);
		}
	}

	xpc_object_t env = xpc_dictionary_create_empty();
	env_overrides(env, "FEATUREFLAGS_ENABLED", true);
	env_overrides(env, "FEATUREFLAGS_DISABLED", false);
	xpc_object_t d = xpc_dictionary_get_dictionary(env, domain);
	if (d != NULL)
		value = extract(d, feature, value, disclosures);
	xpc_release(env);
	xpc_release(disclosures);
	return value;
}

bool
_os_feature_enabled_impl(const char *domain, const char *feature)
{
	static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
	static xpc_object_t cache;	/* domain -> feature -> bool */

	const struct feature_table *t = feature_table();
	if (t != NULL && getenv("FEATUREFLAGS_ENABLED") == NULL && getenv("FEATUREFLAGS_DISABLED") == NULL)
		return table_lookup(t, domain, feature);

	os_unfair_lock_lock(&lock);
	xpc_object_t d = cache != NULL ? xpc_dictionary_get_value(cache, domain) : NULL;
	if (d != NULL) {
		xpc_object_t v = xpc_dictionary_get_value(d, feature);
		if (v == (xpc_object_t)&_xpc_bool_true || v == (xpc_object_t)&_xpc_bool_false) {
			os_unfair_lock_unlock(&lock);
			return v == (xpc_object_t)&_xpc_bool_true;
		}
	}
	os_unfair_lock_unlock(&lock);

	bool value = read_plists(domain, feature);

	os_unfair_lock_lock(&lock);
	if (cache == NULL)
		cache = xpc_dictionary_create_empty();
	d = xpc_dictionary_get_value(cache, domain);
	if (d == NULL) {
		d = xpc_dictionary_create_empty();
		xpc_dictionary_set_value(cache, domain, d);
		xpc_dictionary_set_bool(d, feature, value);
		xpc_release(d);
	} else {
		xpc_dictionary_set_bool(d, feature, value);
	}
	os_unfair_lock_unlock(&lock);
	return value;
}

/* For callers that must not use libxpc: the table, or their own default when there is none. */
bool
_os_feature_enabled_simple_impl(const char *domain, const char *feature, bool value)
{
	const struct feature_table *t = feature_table();
	return t == NULL ? value : table_lookup(t, domain, feature);
}
