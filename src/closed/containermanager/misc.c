/* SPDX-License-Identifier: BSD-2-Clause */
/* Constants, what a container class can do, filtering a query's set, small file system and user helpers. */
#include <dirent.h>
#include <dlfcn.h>
#include <limits.h>
#include <uuid/uuid.h>
#include "cm.h"

EXPORT const uint32_t CONTAINER_CURRENT_MOBILE_UID = 1;
EXPORT const uint32_t CONTAINER_SYSTEM_UID = 499;
EXPORT const uint32_t CONTAINER_INSTALLATION_UID = 33;
EXPORT const uint64_t CONTAINER_NOTIFY_GENERATION_INITIAL = 1000;
EXPORT const uint64_t CONTAINER_NOTIFY_GENERATION_INVALID = UINT64_MAX;
EXPORT const char *CONTAINER_NOTIFY_USER_INVALIDATED = "com.apple.containermanagerd.user-invalidated";
EXPORT const char *CONTAINER_PERSONA_CURRENT = "com.apple.containermanager.current-persona";
EXPORT const char *CONTAINER_PERSONA_PRIMARY = "com.apple.containermanager.primary-persona";
EXPORT const size_t CONTAINER_TRAVERSE_ATTR_ENTRY_LENGTH_FIELD_SIZE = 4;

EXPORT void _container_init(void) {}

/* ------------------------------------------------------------------ classes */

/* the plugin, VPN, framework and XPC service classes keep their data like appData (2) */
EXPORT uint64_t
container_class_normalized(uint64_t cls)
{
	return cls - 4 < 8 && 0xa5 >> (cls - 4) & 1 ? 2 : cls;
}

EXPORT void
container_class_for_each_normalized_class(void (^block)(uint64_t))
{
	for (uint64_t c = 1; c < 15; c++)
		if (container_class_normalized(c) == c) block(c);
}

EXPORT bool container_class_supports_data_subdirectory(uint64_t cls) { return cls < 12 && 0xe54 >> cls & 1; }

EXPORT bool
container_class_supports_randomized_path(uint32_t platform, uint64_t cls, bool always)
{
	uint64_t n = container_class_normalized(cls);

	if (always) return true;
	return platform == 6 || platform == 1 ? n != 7 && n != 2 : n != 7;
}

EXPORT bool
container_class_supports_randomized_path_on_current_platform(uint64_t cls, bool always)
{
	return container_class_supports_randomized_path(dyld_get_active_platform(), cls, always);
}

/* ------------------------------------------------------------------ a set's entries that match a filter */

struct cm_match {
	uint64_t cls;
	uint32_t uid;
	bool transient, by_class, by_uid, by_transient;
	const char *persona;
	xpc_object_t identifiers, groups;
	uint32_t first, end;
};

uint32_t container_frozenset_get_count(const void *);
const char *container_frozenset_get_identifier_of_container_at_index(const void *, uint32_t);
const char *container_frozenset_get_persona_unique_string_of_container_at_index(const void *, uint32_t);
uint64_t container_frozenset_get_container_class_of_container_at_index(const void *, uint32_t);
uint32_t container_frozenset_get_uid_of_container_at_index(const void *, uint32_t);
bool container_frozenset_get_is_transient_of_container_at_index(const void *, uint32_t);

static bool
listed(xpc_object_t a, const char *s)
{
	for (size_t i = 0; a && s && i < xpc_array_get_count(a); i++) {
		const char *t = xpc_array_get_string(a, i);
		if (t && strcmp(s, t) == 0) return true;
	}
	return false;
}

/* false if the block stopped the walk, or if nothing in the set can match */
EXPORT bool
container_frozenset_enumerate_matches(const void *set, const struct cm_match *m, bool (^block)(uint32_t))
{
	uint32_t i, end;
	bool named;

	if (set == NULL || m == NULL) return false;
	named = (m->identifiers && xpc_array_get_count(m->identifiers)) || (m->groups && xpc_array_get_count(m->groups));
	end = container_frozenset_get_count(set);
	if (m->end < end) end = m->end;
	for (i = m->first; i < end; i++) {
		const char *s;

		if (m->by_class && m->cls != container_frozenset_get_container_class_of_container_at_index(set, i)) continue;
		if (m->by_uid && m->uid != container_frozenset_get_uid_of_container_at_index(set, i)) continue;
		if (m->by_transient && m->transient != container_frozenset_get_is_transient_of_container_at_index(set, i)) continue;
		if (m->persona) {
			s = container_frozenset_get_persona_unique_string_of_container_at_index(set, i);
			if (s == NULL || strcmp(s, m->persona) != 0) continue;
		}
		if (named) {
			s = container_frozenset_get_identifier_of_container_at_index(set, i);
			if (!listed(m->identifiers, s) && !listed(m->groups, s)) continue;
		}
		if (!block(i)) return false;
	}
	return true;
}

/* ------------------------------------------------------------------ file system */

EXPORT void
container_fs_add_path_component(char *path, const char *component, size_t size)
{
	size_t n;

	if (path == NULL) return;
	n = strnlen(path, size);
	if (n != 0 && n < size - 1 && path[n - 1] != '/') path[n++] = '/';
	if (component[0] == '/' && component[1] != 0) component++;
	if (n < size - 1) strlcpy(path + n, component, size - n);
}

EXPORT void
container_fs_append_trailing_slash(char *path, size_t size)
{
	size_t n = strnlen(path, size);

	if (n == 0 || (n < size - 1 && path[n - 1] != '/')) {
		path[n] = '/';
		path[n + 1] = 0;
	}
}

EXPORT bool
container_fs_item_exists(const char *path, int *error)
{
	struct stat st;
	int r = lstat(path, &st);

	if (error) *error = errno;
	return r == 0;
}

EXPORT bool
container_fs_item_exists_at(int fd, const char *path, int *error)
{
	struct stat st;
	int r = fstatat(fd, path, &st, AT_SYMLINK_NOFOLLOW);

	if (error) *error = errno;
	return r == 0;
}

/* a property list file of up to 10 MiB as an XPC object */
EXPORT xpc_object_t
container_fs_load_plist_at(int dir, const char *path)
{
	xpc_object_t r = NULL;
	unsigned char *p = NULL;
	off_t size, done = 0;
	int fd, error = 0;

	if ((fd = openat(dir, path, O_RDONLY | O_CLOEXEC)) < 0) return NULL;
	if ((size = lseek(fd, 0, SEEK_END)) < 0) error = errno;
	else if (size > 0xa00000) error = EFBIG;
	else if ((p = calloc(1, size ? (size_t)size : 1)) == NULL) error = errno;
	while (!error && done < size) {
		ssize_t n = pread(fd, p + done, (size_t)(size - done), done);

		if (n > 0) done += n;
		else if (n == 0) error = 70;
		else if (errno != EINTR) error = errno;
	}
	if (!error) r = xpc_create_from_plist(p, (size_t)size);
	free(p);
	close(fd);
	errno = error;
	return r;
}

EXPORT char *
container_fs_path_at(int fd, const char *component)
{
	char *p = calloc(1, 0x401);

	if (p && fcntl(fd, 50 /* F_GETPATH */, p) != 0) {
		free(p);
		return NULL;
	}
	if (p && component) container_fs_add_path_component(p, component, 0x400);
	return p;
}

EXPORT uint8_t
container_fs_resolve_dirent_type_at(int fd, const struct dirent *d)
{
	struct stat st;

	if (d->d_type != DT_UNKNOWN) return d->d_type;
	if (fstatat(fd, d->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) return DT_UNKNOWN;
	return (st.st_mode & S_IFMT) >> 12;
}

EXPORT int
container_realpathat(int fd, const char *path, char *out, size_t size)
{
	char full[PATH_MAX], *at;

	if (path == NULL || out == NULL) { errno = EINVAL; return -1; }
	if (fd != -2 /* AT_FDCWD */ && path[0] != '/') {
		if ((at = container_fs_path_at(fd, path)) == NULL) return -1;
		path = realpath(at, full);
		free(at);
	} else path = realpath(path, full);
	if (path == NULL) return -1;
	if (strlcpy(out, full, size) >= size) {
		if (size) *out = 0;
		errno = ENAMETOOLONG;
		return -1;
	}
	return 0;
}

EXPORT int
container_realpath(const char *path, char *out, size_t size)
{
	return container_realpathat(-2, path, out, size);
}

/* ------------------------------------------------------------------ users */

static bool
pwd_done(int rc, struct passwd *found, cm_error **error, void (^block)(const struct passwd *))
{
	if (rc == 0 && found != NULL) {
		if (block) block(found);
		return true;
	}
	if (error) *error = container_error_create_with_message(3, 99, NULL, rc, NULL);
	return false;
}

EXPORT bool
container_pwd_for_uid(uid_t uid, cm_error **error, void (^block)(const struct passwd *))
{
	struct passwd pw, *found = NULL;
	char buffer[4096];
	int rc = getpwuid_r(uid, &pw, buffer, sizeof(buffer), &found);

	return pwd_done(rc, found, error, block);
}

EXPORT bool
container_pwd_for_name(const char *name, cm_error **error, void (^block)(const struct passwd *))
{
	struct passwd pw, *found = NULL;
	char buffer[4096];
	int rc = getpwnam_r(name, &pw, buffer, sizeof(buffer), &found);

	return pwd_done(rc, found, error, block);
}

EXPORT bool
container_pwd_get_mobile_user_uid(uid_t *uid)
{
	return container_pwd_for_name("mobile", NULL, ^(const struct passwd *pw) { if (uid) *uid = pw->pw_uid; });
}

EXPORT char *
container_pwd_copy_user_home_path(uid_t uid, bool resolve, bool persona, cm_error **error)
{
	__block char *home = NULL;
	char resolved[0x400];
	cm_error *e = NULL;

	(void)persona;	/* the home of an enterprise persona: none exists without personas */
	if (container_pwd_for_uid(uid, &e, ^(const struct passwd *pw) { home = strndup(pw->pw_dir, 0x400); }) && home && resolve) {
		if (container_realpath(home, resolved, sizeof(resolved)) != 0) {
			e = container_error_create_with_message(1, 99, home, errno, NULL);
			free(home);
			home = NULL;
		} else {
			free(home);
			home = strdup(resolved);
		}
	}
	if (error && home == NULL) *error = e;
	else container_error_free(e);
	return home;
}

EXPORT const char *
container_pwd_get_cached_current_user_home_path(cm_error **error)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static char *home;
	static cm_error *why;

	pthread_mutex_lock(&lock);
	if (home == NULL) {
		container_error_free(why);
		why = NULL;
		home = container_pwd_copy_user_home_path(geteuid(), true, false, &why);
	}
	pthread_mutex_unlock(&lock);
	if (error) *error = why;
	return home;
}

/* ------------------------------------------------------------------ personas: the kernel's table where there is one */

static int
persona_uid_order(const void *a, const void *b)
{
	uid_t x = *(const uid_t *)a, y = *(const uid_t *)b;

	return (x > y) - (x < y);
}

/* all persona ids, sorted; *ids is buffer or a malloc'd block */
EXPORT bool
container_persona_collect_all_ids(uid_t *buffer, size_t capacity, uid_t **ids, long *count)
{
	int (*find)(int, uid_t *, size_t *) = (int (*)(int, uid_t *, size_t *))dlsym(RTLD_DEFAULT, "kpersona_find_by_type");
	uid_t *v = buffer;
	size_t n = 0;

	for (int type = 1; find && type < 8; type++) {
		size_t length = capacity - n;

		if (find(type, v + n, &length) < 0) {
			if (length <= capacity - n) continue;
			uid_t *bigger = calloc(capacity * 2 + length, sizeof(*v));

			if (bigger == NULL) break;
			memcpy(bigger, v, n * sizeof(*v));
			if (v != buffer) free(v);
			v = bigger;
			capacity = capacity * 2 + length;
			type--;
			continue;
		}
		n += length;
	}
	qsort(v, n, sizeof(*v), persona_uid_order);
	*ids = v;
	*count = (long)n;
	return true;
}

/* kernel persona ids are only known by unique string through the user manager; without one there is no such persona */
EXPORT uid_t
container_persona_convert_unique_string_to_persona_uid(const char *persona)
{
	(void)persona;
	return (uid_t)-1;
}

/* ------------------------------------------------------------------ the rest */

int sysctlbyname(const char *, void *, size_t *, void *, size_t);

static char *boot_uuid;
static uint64_t boot_uuid_length;

static void
boot_uuid_init(void)
{
	char s[38] = { 0 };
	size_t n = sizeof(s);

	if (sysctlbyname("kern.bootsessionuuid", s, &n, NULL, 0) == 0) {
		boot_uuid = strndup(s, n);
		boot_uuid_length = n;
	}
}

EXPORT const char *
container_internal_get_first_boot_uuid(uint64_t *length)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;

	pthread_once(&once, boot_uuid_init);
	if (length) *length = boot_uuid_length;
	return boot_uuid;
}

void *os_log_create(const char *, const char *);

EXPORT void *
container_log_handle_for_category(uint64_t category)
{
	static void *handle;
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

	(void)category;
	pthread_mutex_lock(&lock);
	if (handle == NULL) handle = os_log_create("com.apple.containermanager", "default");
	pthread_mutex_unlock(&lock);
	return handle;
}

EXPORT void
container_persona_foreach(void (^block)(bool, void *))
{
	int (*information)(uid_t, void *) = (int (*)(uid_t, void *))dlsym(RTLD_DEFAULT, "kpersona_info");
	uid_t fixed[64], *ids = NULL;
	long count = 0;

	container_persona_collect_all_ids(fixed, 64, &ids, &count);
	for (long i = 0; information && i < count; i++) {
		struct { uint32_t version, id; unsigned char rest[0x150]; } info = { .version = 2 };
		bool ok = information(ids[i], &info) == 0;

		if (ok) info.id = ids[i];
		block(ok, &info);
	}
	if (ids != fixed) free(ids);
}
