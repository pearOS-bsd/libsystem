/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The parts of container_paths_* that need no file system: the context and the sub path of a part of a container.  From the behaviour of
 * libsystem_containermanager of macOS 26.7.2.  */
#include "cm.h"
#include <dirent.h>
#include <dlfcn.h>
#include <sys/param.h>

xpc_object_t container_fs_load_plist_at(int dir, const char *path);
char * container_fs_path_at(int fd, const char *component);
bool container_class_supports_data_subdirectory(uint64_t cls);
const char * container_pwd_get_cached_current_user_home_path(cm_error **error);
int container_realpath(const char *path, char *out, size_t size);
uid_t container_persona_convert_unique_string_to_persona_uid(const char *persona);
char * container_pwd_copy_user_home_path(uid_t uid, bool resolve, bool persona, cm_error **error);
void container_fs_add_path_component(char *path, const char *component, size_t size);
uint8_t container_fs_resolve_dirent_type_at(int fd, const struct dirent *d);

struct cm_paths_context {
	uint64_t cls;
	bool transient;
	uint64_t flags;
	char *persona;
	uid_t uid;
	void *activity;		/* the library of 26.7.2 does its lookups in an os_activity; ours leaves it empty */
};

EXPORT struct cm_paths_context *
container_paths_context_create(void)
{
	struct cm_paths_context *c = calloc(1, sizeof(*c));

	if (c == NULL) return NULL;
	c->cls = 2;
	c->uid = geteuid();
	return c;
}

EXPORT void container_paths_context_set_class(struct cm_paths_context *c, uint64_t cls) { if (c) c->cls = cls; }
EXPORT void container_paths_context_set_transient(struct cm_paths_context *c, bool transient) { if (c) c->transient = transient; }
EXPORT void container_paths_context_set_flags(struct cm_paths_context *c, uint64_t flags) { if (c) c->flags = flags; }
EXPORT void container_paths_context_set_uid(struct cm_paths_context *c, uid_t uid) { if (c) c->uid = uid; }

EXPORT void
container_paths_context_set_persona_unique_string(struct cm_paths_context *c, const char *persona)
{
	if (c == NULL) return;
	free(c->persona);
	c->persona = cm_strdup(persona);
}

EXPORT void
container_paths_context_free(struct cm_paths_context *c)
{
	if (c == NULL) return;
	free(c->persona);
	free(c);
}

/* part: 0 the root, 2 preferences (a name is a .plist there), 3 caches, 4 documents, 5 tmp, 6 system data; NULL where a class has none */
EXPORT char *
container_paths_copy_part_subpath(uint64_t cls, uint64_t part, const char *name)
{
	static const char *const dirs[] = { "", NULL, "Library/Preferences", "Library/Caches", "Documents", "tmp", "SystemData" };
	char *path = NULL;

	if (part > 6 || dirs[part] == NULL) return NULL;
	if ((part == 4 || part == 5) && cls < 15 && 0x61aa >> cls & 1) return NULL;
	if (part == 6 && !(cls - 2 < 10 && 0x3b5 >> (cls - 2) & 1)) return NULL;
	if (name == NULL) return strdup(dirs[part]);
	if (asprintf(&path, part == 2 ? "%s/%s.plist" : "%s/%s", dirs[part], name) < 0) return NULL;
	return path;
}

/* ======== containers on the disk ======== */

/* where the containers of a class are, under the volume or the user home; NULL: the class has none */
static const char *
relative_path(uint64_t cls, bool transient)
{
#define T	"Library/Temporary Containers/"
	static const char *const paths[15] = { NULL, "containers/Bundle/Application", "Library/Containers", "containers/Bundle/PluginKitPlugin",
	    "Library/Containers", "containers/Bundle/VPNPlugin", "Library/Containers", "Library/Group Containers", "containers/Bundle/Framework",
	    "Library/Containers", "Library/Daemon Containers", "Library/Containers", "containers/Data/System", "containers/Shared/SystemGroup",
	    "Library/BundleContainers" };
	static const char *const temporary[15] = { NULL, "containers/Temp/Bundle/Application", T "Containers",
	    "containers/Temp/Bundle/PluginKitPlugin", T "Containers", "containers/Temp/Bundle/VPNPlugin", T "Containers", T "Group Containers",
	    "containers/Temp/Bundle/Framework", T "Containers", T "Daemon Containers", T "Containers", "containers/Temp/Data/System",
	    "containers/Temp/Shared/SystemGroup", T "BundleContainers" };
#undef T
	if (cls == 4 || cls == 6 || cls == 9 || cls == 11) cls = 2;
	if (cls < 1 || cls > 14) return NULL;
	return (transient ? temporary : paths)[cls];
}

/* the directory below a home that containers live in, if `rel` is in one */
static char *
managed_prefix(const char *rel, bool transient)
{
	static const uint64_t classes[] = { 2, 7, 10, 14 };
	for (int i = 0; i < 4; i++) {
		const char *p = relative_path(classes[i], transient);
		size_t n = strlen(p);
		if (strncmp(rel, p, n) == 0 && (rel[n] == 0 || rel[n] == '/')) return strdup(p);
	}
	return NULL;
}

static void
give_error(cm_error *e, cm_error **error)
{
	if (error && e) *error = container_error_create_with_message(e->category, e->type, e->path, e->posix_errno, e->message);
}

/* the container a directory is: its metadata property list says which */
EXPORT cm_object *
container_paths_copy_container_at(int fd, bool include_info, bool transient, cm_error **error)
{
	static const char plist_name[] = ".com.apple.containermanagerd.metadata.plist";
	xpc_object_t plist = container_fs_load_plist_at(fd, plist_name), info = NULL, identity;
	int why = errno;
	cm_object *o = NULL;
	cm_error *e = NULL;
	char *path = NULL, *upc = NULL, *slash;
	const char *s, *identifier, *persona = NULL;
	unsigned char uuid[16] = { 0 };
	uint64_t cls, uid = 0;
	struct stat st;

	if (plist == NULL || xpc_get_type(plist) != (const void *)&_xpc_type_dictionary) {
		path = container_fs_path_at(fd, plist_name);
		e = container_error_create_with_message(1, 0xc, path, why, NULL);
	} else if ((s = xpc_dictionary_get_string(plist, "MCMMetadataUUID")) == NULL || uuid_parse(s, uuid) != 0) {
		path = container_fs_path_at(fd, plist_name);
		e = container_error_create_with_message(1, 0x6c, path, 0, NULL);
	} else {
		cls = (uint64_t)xpc_dictionary_get_int64(plist, "MCMMetadataContentClass");
		if ((identifier = xpc_dictionary_get_string(plist, "MCMMetadataIdentifier")) == NULL) {
			e = container_error_create_with_message(1, 0x6c, NULL, 0, NULL);
			goto done;
		}
		identity = xpc_dictionary_get_dictionary(plist, "MCMMetadataUserIdentity");
		if (identity && xpc_get_type(identity) == (const void *)&_xpc_type_dictionary) {
			persona = xpc_dictionary_get_string(identity, "personaUniqueString");
			uid = (uint64_t)xpc_dictionary_get_int64(identity, "posixUID");
		} else if (xpc_dictionary_get_value(plist, "MCMMetadataPersona")) {
			uid = xpc_uint64_get_value(xpc_dictionary_get_value(plist, "MCMMetadataPersona"));
			if (uid == 499) uid = 0;
		} else if ((cls & ~1ull) != 12 && fstat(fd, &st) == 0)
			uid = st.st_uid;
		if (cls == 4 || cls == 6 || cls == 9 || cls == 11) cls = 2;
		if ((path = container_fs_path_at(fd, NULL)) == NULL) {
			e = container_error_create_with_message(1, 0x7f, NULL, errno, NULL);
			goto done;
		}
		slash = strrchr(path, '/');
		upc = strndup(slash ? slash + 1 : path, 0x400);
		if (container_class_supports_data_subdirectory(cls)) strlcat(path, "/Data", 0x400);
		if (include_info) {
			info = xpc_dictionary_get_dictionary(plist, "MCMMetadataInfo");
			info = info ? xpc_retain(info) : xpc_dictionary_create(NULL, NULL, 0);
		}
		uint64_t invalid = CM_OK;
		o = container_object_create(uuid, identifier, cls, (uint32_t)uid, path, upc, persona, info, NULL, false, transient, NULL, NULL,
		    &invalid);
	}
done:
	if (plist) xpc_release(plist);
	if (info) xpc_release(info);
	free(path);
	free(upc);
	if (o == NULL) give_error(e, error);
	container_error_free(e);
	return o;
}

/* ======== the container seam: what the lookup by path goes through ======== */

struct container_seam {
	bool (*supports_data_subdirectory)(uint64_t);
	cm_object *(*copy_container_at)(int, bool, bool, cm_error **);
	const char *(*home)(cm_error **);
	int (*realpath)(const char *, char *, size_t);
};
EXPORT struct container_seam CMCONTAINERSEAM_DEFAULT = { container_class_supports_data_subdirectory, container_paths_copy_container_at,
    container_pwd_get_cached_current_user_home_path, container_realpath };
static struct container_seam container_custom;
EXPORT struct container_seam *gCMContainerSeam = &CMCONTAINERSEAM_DEFAULT;
EXPORT void container_seam_container_set_common(struct container_seam s) { container_custom = s; gCMContainerSeam = &container_custom; }
EXPORT void container_seam_container_reset(void) { gCMContainerSeam = &CMCONTAINERSEAM_DEFAULT; }

/* the container a path is in; `relative` gets the rest of the path inside it */
EXPORT cm_object *
container_paths_copy_container_from_path(const char *path, char **relative, cm_error **error)
{
	char real[0x401] = { 0 }, *prefix = NULL, *cur = NULL, *slash;
	const char *rest = "";
	cm_object *o = NULL;
	cm_error *e = NULL, *home_error = NULL;
	int fd = -1, why = 0;

	if (path == NULL) {
		e = container_error_create_with_message(3, 0x26, NULL, 0, NULL);
		goto done;
	}
	const char *home = gCMContainerSeam->home(&home_error);
	container_error_free(home_error);
	if (gCMContainerSeam->realpath(path, real, 0x400) != 0) {
		e = container_error_create_with_message(1, 0x7f, path, errno, NULL);
		goto done;
	}
	size_t n = home ? strlen(home) : 0;
	if (strncmp(real, "/private/var/containers", 23) == 0 && (real[23] == 0 || real[23] == '/'))
		prefix = strdup("/private/var/containers");
	else if (home && strncmp(real, home, n) == 0 && strlen(real) > n && real[n] == '/') {
		char *below = managed_prefix(real + n + 1, false);
		if (below == NULL) below = managed_prefix(real + n + 1, true);
		if (below && asprintf(&prefix, "%s/%s", home, below) < 0) prefix = NULL;
		free(below);
	}
	if (prefix) {
		size_t pn = strlen(prefix);
		cur = strndup(real, 0x400);
		rest = real + strlen(real);
		while (!(strlen(cur) == pn && strncmp(cur, prefix, pn) == 0)) {
			if (fd >= 0) close(fd);
			fd = open(cur, 0x41108000);
			why = errno;
			if (fd >= 0) {
				cm_error *look = NULL;
				o = gCMContainerSeam->copy_container_at(fd, false, false, &look);
				why = look ? look->posix_errno : 0xe;
				container_error_free(look);
				if (o) break;
			}
			if (why != ENOENT && why != ENOTDIR) {
				e = container_error_create_with_message(1, 0x7f, path, why, NULL);
				goto done;
			}
			if ((slash = strrchr(cur, '/')) == NULL) break;
			*slash = 0;
			rest = real + (slash - cur) + 1;
		}
		if (o == NULL) e = container_error_create_with_message(3, 0x9a, path, 0, NULL);
	} else
		e = container_error_create_with_message(3, 0x15, path, 0, NULL);
	if (o && gCMContainerSeam->supports_data_subdirectory(container_object_get_class(o))) {
		if (strncmp(rest, "Data/", 5) == 0) rest += 5;
		else if (strcmp(rest, "Data") == 0) rest += 4;
	}
done:
	give_error(e, error);
	container_error_free(e);
	if (fd >= 0) close(fd);
	if (o && relative) *relative = strndup(rest, 0x400);
	free(prefix);
	free(cur);
	return o;
}

/* prefix_type: 0 the persona's mount point or the user home, 1 below a data volume mounted at `prefix`, 2 and 3 a user home given */
EXPORT char *
container_paths_copy_container_root_path_for_context(const char *prefix, uint64_t prefix_type, const struct cm_paths_context *c)
{
	if (c == NULL || c->cls - 1 >= 0xe) return NULL;
	bool global = c->cls == 1 || c->cls == 3 || c->cls == 5 || c->cls == 8 || c->cls == 12 || c->cls == 13;
	switch (prefix_type) {
	case 0: {
		if (global) return strdup("/private/var");
		char *r = NULL;
		if (c->persona) {
			int (*current)(void) = (int (*)(void))dlsym(RTLD_DEFAULT, "voucher_get_current_persona");
			int (*information)(uid_t, void *) = (int (*)(uid_t, void *))dlsym(RTLD_DEFAULT, "kpersona_info");
			int (*getpath)(uid_t, char *) = (int (*)(uid_t, char *))dlsym(RTLD_DEFAULT, "kpersona_getpath");
			int id = strncmp(c->persona, "com.apple.containermanager.current-persona", 0x2a) == 0
			    ? (current ? current() : -1) : (int)container_persona_convert_unique_string_to_persona_uid(c->persona);
			struct { uint32_t version, id, type; unsigned char rest[0x150]; } info = { .version = 2 };
			if (id != -1) {
				if (!information || information((uid_t)id, &info) != 0) return NULL;
				if (info.type == 2 && getpath && (r = calloc(1, 0x401)) && getpath((uid_t)id, r) != 0) {
					free(r);
					r = NULL;
				}
			}
		}
		return r ? r : container_pwd_copy_user_home_path(c->uid, true, false, NULL);
	}
	case 1: {
		if (prefix == NULL || !global) return NULL;
		char *r = calloc(1, 0x401);
		if (r) {
			strlcpy(r, prefix, 0x400);
			container_fs_add_path_component(r, "/private/var", 0x400);
		}
		return r;
	}
	case 2:
	case 3:
		return prefix && !global ? strndup(prefix, 0x400) : NULL;
	}
	return NULL;
}

/* every container of the context's class below the directory `fd`; the enumerator also hears of those that cannot be read */
EXPORT bool
container_paths_enumerate_containers_at(int fd, void *queue, const struct cm_paths_context *c, bool (^enumerator)(cm_object *, cm_error *))
{
	const char *relative = NULL;
	cm_error *e = NULL;
	char *path = NULL, **names = NULL;
	size_t count = 0;
	int dir = -1;
	bool ok = false;

	(void)queue;
	if (enumerator == NULL || c == NULL)
		return false;
	if ((relative = relative_path(c->cls, c->transient)) == NULL)
		e = container_error_create_with_message(3, 0x14, NULL, 0, NULL);
	else {
		path = container_fs_path_at(fd, relative);
		if ((dir = openat(fd, relative, 0x1000000)) < 0) {
			if (errno == ENOENT) ok = true;
			else e = container_error_create_with_message(1, 0x7f, path, errno, NULL);
		} else {
			int copy = dup(dir);
			DIR *d = copy < 0 ? NULL : fdopendir(copy);
			if (d == NULL) {
				e = container_error_create_with_message(1, 0x7f, path, errno, NULL);
				if (copy >= 0) close(copy);
			} else {
				struct dirent *entry;
				while ((entry = readdir(d)) != NULL) {
					if (container_fs_resolve_dirent_type_at(dir, entry) != DT_DIR || entry->d_name[0] == '.') continue;
					char **more = realloc(names, (count + 1) * sizeof(*names));
					if (more == NULL) break;
					names = more;
					names[count++] = strdup(entry->d_name);
				}
				closedir(d);
				ok = true;
			}
		}
	}
	for (size_t i = 0; i < count; i++) {
		cm_error *item = NULL;
		cm_object *o = NULL;
		char item_path[0x401] = { 0 };
		int one = openat(dir, names[i], 0x1000000);
		if (one < 0) {
			strlcpy(item_path, path ? path : "", 0x400);
			container_fs_add_path_component(item_path, names[i], 0x400);
			item = container_error_create_with_message(1, 0x7f, item_path, errno, NULL);
		} else {
			o = container_paths_copy_container_at(one, c->flags & 1, c->transient, &item);
			close(one);
		}
		if (o == NULL) ok = false;
		enumerator(o, item);
		container_error_free(item);
		container_object_free(o);
		free(names[i]);
	}
	if (e) enumerator(NULL, e);
	container_error_free(e);
	if (dir >= 0) close(dir);
	free(names);
	free(path);
	return ok;
}

/* ======== directories below a user home ======== */

static const struct { const char *name; mode_t mode; bool make; } home_parts[] = { { "Library", 0711, false },
    { "ContainerManager", 0755, true }, { "Logs", 0755, true } };

/* 26.7.2 builds the path, frees it and only then returns it: the answer is always NULL, the error says whether the home was found */
EXPORT char *
container_paths_copy_uid_home_relative(uid_t uid, uint64_t type, cm_error **error)
{
	cm_error *e = NULL;

	(void)type;
	free(container_pwd_copy_user_home_path(uid, true, false, &e));
	if (error) *error = e;
	else container_error_free(e);
	return NULL;
}

/* type 1 is made (it only has to exist); for 2 and 3 the library of 26.7.2 makes the first missing directory and stops the process
 * ("Unimplemented": it has no code for the owner it wants to give them) */
EXPORT bool
container_paths_create_uid_home_relative(uid_t uid, uint64_t type, char **out, cm_error **error)
{
	cm_error *e = NULL;
	char *cur = container_pwd_copy_user_home_path(uid, true, false, &e), *path = NULL;
	bool ok = false;
	int fd = -1, library = -1;

	if (cur && type >= 1 && type <= 3) {
		if (asprintf(&path, "%s/Library", cur) < 0) abort();
		if ((fd = open(cur, 0x60108000)) < 0)
			e = container_error_create_with_message(1, 0x7f, cur, errno, NULL);
		else if ((library = openat(fd, "Library", 0x60108000)) < 0)
			e = container_error_create_with_message(1, 0x7f, path, errno, NULL);
		else if (type == 1)
			ok = true;
		else {
			if (mkdirat(library, "ContainerManager", 0755) != 0 && errno != EEXIST) {
				free(path);
				if (asprintf(&path, "%s/Library/ContainerManager", cur) < 0) abort();
				e = container_error_create_with_message(1, 0x7f, path, errno, NULL);
			} else
				abort();
		}
		if (library >= 0) close(library);
		if (fd >= 0) close(fd);
	}
	free(cur);
	if (out && ok) *out = path;
	else free(path);
	if (error && !ok) *error = e;
	else container_error_free(e);
	return ok;
}

/* ======== the log written to a file as well ======== */

/* enabling needs ~/Library/ContainerManager/Logs, which the call above cannot make: 26.7.2 stops the process, so nothing is ever
 * enabled and there is nothing to disable or to prune */
EXPORT void
container_log_replication_enable_to_uid_relative_path(const char *prefix, uid_t uid)
{
	cm_error *e = NULL;
	char *dir = NULL;

	if (prefix == NULL || uid == (uid_t)-1) abort();
	container_paths_create_uid_home_relative(uid, 3, &dir, &e);
	container_error_free(e);
	free(dir);
}

EXPORT void container_log_replication_disable(void) {}
EXPORT void container_log_replication_prune_for_uid(uid_t uid) { (void)uid; }
