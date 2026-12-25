/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The parts of container_paths_* that need no file system: the context and the sub path of a part of a container.  From the behaviour of
 * libsystem_containermanager of macOS 26.7.2.  Not yet: the calls that look for containers on the disk.
 */
#include "cm.h"

struct cm_paths_context {
	uint64_t cls;
	bool transient;
	uint64_t flags;
	char *persona;
	uid_t uid;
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
